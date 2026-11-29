# SPDX-License-Identifier: GPL-3.0-or-later
"""The one place HTTP requests are made. Standard library only.

* validate_url: http or https only, no credentials, no fragment, no query, a non-empty canonical host and a
  valid port. Every client builds its base URL through it.
* open_url: requests go through an opener with no proxy handlers (environment proxy variables are ignored)
  and a redirect handler that refuses every redirect, so a state-changing POST is never replayed elsewhere.
* read_capped / read_json: a response body is read through a byte cap (default 8 MiB, FML_MAX_RESPONSE_BYTES to
  change it, never above 64 MiB) and parsed strictly (depth limit, duplicate keys refused).
* error_info: a bounded error category plus the HTTP status; remote error text is scrubbed (control characters
  stripped, 200 characters at most) before it is stored or printed.
"""

import os
import re
import urllib.error
import urllib.parse
import urllib.request

from . import safeio

DEFAULT_MAX_RESPONSE = 8 * 1024 * 1024
HARD_MAX_RESPONSE = 64 * 1024 * 1024
MAX_ERROR_CHARS = 200
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


class InvalidUrl(ValueError):
    pass


class RedirectRefused(urllib.error.URLError):
    def __init__(self, code):
        super().__init__(f"redirect refused ({code})")
        self.code = code


class ResponseTooLarge(OSError):
    pass


def validate_url(url):
    """Return the canonical base URL (no trailing slash), or raise InvalidUrl."""
    if not isinstance(url, str) or not url or url != url.strip() or _CTRL_RE.search(url) or " " in url:
        raise InvalidUrl("the server URL is empty or contains spaces or control characters")
    try:
        p = urllib.parse.urlsplit(url)
        port = p.port  # raises ValueError for a bad port
    except ValueError:
        raise InvalidUrl("the server URL is malformed") from None
    if p.scheme not in ("http", "https"):
        raise InvalidUrl("the server URL must start with http:// or https://")
    if "@" in p.netloc or p.username is not None or p.password is not None:
        raise InvalidUrl("credentials in the server URL are not accepted")
    if p.fragment or "#" in url:
        raise InvalidUrl("a fragment in the server URL is not accepted")
    if p.query or "?" in url or ";" in p.path:
        raise InvalidUrl("a query in the server URL is not accepted")
    host = p.hostname
    if not host:
        raise InvalidUrl("the server URL has no host")
    if ":" in host:  # an IPv6 literal
        import ipaddress
        try:
            host = "[" + str(ipaddress.ip_address(host)) + "]"
        except ValueError:
            raise InvalidUrl("the server URL has a malformed host") from None
    elif not _HOST_RE.match(host) or ".." in host:
        raise InvalidUrl("the server URL has a malformed host")
    if port is not None and not 1 <= port <= 65535:
        raise InvalidUrl("the server URL has a port out of range")
    path = p.path[:-1] if p.path.endswith("/") else p.path  # exactly one trailing slash is dropped; more is an empty segment
    if path and (any(seg in ("", ".", "..") for seg in path.split("/")[1:]) or path[0] != "/"):
        raise InvalidUrl("the server URL has an empty, '.' or '..' path segment")
    if path and not re.match(r"^(/[A-Za-z0-9._~-]+)+$", path):
        raise InvalidUrl("the server URL has an unusual path")
    netloc = host if port is None else f"{host}:{port}"
    return f"{p.scheme}://{netloc}{path}"


def canonical_port(url):
    """The explicit or default port of an already valid URL."""
    p = urllib.parse.urlsplit(validate_url(url))
    return p.port or (443 if p.scheme == "https" else 80)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RedirectRefused(code)


def _opener():
    """Built per call so environment changes never matter: no proxy handler at all, and no redirects."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


# The only request paths this package ever sends to a model server. Anything else is refused before a request is
# built, whatever code asked for it (a runtime allowlist, on top of the source scan in the tests).
ALLOWED_PATHS = ("/api/version", "/api/tags", "/api/ps", "/api/show", "/api/generate", "/api/chat", "/api/embed")
DATASET_PATH = "/rows"  # the dataset server's one path, reachable only through open_rows_url


class TransportRefused(InvalidUrl):
    """The request is not one this tool is allowed to make."""


def _checked_url(url, allow_query=False):
    """The full request URL must be canonical: validate_url on everything before the query, and the same text back."""
    if not isinstance(url, str):
        raise InvalidUrl("the request URL is not text")
    head, sep, query = url.partition("?")
    if sep and (not allow_query or not query or "#" in query or _CTRL_RE.search(query) or " " in query):
        raise InvalidUrl("a query in the request URL is not accepted here")
    canonical = validate_url(head)
    if canonical != head:
        raise InvalidUrl("the request URL is not in canonical form")
    return canonical, urllib.parse.urlsplit(canonical).path


def check_transport(url):
    """Validate a model-server request URL (every request) and its path against the allowlist. Returns the URL.
    The path is an allowed path, optionally behind a reverse-proxy prefix that itself contains no `/api`."""
    canonical, path = _checked_url(url)
    for allowed in ALLOWED_PATHS:
        if path.endswith(allowed) and "/api" not in path[:-len(allowed)]:
            return canonical
    raise TransportRefused(f"the request path {path[:60]!r} is not one of the allowed model-server paths")


def open_url(req, timeout):
    """Open a request to a model server: the full URL is validated on every call and its path must be on the
    allowlist; no proxy, no redirect."""
    url = req.full_url if isinstance(req, urllib.request.Request) else req
    check_transport(url)
    return _opener().open(req, timeout=timeout)


def open_rows_url(base, query, timeout, allow_http=False):
    """The dataset fetcher's request: https (http only when the caller says so, for local tests), a validated host
    with no path, exactly `/rows`, and a plain query string."""
    canonical = validate_url(base)
    p = urllib.parse.urlsplit(canonical)
    if p.path:
        raise InvalidUrl("the dataset base URL must have no path")
    if p.scheme != "https" and not (allow_http and p.scheme == "http"):
        raise InvalidUrl("the dataset URL must be https")
    url = _checked_url(canonical + DATASET_PATH + "?" + query, allow_query=True)[0] + "?" + query
    return _opener().open(url, timeout=timeout)


def raw_request(base, method, path, headers=None, body=None, host=None, timeout=15):
    """One request with exact control of the headers (for the API-surface probe). The base is validated and the path
    must be on the allowlist; there is no proxy and no redirect handling. Returns (status or None, body text)."""
    import http.client
    check_transport(validate_url(base) + path)
    p = urllib.parse.urlsplit(validate_url(base))
    port = p.port or (443 if p.scheme == "https" else 80)
    if p.scheme != "http":
        raise InvalidUrl("the API-surface probe talks plain http to the server under test")
    shown_host = host or f"{p.hostname}:{port}"
    if _CTRL_RE.search(shown_host) or any(_CTRL_RE.search(f"{k}{v}") for k, v in (headers or {}).items()):
        raise InvalidUrl("control characters in a header")
    conn = http.client.HTTPConnection(p.hostname, port, timeout=timeout)
    try:
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", shown_host)
        for k, v in (headers or {}).items():
            conn.putheader(k, v)
        data = body.encode() if isinstance(body, str) else body
        if data is not None:
            conn.putheader("Content-Length", str(len(data)))
        conn.endheaders(data)
        resp = conn.getresponse()
        return resp.status, resp.read(1 << 20).decode("utf-8", "replace")
    except (OSError, http.client.HTTPException) as e:
        return None, scrub_text(f"{type(e).__name__}: {e}")
    finally:
        conn.close()


def max_response_bytes(environ=None):
    env = os.environ if environ is None else environ
    raw = env.get("FML_MAX_RESPONSE_BYTES")
    if not raw:
        return DEFAULT_MAX_RESPONSE
    try:
        n = int(raw)
    except ValueError:
        return DEFAULT_MAX_RESPONSE
    if n > HARD_MAX_RESPONSE:
        raise ResponseTooLarge(f"FML_MAX_RESPONSE_BYTES above the hard limit of {HARD_MAX_RESPONSE} bytes")
    return max(1024, n)


def read_capped(resp, max_bytes=None):
    limit = max_bytes if max_bytes is not None else max_response_bytes()
    if limit > HARD_MAX_RESPONSE:
        raise ResponseTooLarge("the response limit is above the hard limit")
    declared = resp.headers.get("Content-Length") if getattr(resp, "headers", None) else None
    if declared and declared.isdigit() and int(declared) > limit:
        raise ResponseTooLarge("the response is larger than the limit")
    data = resp.read(limit + 1)
    if len(data) > limit:
        raise ResponseTooLarge("the response is larger than the limit")
    return data


def read_json(resp, max_bytes=None):
    return safeio.loads_strict(read_capped(resp, max_bytes))


def scrub_text(text, limit=MAX_ERROR_CHARS):
    """Strip control characters and cap the length of text that came from a remote party."""
    return _CTRL_RE.sub(" ", str(text))[:limit]


def error_info(exc):
    """(category, http_status or None, short scrubbed text) for an exception raised while talking to a server."""
    if isinstance(exc, RedirectRefused):
        return "redirect-refused", exc.code, f"redirect refused ({exc.code})"
    if isinstance(exc, urllib.error.HTTPError):
        return "http", exc.code, f"HTTP {exc.code}"
    if isinstance(exc, InvalidUrl):
        return "invalid-url", None, scrub_text(exc)
    if isinstance(exc, ResponseTooLarge):
        return "too-large", None, "the response was larger than the limit"
    if isinstance(exc, (safeio.JsonRefused, ValueError)):
        return "bad-json", None, "the reply was not acceptable JSON"
    if isinstance(exc, TimeoutError):
        return "timeout", None, "timed out"
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if isinstance(reason, TimeoutError):
            return "timeout", None, "timed out"
        return "connection", None, f"connection failed: {type(reason).__name__}"
    return "other", None, type(exc).__name__
