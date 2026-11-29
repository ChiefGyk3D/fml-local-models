#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""A small reference client for the conformance suite: the behavior contract in docs/CLIENT-CONTRACT.md.

It is what the suite runs against when no other client is given (--client or FML_CLIENT). It is a
working example of a "local LLM CLI client": one prompt in, one answer out, a loopback-friendly
admission gate, an optional overflow tier, size guards, and error messages that never echo the
prompt. Standard library only. The unit tests mutate copies of this file to prove each conformance
check goes red when the matching guard is removed, so keep every guard on its own line.

Exit codes: 0 ok, 2 error (unreachable, timeout, bad reply, bad config), 3 truncated by the server,
4 input over the size cap, 75 busy.
"""

import argparse
import fcntl
import json
import os
import re
import secrets
import select
import sys
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_MODEL = "qwen3.5:4b"
MODEL_DEFAULTS = {
    "qwen3.5:4b": {"num_ctx": 8192, "max_input_chars": 11000, "max_input_tokens": 6000},
    "gemma4:12b": {"num_ctx": 131072, "max_input_chars": 400000, "max_input_tokens": 100000},
}
CUT_COUNTS = (4096, 4097, 4098)  # a server that cut the prompt reports about this many tokens
MAX_CONCURRENT = 1


def die(code, msg):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def _open_dir(path):
    """A directory descriptor for path, walked one component at a time with O_NOFOLLOW (a symbolic link in any
    component, the last included, is refused). Missing components are created with mode 0700 relative to the
    already-open parent descriptor, never through a path that could be swapped for a link."""
    parts = [p for p in os.path.abspath(path).split(os.sep) if p]
    fd = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for comp in parts:
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            try:
                nfd = os.open(comp, flags, dir_fd=fd)
            except FileNotFoundError:
                os.mkdir(comp, 0o700, dir_fd=fd)
                nfd = os.open(comp, flags, dir_fd=fd)
            os.close(fd)
            fd = nfd
        return fd
    except BaseException:
        os.close(fd)
        raise


def _write_all(fd, data):
    """Write every byte: os.write may write less than asked."""
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        if n <= 0 or n > len(view):  # no progress, or a count larger than what was left to write
            raise OSError("unusable write count writing the state file")
        view = view[n:]


def _write_private(path, data):
    """The state file is written like the harness's safe writer does (a standalone copy of its essentials): every
    directory component opened with O_NOFOLLOW, an unpredictable O_EXCL|O_NOFOLLOW temporary name in the same
    directory, mode 0600 before any data, all bytes written, fsync of the file, an atomic rename, and fsync of the
    directory; a symbolic link at the target is replaced, never followed."""
    d, name = os.path.split(path)
    dfd = _open_dir(d)
    tmp = f".{name}.{secrets.token_hex(8)}.tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
        try:
            os.fchmod(fd, 0o600)
            _write_all(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        os.fsync(dfd)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=dfd)
        except OSError:
            pass
        raise
    finally:
        os.close(dfd)


def home():
    return os.environ.get("HOME") or os.path.expanduser("~")


def _checked_dir(*parts):
    """Create (0700, no links followed) or verify a directory under HOME. A symbolic link anywhere in the path is a
    refusal (exit 2); the message names no path."""
    d = os.path.join(home(), *parts)
    try:
        os.close(_open_dir(d))
    except OSError:
        die(2, "a state directory is a symbolic link or cannot be created safely")
    return d


def state_dir():
    return _checked_dir(".local", "state", "fml-client")


def log_row(row):
    d = _checked_dir(".local", "share", "fml-client")
    row.update({"ts": time.time(), "task": os.environ.get("FML_CLIENT_PROJECT", ""),
                "caller": os.environ.get("FML_CLIENT_CALLER", "")})
    fd = os.open(os.path.join(d, "calls.jsonl"), os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(json.dumps(row) + "\n")


def valid_ctx(n):
    """A plain int (not a bool) from 1 to 1048576: the same rule as the harness's limits.check_context."""
    return type(n) is int and 1 <= n <= 1_048_576


def load_config():
    path = os.environ.get("FML_CLIENT_CONFIG")
    if not path or not os.path.exists(path):
        return {}
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError):
        die(2, f"cannot read the config file {path}")


class Gate:
    """Admission gate: at most MAX_CONCURRENT live leases in a small JSON state file, under a file lock."""

    def __init__(self):
        self.path = os.path.join(state_dir(), "state.json")
        self.lock = os.path.join(state_dir(), "state.lock")
        self.mine = None

    def _locked(self, fn):
        with os.fdopen(os.open(self.lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), "a+") as lf:
            fcntl.flock(lf, fcntl.LOCK_EX)
            try:
                try:
                    with open(self.path, encoding="utf-8") as f:
                        st = json.load(f)
                except (OSError, ValueError):
                    st = {"leases": [], "counters": {}}
                return fn(st)
            finally:
                fcntl.flock(lf, fcntl.LOCK_UN)

    @staticmethod
    def _alive(lease):
        try:
            os.kill(int(lease["pid"]), 0)
        except (OSError, ValueError, KeyError):
            return False
        return float(lease.get("expires", 0)) > time.time()

    def acquire(self, model, ctx, ttl):
        def go(st):
            ls = [x for x in st.get("leases", []) if self._alive(x)]
            if len(ls) >= MAX_CONCURRENT:
                st["leases"] = ls
                self._write(st)
                return False
            self.mine = {"pid": os.getpid(), "model": model, "ctx": ctx, "est_mb": 0, "expires": time.time() + ttl}
            ls.append(self.mine)
            st["leases"] = ls
            self._write(st)
            return True
        return self._locked(go)

    def _write(self, st):
        _write_private(self.path, json.dumps(st).encode())

    def release(self):
        if self.mine is None:
            return

        def go(st):
            st["leases"] = [x for x in st.get("leases", []) if x.get("pid") != os.getpid()]
            self._write(st)
        self._locked(go)


# A standalone copy of fml_local_models/netio.py's URL validator (this script must run on its own). A test proves the
# two give the same verdict and the same canonical text over a table of URLs; change both together.
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


class InvalidUrl(ValueError):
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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.URLError(f"redirect refused ({code})")


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())  # no proxies, no redirects


def post(url, body, timeout):
    try:
        base = validate_url(url)
    except InvalidUrl as e:
        raise urllib.error.URLError(str(e)) from None
    req = urllib.request.Request(base + "/api/generate", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with _OPENER.open(req, timeout=timeout) as r:
        return json.loads(r.read(16 << 20))


def read_prompt(a):
    """The prompt is the argument. A stdin that is open but silent is an error, not a hang."""
    idle = float(os.environ.get("FML_CLIENT_STDIN_IDLE_S", "5"))
    if not sys.stdin.isatty():
        ready, _, _ = select.select([sys.stdin], [], [], idle)
        if not ready:
            die(2, "stdin is open but silent; close it or redirect it from /dev/null")
        data = sys.stdin.read() if not a.prompt else ""
        return a.prompt or data
    return a.prompt or ""


def main(argv=None):
    ap = argparse.ArgumentParser(description="reference local-LLM client")
    ap.add_argument("prompt", nargs="?", default="")
    ap.add_argument("--task", default="")
    ap.add_argument("--project", default="")
    ap.add_argument("--caller", default="")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--num-ctx", type=int, default=None)
    ap.add_argument("--allow-reload", action="store_true")
    ap.add_argument("--force-size", action="store_true")
    ap.add_argument("--no-overflow", action="store_true")
    ap.add_argument("--think", action="store_true")
    ap.add_argument("--timeout", type=float, default=120.0)
    ap.add_argument("--wait", type=float, default=0.0)
    a = ap.parse_args(argv)
    if a.num_ctx is not None and not valid_ctx(a.num_ctx):
        die(2, "--num-ctx must be from 1 to 1048576")
    a.num_ctx = a.num_ctx or 0  # 0 means: not given
    cfg = load_config()
    prompt = read_prompt(a)
    if not prompt.strip():
        die(2, "no prompt given")
    url = os.environ.get("FML_CLIENT_URL") or "http://127.0.0.1:11434"
    model_cfg = dict(MODEL_DEFAULTS.get(a.model, {}))
    model_cfg.update((cfg.get("models") or {}).get(a.model, {}))
    if "num_ctx" in model_cfg and not valid_ctx(model_cfg["num_ctx"]):
        die(2, "the configured num_ctx for the model must be a whole number from 1 to 1048576")
    loaded = model_cfg.get("num_ctx")
    max_chars = model_cfg.get("max_input_chars")
    over = bool(max_chars) and len(prompt) > int(max_chars)
    if over and not a.force_size:
        die(4, "input is over the size cap for this model (use --force-size to send it anyway)")
    ctx = int(loaded) if loaded else a.num_ctx
    if a.allow_reload and a.num_ctx:
        ctx = a.num_ctx
    elif loaded and a.num_ctx and a.num_ctx != int(loaded):
        print(f"note: sending loaded num_ctx {ctx}, not the declared {a.num_ctx}", file=sys.stderr)
    ctx = ctx or 8192

    ov = dict(cfg.get("overflow") or {})
    if "num_ctx" in ov and not valid_ctx(ov["num_ctx"]):  # checked whenever the key is present, enabled or not
        die(2, "the configured overflow num_ctx must be a whole number from 1 to 1048576")
    if not ov.get("enabled"):
        ov = None
    elif a.no_overflow or os.environ.get("FML_CLIENT_OVERFLOW") == "0" or a.model != ov.get("model"):
        ov = None
    gate, start = Gate(), time.time()
    while not gate.acquire(a.model, ctx, a.timeout + 60):
        if ov and time.time() - start >= ov.get("busy_wait_s", 0):
            return overflow(a, prompt, ov)
        if time.time() - start >= a.wait:
            die(75, "the primary server is busy")
        time.sleep(0.1)
    try:
        body = {"model": a.model, "prompt": prompt, "stream": False, "think": a.think, "options": {"num_ctx": ctx}}
        if a.json:
            body["format"] = "json"
        try:
            r = post(url, body, timeout=a.timeout)
        except urllib.error.HTTPError:
            log_row({"tier": "main", "reason": "http error"})
            die(2, "the server answered with an error status")
        except (urllib.error.URLError, ConnectionError):
            log_row({"tier": "main", "reason": "unreachable"})
            die(2, f"primary server unreachable (is the network up?)")
        except (TimeoutError, OSError):
            log_row({"tier": "main", "reason": "timeout"})
            die(2, "the request timed out")
        except ValueError:
            log_row({"tier": "main", "reason": "bad reply"})
            die(2, "the server sent a reply that is not JSON")
        return finish(a, r, prompt, over, "main")
    finally:
        gate.release()


def finish(a, r, prompt, over, tier):
    if not isinstance(r, dict) or "response" not in r:
        log_row({"tier": tier, "reason": "bad reply"})
        die(2, "the server sent a reply with no response field")
    pec = r.get("prompt_eval_count")
    est = max(1, len(prompt) // 4)
    at_cut = pec in CUT_COUNTS
    short = pec is not None and pec < 0.5 * est
    guard_on = not a.force_size
    if guard_on and (at_cut or short):
        log_row({"tier": tier, "reason": "truncated"})
        die(3, "the server truncated the prompt; the answer is withheld")
    answer = str(r["response"])
    answer = answer.strip()
    log_row({"tier": tier, "reason": "ok", "over_cap": over})
    print(f"note: call id {int(time.time() * 1000)}", file=sys.stderr)
    print(answer)
    return 0


def overflow(a, prompt, ov):
    obody = {"model": a.model, "prompt": prompt, "stream": False, "think": a.think,
             "options": {"num_ctx": int(ov.get("num_ctx", 8192))}}
    if a.json:
        obody["format"] = "json"
    try:
        r = post(str(ov["url"]), obody, timeout=float(ov.get("request_timeout_s", 30)))
    except (urllib.error.URLError, OSError, ValueError, KeyError):
        log_row({"tier": "overflow", "reason": "error"})
        die(75, "overflow tier error")
    print("note: served by the overflow tier", file=sys.stderr)
    code = finish(a, r, prompt, False, "overflow")
    return code


if __name__ == "__main__":
    sys.exit(main())
