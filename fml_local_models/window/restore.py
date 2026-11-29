# SPDX-License-Identifier: GPL-3.0-or-later
"""Restore the pinned state of the main AI server after a benchmark window. Standard library only.

  fml-local-models window restore --url http://HOST:PORT --snapshot-dir DIR [--main-port PORT]

Reads the snapshot (ps-PORT.json, tags-PORT.json, taken from the main server), loads each pinned
model at its snapshot context with keep_alive -1 through an empty /api/generate, then verifies
/api/ps and /api/tags against the snapshot. Idempotent: a model that is already correct is not
touched. Models that are loaded but not in the snapshot are unloaded (keep_alive 0). The safety
check: the URL port must be the port the snapshot was taken from (the main port; default 11434,
set with --main-port or FML_MAIN_PORT), otherwise nothing is contacted.
Prints one verdict line and exits 0 only on a fully verified restore, then writes `restore-done`
into the snapshot directory. Calls only /api/version, /api/tags, /api/ps and /api/generate.
"""

import argparse
import datetime
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from .. import config, limits, netio, safeio

DEFAULT_MAIN_PORT = 11434
MAIN_PORT_ENV = config.MAIN_PORT_ENV
DEFAULT_SNAPSHOT = config.results_dir("main-snapshot")
DONE_NAME = "restore-done"
FAR_FUTURE_DAYS = 365


def port_of(url):
    """The port of a valid server URL (the URL is validated first; an invalid one is a refusal)."""
    try:
        return netio.canonical_port(url)
    except netio.InvalidUrl as e:
        raise SystemExit(f"refusing: {e}") from None


def main_port(value=None, environ=None):
    """The main server's port: the value given, FML_MAIN_PORT (or a legacy alias), or 11434."""
    raw = value if value not in (None, "") else config.env_get(MAIN_PORT_ENV, environ)
    if raw in (None, ""):
        return DEFAULT_MAIN_PORT
    try:
        port = int(raw)
    except (TypeError, ValueError):
        raise SystemExit(f"refusing: main port {raw!r} is not a number") from None
    if not 1 <= port <= 65535:
        raise SystemExit(f"refusing: main port {port} is out of range")
    return port


def require_main_port(url, port=None):
    """Safety guard: refuse when the URL port is not the one the snapshot was taken from."""
    want = main_port(port)
    try:
        canonical = netio.validate_url(url)
    except netio.InvalidUrl as e:
        raise SystemExit(f"refusing: {e}") from None
    if port_of(canonical) != want:
        raise SystemExit(f"refusing: URL port {port_of(canonical)} is not the snapshot port {want}")
    return canonical  # callers use this validated URL, not the raw string


class Http:
    def __init__(self, base, get_timeout=20.0):
        self.base = netio.validate_url(base)  # no credentials, proxies or redirects: see netio
        self.get_timeout = get_timeout

    def get(self, path):
        with netio.open_url(self.base + path, timeout=self.get_timeout) as r:
            return netio.read_json(r)

    def post(self, path, body, timeout):
        req = urllib.request.Request(self.base + path, data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        try:
            with netio.open_url(req, timeout=timeout) as r:
                return netio.read_json(r)
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"HTTP {e.code} on {path}") from e


def load_snapshot(snap_dir, port=None):
    port = main_port(port)
    ps = safeio.load_json_file(os.path.join(snap_dir, f"ps-{port}.json"))["models"]
    tags = safeio.load_json_file(os.path.join(snap_dir, f"tags-{port}.json"))["models"]
    pinned = [{"name": m["name"], "context_length": limits.check_context(m["context_length"]), "size": m["size"]} for m in ps]
    return pinned, tag_key(tags)


def tag_key(tags):
    """What identifies an installed model: name, digest and size. modified_at and details are ignored."""
    return sorted((t["name"], t["digest"], t["size"]) for t in tags)


def parse_time(s):
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)$", s or "")
    if not m:
        return None
    frac = (m.group(2) or ".0")[:7]
    tz = "+00:00" if m.group(3) == "Z" else m.group(3)
    try:
        return datetime.datetime.fromisoformat(m.group(1) + frac + tz)
    except ValueError:
        return None


def check_state(ps, tags, pinned, want_tags, now=None):
    """Return a list of mismatch strings (empty means the server matches the snapshot)."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    problems = []
    by_name = {m.get("name"): m for m in ps}
    for p in pinned:
        m = by_name.get(p["name"])
        if m is None:
            problems.append(f"{p['name']} not resident")
            continue
        if m.get("context_length") != p["context_length"]:
            problems.append(f"{p['name']} context {m.get('context_length')} != {p['context_length']}")
        if not m.get("size") or m.get("size_vram") != m.get("size"):
            problems.append(f"{p['name']} not fully on GPU ({m.get('size_vram')}/{m.get('size')})")
        exp = parse_time(m.get("expires_at"))
        if exp is None or exp < now + datetime.timedelta(days=FAR_FUTURE_DAYS):
            problems.append(f"{p['name']} expiry not far in the future ({m.get('expires_at')})")
    for name in by_name:
        if name not in {p["name"] for p in pinned}:
            problems.append(f"unexpected model resident: {name}")
    if tag_key(tags) != want_tags:
        have, want = set(tag_key(tags)), set(want_tags)
        problems.append(f"installed model list differs (missing {len(want - have)}, extra {len(have - want)})")
    return problems


def restore(url, snap_dir=DEFAULT_SNAPSHOT, load_timeout=600.0, tries=3, backoff=(5.0, 15.0),
            sleep=time.sleep, log=print, port=None):
    """Bring the server back to the snapshot. Returns (ok, verdict_line)."""
    http = Http(url)
    done = os.path.join(snap_dir, DONE_NAME)
    if os.path.exists(done):
        os.remove(done)  # a stale marker must never survive into a failed run
    pinned, want_tags = load_snapshot(snap_dir, port)
    problems = ["not checked"]
    for attempt in range(1, tries + 1):
        try:
            ps = http.get("/api/ps").get("models", [])
            for m in ps:  # only what is not in the snapshot, or is wrong, is unloaded
                want = next((p for p in pinned if p["name"] == m.get("name")), None)
                if want is None or m.get("context_length") != want["context_length"] \
                        or m.get("size_vram") != m.get("size"):
                    log(f"  unload {m.get('name')}")
                    http.post("/api/generate", {"model": m["name"], "keep_alive": 0}, 60)
            ps = http.get("/api/ps").get("models", [])
            have = {m.get("name") for m in ps}
            for p in pinned:
                if p["name"] not in have:
                    log(f"  load {p['name']} num_ctx {p['context_length']}")
                    http.post("/api/generate", {"model": p["name"], "prompt": "", "stream": False,
                                                "keep_alive": -1,
                                                "options": {"num_ctx": p["context_length"]}}, load_timeout)
            problems = check_state(http.get("/api/ps").get("models", []), http.get("/api/tags").get("models", []),
                                   pinned, want_tags)
        except (urllib.error.URLError, TimeoutError, OSError, RuntimeError, ValueError, KeyError) as e:
            problems = [netio.scrub_text(f"{type(e).__name__}: {e}")]
        if not problems:
            break
        log(f"  attempt {attempt}/{tries}: {'; '.join(problems)}")
        if attempt < tries:
            sleep(backoff[min(attempt - 1, len(backoff) - 1)])
    if problems:
        return False, "RESTORE FAILED: " + "; ".join(problems)
    safeio.write_text(done, datetime.datetime.now(datetime.timezone.utc).isoformat() + "\n")
    names = ", ".join(f"{p['name']}@{p['context_length']}" for p in pinned)
    return True, f"RESTORE OK: {names} resident, fully on GPU, keep_alive forever, model list unchanged"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", default=config.url_default())
    p.add_argument("--snapshot-dir", default=DEFAULT_SNAPSHOT)
    p.add_argument("--main-port", default=None, help="port the snapshot was taken from (default 11434 or FML_MAIN_PORT)")
    p.add_argument("--load-timeout", type=float, default=600.0)
    a = p.parse_args(argv)
    a.url = require_main_port(a.url, a.main_port)
    ok, verdict = restore(a.url, a.snapshot_dir, load_timeout=a.load_timeout, port=a.main_port)
    print(verdict)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
