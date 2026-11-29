# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared plumbing for the orchestration probes: backends, percentiles, process guard, output files.

Standard library only. Hosts come from flags or environment variables, never from a default.
No endpoint for pull, delete, create, copy or push exists here.
"""

import datetime
import json
import math
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

from .. import config, limits, netio, safeio, stats  # noqa: F401  (stats is re-exported for the probes)

SEED = 42
TEMPERATURE = 0
DEFAULT_NUM_CTX = 8192
ENV_PRIMARY = "FML_PRIMARY_URL"  # legacy alias: ORCH_PRIMARY_URL
ENV_FAILOVER = "FML_FAILOVER_URL"  # legacy alias: ORCH_FAILOVER_URL
BUSY_HTTP = (429, 503)
EX_BUSY = 75


class Refusal(Exception):
    """A safety rule stopped the run before any request was sent."""


def resolve_host(flag, env_name):
    url = flag or os.environ.get(env_name) or os.environ.get("ORCH_" + env_name[len("FML_"):])
    if not url:
        raise Refusal(f"no server given: pass the flag or set {env_name}")
    if not url.startswith(("http://", "https://")):
        raise Refusal("server must be an http(s) URL")
    return url.rstrip("/")


def pct(values, q):
    """Nearest-rank percentile, q in 0..100. None for an empty list."""
    v = sorted(values)
    if not v:
        return None
    rank = max(1, math.ceil(q / 100 * len(v)))
    return v[min(rank, len(v)) - 1]


def median(values):
    return pct(values, 50)


def rnd(x, nd=3):
    return None if x is None else round(x, nd)


class DirectBackend:
    """Talks to an Ollama-compatible server. One generate call per method call."""

    kind = "direct"

    def __init__(self, base_url, num_ctx=DEFAULT_NUM_CTX, timeout=240.0):
        self.base = netio.validate_url(base_url)
        self.num_ctx = limits.check_context(num_ctx)
        self.timeout = timeout

    def _call(self, method, path, body=None, timeout=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        try:
            with netio.open_url(req, timeout=timeout or self.timeout) as r:
                raw = netio.read_capped(r)
                return r.status, (safeio.loads_strict(raw) if raw else {})
        except urllib.error.HTTPError as e:
            return e.code, {"error": f"HTTP {e.code}", "error_category": "http", "http_status": e.code}
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            category, status, text = netio.error_info(e)
            return 0, {"error": text, "error_category": category, "http_status": status}

    def ps(self):
        status, obj = self._call("GET", "/api/ps", timeout=20)
        if status != 200:
            raise Refusal(f"cannot read /api/ps: {obj.get('error', status)}")
        return obj.get("models", [])

    def generate(self, model, prompt, task="bench", num_predict=200, keep_alive=None, num_ctx=None):
        body = {"model": model, "prompt": prompt, "stream": False, "think": False,
                "options": {"temperature": TEMPERATURE, "seed": SEED,
                            "num_ctx": num_ctx or self.num_ctx, "num_predict": num_predict}}
        if keep_alive is not None:
            body["keep_alive"] = keep_alive
        started = time.monotonic()
        status, r = self._call("POST", "/api/generate", body)
        wall = time.monotonic() - started
        out = {"ok": status == 200 and "error" not in r, "status": status, "busy": status in BUSY_HTTP,
               "error": r.get("error"), "wall_s": wall, "response": r.get("response", "") if status == 200 else "",
               "tps": None, "ttft_s": None, "load_s": None, "total_s": None, "queue_s": None}
        if status == 200:
            ev = r.get("eval_count") or 0
            evd = (r.get("eval_duration") or 0) / 1e9
            total = (r.get("total_duration") or 0) / 1e9
            load = (r.get("load_duration") or 0) / 1e9
            out.update(tps=(ev / evd) if evd > 0 and ev > 1 else None,
                       ttft_s=max(0.0, total - evd), load_s=load, total_s=total,
                       queue_s=max(0.0, wall - total) if total else None, eval_count=ev)
        return out

    def unload(self, model):
        return self._call("POST", "/api/generate", {"model": model, "keep_alive": 0}, timeout=60)


class CliBackend:
    """Runs a local-LLM CLI client (docs/CLIENT-CONTRACT.md) as a subprocess with stdin closed (it hangs on open stdin)."""

    kind = "cli"

    def __init__(self, base_url=None, cmd=None, timeout=300.0):
        self.base, self.cmd, self.timeout = base_url, cmd or config.env_get(config.CLIENT_ENV), timeout
        if not self.cmd:
            raise Refusal("the cli backend needs a client command: pass --cli-cmd or set " + config.CLIENT_ENV)

    def generate(self, model, prompt, task="bench", num_predict=200, keep_alive=None, num_ctx=None):
        if keep_alive is not None:
            raise Refusal("the cli backend cannot set keep_alive; use the direct backend for that probe")
        env = dict(os.environ)
        if self.base:
            env["FML_CLIENT_URL"] = self.base
        started = time.monotonic()
        try:
            p = subprocess.run([self.cmd, "--task", task, "--model", model, "--", prompt], stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, timeout=self.timeout, env=env)
            rc, out, err = p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired:
            rc, out, err = -1, "", "timeout"
        except OSError as e:
            rc, out, err = -2, "", f"{type(e).__name__}: {e}"
        wall = time.monotonic() - started
        return {"ok": rc == 0, "status": rc, "busy": rc == EX_BUSY, "error": None if rc == 0 else err.strip()[-200:],
                "wall_s": wall, "response": out.strip() if rc == 0 else "", "tps": None, "ttft_s": None,
                "load_s": None, "total_s": None, "queue_s": None}


def make_backend(args, base_url):
    if getattr(args, "backend", "direct") == "cli":
        return CliBackend(base_url, cmd=args.cli_cmd)
    return DirectBackend(base_url, num_ctx=args.num_ctx)


def other_bench_processes(own_pids=None):
    """Command lines of other benchmark processes (python running this package)."""
    own = set(own_pids or [os.getpid(), os.getppid()])
    found = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return found
    for e in entries:
        if not e.isdigit() or int(e) in own:
            continue
        try:
            with open(f"/proc/{e}/cmdline", "rb") as f:
                argv = f.read().split(b"\0")
        except OSError:
            continue
        if not argv or not os.path.basename(argv[0].decode("utf-8", "ignore")).startswith("python"):
            continue
        line = " ".join(a.decode("utf-8", "ignore") for a in argv)
        if "fml-local-models" in line or "fml_local_models" in line:
            found.append(line[:200])
    return found


def out_dir(explicit=None, today=None):
    d = explicit or config.results_dir(f"orchestration-{today or datetime.date.today().isoformat()}")
    safeio.ensure_private_dir(d)
    return d


def write_outputs(directory, name, data, report_md):
    jp = os.path.join(directory, f"{name}.json")
    mp = os.path.join(directory, f"{name}.md")
    safeio.write_json(jp, data, indent=2, sort_keys=True)
    safeio.write_text(mp, report_md)
    parts = sorted(p for p in os.listdir(directory) if p.endswith(".md") and p != "report.md")
    combined = "".join(safeio.read_capped(os.path.join(directory, p), safeio.RESULT_MAX_BYTES).decode("utf-8").rstrip()
                       + "\n\n" for p in parts)
    safeio.write_text(os.path.join(directory, "report.md"), combined)
    return jp, mp


def table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    for r in rows:
        out.append("| " + " | ".join("" if c is None else str(c) for c in r) + " |")
    return "\n".join(out)
