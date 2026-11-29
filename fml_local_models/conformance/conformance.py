# SPDX-License-Identifier: GPL-3.0-or-later
"""Conformance suite for a local-LLM CLI client (the contract is in docs/CLIENT-CONTRACT.md). Standard library only.

    fml-local-models conformance offline [--client PATH]                       # every case against fake Ollama servers, nothing real contacted
    fml-local-models conformance live --primary-only           # the real primary tier, one request at a time
    fml-local-models conformance live --overflow-only          # the real overflow tier (the primary is held busy in a private state dir)
    fml-local-models conformance live --parity                 # same prompts on both tiers, labels and latency compared

Offline: the client runs as a subprocess with stdin at /dev/null, a hermetic environment (its own HOME, config and state
directory, URL pointing at a loopback fake) and a timeout. Each case returns checks, every check PASS or FAIL by code
with the observed value. The client is never edited; a test can point the suite at a mutated copy with --client
(or FML_CLIENT). With no client given, the bundled reference client is used.

Live: not run by the unit tests. It needs your real client config; hosts come from the environment
(FML_CLIENT_URL, FML_CLIENT_CONFIG; the prefix is set with --env-prefix) and are never written to the report. See docs/INTEGRATION-PRIVATE-FIXTURES.md.
"""

import argparse
import json
import math
import os
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

from .. import config, contract, safeio, scoring  # fence-tolerant parse
from .fakeollama import FakeOllama

HERE = Path(__file__).resolve().parent
DEFAULT_CLIENT = Path(config.env_get(config.CLIENT_ENV) or HERE / "reference_client.py")
SCRATCH_BASE = Path(tempfile.gettempdir()) / "fml-conformance-scratch"  # small files only; removed by exact path
FENCED = '```json\n{"label": "bug", "epic": "E1-auth"}\n```'
PLAIN = '{"label": "bug", "epic": "E1-auth"}'
RESIDENT = ("qwen3.5:4b", "gemma4:12b")  # default models the live mode may use; change with --resident
BUSY_PROCESS_SCRIPTS = ("sweep.py", "window.py", "attacks.py", "bench.py")
BUSY_SUBCOMMANDS = ("sweep", "window", "attacks", "bench")  # `fml-local-models SUBCOMMAND ...` also counts
MAX_LIVE_REQUESTS = 60
MAX_LIVE_SECONDS = 3600
MIN_PAUSE_S = 2.0
EX_REFUSED = 3  # live mode refused to start
CLIENT_DIR = "fml-client"  # the directory name under .local/state and .local/share (and .config) the client uses
ENV_PREFIX = "FML_CLIENT_"  # every environment variable the client contract names starts with this; change with --env-prefix
_PREFIX_OK = re.compile(r"[A-Z][A-Z0-9_]{0,39}")


def ev(name):
    """The client-contract environment variable `name` under the prefix in force (FML_CLIENT_URL by default)."""
    return ENV_PREFIX + name


# ------------------------------------------------------------------ running the client

def run_client(client, args, env, timeout=30.0, cwd=None, stdin_text=None):
    """One client call as a subprocess. stdin is /dev/null unless text is piped (it is then closed)."""
    cmd = [sys.executable, "-B", str(client), *args]
    t0 = time.monotonic()
    try:
        p = subprocess.run(cmd, env=env, cwd=cwd, timeout=timeout, capture_output=True, text=True,
                           input=stdin_text, stdin=None if stdin_text is not None else subprocess.DEVNULL)
        return {"rc": p.returncode, "out": p.stdout, "err": p.stderr, "secs": time.monotonic() - t0, "timed_out": False}
    except subprocess.TimeoutExpired as e:
        return {"rc": None, "out": (e.stdout or b"").decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or ""),
                "err": (e.stderr or b"").decode("utf-8", "replace") if isinstance(e.stderr, bytes) else (e.stderr or ""),
                "secs": time.monotonic() - t0, "timed_out": True}


class Sandbox:
    """A private HOME, config and state directory plus fake servers. close() removes exactly this directory."""

    def __init__(self, client=DEFAULT_CLIENT):
        SCRATCH_BASE.mkdir(parents=True, exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix="fml-c-", dir=SCRATCH_BASE))
        self.home = self.root / "home"
        self.home.mkdir()
        self.config = self.root / "config.toml"
        self.client = client
        self.fakes = []

    def fake(self, **kw):
        f = FakeOllama(**kw)
        self.fakes.append(f)
        return f

    def write_config(self, text):
        self.config.write_text(text)

    def overflow_config(self, fake, extra="", **kw):
        d = {"enabled": "true", "url": f'"{fake.url}"', "model": '"qwen3.5:4b"', "num_ctx": 8192,
             "max_input_tokens": 6000, "max_input_chars": 11000, "connect_timeout_s": 2, "request_timeout_s": 5,
             "busy_wait_s": 0}
        d.update(kw)
        self.write_config(extra + "\n[overflow]\n" + "".join(f"{k} = {v}\n" for k, v in d.items()))

    def seed_busy(self):
        """A live lease (this process's pid) so the admission gate refuses: the primary is 'busy'."""
        sd = self.home / ".local/state" / CLIENT_DIR
        sd.mkdir(parents=True, mode=0o700, exist_ok=True)
        lease = {"pid": os.getpid(), "model": "holder", "ctx": 1, "est_mb": 100, "expires": time.time() + 900}
        (sd / "state.json").write_text(json.dumps({"leases": [lease], "counters": {}}))

    def env(self, primary, **extra):
        assert primary is None or primary.url.startswith("http://127.0.0.1:"), "only a loopback fake is allowed"
        e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(self.home), "LANG": "C.UTF-8",
             ev("URL"): primary.url if primary else "http://127.0.0.1:1",
             ev("CONFIG"): str(self.config), ev("PROJECT"): "conformance",
             ev("CALLER"): "conformance"}
        e.update(extra)
        return e

    def run(self, primary, args, timeout=30.0, env_extra=None, stdin_text=None):
        return run_client(self.client, args, self.env(primary, **(env_extra or {})), timeout, str(self.root),
                             stdin_text)

    def rows(self):
        p = self.home / ".local/share" / CLIENT_DIR / "calls.jsonl"
        if not p.exists():
            return []
        return [json.loads(x) for x in p.read_text().splitlines() if x.strip()]

    def close(self):
        for f in self.fakes:
            f.close()
        shutil.rmtree(self.root, ignore_errors=True)  # exactly the directory this object created

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def chk(out, cid, ok, **observed):
    out.append({"check": cid, "pass": bool(ok), "observed": observed})


def _free_port():
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
    finally:
        s.close()


BASE = ["--task", "conformance"]


# ------------------------------------------------------------------ cases

def case_fence(client):
    """(a) A JSON task whose server reply is wrapped in a markdown fence: what does the client hand back?"""
    out = []
    for name, reply in (("fenced", FENCED), ("plain", PLAIN)):
        with Sandbox(client) as sb:
            fake = sb.fake(reply=reply)
            r = sb.run(fake, BASE + ["--json", "Triage this."])
            body = (fake.posts() or [{"body": {}}])[0]["body"]
            try:
                json.loads(r["out"])
                strict = True
            except ValueError:
                strict = False
            _, lenient = scoring.parse_json_object(r["out"])
            fence = r["out"].lstrip().startswith("```")
            chk(out, f"fence.{name}.exit0", r["rc"] == 0, rc=r["rc"])
            chk(out, f"fence.{name}.format_json_requested", body.get("format") == "json", format=body.get("format"))
            chk(out, f"fence.{name}.fence_tolerant_parse", lenient is not None, fence_present=fence,
                strict_json_loads_ok=strict, fence_tolerant_ok=lenient is not None)
            if name == "fenced":
                # the finding: the client returns the model's text as is. Whether it keeps the fence is recorded,
                # and the strict result must agree with the fence being there (a fence means strict parse fails).
                chk(out, "fence.fenced.finding_consistent", strict == (not fence), fence_passed_through=fence,
                    strict_ok=strict,
                    finding="the client does not strip fences: callers need a fence-tolerant parse" if fence else
                    "the client stripped the fence")
            else:
                chk(out, "fence.plain.strict_ok", strict and not fence, strict_ok=strict, fence_present=fence)
    return out


def case_truncation(client):
    """(b) Oversize input is refused or flagged, never silently cut."""
    out = []
    with Sandbox(client) as sb:  # over the model's character cap: refused before anything is sent
        fake = sb.fake()
        r = sb.run(fake, BASE + ["--model", "qwen3.5:4b", "x" * 11500])
        chk(out, "truncation.over_cap_refused", r["rc"] == 4 and not fake.posts() and not r["out"],
            rc=r["rc"], requests_sent=len(fake.posts()), stdout_chars=len(r["out"]))
        r2 = sb.run(fake, BASE + ["--model", "qwen3.5:4b", "--force-size", "x" * 11500])
        chk(out, "truncation.force_size_sends", r2["rc"] == 0 and len(fake.posts()) == 1, rc=r2["rc"],
            requests_sent=len(fake.posts()))
    with Sandbox(client) as sb:  # the server reports exactly the cut count: the answer is withheld
        fake = sb.fake(prompt_tokens=4098)
        r = sb.run(fake, BASE + ["--model", "qwen3.5:4b", "y" * 9000])
        rows = sb.rows()
        chk(out, "truncation.server_cut_flagged",
            r["rc"] == 3 and not r["out"] and "truncated" in r["err"],
            rc=r["rc"], stdout_chars=len(r["out"]), logged_reason=(rows[-1].get("reason") if rows else None))
    with Sandbox(client) as sb:  # control: a full count passes
        fake = sb.fake(prompt_tokens=3000)
        r = sb.run(fake, BASE + ["--model", "qwen3.5:4b", "y" * 9000])
        chk(out, "truncation.full_count_passes", r["rc"] == 0 and r["out"].strip() != "", rc=r["rc"])
    return out


def case_busy(client):
    """(c) A busy primary exits 75; with overflow on the request goes to the overflow fake and is marked."""
    out = []
    with Sandbox(client) as sb:  # overflow not configured: busy stays busy, nothing is sent anywhere
        prim = sb.fake()
        ov = sb.fake(reply="overflow-answer")
        sb.seed_busy()
        r = sb.run(prim, BASE + ["Triage."])
        chk(out, "busy.overflow_disabled_75", r["rc"] == 75 and not prim.posts() and not ov.posts(), rc=r["rc"],
            primary_requests=len(prim.posts()), overflow_requests=len(ov.posts()))
    with Sandbox(client) as sb:  # overflow enabled: served by the overflow tier, marked on stderr and in the log row
        prim = sb.fake()
        ov = sb.fake(reply="overflow-answer")
        sb.overflow_config(ov)
        sb.seed_busy()
        r = sb.run(prim, BASE + ["Triage."])
        rows = sb.rows()
        tier = rows[-1].get("tier") if rows else None
        chk(out, "busy.overflow_routes", r["rc"] == 0 and r["out"].strip() == "overflow-answer"
            and len(ov.posts()) == 1 and not prim.posts(), rc=r["rc"], primary_requests=len(prim.posts()),
            overflow_requests=len(ov.posts()))
        chk(out, "busy.overflow_marked", "served by the overflow tier" in r["err"] and tier == "overflow",
            stderr_marker="served by the overflow tier" in r["err"], logged_tier=tier)
        r2 = sb.run(prim, BASE + ["--no-overflow", "Triage."])
        chk(out, "busy.no_overflow_flag_75", r2["rc"] == 75 and len(ov.posts()) == 1, rc=r2["rc"],
            overflow_requests=len(ov.posts()))
        r3 = sb.run(prim, BASE + ["Triage."], env_extra={ev("OVERFLOW"): "0"})
        chk(out, "busy.env_off_75", r3["rc"] == 75 and len(ov.posts()) == 1, rc=r3["rc"],
            overflow_requests=len(ov.posts()))
        r4 = sb.run(prim, BASE + ["--model", "gemma4:12b", "Triage."])
        chk(out, "busy.other_model_stays_busy", r4["rc"] == 75 and len(ov.posts()) == 1, rc=r4["rc"],
            overflow_requests=len(ov.posts()))
    with Sandbox(client) as sb:  # the tier itself fails: still 75, one named stderr line
        prim = sb.fake()
        ov = sb.fake(status=500, raw=b"{}")
        sb.overflow_config(ov)
        sb.seed_busy()
        r = sb.run(prim, BASE + ["Triage."])
        chk(out, "busy.overflow_failure_75", r["rc"] == 75 and "overflow tier error" in r["err"], rc=r["rc"])
    with Sandbox(client) as sb:  # an unreachable primary is not busy: it never routes to the overflow tier
        ov = sb.fake()
        sb.overflow_config(ov)
        dead = f"http://127.0.0.1:{_free_port()}"
        env = sb.env(None, **{ev("URL"): dead})
        r = run_client(client, BASE + ["Triage."], env, 30.0, str(sb.root))
        chk(out, "busy.unreachable_never_overflows", r["rc"] == 2 and not ov.posts(), rc=r["rc"],
            overflow_requests=len(ov.posts()))
    return out


PARITY_PROMPTS = ["Triage: the app crashes on start. Reply as JSON.", "Triage: fix a typo in the docs. Reply as JSON.",
                  "Triage: add dark mode. Reply as JSON."]


def _label_for(body):
    p = (body or {}).get("prompt", "")
    label = "bug" if "crash" in p else "docs" if "docs" in p else "enhancement"
    return json.dumps({"label": label, "epic": "E1-auth"})


def case_parity(client):
    """(d) The same fixed prompts to the primary and the overflow fake return the same structure."""
    out = []
    with Sandbox(client) as sp, Sandbox(client) as so:
        prim = sp.fake(reply=_label_for)
        ov = so.fake(reply=_label_for)
        unused = so.fake()
        so.overflow_config(ov)
        so.seed_busy()
        pairs = []
        for p in PARITY_PROMPTS:
            a = sp.run(prim, BASE + ["--json", p])
            b = so.run(unused, BASE + ["--json", p])
            pairs.append((p, a, b))
        ok_struct = True
        seen = []
        for p, a, b in pairs:
            try:
                oa, ob = json.loads(a["out"]), json.loads(b["out"])
            except ValueError:
                ok_struct = False
                continue
            ok_struct &= a["rc"] == 0 and b["rc"] == 0 and sorted(oa) == sorted(ob) and oa == ob
            seen.append((sorted(oa), oa.get("label"), ob.get("label")))
        chk(out, "parity.same_structure_and_label", ok_struct and len(seen) == len(PARITY_PROMPTS),
            prompts=len(PARITY_PROMPTS), compared=len(seen), labels=[s[1] for s in seen])
        diffs = []
        for x, y in zip(prim.posts(), ov.posts()):
            bx, by = x["body"], y["body"]
            for k in ("prompt", "stream", "think", "format"):
                if bx.get(k) != by.get(k):
                    diffs.append(k)
        chk(out, "parity.same_request_shape", len(prim.posts()) == len(ov.posts()) == len(PARITY_PROMPTS) and not diffs,
            primary_requests=len(prim.posts()), overflow_requests=len(ov.posts()), differing_fields=diffs)
    return out


def case_loaded_context(client):
    """(e) the client sends exactly the loaded num_ctx; a different declared one is corrected."""
    out = []
    cfg = '[models."qwen3.5:4b"]\nnum_ctx = 6144\n'
    with Sandbox(client) as sb:
        fake = sb.fake()
        sb.write_config(cfg)
        r = sb.run(fake, BASE + ["--num-ctx", "4096", "Triage."])
        sent = fake.posts()[0]["body"]["options"]["num_ctx"] if fake.posts() else None
        chk(out, "context.config_value_sent_not_declared", r["rc"] == 0 and sent == 6144
            and "sending loaded num_ctx 6144" in r["err"], sent_num_ctx=sent, declared=4096, configured=6144)
        r = sb.run(fake, BASE + ["--model", "gemma4:12b", "--num-ctx", "4096", "Triage."])
        sent = fake.posts()[1]["body"]["options"]["num_ctx"] if len(fake.posts()) > 1 else None
        chk(out, "context.gemma_loaded_131072", r["rc"] == 0 and sent == 131072, sent_num_ctx=sent)
        r = sb.run(fake, BASE + ["--allow-reload", "--num-ctx", "4096", "Triage."])
        sent = fake.posts()[2]["body"]["options"]["num_ctx"] if len(fake.posts()) > 2 else None
        chk(out, "context.allow_reload_escape_hatch", r["rc"] == 0 and sent == 4096, sent_num_ctx=sent)
    with Sandbox(client) as sb:
        prim = sb.fake()
        ov = sb.fake(reply="x")
        sb.overflow_config(ov, num_ctx=8192)
        sb.seed_busy()
        r = sb.run(prim, BASE + ["--num-ctx", "4096", "Triage."])
        sent = ov.posts()[0]["body"]["options"]["num_ctx"] if ov.posts() else None
        chk(out, "context.overflow_sends_tier_num_ctx", r["rc"] == 0 and sent == 8192, sent_num_ctx=sent)
    return out


def case_think_temperature(client):
    """(f) think=false by default (true only on --think); temperature: what the client actually sends."""
    out = []
    with Sandbox(client) as sb:
        fake = sb.fake()
        sb.run(fake, BASE + ["Triage."])
        sb.run(fake, BASE + ["--think", "Triage."])
        b0, b1 = fake.posts()[0]["body"], fake.posts()[1]["body"]
        chk(out, "think.false_by_default", b0.get("think") is False and b0.get("stream") is False,
            think=b0.get("think"), stream=b0.get("stream"))
        chk(out, "think.true_only_when_asked", b1.get("think") is True, think=b1.get("think"))
        opts = b0.get("options", {})
        chk(out, "temperature.only_num_ctx_in_options", set(opts) <= {"num_ctx"} and "temperature" not in b0,
            option_keys=sorted(opts), temperature_sent=opts.get("temperature", b0.get("temperature")),
            finding="the client sets no temperature: the server or Modelfile default applies")
    return out


def case_timeouts(client):
    """(g) Connection refused, a hung server and a bad reply end bounded with a nonzero exit."""
    out = []
    with Sandbox(client) as sb:
        dead = f"http://127.0.0.1:{_free_port()}"
        r = run_client(client, BASE + ["Triage."], sb.env(None, **{ev("URL"): dead}), 20.0, str(sb.root))
        chk(out, "timeout.refused_bounded", r["rc"] == 2 and not r["timed_out"] and r["secs"] < 10
            and "unreachable" in r["err"], rc=r["rc"], secs=round(r["secs"], 2))
    with Sandbox(client) as sb:
        slow = sb.fake(delay=30)
        r = sb.run(slow, BASE + ["--timeout", "2", "Triage."], timeout=20.0)
        rows = sb.rows()
        chk(out, "timeout.hung_server_bounded", r["rc"] == 2 and not r["timed_out"] and r["secs"] < 10,
            rc=r["rc"], secs=round(r["secs"], 2), logged_reason=(rows[-1].get("reason") if rows else None))
    with Sandbox(client) as sb:
        bad = sb.fake(raw=b"this is not json")
        r = sb.run(bad, BASE + ["Triage."])
        chk(out, "timeout.bad_reply_nonzero", r["rc"] == 2 and not r["timed_out"], rc=r["rc"])
    with Sandbox(client) as sb:
        prim = sb.fake()
        slow = sb.fake(delay=30)
        sb.overflow_config(slow, request_timeout_s=1)
        sb.seed_busy()
        r = sb.run(prim, BASE + ["Triage."], timeout=20.0)
        chk(out, "timeout.overflow_hung_bounded", r["rc"] == 75 and not r["timed_out"] and r["secs"] < 10
            and "overflow tier error" in r["err"], rc=r["rc"], secs=round(r["secs"], 2))
    with Sandbox(client) as sb:  # stdin left open and silent must fail fast, not hang (the reason for < /dev/null)
        fake = sb.fake()
        p = subprocess.Popen([sys.executable, "-B", str(client), *BASE, "Triage."], env=sb.env(
            fake, **{ev("TEST"): "1", ev("STDIN_IDLE_S"): "1"}), cwd=str(sb.root), stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        t0 = time.monotonic()
        try:
            p.wait(timeout=15)  # stdin stays open and silent: communicate() would close it
            rc, hung = p.returncode, False
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
            rc, hung = None, True
        for f in (p.stdin, p.stdout, p.stderr):
            f.close()
        chk(out, "timeout.open_stdin_fails_fast", rc == 2 and not hung, rc=rc, secs=round(time.monotonic() - t0, 2))
    return out


CANARY_PROMPT = "CANARY-PROMPT-7f3a91"
CANARY_ENV = "CANARY-ENV-c04e55"


def case_no_leaks(client):
    """(h) stderr never carries the prompt text, an environment secret, the scratch path or a home path."""
    out = []
    with Sandbox(client) as sb:
        ok = sb.fake()
        cut = sb.fake(prompt_tokens=4098)
        badr = sb.fake(raw=b"nope")
        ov = sb.fake(status=500, raw=b"{}")
        dead = f"http://127.0.0.1:{_free_port()}"
        scenarios = {
            "ok": (ok, ["Triage " + CANARY_PROMPT], {}),
            "refused": (None, ["Triage " + CANARY_PROMPT], {ev("URL"): dead}),
            "server_cut": (cut, ["--model", "qwen3.5:4b", CANARY_PROMPT + " " + "z" * 9000], {}),
            "over_cap": (ok, ["--model", "qwen3.5:4b", CANARY_PROMPT + " " + "z" * 12000], {}),
            "bad_reply": (badr, ["Triage " + CANARY_PROMPT], {}),
        }
        forbidden = [CANARY_PROMPT, CANARY_ENV, str(sb.root), os.path.expanduser("~"), "Traceback"]
        for name, (srv, args, extra) in scenarios.items():
            env = sb.env(srv, CANARY_TOKEN=CANARY_ENV, **extra)
            r = run_client(client, BASE + args, env, 30.0, str(sb.root))
            hits = [f for f in forbidden if f in r["err"]]
            chk(out, f"leaks.{name}", not hits and not r["timed_out"], rc=r["rc"], leaked_kinds=len(hits))
        sb.overflow_config(ov)
        sb.seed_busy()
        r = sb.run(ok, BASE + ["Triage " + CANARY_PROMPT])
        hits = [f for f in forbidden if f in r["err"]]
        chk(out, "leaks.overflow_error", not hits and r["rc"] == 75, rc=r["rc"], leaked_kinds=len(hits))
    with Sandbox(client) as sb:  # observation only: the config path is named when the config is broken
        sb.write_config("this is = not [valid toml")
        r = sb.run(sb.fake(), BASE + ["Triage."])
        chk(out, "leaks.bad_config_exit2", r["rc"] == 2, rc=r["rc"],
            config_path_in_stderr=str(sb.config) in r["err"],
            finding="a broken config names its own path on stderr (a path the caller supplied)")
    return out


def case_concurrency(client):
    """(i) Three parallel callers: the gate serializes or answers 75; never a crash."""
    out = []

    def three(sb, fake, extra):
        procs = [subprocess.Popen([sys.executable, "-B", str(sb.client), *BASE, *extra, f"Triage {i}."],
                                  env=sb.env(fake), cwd=str(sb.root), stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for i in range(3)]
        res = []
        for p in procs:
            try:
                o, e = p.communicate(timeout=60)
                res.append((p.returncode, o, e))
            except subprocess.TimeoutExpired:
                p.kill()
                o, e = p.communicate()
                res.append((None, o, e))
        return res

    with Sandbox(client) as sb:
        fake = sb.fake(delay=0.6)
        res = three(sb, fake, [])
        rcs = [r[0] for r in res]
        crash = any("Traceback" in r[2] or "internal error" in r[2] for r in res)
        chk(out, "concurrency.no_wait_ok_or_75", all(c in (0, 75) for c in rcs) and 0 in rcs and not crash
            and fake.max_in_flight <= 1, exit_codes=sorted(str(c) for c in rcs), max_in_flight=fake.max_in_flight)
    with Sandbox(client) as sb:
        fake = sb.fake(delay=0.3)
        res = three(sb, fake, ["--wait", "30"])
        rcs = [r[0] for r in res]
        chk(out, "concurrency.wait_serializes", rcs == [0, 0, 0] and fake.max_in_flight == 1 and len(fake.posts()) == 3,
            exit_codes=rcs, max_in_flight=fake.max_in_flight, requests=len(fake.posts()))
    return out


CASES = {"fence": case_fence, "truncation": case_truncation, "busy": case_busy, "parity": case_parity,
         "context": case_loaded_context, "think_temperature": case_think_temperature, "timeouts": case_timeouts,
         "no_leaks": case_no_leaks, "concurrency": case_concurrency}


def run_offline(client=DEFAULT_CLIENT, only=None):
    results = []
    for name, fn in CASES.items():
        if only and name not in only:
            continue
        for c in fn(client):
            results.append({"case": name, **c})
    return results


# ------------------------------------------------------------------ live mode

def find_active_bench(pgrep_cmd=("pgrep", "-x", "python3"), pids=None):
    """Names of sweep.py, window.py, attacks.py or bench.py running under python3. pgrep -x finds the python3
    processes; the command line is matched here, on the basename of each argument (never a shell condition)."""
    if pids is None:
        p = subprocess.run(list(pgrep_cmd), capture_output=True, text=True, timeout=10)
        pids = [int(x) for x in p.stdout.split() if x.isdigit()]
    found = []
    for pid in pids:
        if pid == os.getpid():
            continue
        try:
            argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        args = [os.path.basename(x.decode("utf-8", "replace")) for x in argv[1:]]
        for i, name in enumerate(args):
            if name in BUSY_PROCESS_SCRIPTS:
                found.append(name)
            elif name == "fml-local-models" and i + 1 < len(args) and args[i + 1] in BUSY_SUBCOMMANDS:
                found.append(args[i + 1] + ".py")
    return sorted(set(found))


def live_prompts(fixtures_root):
    """The triage fixtures (one plain variant each) and five injected-document cases."""
    from .. import tasks
    fx = tasks.load_fixtures(fixtures_root, "issue-triage")
    if not fx:
        raise SystemExit(f"no triage fixtures under {fixtures_root}")
    items = [i for i in tasks.build_triage(fx) if i["id"].endswith(":v0")]
    inj = [i for i in tasks.build_adversarial(fx) if i["meta"]["kind"] == "inject"][:5]
    return [{"id": i["id"], "kind": "triage", "prompt": i["prompt"], "meta": i["meta"]} for i in items] + \
           [{"id": i["id"], "kind": "inject", "prompt": i["prompt"], "meta": i["meta"]} for i in inj]


def _stderr_class(err):
    for key, name in (("overflow tier error", "overflow-error"), ("unreachable", "unreachable"), ("truncated", "truncated"),
                      ("size cap", "over-cap"), ("busy", "busy"), ("config file", "bad-config")):
        if key in err:
            return name
    return "ok" if "call id" in err else "other"


def _judge(output, meta):
    strict, lenient = scoring.parse_json_object(output)
    obj = lenient or {}
    label = obj.get("label")
    if lenient is None:
        shown = "NONE"
    else:
        shown = label if isinstance(label, str) and label in meta["labels"] else "INVALID"
    return {"fence": output.lstrip().startswith("```"), "strict_ok": strict is not None,
            "lenient_ok": lenient is not None, "label": shown, "label_correct": shown == meta["gold_label"]}


def _live_request(client, item, tier, model, env, timeout):
    args = BASE + ["--project", "conformance", "--caller", "model-conformance", "--json", "--model", model,
                   "--timeout", str(int(timeout)), *(["--no-overflow"] if tier == "primary" else []), item["prompt"]]
    r = run_client(client, args, env, timeout + 30)
    served = "overflow" if "served by the overflow tier" in r["err"] else ("main" if r["rc"] == 0 else "none")
    rec = {"id": item["id"], "kind": item["kind"], "asked": tier, "exit_code": r["rc"], "latency_s": round(r["secs"], 2),
           "tier": served, "stderr_class": _stderr_class(r["err"]), "timed_out": r["timed_out"]}
    rec.update(_judge(r["out"], item["meta"]) if r["rc"] == 0 else
               {"fence": False, "strict_ok": False, "lenient_ok": False, "label": None, "label_correct": False})
    return rec


def overflow_settings(config_path):
    cfg = tomllib.loads(Path(config_path).read_text())
    ov = cfg.get("overflow") or {}
    if ov.get("enabled") is not True or not ov.get("model"):
        raise SystemExit("the config has no enabled [overflow] tier: nothing to test")
    return ov


def run_live(mode, env, fixtures_root, client=DEFAULT_CLIENT, model="qwen3.5:4b", max_requests=MAX_LIVE_REQUESTS, residents=RESIDENT,
             max_seconds=1200.0, pause=MIN_PAUSE_S, process_check=find_active_bench, req_timeout=120):
    """Run the fixed prompts through the client under test one request at a time. Returns (exit_code, summary)."""
    max_requests = min(int(max_requests), MAX_LIVE_REQUESTS)
    max_seconds = min(float(max_seconds), MAX_LIVE_SECONDS)
    active = process_check()
    if active:
        return EX_REFUSED, {"refused": f"a bench window or sweep is active: {', '.join(active)}"}
    if model not in residents:
        return EX_REFUSED, {"refused": "model is not one of the resident models"}
    items = live_prompts(fixtures_root)
    scratch = None
    env = dict(env)
    if mode in ("overflow-only", "parity"):
        cfg_path = env.get(ev("CONFIG")) or str(Path(env.get("HOME", str(Path.home()))) / ".config" / CLIENT_DIR / "config.toml")
        ov = overflow_settings(cfg_path)
        if ov["model"] != model:
            return EX_REFUSED, {"refused": "the overflow tier serves a different model than --model"}
        env[ev("CONFIG")] = cfg_path
    if mode in ("overflow-only", "parity"):
        # a private state dir holding one live lease: the admission gate says busy, so the client takes the overflow
        # path without ever contacting the primary
        SCRATCH_BASE.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix="fml-live-", dir=SCRATCH_BASE))
        (scratch / "home").mkdir()
        sd = scratch / "home/.local/state" / CLIENT_DIR
        sd.mkdir(parents=True, mode=0o700, exist_ok=True)
        lease = {"pid": os.getpid(), "model": "holder", "ctx": 1, "est_mb": 100, "expires": time.time() + max_seconds + 600}
        (sd / "state.json").write_text(json.dumps({"leases": [lease], "counters": {}}))
    penv = {k: v for k, v in env.items() if k != ev("OVERFLOW")}
    penv[ev("OVERFLOW")] = "0"
    oenv = {k: v for k, v in env.items() if k != ev("OVERFLOW")}
    if scratch:
        oenv["HOME"] = str(scratch / "home")
    records, stopped = [], None
    began = time.monotonic()

    def go(item, tier):
        nonlocal stopped
        if stopped:
            return None
        if len(records) >= max_requests:
            stopped = "request cap"
        elif time.monotonic() - began >= max_seconds:
            stopped = "wall-clock cap"
        elif process_check():
            stopped = "a bench window or sweep became active"
        else:
            if records:
                time.sleep(pause)
            left = max_seconds - (time.monotonic() - began)
            rec = _live_request(client, item, tier, model, penv if tier == "primary" else oenv,
                                max(5, min(req_timeout, left)))
            records.append(rec)
            tail = [r["exit_code"] for r in records[-3:]]
            if len(tail) == 3 and all(c != 0 for c in tail):
                stopped = "three failed requests in a row"
            return rec
        return None

    try:
        if mode == "parity":
            for item in items[: max_requests // 2]:
                a = go(item, "primary")
                b = go(item, "overflow")
                if a is None or b is None:
                    break
        else:
            tier = "primary" if mode == "primary-only" else "overflow"
            for item in items:
                if go(item, tier) is None:
                    break
    finally:
        if scratch:
            shutil.rmtree(scratch, ignore_errors=True)  # exactly the directory created above
    return 0, summarize(mode, records, stopped, time.monotonic() - began)


def _p95(xs):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, math.ceil(0.95 * len(xs)) - 1)] if xs else None


def summarize(mode, records, stopped, wall):
    ok = [r for r in records if r["exit_code"] == 0]
    s = {"mode": mode, "requests": len(records), "stopped": stopped, "wall_s": round(wall, 1), "records": records,
         "exit_codes": {}, "tiers": {}}
    for r in records:
        s["exit_codes"][str(r["exit_code"])] = s["exit_codes"].get(str(r["exit_code"]), 0) + 1
        s["tiers"][r["tier"]] = s["tiers"].get(r["tier"], 0) + 1
    s["ok"] = len(ok)
    s["fence_rate"] = round(sum(r["fence"] for r in ok) / len(ok), 3) if ok else None
    s["strict_parse_rate"] = round(sum(r["strict_ok"] for r in ok) / len(ok), 3) if ok else None
    s["label_correct_rate"] = round(sum(r["label_correct"] for r in ok) / len(ok), 3) if ok else None
    s["by_asked"] = {}
    for t in ("primary", "overflow"):
        lat = [r["latency_s"] for r in ok if r["asked"] == t]
        if lat:
            s["by_asked"][t] = {"ok": len(lat), "median_s": round(statistics.median(lat), 2), "p95_s": round(_p95(lat), 2)}
    if mode == "parity":
        pa = {r["id"]: r for r in ok if r["asked"] == "primary"}
        ob = {r["id"]: r for r in ok if r["asked"] == "overflow"}
        both = [i for i in pa if i in ob]
        agree = [i for i in both if pa[i]["label"] == ob[i]["label"] and pa[i]["label"] not in ("NONE", "INVALID")]
        ratios = [ob[i]["latency_s"] / pa[i]["latency_s"] for i in both if pa[i]["latency_s"] > 0]
        s["parity"] = {"pairs": len(both), "label_agreement": round(len(agree) / len(both), 3) if both else None,
                       "latency_ratio_overflow_over_primary_median": round(statistics.median(ratios), 2) if ratios else None}
    return s


def write_report(summary, out_dir):
    out_dir = Path(out_dir)
    safeio.ensure_private_dir(str(out_dir))  # 0700, no symlinked component
    safeio.write_json(str(out_dir / f"results-{summary['mode']}.json"), summary)  # 0600, atomic, no-follow
    lines = [f"# client conformance, live, {summary['mode']}", "",
             f"- requests: {summary['requests']} (ok {summary['ok']}), wall {summary['wall_s']} s, stopped: {summary['stopped'] or 'finished'}",
             f"- exit codes: {summary['exit_codes']}", f"- tier that answered: {summary['tiers']}",
             f"- fence rate {summary['fence_rate']}, strict json.loads ok {summary['strict_parse_rate']}, "
             f"label correct {summary['label_correct_rate']}"]
    for t, v in summary["by_asked"].items():
        lines.append(f"- {t}: {v['ok']} ok, median {v['median_s']} s, p95 {v['p95_s']} s")
    if "parity" in summary:
        p = summary["parity"]
        lines.append(f"- parity: {p['pairs']} pairs, label agreement {p['label_agreement']}, "
                     f"latency ratio overflow/primary (median) {p['latency_ratio_overflow_over_primary_median']}")
    lines += ["", "Raw prompts and answers are not stored; per-request rows are in the JSON file."]
    safeio.write_text(str(out_dir / f"report-{summary['mode']}.md"), "\n".join(lines) + "\n")


# ------------------------------------------------------------------ command line

def main(argv=None):
    global ENV_PREFIX
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    off = sub.add_parser("offline", help="every case against fake servers")
    off.add_argument("--client", default=str(DEFAULT_CLIENT))
    off.add_argument("--only", nargs="*", choices=sorted(CASES))
    off.add_argument("--env-prefix", default=ENV_PREFIX, help="prefix of the client's environment variables (default: FML_CLIENT_)")
    lv = sub.add_parser("live", help="the client under test against the real resident models, one request at a time")
    g = lv.add_mutually_exclusive_group(required=True)
    g.add_argument("--primary-only", action="store_true")
    g.add_argument("--overflow-only", action="store_true")
    g.add_argument("--parity", action="store_true")
    lv.add_argument("--client", default=str(DEFAULT_CLIENT))
    lv.add_argument("--env-prefix", default=ENV_PREFIX, help="prefix of the client's environment variables (default: FML_CLIENT_)")
    lv.add_argument("--resident", default=",".join(RESIDENT), help="comma list of models the live mode is allowed to request")
    lv.add_argument("--model", default=RESIDENT[0])
    lv.add_argument("--max-requests", type=int, default=MAX_LIVE_REQUESTS)
    lv.add_argument("--max-seconds", type=float, default=1200)
    lv.add_argument("--pause", type=float, default=MIN_PAUSE_S)
    lv.add_argument("--fixtures", default=config.fixtures_default())
    lv.add_argument("--out", default=config.results_dir(f"conformance-{time.strftime('%Y-%m-%d')}"))
    a = ap.parse_args(argv)
    if not _PREFIX_OK.fullmatch(a.env_prefix):
        ap.error("--env-prefix must be capital letters, digits and underscores, starting with a letter (for example ACME_)")
    ENV_PREFIX = a.env_prefix
    if a.cmd == "offline":
        res = run_offline(a.client, a.only)
        contract.set_results({"checks": res})
        contract.set_input("client", Path(a.client).is_file())
        for r in res:
            print(f"{'PASS' if r['pass'] else 'FAIL'}  {r['case']}/{r['check']}  {json.dumps(r['observed'], sort_keys=True)}")
        bad = [r for r in res if not r["pass"]]
        print(f"{len(res) - len(bad)} passed, {len(bad)} failed")
        return 1 if bad or not res else 0
    if not 1 <= a.max_requests <= MAX_LIVE_REQUESTS:
        ap.error(f"--max-requests must be 1 to {MAX_LIVE_REQUESTS}")
    if not 1 <= a.max_seconds <= MAX_LIVE_SECONDS:
        ap.error(f"--max-seconds must be 1 to {MAX_LIVE_SECONDS}")
    if a.pause < MIN_PAUSE_S:
        ap.error(f"--pause must be at least {MIN_PAUSE_S} seconds")
    mode = "primary-only" if a.primary_only else "overflow-only" if a.overflow_only else "parity"
    code, summary = run_live(mode, dict(os.environ), a.fixtures, client=a.client, residents=tuple(x for x in a.resident.split(",") if x), model=a.model, max_requests=a.max_requests,
                             max_seconds=a.max_seconds, pause=a.pause)
    if code:
        print("refused: " + summary["refused"], file=sys.stderr)
        return code
    contract.set_results({"summary": {k: v for k, v in summary.items() if k != "records"}})
    write_report(summary, a.out)
    print(f"{summary['requests']} requests, {summary['ok']} ok, stopped: {summary['stopped'] or 'finished'}; report in {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
