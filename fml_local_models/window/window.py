# SPDX-License-Identifier: GPL-3.0-or-later
"""Benchmark window on a shared main server. Standard library only. See docs/WINDOW.md.

  fml-local-models window run --url http://HOST:PORT --snapshot-dir DIR --deadline-minutes 240 [--out DIR]

Runs the existing harness tasks for already-installed models, one at a time, then ALWAYS runs the
restore logic (also on errors, signals and the deadline). It never installs, removes, creates or
copies a model. It only uses /api/version, /api/tags, /api/ps and /api/generate (through the harness
client).
"""

import argparse
import datetime
import json
import os
import signal
import sys
import time
import types

from .. import bench, config, limits, ollama, safeio, tasks
from . import restore as restore_mod

DEFAULT_CTX = 8192
DEFAULT_OUT = config.results_dir("window")
MODEL_SECONDS = 900


class Interrupted(BaseException):
    """Raised from a signal handler so the restore in `finally` always runs."""


def row_label(model, ctx):
    """Row key. 8192 is the harness default and keeps the plain model name, so the summary's kappa
    baseline still resolves; any other context gets its own row."""
    return model if ctx == DEFAULT_CTX else f"{model}@{ctx}"


def row_file(model, ctx):
    return row_label(model, ctx).replace(":", "_").replace("/", "_").replace("@", "_ctx") + ".json"


def find_ps(client, model):
    for m in client.ps():
        if model in (m.get("name"), m.get("model")):
            return m
    return None


def make_room(client, model, events, where):
    """Make sure only `model` is loaded. Unload others (keep_alive 0), retry once. True when clean."""
    for attempt in (1, 2):
        others = [m["name"] for m in client.ps() if model not in (m.get("name"), m.get("model"))]
        if not others:
            return True
        events.append({"event": "contention", "where": where, "model": model, "others": others, "attempt": attempt})
        for name in others:
            client.unload(name)
        time.sleep(1)
    return not [m for m in client.ps() if model not in (m.get("name"), m.get("model"))]


def parse_rows(text):
    """'a:1b,b:7b@32768' -> [(model, ctx)]. Empty means: every installed chat model (resolved at run time)."""
    rows = []
    for part in [p for p in (text or "").split(",") if p]:
        model, _, ctx = part.partition("@")
        try:
            if ctx and not (ctx.isascii() and ctx.isdigit()):
                raise ValueError(ctx)  # int() would also accept spaces, signs and underscores
            value = int(ctx) if ctx else DEFAULT_CTX
        except ValueError:
            raise SystemExit(f"refusing: the context {ctx[:40]!r} in --rows is not a whole number") from None
        rows.append((model, limits.check_context(value)))
    return rows


def default_rows(client, pinned):
    """Every installed non-embedding model at the default context; pinned models are not benchmarked unless listed."""
    return [(m["name"], DEFAULT_CTX) for m in client.tags() if not bench.is_embed(m["name"])]


def run_row(client, model, ctx, a, events, deadline, sleep=time.sleep):
    """One model at one context. Returns the result dict (always has 'model' and 'tasks')."""
    limits.check_context(ctx)
    label = row_label(model, ctx)
    res = {"model": label, "base_model": model, "ollama_version": client.version(), "num_ctx": ctx,
           "seed": ollama.SEED, "tasks": {}, "started": datetime.datetime.now().isoformat()}
    res["disk_bytes"] = {m["name"]: m["size"] for m in client.tags()}.get(model)
    if res["disk_bytes"] is None:
        res["skipped"] = "not installed (no pull is ever attempted)"
        return res
    if not make_room(client, model, events, "before load"):
        res["skipped"] = "other models stayed resident after unload and retry (contention)"
        return res
    ollama.NUM_CTX = ctx
    r = client._post("/api/generate", {"model": model, "prompt": "", "stream": False, "keep_alive": "10m",
                                       "options": {"num_ctx": ctx}}, timeout=a.load_timeout)
    res["load_error"] = r.get("error")
    ps = find_ps(client, model)
    if ps is None:
        res["skipped"] = f"not resident after load ({r.get('error', 'no error')})"
        return res
    res["vram"] = {"size": ps.get("size"), "size_vram": ps.get("size_vram"), "context_length": ps.get("context_length")}
    res["fully_on_gpu"] = bool(ps.get("size")) and ps.get("size_vram") == ps.get("size")
    res["context_ok"] = ps.get("context_length") == ctx
    if not res["fully_on_gpu"] or not res["context_ok"]:
        res["skipped"] = (f"not fully on GPU or wrong context: size_vram {ps.get('size_vram')} of {ps.get('size')}, "
                          f"context {ps.get('context_length')} (wanted {ctx})")
        return res
    started = time.monotonic()
    cap_end = min(started + a.model_seconds, started + max(0.0, deadline - time.time()))
    for task in a.task_list:
        left = cap_end - time.monotonic()
        if left <= 0:
            res["cut"] = f"time cap hit before task {task} (model cap {a.model_seconds}s or deadline)"
            break
        print(f"[{label}] {task}", flush=True)
        if task == "truncation":
            out = bench.run_truncation(client, model)
        else:
            out = bench.run_chat_task(client, model, task, bench.build_items(task, a.fixtures), a.cap, left)
            if out["n_run"] < out["n_planned"] and not a.cap:
                res["cut"] = f"time cap hit inside task {task} after {out['n_run']} of {out['n_planned']} items"
        res["tasks"][task] = out
        if not make_room(client, model, events, f"after {task}"):
            res["cut"] = "contention: other models stayed resident"
            break
        sleep(a.task_pause)
        if res.get("cut"):
            break
    res["vram_after_run"] = find_ps(client, model)
    res["finished"] = datetime.datetime.now().isoformat()
    return res


def write_json(path, obj):
    """Raw results: 0600, atomic, no symlinks (safeio)."""
    safeio.write_json(path, obj)


def gb(x):
    return "-" if not x else f"{x / 1e9:.2f}"


def write_report(a, results, events, verdict, ok, reason):
    L = ["# 16 GB window report", "", f"End reason: {reason}", f"Restore: {verdict}", "",
         "| row | context | fully on GPU | VRAM GB (size_vram) | tok/s median | TTFT median s | result |",
         "|---|---|---|---|---|---|---|"]
    for r in results:
        rows = [x for t in r["tasks"].values() for x in t.get("rows", [])]
        tps = [x["tps"] for x in rows if x.get("tps")]
        ttft = [x["ttft_s"] for x in rows if x.get("ttft_s") is not None]
        v = r.get("vram") or {}
        L.append(f"| {r['model']} | {r['num_ctx']} | {r.get('fully_on_gpu', '-')} | "
                 f"{gb(v.get('size_vram'))} | "
                 f"{'-' if not tps else f'{bench.med(tps):.0f}'} | {'-' if not ttft else f'{bench.med(ttft):.2f}'} | "
                 f"{r.get('skipped') or r.get('cut') or 'complete'} |")
    L += ["", "## Events", ""] + [f"- {json.dumps(e)}" for e in events] if events else ["", "No contention events."]
    safeio.write_text(os.path.join(a.out, "report.md"), "\n".join(L) + "\n")
    print("\n".join(L))


def run_window(a, client=None, sleep=time.sleep):
    """Run the window. Returns an exit code. Restore always runs."""
    safeio.ensure_private_dir(a.out)
    client = client or ollama.Client(a.url, pause=a.pause)
    events, results, reason = [], [], "complete"
    old_ctx = ollama.NUM_CTX
    handlers = {}

    def on_signal(signum, frame):
        raise Interrupted(f"signal {signum}")

    for s in (signal.SIGINT, signal.SIGTERM):
        try:
            handlers[s] = signal.signal(s, on_signal)
        except ValueError:  # not the main thread
            pass
    try:
        # Unload only the pinned models (the ones the snapshot keeps resident), and record that.
        for m in client.ps():
            if m.get("name") in a.pinned:
                client.unload(m["name"])
                events.append({"event": "unloaded pinned model", "model": m["name"]})
        for model, ctx in (a.rows or default_rows(client, a.pinned)):
            if time.time() >= a.deadline:
                reason = f"deadline reached before {row_label(model, ctx)}; no new models started"
                events.append({"event": "deadline", "next": row_label(model, ctx)})
                break
            print(f"=== {row_label(model, ctx)}", flush=True)
            try:
                res = run_row(client, model, ctx, a, events, a.deadline, sleep)
            finally:
                client.unload(model)  # after each model send keep_alive 0
            results.append(res)
            write_json(os.path.join(a.out, row_file(model, ctx)), res)
            sleep(a.model_pause)
    except Interrupted as e:
        reason = f"interrupted ({e})"
    except Exception as e:  # noqa: BLE001 - report it, then restore
        reason = f"error {type(e).__name__}: {e}"
    finally:
        ollama.NUM_CTX = old_ctx
        for s in handlers:  # restore must finish: ignore further signals while it runs
            signal.signal(s, lambda *_: print("signal ignored: restore in progress", flush=True))
        try:
            ok, verdict = restore_mod.restore(a.url, a.snapshot_dir, load_timeout=a.load_timeout, sleep=sleep)
        except Exception as e:  # noqa: BLE001
            ok, verdict = False, f"RESTORE FAILED: {type(e).__name__}: {e}"
        for s, h in handlers.items():
            signal.signal(s, h)
    print(verdict, flush=True)
    try:
        bench.cmd_summary(types.SimpleNamespace(out=a.out, url=None))
    except Exception as e:  # noqa: BLE001
        print(f"summary failed: {type(e).__name__}: {e}")
    write_report(a, results, events, verdict, ok, reason)
    return 0 if ok else 1


def parse_deadline(a):
    if a.deadline_minutes is not None:
        return time.time() + 60 * a.deadline_minutes
    d = datetime.datetime.fromisoformat(a.deadline)  # naive means local time
    return d.timestamp()


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", default=config.url_default())
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--deadline", help="local ISO time, e.g. 2026-11-27T23:00")
    g.add_argument("--deadline-minutes", type=float)
    p.add_argument("--out", default=DEFAULT_OUT)
    p.add_argument("--snapshot-dir", default=restore_mod.DEFAULT_SNAPSHOT)
    p.add_argument("--main-port", default=None, help="port the snapshot was taken from (default 11434)")
    p.add_argument("--pinned", default="", help="comma list of the models the snapshot keeps resident (unloaded for the window)")
    p.add_argument("--rows", default="", help="comma list of MODEL or MODEL@CTX; default every installed chat model at 8192")
    p.add_argument("--fixtures", default=config.fixtures_default())
    p.add_argument("--tasks", default="", help="comma list; default is every chat task")
    p.add_argument("--cap", type=int, default=0)
    p.add_argument("--model-seconds", type=int, default=MODEL_SECONDS)
    p.add_argument("--load-timeout", type=float, default=600.0)
    p.add_argument("--pause", type=float, default=0.3)
    p.add_argument("--model-pause", type=float, default=5.0)
    p.add_argument("--task-pause", type=float, default=3.0)
    a = p.parse_args(argv)
    a.url = restore_mod.require_main_port(a.url, a.main_port)
    a.deadline = parse_deadline(a)
    a.task_list = a.tasks.split(",") if a.tasks else bench.CHAT_TASKS
    a.rows = parse_rows(a.rows)
    a.pinned = [m for m in a.pinned.split(",") if m]
    return run_window(a)


if __name__ == "__main__":
    sys.exit(main())
