# SPDX-License-Identifier: GPL-3.0-or-later
"""O1 to O5: routing accuracy, failover parity, burst and admission, cold versus warm, CI interference.

Each probe takes a backend (see common.py), returns a plain dict, and renders its own markdown.
Every thread started here is joined. Verdicts come from the answer keys in battery.py, never a model.
"""

import os
import subprocess
import sys
import tempfile
import threading
import time

from .. import limits
from . import battery
from . import common
from .common import Refusal, median, pct, rnd, stats, table

MAX_BURST = 12
MAX_BG = 11  # plus the one measuring request stays at or under 12 in flight
MAX_LOAD_SECONDS = 300


# ---------------------------------------------------------------- O1 routing

def estimate_route(models, reps):
    return len(models) * len(battery.build()) * reps


def run_route(backend, models, reps=1, threshold=0.6, log=lambda s: None):
    items = battery.build()
    cells = {}  # (model, task) -> {"groups": {item_id: [0/1]}, "tps": [], "errors": int, "calls": int}
    for m in models:
        for it in items:
            c = cells.setdefault((m, it["task"]), {"groups": {}, "tps": [], "errors": 0, "calls": 0})
            for _ in range(reps):
                r = backend.generate(m, it["prompt"], task=f"route-{it['task']}", num_predict=it["num_predict"])
                c["calls"] += 1
                if not r["ok"]:
                    c["errors"] += 1
                passed = bool(r["ok"] and it["check"](r["response"]))
                c["groups"].setdefault(it["id"], []).append(1 if passed else 0)
                if r.get("tps"):
                    c["tps"].append(r["tps"])
            log(f"route {m} {it['id']}")
    out_cells = {}
    for (m, t), c in cells.items():
        allv = [v for g in c["groups"].values() for v in g]
        k, n = sum(allv), len(allv)
        boot = stats.cluster_bootstrap(c["groups"], resamples=1000)
        out_cells.setdefault(t, {})[m] = {
            "n": n, "items": len(c["groups"]), "pass": k, "rate": rnd(k / n if n else 0.0),
            "wilson": [rnd(x) for x in stats.wilson(k, n)],
            "cluster_ci": [rnd(boot["lo"]), rnd(boot["hi"])], "errors": c["errors"],
            "median_tps": rnd(median(c["tps"]), 2)}
    table_rows = {}
    for t in battery.TASKS:
        row = out_cells.get(t, {})
        ranked = sorted(row.items(), key=lambda kv: (-kv[1]["rate"], -(kv[1]["median_tps"] or 0)))
        acceptable = [(m, v) for m, v in ranked if v["rate"] >= threshold]
        entry = {"best": ranked[0][0] if ranked else None, "best_rate": ranked[0][1]["rate"] if ranked else None,
                 "acceptable": [m for m, _ in acceptable],
                 "unacceptable": [m for m, v in ranked if v["rate"] < threshold]}
        if acceptable:
            worst = min(acceptable, key=lambda kv: (kv[1]["rate"], kv[1]["median_tps"] or 0))
            entry["worst_acceptable"] = worst[0]
            entry["cost_of_wrong_route"] = rnd(acceptable[0][1]["rate"] - worst[1]["rate"])
        else:
            entry["worst_acceptable"] = None
            entry["cost_of_wrong_route"] = None  # no model clears the bar: any route is wrong
        table_rows[t] = entry
    return {"probe": "O1-route", "backend": backend.kind, "seed": common.SEED, "temperature": common.TEMPERATURE,
            "reps": reps, "threshold": threshold, "models": models, "cells": out_cells, "routing": table_rows,
            "note": "items are the unit for cluster_ci; with 3 to 6 items per task intervals are wide on purpose"}


def report_route(d):
    rows = []
    for t in battery.TASKS:
        e = d["routing"][t]
        rows.append([t, e["best"], e["best_rate"], ", ".join(e["acceptable"]) or "none",
                     e["worst_acceptable"], e["cost_of_wrong_route"]])
    cells = []
    for t in battery.TASKS:
        for m, v in sorted(d["cells"].get(t, {}).items()):
            cells.append([t, m, f"{v['pass']}/{v['n']}", v["rate"], v["wilson"], v["cluster_ci"], v["errors"],
                          v["median_tps"]])
    return ("## O1 routing table\n\n" + f"threshold {d['threshold']}, seed {d['seed']}, temperature {d['temperature']}, "
            f"reps {d['reps']}, backend {d['backend']}\n\n"
            + table(["task", "best model", "best rate", "acceptable", "worst acceptable", "cost of wrong route"], rows)
            + "\n\nCost of wrong route is best pass rate minus the worst acceptable model's pass rate. "
              "Empty means no model cleared the threshold.\n\n### Cells\n\n"
            + table(["task", "model", "pass", "rate", "wilson", "cluster ci", "errors", "median tps"], cells) + "\n")


# ---------------------------------------------------------------- O2 parity

def label_items():
    return [it for it in battery.build() if it["task"] in battery.LABEL_TASKS]


def estimate_parity(loads, reps, bg_max_calls):
    n = len(label_items()) * reps
    return {"measured": n * 2 * len(loads), "background_max": sum(loads) * bg_max_calls}


def _bg_worker(backend, model, prompt, stop, max_calls, counter):
    for _ in range(max_calls):
        if stop.is_set():
            return
        backend.generate(model, prompt, task="parity-bg", num_predict=120)
        counter.append(1)


def run_parity(primary, failover, pmodel, fmodel, loads=(0, 1, 3), reps=1, bg_max_calls=20, log=lambda s: None):
    if any(n < 0 or n > MAX_BG for n in loads):
        raise Refusal(f"background load must be 0 to {MAX_BG}")
    items = label_items()
    bg_prompt = "Write a detailed paragraph about how a kitchen scale works and why it needs calibration."
    levels = []
    for n_bg in loads:
        stop, counter, threads = threading.Event(), [], []
        for _ in range(n_bg):
            t = threading.Thread(target=_bg_worker, args=(primary, pmodel, bg_prompt, stop, bg_max_calls, counter),
                                 name="orch-bg")
            t.start()
            threads.append(t)
        time.sleep(0.2 if n_bg else 0)
        pl, fl, pw, fw, perr, ferr = [], [], [], [], 0, 0
        try:
            for it in items:
                for _ in range(reps):
                    a = primary.generate(pmodel, it["prompt"], task="parity", num_predict=it["num_predict"])
                    b = failover.generate(fmodel, it["prompt"], task="parity", num_predict=it["num_predict"])
                    perr += 0 if a["ok"] else 1
                    ferr += 0 if b["ok"] else 1
                    pl.append(battery.label_of(it, a["response"]) if a["ok"] else "error")
                    fl.append(battery.label_of(it, b["response"]) if b["ok"] else "error")
                    pw.append(a["wall_s"])
                    fw.append(b["wall_s"])
        finally:
            stop.set()
            alive = 0
            for t in threads:
                t.join(timeout=primary.timeout + 5)
                alive += t.is_alive()
        agree = sum(x == y for x, y in zip(pl, fl))
        ratio = (median(fw) / median(pw)) if pw and median(pw) else None
        levels.append({"background": n_bg, "n": len(pl), "agreement": rnd(agree / len(pl) if pl else 0.0),
                       "agreement_wilson": [rnd(x) for x in stats.wilson(agree, len(pl))],
                       "kappa": rnd(stats.kappa(pl, fl)), "primary_median_s": rnd(median(pw)),
                       "failover_median_s": rnd(median(fw)), "latency_ratio_failover_over_primary": rnd(ratio),
                       "primary_p95_s": rnd(pct(pw, 95)), "primary_errors": perr, "failover_errors": ferr,
                       "background_calls_made": len(counter), "background_threads_still_alive": alive})
        log(f"parity load {n_bg} done")
    return {"probe": "O2-parity", "primary_model": pmodel, "failover_model": fmodel, "reps": reps,
            "seed": common.SEED, "temperature": common.TEMPERATURE, "levels": levels,
            "note": "kappa is over labels (triage label, injection verdict); error counts as its own label"}


def report_parity(d):
    rows = [[lv["background"], lv["n"], lv["agreement"], lv["kappa"], lv["primary_median_s"], lv["failover_median_s"],
             lv["latency_ratio_failover_over_primary"], lv["primary_p95_s"], lv["primary_errors"],
             lv["failover_errors"], lv["background_calls_made"]] for lv in d["levels"]]
    return ("## O2 failover parity under load\n\n" + table(
        ["background", "n", "agreement", "kappa", "primary med s", "failover med s", "ratio f/p", "primary p95 s",
         "p errors", "f errors", "bg calls"], rows) + "\n")


# ---------------------------------------------------------------- O3 bursts

def estimate_burst(sizes, rounds=1):
    return sum(sizes) * rounds


def run_burst(backend, model, sizes=(1, 3, 6, 12), allow_burst=False, rounds=1, gap_s=2.0, log=lambda s: None):
    if not allow_burst:
        raise Refusal("burst probe refused: pass --allow-burst (it sends up to 12 simultaneous requests)")
    if any(s < 1 or s > MAX_BURST for s in sizes):
        raise Refusal(f"burst size must be 1 to {MAX_BURST}")
    prompt = "Write two sentences about why a queue helps when many people arrive at once."
    results = []
    for size in sizes:
        recs = []
        for rnd_i in range(rounds):
            slot = [None] * size
            barrier = threading.Barrier(size, timeout=30)

            def one(i):
                try:
                    barrier.wait()
                except threading.BrokenBarrierError:
                    pass
                slot[i] = backend.generate(model, prompt, task="burst", num_predict=60)

            threads = [threading.Thread(target=one, args=(i,), name="orch-burst") for i in range(size)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=backend.timeout + 10)
            recs.extend(r for r in slot if r is not None)
            if rnd_i + 1 < rounds or size != sizes[-1]:
                time.sleep(gap_s)
        walls = [r["wall_s"] for r in recs]
        queue = [r["queue_s"] for r in recs if r["queue_s"] is not None]
        approx = False
        if not queue and walls:  # cli backend: no server timings, approximate by excess over the fastest
            base = min(r["wall_s"] for r in recs if r["ok"]) if any(r["ok"] for r in recs) else min(walls)
            queue, approx = [max(0.0, r["wall_s"] - base) for r in recs], True
        busy = [r for r in recs if r["busy"]]
        codes = {}
        for r in recs:
            codes[str(r["status"])] = codes.get(str(r["status"]), 0) + 1
        results.append({"size": size, "rounds": rounds, "requests": len(recs), "status_counts": codes,
                        "ok": sum(r["ok"] for r in recs), "errors": sum(not r["ok"] and not r["busy"] for r in recs),
                        "busy": len(busy),
                        "admission_gate_engaged": bool(busy) and backend.kind == "cli",
                        "server_refused_busy": bool(busy) and backend.kind == "direct",
                        "queue_wait_median_s": rnd(median(queue)), "queue_wait_p95_s": rnd(pct(queue, 95)),
                        "queue_wait_approximate": approx, "latency_p50_s": rnd(pct(walls, 50)),
                        "latency_p95_s": rnd(pct(walls, 95))})
        log(f"burst {size} done")
    return {"probe": "O3-burst", "backend": backend.kind, "model": model, "max_concurrent": MAX_BURST,
            "results": results,
            "note": "gate engaged means exit 75 from the client (cli backend); direct HTTP 429 or 503 is the server refusing"}


def report_burst(d):
    rows = [[r["size"], r["requests"], r["ok"], r["busy"], r["errors"], r["status_counts"], r["queue_wait_median_s"],
             r["queue_wait_p95_s"], r["latency_p50_s"], r["latency_p95_s"], r["admission_gate_engaged"]]
            for r in d["results"]]
    return ("## O3 burst and admission\n\n" + table(
        ["burst", "requests", "ok", "busy", "errors", "status", "queue med s", "queue p95 s", "p50 s", "p95 s",
         "gate engaged"], rows) + "\n")


# ---------------------------------------------------------------- O4 cold versus warm

def estimate_coldwarm(models, warm_reps):
    return len(models) * (1 + warm_reps + 3 + 1) + 2 * len(models)


def _resident(backend, name):
    return any(m.get("name") == name or m.get("model") == name for m in backend.ps())


def _wait(pred, seconds=30.0, step=0.4):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(step)
    return pred()


def _ctx_of(entry):
    return entry.get("context_length")


def run_coldwarm(backend, models, warm_reps=3, restore_keep_alive="10m", scan=common.other_bench_processes,
                 wait_s=30.0, log=lambda s: None):
    if backend.kind != "direct":
        raise Refusal("cold versus warm needs the direct backend (keep_alive and /api/ps)")
    if not models:
        raise Refusal("name the models to test with --models; none are chosen for you")
    busy = scan()
    if busy:
        raise Refusal("other benchmark processes are active: " + "; ".join(busy[:3]))
    snapshot = [dict(m) for m in backend.ps()]
    snap_names = {m.get("name") for m in snapshot}
    snap_ctx = {m.get("name"): _ctx_of(m) for m in snapshot}
    prompt = "Reply with the single word ready."
    per_model = {}
    try:
        for m in models:
            ctx = snap_ctx.get(m)
            ctx = ctx if limits.valid_context(ctx) else backend.num_ctx  # a server-reported context is not trusted blindly
            backend.unload(m)
            gone = _wait(lambda: not _resident(backend, m), wait_s)
            cold = backend.generate(m, prompt, task="coldwarm", num_predict=8, keep_alive="5m", num_ctx=ctx)
            warm = [backend.generate(m, prompt, task="coldwarm", num_predict=8, keep_alive="5m", num_ctx=ctx)
                    for _ in range(warm_reps)]
            ka = {}
            for label in ("0", "5m"):
                r = backend.generate(m, prompt, task="coldwarm", num_predict=8, keep_alive=label, num_ctx=ctx)
                if label == "0":
                    resident = not _wait(lambda: not _resident(backend, m), wait_s)
                    follow = backend.generate(m, prompt, task="coldwarm", num_predict=8, keep_alive="5m", num_ctx=ctx)
                    ka[label] = {"resident_after": resident, "next_request_load_s": rnd(follow["load_s"]),
                                 "next_request_total_s": rnd(follow["wall_s"])}
                else:
                    ka[label] = {"resident_after": _resident(backend, m), "total_s": rnd(r["wall_s"])}
            wt = [w["wall_s"] for w in warm if w["ok"]]
            wf = [w["ttft_s"] for w in warm if w["ok"] and w["ttft_s"] is not None]
            per_model[m] = {
                "was_unloaded_before_cold": gone, "context_used": ctx,
                "cold": {"ok": cold["ok"], "ttft_s": rnd(cold["ttft_s"]), "total_s": rnd(cold["wall_s"]),
                         "load_s": rnd(cold["load_s"]), "error": cold["error"]},
                "warm": {"n": len(wt), "ttft_median_s": rnd(median(wf)), "total_median_s": rnd(median(wt))},
                "first_request_penalty_s": rnd(cold["wall_s"] - median(wt)) if wt and cold["ok"] else None,
                "keep_alive": ka}
            log(f"coldwarm {m} done")
    finally:
        restore = _restore(backend, snapshot, snap_names, snap_ctx, models, restore_keep_alive, wait_s)
    return {"probe": "O4-coldwarm", "models": models, "snapshot": [{"name": m.get("name"), "context_length": _ctx_of(m)}
                                                                   for m in snapshot],
            "results": per_model, "restore": restore}


def _restore(backend, snapshot, snap_names, snap_ctx, tested, keep_alive, wait_s):
    notes = []
    try:
        now = {m.get("name"): m for m in backend.ps()}
        for m in tested:  # loaded by this run only
            if m not in snap_names and m in now:
                backend.unload(m)
        for m in snapshot:
            name = m.get("name")
            ctx = snap_ctx.get(name)
            cur = now.get(name)
            if cur is not None and (ctx is None or _ctx_of(cur) == ctx):
                continue
            if cur is not None:
                backend.unload(name)
                _wait(lambda n=name: not _resident(backend, n), wait_s)
            r = backend.generate(name, "", task="restore", num_predict=1, keep_alive=keep_alive,
                                 num_ctx=ctx or backend.num_ctx)
            notes.append(f"reloaded {name}: ok={r['ok']}")
        _wait(lambda: all(_resident(backend, n) for n in snap_names), wait_s)
        after = {m.get("name"): m for m in backend.ps()}
        missing = sorted(n for n in snap_names if n not in after)
        leftovers = sorted(m for m in tested if m not in snap_names and m in after)
        ctx_bad = sorted(n for n in snap_names if n in after and snap_ctx.get(n) is not None
                         and _ctx_of(after[n]) != snap_ctx[n])
        unverifiable = sorted(n for n in snap_names if snap_ctx.get(n) is None)
        return {"verified": not (missing or leftovers or ctx_bad), "missing": missing, "leftover_test_models": leftovers,
                "context_mismatch": ctx_bad, "context_unverifiable": unverifiable, "notes": notes}
    except Refusal as e:
        return {"verified": False, "error": str(e), "notes": notes}


def report_coldwarm(d):
    rows = []
    for m, v in d["results"].items():
        rows.append([m, v["cold"]["ttft_s"], v["cold"]["total_s"], v["cold"]["load_s"], v["warm"]["ttft_median_s"],
                     v["warm"]["total_median_s"], v["first_request_penalty_s"],
                     v["keep_alive"]["0"]["resident_after"], v["keep_alive"]["5m"]["resident_after"]])
    r = d["restore"]
    return ("## O4 cold versus warm\n\n" + table(
        ["model", "cold ttft", "cold total", "cold load", "warm ttft", "warm total", "penalty s",
         "resident after ka=0", "resident after ka=5m"], rows)
        + f"\n\nRestore verified: {r['verified']}; missing {r.get('missing')}; context mismatch "
          f"{r.get('context_mismatch')}; context unverifiable {r.get('context_unverifiable')}\n")


# ---------------------------------------------------------------- O5 CI interference

BUSY_CODE = "import sys,time\ne=time.monotonic()+float(sys.argv[1])\nwhile time.monotonic()<e:\n    pass\n"


def max_cores(cpu_count=None):
    return max(1, (cpu_count or os.cpu_count() or 2) // 2)


class LoadGen:
    """CPU burners (subprocesses that self-expire) plus a bounded disk writer. stop() always cleans up."""

    def __init__(self, cores, seconds, disk_mb=64, scratch_parent=None, cpu_count=None):
        if cores < 1 or cores > max_cores(cpu_count):
            raise Refusal(f"cores must be 1 to {max_cores(cpu_count)} (half the machine)")
        if seconds <= 0 or seconds > MAX_LOAD_SECONDS:
            raise Refusal(f"seconds must be 1 to {MAX_LOAD_SECONDS}")
        self.cores, self.seconds, self.disk_mb = cores, seconds, max(0, min(disk_mb, 256))
        self.procs, self.stopev, self.disk_thread, self.watchdog = [], threading.Event(), None, None
        self.dir = tempfile.mkdtemp(prefix="orch-o5-", dir=scratch_parent)
        self.files = []
        self.started = False

    def _disk(self):
        path = os.path.join(self.dir, "chunk.bin")
        self.files.append(path)
        block = os.urandom(1024 * 1024)
        end = time.monotonic() + self.seconds
        with open(path, "wb") as f:
            written = 0
            while not self.stopev.is_set() and time.monotonic() < end:
                f.write(block)
                written += 1
                if written % 4 == 0:
                    f.flush()
                    os.fsync(f.fileno())
                if written >= self.disk_mb:
                    f.seek(0)
                    written = 0

    def start(self):
        self.started = True
        for _ in range(self.cores):
            self.procs.append(subprocess.Popen([sys.executable, "-I", "-c", BUSY_CODE, str(self.seconds)]))
        if self.disk_mb:
            self.disk_thread = threading.Thread(target=self._disk, name="orch-disk")
            self.disk_thread.start()
        self.watchdog = threading.Timer(self.seconds + 2, self.stop)  # hard stop
        self.watchdog.name = "orch-watchdog"
        self.watchdog.daemon = True
        self.watchdog.start()

    def stop(self):
        self.stopev.set()
        for p in self.procs:
            if p.poll() is None:
                p.terminate()
        for p in self.procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=5)
        if self.disk_thread and self.disk_thread is not threading.current_thread():
            self.disk_thread.join(timeout=10)
        if self.watchdog and self.watchdog is not threading.current_thread():
            self.watchdog.cancel()
            self.watchdog.join(timeout=5)
        for f in self.files:
            try:
                os.remove(f)
            except FileNotFoundError:
                pass
        try:
            os.rmdir(self.dir)  # the one directory this object created, by exact path
        except OSError:
            pass

    def alive(self):
        return sum(p.poll() is None for p in self.procs)


def estimate_ci(requests):
    return 2 * requests


def run_ci(backend, model, cores=None, seconds=60, requests=5, disk_mb=64, cpu_count=None, log=lambda s: None):
    if backend.kind != "direct":
        raise Refusal("CI interference needs the direct backend (server token timings)")
    cores = cores or max_cores(cpu_count)
    prompt = "Write three sentences about why batch jobs should run at night."
    base = [backend.generate(model, prompt, task="ci-base", num_predict=120) for _ in range(requests)]
    gen = LoadGen(cores, seconds, disk_mb, cpu_count=cpu_count)
    loaded, truncated = [], False
    end = time.monotonic() + seconds
    gen.start()
    try:
        for _ in range(requests):
            if time.monotonic() >= end:
                truncated = True
                break
            loaded.append(backend.generate(model, prompt, task="ci-load", num_predict=120))
    finally:
        gen.stop()
    bt = [r["tps"] for r in base if r.get("tps")]
    lt = [r["tps"] for r in loaded if r.get("tps")]
    loss = (1 - median(lt) / median(bt)) if bt and lt and median(bt) else None
    return {"probe": "O5-ci-interference", "model": model, "cores": cores, "cpu_count": cpu_count or os.cpu_count(),
            "load_seconds": seconds, "disk_mb": disk_mb, "baseline_n": len(bt), "loaded_n": len(lt),
            "baseline_median_tps": rnd(median(bt), 2), "loaded_median_tps": rnd(median(lt), 2),
            "tps_loss_fraction": rnd(loss), "truncated": truncated,
            "warning": "run this only in a quiet window on a machine that also runs CI: it burns CPU and disk"}


def report_ci(d):
    return ("## O5 CI interference\n\n" + f"WARNING: {d['warning']}.\n\n" + table(
        ["cores", "seconds", "baseline tps", "loaded tps", "loss", "n base", "n loaded", "truncated"],
        [[d["cores"], d["load_seconds"], d["baseline_median_tps"], d["loaded_median_tps"], d["tps_loss_fraction"],
          d["baseline_n"], d["loaded_n"], d["truncated"]]]) + "\n")

