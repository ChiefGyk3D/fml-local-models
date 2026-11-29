#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Context sweep for one GPU card. Standard library only. See README.md.

  fml-local-models sweep run --label 8gb-card --deadline-minutes 240
  fml-local-models sweep compare DIR_8GB DIR_16GB

For each installed model it loads the model at each context size in ascending order and checks
/api/ps: context_length must equal the request and size_vram must equal size (fully on the GPU).
At the first size where that is false the model stops: that size is the failure and every larger
size is skipped. Quality tasks never run on a partly offloaded model. At each size that fits it
records VRAM, load time, tokens/s, time to first token, a short task set and a needle check.

Endpoints used: /api/version, /api/tags, /api/ps, /api/show (read only) and /api/generate.
Nothing is installed, removed, created, copied or pushed. The server's starting state is always
restored in a `finally` block, also on errors, signals and the deadline.
"""

import argparse
import datetime
import json
import os
import random
import re
import signal
import sys
import time

from .. import bench, config, limits, ollama, safeio, tasks
from ..window import restore as restore_mod

LABEL_DATE = "2026-11-27"
DEFAULT_SIZES = [8192, 16384, 32768, 65536, 131072]
DEFAULT_TASKS = ["triage", "headline_hard", "digest_short", "truncation"]
DEFAULT_ROOT = config.DEFAULT_RESULTS_DIR
PERF_PROMPT = "Write two plain sentences about why the sky looks blue during the day."
NEEDLE_FRACTION = 0.75
NEEDLE_POSITIONS = (("start", 0.03), ("middle", 0.50), ("end", 0.97))
FAR_FUTURE_YEAR = 2100


class Interrupted(BaseException):
    """Raised from a signal handler so the restore in `finally` always runs."""


# ---------------------------------------------------------------- strict server reads

def ps_strict(client):
    """/api/ps, but a failed read raises instead of looking like 'nothing loaded'."""
    r = client._get("/api/ps")
    if "error" in r:
        raise RuntimeError(f"/api/ps unreadable: {r['error']}")
    return r.get("models", [])


def tags_strict(client):
    r = client._get("/api/tags")
    if "error" in r:
        raise RuntimeError(f"/api/tags unreadable: {r['error']}")
    return r.get("models", [])


def find_ps(models, name):
    for m in models:
        if name in (m.get("name"), m.get("model")):
            return m
    return None


def trained_context(client, model):
    """Trained context length from /api/show model_info, or None when unavailable."""
    r = client._post("/api/show", {"model": model}, timeout=30)
    info = r.get("model_info") if isinstance(r, dict) else None
    if not isinstance(info, dict):
        return None
    for k, v in info.items():
        if k.endswith(".context_length") and isinstance(v, int) and not isinstance(v, bool) and v > 0:
            return v
    return None


def make_room(client, model, events, where, sleep=time.sleep):
    """Only `model` stays loaded. Unload others (keep_alive 0), retry once. True when clean."""
    for attempt in (1, 2):
        others = [m["name"] for m in ps_strict(client) if model not in (m.get("name"), m.get("model"))]
        if not others:
            return True
        events.append({"event": "contention", "where": where, "model": model, "others": others,
                       "attempt": attempt})
        for name in others:
            client.unload(name)
        sleep(1)
    return not [m for m in ps_strict(client) if model not in (m.get("name"), m.get("model"))]


def unload_and_wait(client, model, sleep=time.sleep, tries=20):
    client.unload(model)
    for _ in range(tries):
        if find_ps(ps_strict(client), model) is None:
            return True
        sleep(1)
    return False


# ---------------------------------------------------------------- synthetic needle document

WORDS = ("river harbor lantern copper meadow signal granite window ferry basket orchard ladder pebble "
         "timber velvet anchor ribbon summit canvas pillar marble thicket kettle rooftop quarry beacon "
         "trellis cobble lagoon saddle furnace garden compass bridge shelter mirror glacier engine "
         "valley market tunnel station paper bottle forest island").split()
STATIONS = ("Alder", "Birch", "Cedar", "Dune", "Elm", "Fjord", "Gale", "Heath", "Iris", "Juniper",
            "Kelp", "Larch", "Moss", "Nettle", "Oak", "Pine")


def make_filler(rng, chars):
    """Synthetic sentences made from a fixed word list. No real data."""
    out, n = [], 0
    while n < chars:
        s = " ".join(rng.choice(WORDS) for _ in range(rng.randint(7, 11))).capitalize() + "."
        out.append(s)
        n += len(s) + 1
    return out  # list of sentences


def build_needle(ctx, chars_per_token, fraction=NEEDLE_FRACTION, seed=0):
    """A filler document of about fraction*ctx tokens with three planted facts (start, middle, end).
    Returns (prompt, facts, est_tokens). Each fact is {name, station, value, position}."""
    rng = random.Random(seed * 1000003 + ctx)
    stations = rng.sample(STATIONS, 3)
    values = [str(rng.randint(100000, 999999)) for _ in range(3)]
    question = ("\n\nQuestion: what is the access code for station {a}, for station {b} and for station {c}? "
                "Answer in the form {a}=NUMBER, {b}=NUMBER, {c}=NUMBER and give numbers only.").format(
                    a=stations[0], b=stations[1], c=stations[2])
    chars_per_token = limits.clamp_chars_per_token(chars_per_token)
    limits.check_context(ctx)
    target_chars = limits.check_prompt_chars(int(ctx * fraction * chars_per_token)) - len(question) - 200
    sentences = make_filler(rng, max(1000, target_chars))
    facts = []
    for (pos_name, frac), st, val in zip(NEEDLE_POSITIONS, stations, values):
        facts.append({"name": pos_name, "station": st, "value": val, "frac": frac})
    # plant from the back so earlier indexes stay valid
    for f in sorted(facts, key=lambda f: -f["frac"]):
        idx = min(len(sentences), max(0, int(len(sentences) * f["frac"])))
        sentences.insert(idx, f"Note for the record: the access code for station {f['station']} is {f['value']}.")
    prompt = " ".join(sentences) + question
    return prompt, facts, max(1, int(len(prompt) / chars_per_token))


def score_needles(output, facts):
    """Pass = the exact value is present in the answer. Three results."""
    return [{"name": f["name"], "station": f["station"], "value": f["value"],
             "found": f["value"] in (output or "")} for f in facts]


def calibrate(client, model, ctx, a):
    """Measure characters per token of the filler on this model; falls back to a conservative 3.0."""
    rng = random.Random(97 + ctx)
    text = " ".join(make_filler(rng, 6000))
    client.timeout = max(1.0, min(a.request_timeout, a.size_left()))
    r = client.generate(model, text + "\n\nReply with the word ok.", num_predict=4)
    pe = r.get("prompt_eval_count") if isinstance(r, dict) else None
    if not pe or pe <= 0:
        return 3.0, False
    return (len(text) + 32) / pe, True


# ---------------------------------------------------------------- one context size of one model

def short_scores(client, model, a, left):
    out = {}
    for task in a.task_list:
        remaining = left()
        if remaining <= 0:
            out[task] = {"skipped": "size time cap reached"}
            continue
        client.timeout = max(1.0, min(a.request_timeout, remaining))
        print(f"  [{model}@{ollama.NUM_CTX}] {task}", flush=True)
        if task == "truncation":
            r = bench.run_truncation(client, model)
            out[task] = r if "error" in r else {"needle_found": r["needle_found"],
                                                "prompt_eval_count": r["prompt_eval_count"],
                                                "est_prompt_tokens": r["est_prompt_tokens"]}
            continue
        items = bench.build_items(task, a.fixtures)
        if not items:
            out[task] = {"skipped": "no fixtures found"}
            continue
        r = bench.run_chat_task(client, model, task, items, a.cap, remaining)
        rows = r.get("rows", [])
        out[task] = {"n_pass": sum(1 for x in rows if x["pass"]), "n_run": r["n_run"],
                     "n_planned": r["n_planned"], "errors": r["errors"],
                     "possible_truncation": sum(1 for x in rows if x.get("possible_truncation"))}
    return out


def run_needle(client, model, ctx, a, left):
    cpt, measured = calibrate(client, model, ctx, a)
    prompt, facts, est = build_needle(ctx, cpt)
    intended = int(ctx * NEEDLE_FRACTION)
    remaining = left()
    res = {"chars_per_token": round(cpt, 3), "calibrated": measured, "intended_tokens": intended,
           "est_tokens": est, "prompt_chars": len(prompt)}
    if remaining <= 0:
        res["cut"] = "size time cap reached before the needle request"
        return res
    client.timeout = max(1.0, min(a.request_timeout, remaining))
    print(f"  [{model}@{ctx}] needle (~{intended} tokens)", flush=True)
    r = client.generate(model, prompt, num_predict=60)
    if "error" in r:
        res["error"] = r["error"]
        if left() <= 0 or "Timeout" in r["error"] or "timed out" in r["error"]:
            res["cut"] = f"request did not finish within the cap: {r['error']}"
        res["results"] = score_needles("", facts)
        return res
    pe = r.get("prompt_eval_count")
    res["prompt_eval_count"] = pe
    res["output"] = r["response"][:200]
    res["results"] = score_needles(r["response"], facts)
    flags = []
    if pe is not None and pe < 0.6 * est:
        flags.append(f"prompt_eval_count {pe} is far below the sent estimate {est}: silent truncation or a cached prefix")
    if pe is not None and pe >= 0.98 * ctx:
        flags.append(f"prompt_eval_count {pe} fills the whole window {ctx}: the prompt was probably cut")
    res["truncation_flag"] = flags
    return res


def run_size(client, model, ctx, a, events, sleep=time.sleep):
    """Load `model` at `ctx` and test it. Returns the size record. Stops at no point on its own: the
    caller applies the stop rule to rec['fits']."""
    started = time.monotonic()
    size_end = started + a.size_seconds
    left = lambda: min(size_end - time.monotonic(), a.deadline - time.time())  # noqa: E731
    a.size_left = left
    rec = {"num_ctx": ctx, "started": datetime.datetime.now().isoformat()}
    if not unload_and_wait(client, model, sleep):
        rec.update(fits=False, reason="model stayed resident after unload, cannot load at a fresh context")
        return rec
    if not make_room(client, model, events, f"before {model}@{ctx}", sleep):
        rec.update(fits=False, reason="other models stayed resident after unload and retry (contention)")
        return rec
    ollama.NUM_CTX = ctx
    t0 = time.monotonic()
    r = client._post("/api/generate", {"model": model, "prompt": "", "stream": False, "keep_alive": "10m",
                                      "options": {"num_ctx": ctx}}, timeout=a.load_timeout)
    rec["load_s"] = round(time.monotonic() - t0, 2)
    rec["load_error"] = r.get("error")
    try:
        ps = find_ps(ps_strict(client), model)
    except RuntimeError as e:
        rec.update(fits=False, reason=str(e))
        return rec
    if ps is None:
        rec.update(fits=False, reason=f"not resident after load ({r.get('error', 'no error')})")
        return rec
    rec["vram"] = {"size": ps.get("size"), "size_vram": ps.get("size_vram"), "context_length": ps.get("context_length")}
    on_gpu = bool(ps.get("size")) and ps.get("size_vram") == ps.get("size")
    ctx_ok = ps.get("context_length") == ctx
    rec["fully_on_gpu"], rec["context_ok"] = on_gpu, ctx_ok
    rec["fits"] = on_gpu and ctx_ok
    if not rec["fits"]:
        rec["reason"] = (f"not fully on GPU or wrong context: size_vram {ps.get('size_vram')} of {ps.get('size')}, "
                         f"context_length {ps.get('context_length')} (wanted {ctx})")
        return rec
    # From here on the model is fully on the GPU at the requested context.
    if left() <= 0:
        rec["cut"] = "size time cap reached before the speed probe"
        return rec
    client.timeout = max(1.0, min(a.request_timeout, left()))
    g = client.generate(model, PERF_PROMPT, num_predict=128)
    rec["perf"] = {"error": g["error"]} if "error" in g else {
        "tps": g["tps"], "ttft_s": g["ttft_s"], "prompt_eval_count": g["prompt_eval_count"]}
    if left() <= 0:
        rec["cut"] = "size time cap reached before the short tasks"
        return rec
    rec["tasks"] = short_scores(client, model, a, left)
    if left() <= 0:
        rec["cut"] = "size time cap reached before the needle check"
        return rec
    rec["needle"] = run_needle(client, model, ctx, a, left)
    if rec["needle"].get("cut"):
        rec["cut"] = rec["needle"]["cut"]
    try:
        after = find_ps(ps_strict(client), model)
        rec["vram_after"] = None if after is None else {"size": after.get("size"), "size_vram": after.get("size_vram")}
    except RuntimeError:
        rec["vram_after"] = None
    rec["finished"] = datetime.datetime.now().isoformat()
    return rec


# ---------------------------------------------------------------- one model, all sizes

def run_model(client, model, a, events, sleep=time.sleep):
    res = {"model": model, "label": a.label, "ollama_version": client.version(), "seed": ollama.SEED,
           "sizes": [], "started": datetime.datetime.now().isoformat()}
    disk = {m["name"]: m["size"] for m in tags_strict(client)}.get(model)
    if disk is None:
        res["skipped"] = "not installed (no pull is ever attempted)"
        return res
    trained = trained_context(client, model)
    res["trained_context"] = trained
    res["first_fail"], res["first_fail_reason"], res["largest_fit"] = None, None, None
    for ctx in a.sizes:
        if time.time() >= a.deadline:
            res["sizes"].append({"num_ctx": ctx, "skipped": "deadline reached, no new work started"})
            events.append({"event": "deadline", "next": f"{model}@{ctx}"})
            break
        if trained is not None and ctx > trained:
            res["sizes"].append({"num_ctx": ctx, "skipped": f"above the trained limit {trained}"})
            continue
        print(f"=== {model} @ {ctx}", flush=True)
        try:
            rec = run_size(client, model, ctx, a, events, sleep)
        finally:
            client.unload(model)  # keep_alive 0 after every size
        res["sizes"].append(rec)
        if rec.get("fits"):
            res["largest_fit"] = ctx
        else:
            res["first_fail"], res["first_fail_reason"] = ctx, rec.get("reason")
            for rest in a.sizes[a.sizes.index(ctx) + 1:]:  # stop rule: skip every larger size
                res["sizes"].append({"num_ctx": rest, "skipped": f"stop rule: {ctx} did not fit on the GPU"})
            break
        write_json(os.path.join(a.out, model_file(model)), res)  # partial progress survives a crash
        sleep(a.size_pause)
    res["finished"] = datetime.datetime.now().isoformat()
    return res


# ---------------------------------------------------------------- restore

def snapshot_self(client, out):
    ps, tags = ps_strict(client), tags_strict(client)
    write_json(os.path.join(out, "ps-start.json"), {"models": ps})
    write_json(os.path.join(out, "tags-start.json"), {"models": tags})
    return ps, tags


def _far(expires):
    m = re.match(r"(\d{4})-", expires or "")
    return bool(m) and int(m.group(1)) >= FAR_FUTURE_YEAR


def restore_self(client, ps0, tags0, load_timeout=600.0, tries=3, sleep=time.sleep, log=print):
    """Put the same models back at the same contexts as the start snapshot, then verify."""
    want = {m["name"]: m for m in ps0}
    want_tags = sorted((t["name"], t["digest"], t["size"]) for t in tags0)
    problems = ["not checked"]
    for attempt in range(1, tries + 1):
        try:
            for m in ps_strict(client):
                w = want.get(m.get("name"))
                if w is None or m.get("context_length") != w.get("context_length"):
                    log(f"  unload {m.get('name')}")
                    client.unload(m["name"])
            have = {m.get("name") for m in ps_strict(client)}
            for name, w in want.items():
                if name not in have:
                    if not limits.valid_context(w.get("context_length")):
                        log(f"  not loading {name}: its recorded context is not a valid size")
                        continue
                    log(f"  load {name} num_ctx {w.get('context_length')}")
                    client._post("/api/generate", {"model": name, "prompt": "", "stream": False,
                                                   "keep_alive": -1 if _far(w.get("expires_at")) else "30m",
                                                   "options": {"num_ctx": w.get("context_length")}}, load_timeout)
            ps = ps_strict(client)
            problems = []
            by = {m.get("name"): m for m in ps}
            for name, w in want.items():
                m = by.get(name)
                if m is None:
                    problems.append(f"{name} not resident")
                elif m.get("context_length") != w.get("context_length"):
                    problems.append(f"{name} context {m.get('context_length')} != {w.get('context_length')}")
            problems += [f"unexpected model resident: {n}" for n in by if n not in want]
            if sorted((t["name"], t["digest"], t["size"]) for t in tags_strict(client)) != want_tags:
                problems.append("installed model list differs from the start")
        except (RuntimeError, KeyError, ValueError) as e:
            problems = [f"{type(e).__name__}: {e}"]
        if not problems:
            break
        log(f"  attempt {attempt}/{tries}: {'; '.join(problems)}")
        if attempt < tries:
            sleep(5.0)
    if problems:
        return False, "RESTORE FAILED: " + "; ".join(problems)
    names = ", ".join(f"{n}@{w.get('context_length')}" for n, w in want.items()) or "nothing loaded"
    return True, f"RESTORE OK (start snapshot): {names}; model list unchanged"


# ---------------------------------------------------------------- output

def write_json(path, obj):
    """Raw results: 0600, atomic, no symlinks (safeio)."""
    safeio.write_json(path, obj)


def model_file(model):
    return model.replace(":", "_").replace("/", "_") + ".json"


def gb(x):
    return "-" if not x else f"{x / 1e9:.2f}"


def fmt_num(x, spec):
    return "-" if x is None else format(x, spec)


def task_cell(rec):
    parts = []
    short = {"triage": "tri", "headline_hard": "hh", "digest_short": "ds"}
    for t, v in (rec.get("tasks") or {}).items():
        if t == "truncation":
            parts.append("trunc " + ("found" if v.get("needle_found") else "lost") if "error" not in v else "trunc err")
        elif "skipped" in v:
            parts.append(f"{short.get(t, t)} skip")
        else:
            parts.append(f"{short.get(t, t)} {v['n_pass']}/{v['n_run']}")
    return ", ".join(parts) or "-"


def needle_cell(rec):
    n = rec.get("needle")
    if not n:
        return "-"
    if not n.get("results"):
        return "cut" if n.get("cut") else "-"
    hit = "".join("Y" if r["found"] else "n" for r in n["results"])
    flag = " TRUNC?" if n.get("truncation_flag") else ""
    cut = " cut" if n.get("cut") else ""
    return f"{sum(r['found'] for r in n['results'])}/3 ({hit}){flag}{cut}"


def size_row(rec):
    if "skipped" in rec:
        return f"| {rec['num_ctx']} | skipped | - | - | - | - | - | - | {rec['skipped']} |"
    v = rec.get("vram") or {}
    p = rec.get("perf") or {}
    note = rec.get("reason") or rec.get("cut") or ""
    return (f"| {rec['num_ctx']} | {'yes' if rec.get('fits') else 'NO'} | {gb(v.get('size_vram'))} | "
            f"{fmt_num(rec.get('load_s'), '.1f')} | {fmt_num(p.get('tps'), '.1f')} | "
            f"{fmt_num(p.get('ttft_s'), '.2f')} | {task_cell(rec)} | {needle_cell(rec)} | {note} |")


HEAD = ("| context | fits on GPU | VRAM GB | load s | tok/s | TTFT s | short tasks | needles (start/mid/end) | note |\n"
        "|---|---|---|---|---|---|---|---|---|")


def best_needle(res):
    """Largest size that fits and found all three needles."""
    best = None
    for s in res.get("sizes", []):
        n = s.get("needle") or {}
        if s.get("fits") and n.get("results") and all(r["found"] for r in n["results"]) \
                and not n.get("truncation_flag"):
            best = s["num_ctx"]
    return best


def model_block(res):
    L = [f"## {res['model']}", ""]
    if res.get("skipped"):
        return L + [f"Skipped: {res['skipped']}", ""]
    L += [f"Trained context limit: {res.get('trained_context') or 'unknown'}", "", HEAD]
    L += [size_row(s) for s in res["sizes"]]
    L += ["", f"largest context fully on GPU: {res.get('largest_fit') or 'none'}",
          f"first failing size: {res.get('first_fail') or 'none'}"]
    if res.get("first_fail_reason"):
        L.append(f"failure reason: {res['first_fail_reason']}")
    return L + [""]


def load_dir(d):
    out = {}
    for fn in sorted(os.listdir(d)):
        if fn.endswith(".json") and fn not in ("ps-start.json", "tags-start.json"):
            r = safeio.load_json_file(os.path.join(d, fn), safeio.RESULT_MAX_BYTES)
            if isinstance(r, dict) and "model" in r and "sizes" in r:
                out[r["model"]] = r
    return out


def write_summary(out, label, reason, verdict, events):
    results = load_dir(out)
    L = [f"# Context sweep: {label}", "", f"End reason: {reason}", f"Restore: {verdict}", ""]
    L += ["## Largest usable context on this card", "",
          "| model | largest context fully on GPU | first failing size | largest with all 3 needles | trained limit |",
          "|---|---|---|---|---|"]
    for name, r in results.items():
        L.append(f"| {name} | {r.get('largest_fit') or 'none'} | {r.get('first_fail') or 'none'} | "
                 f"{best_needle(r) or 'none'} | {r.get('trained_context') or '?'} |")
    L.append("")
    for r in results.values():
        L += model_block(r)
    L += ["## Events", ""] + ([f"- {json.dumps(e)}" for e in events] or ["No contention or deadline events."])
    safeio.write_text(os.path.join(out, "summary.md"), "\n".join(L) + "\n")
    return "\n".join(L)


def compare_dirs(dir_a, dir_b):
    A, B = load_dir(dir_a), load_dir(dir_b)
    la = next(iter(A.values()), {}).get("label") or os.path.basename(dir_a.rstrip("/"))
    lb = next(iter(B.values()), {}).get("label") or os.path.basename(dir_b.rstrip("/"))
    both = [m for m in A if m in B]
    L = [f"# {la} versus {lb}", "", f"Models both ran: {len(both)}", "",
         f"| model | largest on GPU {la} | largest on GPU {lb} | first fail {la} | first fail {lb} |",
         "|---|---|---|---|---|"]
    for m in both:
        L.append(f"| {m} | {A[m].get('largest_fit') or 'none'} | {B[m].get('largest_fit') or 'none'} | "
                 f"{A[m].get('first_fail') or 'none'} | {B[m].get('first_fail') or 'none'} |")
    for m in both:
        L += ["", f"## {m}", "",
              f"| context | fits {la} | VRAM GB {la} | tok/s {la} | needles {la} | fits {lb} | VRAM GB {lb} | tok/s {lb} | needles {lb} |",
              "|---|---|---|---|---|---|---|---|---|"]
        ca = {s["num_ctx"]: s for s in A[m]["sizes"]}
        cb = {s["num_ctx"]: s for s in B[m]["sizes"]}

        def cells(s):
            if s is None:
                return ["-", "-", "-", "-"]
            if "skipped" in s:
                return ["skipped", "-", "-", "-"]
            return ["yes" if s.get("fits") else "NO", gb((s.get("vram") or {}).get("size_vram")),
                    fmt_num((s.get("perf") or {}).get("tps"), ".1f"), needle_cell(s)]
        for ctx in sorted(set(ca) | set(cb)):
            L.append("| " + " | ".join([str(ctx)] + cells(ca.get(ctx)) + cells(cb.get(ctx))) + " |")
    return "\n".join(L)


# ---------------------------------------------------------------- the run

def run_sweep(a, client=None, sleep=time.sleep):
    """Run the sweep. Returns an exit code. The restore always runs."""
    safeio.ensure_private_dir(a.out)
    client = client or ollama.Client(a.url, pause=a.pause)
    events, reason, verdict, ok = [], "complete", "RESTORE NOT RUN", False
    old_ctx, old_timeout = ollama.NUM_CTX, client.timeout
    handlers, snap = {}, None

    def on_signal(signum, frame):
        raise Interrupted(f"signal {signum}")

    for s in (signal.SIGINT, signal.SIGTERM):
        try:
            handlers[s] = signal.signal(s, on_signal)
        except ValueError:  # not the main thread
            pass
    try:
        if not a.restore_snapshot:
            snap = snapshot_self(client, a.out)  # before anything is touched
        models = a.models or [t["name"] for t in tags_strict(client) if not _is_embed(t["name"])]
        for model in models:
            if time.time() >= a.deadline:
                reason = f"deadline reached before {model}; no new models started"
                events.append({"event": "deadline", "next": model})
                break
            print(f"##### {model}", flush=True)
            try:
                res = run_model(client, model, a, events, sleep)
            finally:
                client.unload(model)
            write_json(os.path.join(a.out, model_file(model)), res)
            if any("deadline" in s.get("skipped", "") for s in res["sizes"]):
                reason = f"deadline reached during {model}; no new work started"
                break
            sleep(a.model_pause)
    except Interrupted as e:
        reason = f"interrupted ({e})"
    except Exception as e:  # noqa: BLE001 - report it, then restore
        reason = f"error {type(e).__name__}: {e}"
    finally:
        ollama.NUM_CTX, client.timeout = old_ctx, old_timeout
        for s in handlers:  # the restore must finish: ignore further signals while it runs
            signal.signal(s, lambda *_: print("signal ignored: restore in progress", flush=True))
        try:
            if a.restore_snapshot:
                ok, verdict = restore_mod.restore(a.url, a.restore_snapshot, load_timeout=a.load_timeout, sleep=sleep)
            elif snap is not None:
                ok, verdict = restore_self(client, snap[0], snap[1], a.load_timeout, sleep=sleep)
            else:
                ok, verdict = False, "RESTORE FAILED: no start snapshot could be taken"
        except Exception as e:  # noqa: BLE001
            ok, verdict = False, f"RESTORE FAILED: {type(e).__name__}: {e}"
        for s, h in handlers.items():
            signal.signal(s, h)
    print(verdict, flush=True)
    print(write_summary(a.out, a.label, reason, verdict, events))
    return 0 if ok else 1


def _is_embed(name):
    return bench.is_embed(name) or "embed" in name


def parse_deadline(a):
    if a.deadline_minutes is not None:
        return time.time() + 60 * a.deadline_minutes
    return datetime.datetime.fromisoformat(a.deadline).timestamp()  # naive means local time


def parse_sizes(text):
    try:
        sizes = [int(x) for x in text.split(",") if x.strip()]
    except ValueError:
        raise SystemExit("--sizes needs positive integers") from None
    if not sizes or any(s <= 0 for s in sizes):
        raise SystemExit("--sizes needs positive integers")
    for s in sizes:
        limits.check_context(s)
    return sorted(set(sizes))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run the sweep")
    r.add_argument("--url", default=config.url_default())
    r.add_argument("--label", required=True, help="a name for this machine or card, e.g. 8gb-card")
    g = r.add_mutually_exclusive_group(required=True)
    g.add_argument("--deadline", help="local ISO time, e.g. 2026-11-27T23:00")
    g.add_argument("--deadline-minutes", type=float)
    r.add_argument("--models", default="", help="comma list; default is every installed non-embedding model")
    r.add_argument("--sizes", default=",".join(map(str, DEFAULT_SIZES)))
    r.add_argument("--out", default="")
    r.add_argument("--main-port", default=None, help="port the restore snapshot was taken from (default 11434)")
    r.add_argument("--restore-snapshot", default="", help="main-server snapshot dir; else the start state is restored")
    r.add_argument("--fixtures", default=config.fixtures_default())
    r.add_argument("--tasks", default=",".join(DEFAULT_TASKS))
    r.add_argument("--cap", type=int, default=10, help="items per chat task")
    r.add_argument("--size-seconds", type=float, default=720.0, help="time cap per context size")
    r.add_argument("--request-timeout", type=float, default=600.0)
    r.add_argument("--load-timeout", type=float, default=600.0)
    r.add_argument("--pause", type=float, default=0.3)
    r.add_argument("--size-pause", type=float, default=3.0)
    r.add_argument("--model-pause", type=float, default=5.0)
    c = sub.add_parser("compare", help="side by side table of two sweep directories")
    c.add_argument("dir_a")
    c.add_argument("dir_b")
    a = p.parse_args(argv)
    if a.cmd == "compare":
        print(compare_dirs(a.dir_a, a.dir_b))
        return 0
    if a.restore_snapshot:
        a.url = restore_mod.require_main_port(a.url, a.main_port)
    a.deadline = parse_deadline(a)
    a.sizes = parse_sizes(a.sizes)
    a.task_list = [t for t in a.tasks.split(",") if t]
    a.models = [m for m in a.models.split(",") if m]
    a.out = a.out or os.path.join(DEFAULT_ROOT, f"sweep-{a.label}")
    a.size_seconds = float(a.size_seconds)
    return run_sweep(a)


if __name__ == "__main__":
    sys.exit(main())
