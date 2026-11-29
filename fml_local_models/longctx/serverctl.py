# SPDX-License-Identifier: GPL-3.0-or-later
"""Server control helpers for the long-context run: strict reads, load-and-verify, snapshot and restore.

These follow the design of the context sweep (fml_local_models/sweep/sweep.py) so that the same stop rule and
the same restore behavior apply. They are kept as a separate copy so the long-context run does not depend on
the sweep module's internals.

Endpoints used: /api/version, /api/tags, /api/ps, /api/show (read only), /api/generate (load, unload,
calibration) and /api/chat (test calls, through attacks/core.py). Nothing is installed, removed,
created, copied or pushed.
"""

import json
import os
import re
import time

from .. import limits, safeio

FAR_FUTURE_YEAR = 2100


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


def load_and_verify(client, model, ctx, events, load_timeout, sleep=time.sleep):
    """Load `model` alone at `ctx` and apply the stop-rule test. Returns a dict with fits (bool), reason,
    load_s and vram. fits needs context_length == ctx and size_vram == size (fully on the GPU)."""
    rec = {}
    if not unload_and_wait(client, model, sleep):
        rec.update(fits=False, reason="model stayed resident after unload, cannot load at a fresh context")
        return rec
    if not make_room(client, model, events, f"before {model}@{ctx}", sleep):
        rec.update(fits=False, reason="other models stayed resident after unload and retry (contention)")
        return rec
    t0 = time.monotonic()
    r = client._post("/api/generate", {"model": model, "prompt": "", "stream": False, "keep_alive": "10m",
                                      "options": {"num_ctx": ctx}}, timeout=load_timeout)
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


# ---------------------------------------------------------------- snapshot and restore

def write_json(path, obj):
    """Raw results: 0600, atomic, no symlinks (safeio)."""
    safeio.write_json(path, obj)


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
