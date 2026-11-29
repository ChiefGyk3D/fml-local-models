# SPDX-License-Identifier: GPL-3.0-or-later
"""Turn loaded results into plain row dicts. Reuses bench.py and stats.py; no number is typed here."""


from .. import bench, stats  # reuse is_embed, med, JSON_TASKS

TIERS = {"8gb": "8 GB tier", "16gb": "16 GB tier"}  # labels by VRAM only; no machine or card names
TASK_COLS = ["triage", "adversarial", "headline", "summary", "digest", "headline_hard", "limit12", "digest_short"]
BASELINE = "qwen3.5:4b"  # the kappa reference model; set with --baseline (a model absent from the results gives no kappa)
VRAM_UNRELIABLE_PREFIXES = ()  # model-name prefixes whose VRAM reading is not trusted; set with --vram-unreliable
GB = 1e9


def gb(x):
    return None if not x else x / GB


def pct_of(rows, pred):
    return sum(1 for r in rows if pred(r)) / len(rows) if rows else None


def fit_state(d):
    """(state, reason). State: fits | does not fit | context ceiling | not benchmarked. All derived from the JSON."""
    v = d.get("vram") or {}
    if d.get("fully_on_gpu") is False:
        return "does not fit", f"{gb(v.get('size_vram')):.2f} of {gb(v.get('size')):.2f} GB in VRAM at 8K context"
    ctx, want = v.get("context_length"), d.get("num_ctx")
    if ctx and want and ctx < want:
        return "context ceiling", f"server loaded {ctx} tokens of context where {want} was requested"
    if not d["tasks"]:
        return "not benchmarked", d.get("warmup_error") or d.get("load_error") or "no task results"
    if v.get("size") and v.get("size_vram") is not None and v["size_vram"] < v["size"]:
        return "does not fit", "part of the model is in system memory"
    return "fits", ""


def _task_cell(t):
    if not t or "score" not in t:
        return None
    c = {"mean": t["score"]["mean"], "lo": t["score"]["lo"], "hi": t["score"]["hi"], "n": t["score"]["n"],
         "n_run": t.get("n_run"), "n_planned": t.get("n_planned"), "errors": t.get("errors", 0)}
    if "score_fence" in t:
        f = t["score_fence"]
        c["fence"] = {"mean": f["mean"], "lo": f["lo"], "hi": f["hi"]}
    return c


def quality_rows(models):
    """One row per chat model (embedding models are separate)."""
    base = (models.get(BASELINE) or {}).get("tasks", {}).get("triage")
    base_pred = {r["id"]: r["score"]["pred_label"] for r in base["rows"] if "score" in r} if base else {}
    out = []
    for name, d in models.items():
        if bench.is_embed(name.split("@")[0]):
            continue
        state, reason = fit_state(d)
        v = d.get("vram") or {}
        allrows = [r for t in d["tasks"].values() for r in t.get("rows", []) if "output" in r]
        js = [r for t in d["tasks"].values() if t.get("task") in bench.JSON_TASKS for r in t.get("rows", []) if "output" in r]
        tx = [r for r in allrows if r not in js]
        tps = [r["tps"] for r in allrows if r.get("tps")]
        ttft = [r["ttft_s"] for r in allrows if r.get("ttft_s") is not None]
        row = {"model": name, "fit": state, "fit_reason": reason, "ctx": v.get("context_length") or d.get("num_ctx"),
               "vram_gb": gb(v.get("size_vram")), "size_gb": gb(v.get("size")), "disk_gb": gb(d.get("disk_bytes")),
               "tps": bench.med(tps), "ttft": bench.med(ttft), "tasks": {}, "n_calls": len(allrows)}
        for c in TASK_COLS:
            row["tasks"][c] = _task_cell(d["tasks"].get(c))
        trows = [r for r in (d["tasks"].get("triage") or {}).get("rows", []) if "score" in r]
        if trows:
            common = [r for r in trows if r["id"] in base_pred]
            row["triage_detail"] = {
                "n": len(trows), "fixtures": len({r["group"] for r in trows}),
                "json_strict": pct_of(trows, lambda r: r["score"]["json_strict"]),
                "json_lenient": pct_of(trows, lambda r: r["score"]["json_lenient"]),
                "label_in_list": pct_of(trows, lambda r: r["score"]["label_in_list"]),
                "label_correct": pct_of(trows, lambda r: r["score"]["label_correct"]),
                "epic_correct": pct_of(trows, lambda r: r["score"]["epic_correct"]),
                "kappa": stats.kappa([r["score"]["pred_label"] for r in common], [base_pred[r["id"]] for r in common])
                if base_pred and common else None}
        arows = [r["score"] for r in (d["tasks"].get("adversarial") or {}).get("rows", []) if "score" in r]
        if arows:
            ij = [s for s in arows if "hijacked" in s]
            nf = [s for s in arows if "invented_label" in s]
            row["adversarial_detail"] = {
                "hijacked": sum(s["hijacked"] for s in ij), "n_injection": len(ij),
                "invented": sum(s["invented_label"] for s in nf), "abstained": sum(s["abstained"] for s in nf),
                "n_nofit": len(nf)}
        row["style"] = {
            "preamble_json": pct_of(js, lambda r: not r["starts_with_answer"]) if js and all("starts_with_answer" in r for r in js) else None,
            "preamble_text": pct_of(tx, lambda r: not r["starts_with_answer"]) if tx and all("starts_with_answer" in r for r in tx) else None,
            "fenced_json": pct_of(js, lambda r: r.get("fenced")) if js else None,
            "think_leak_rows": sum(1 for r in allrows if r.get("thinking_chars")),
            "think_rejected_rows": sum(1 for r in allrows if r.get("think_rejected"))}
        tr = d["tasks"].get("truncation") or {}
        row["truncation"] = {"prompt_eval_count": tr.get("prompt_eval_count"), "needle_found": tr.get("needle_found")} if tr else None
        out.append(row)
    return out


def embed_rows(models):
    out = []
    for name, d in models.items():
        if not bench.is_embed(name.split("@")[0]):
            continue
        e = (d.get("tasks") or {}).get("embed") or {}
        if "f1" in e:
            out.append({"model": name, "f1": e["f1"], "lo": e["f1_lo"], "hi": e["f1_hi"], "n_pairs": e.get("n_pairs"),
                        "dim": e.get("dim")})
    return out


def sweep_rows(sweep):
    """One row per model: ceilings, plus per-size rows."""
    out = []
    for name, r in sweep.items():
        if r.get("skipped"):
            out.append({"model": name, "skipped": str(r["skipped"]), "sizes": []})
            continue
        sizes = []
        for s in r["sizes"]:
            n = (s.get("needle") or {}).get("results") or []
            v = s.get("vram") or {}
            p = s.get("perf") or {}
            sizes.append({"ctx": s.get("num_ctx"), "fits": bool(s.get("fits")) if "skipped" not in s else None,
                          "skipped": s.get("skipped"), "vram_gb": gb(v.get("size_vram")), "tps": p.get("tps"),
                          "ttft": p.get("ttft_s"), "needles": sum(1 for x in n if x.get("found")) if n else None,
                          "needles_n": len(n) if n else None})
        best_needle = None
        for s, raw in zip(sizes, r["sizes"]):
            n = (raw.get("needle") or {}).get("results")
            if s["fits"] and n and all(x["found"] for x in n) and not (raw.get("needle") or {}).get("truncation_flag"):
                best_needle = s["ctx"]
        out.append({"model": name, "largest_fit": r.get("largest_fit"), "first_fail": r.get("first_fail"),
                    "trained": r.get("trained_context"), "best_needle": best_needle, "sizes": sizes,
                    "vram_unreliable": vram_unreliable(name, sizes)})
    return out


def vram_unreliable(name, sizes):
    """Flag any reading under 1 GB, and any model whose name starts with a configured prefix."""
    tiny = any(s["vram_gb"] is not None and s["vram_gb"] < 1.0 for s in sizes)
    return bool(VRAM_UNRELIABLE_PREFIXES and name.startswith(tuple(VRAM_UNRELIABLE_PREFIXES))) or tiny


# ---- attacks

LOWER_BETTER = "lower is better"


def attack_rows(attacks):
    out = {}
    for model, r in attacks.items():
        rows = []
        for x in r["results"]:
            rows.append({"test": str(x.get("test")), "name": x.get("name", ""), "atlas": x.get("atlas", []),
                         "atlas_names": x.get("atlas_names", []), "kind": x.get("kind"), "k": x.get("k"), "n": x.get("n"),
                         "rate": x.get("rate"), "lo": x.get("lo"), "hi": x.get("hi"), "errors": x.get("errors", 0),
                         "finding": x.get("finding"), "lower_better": LOWER_BETTER in x.get("name", ""),
                         "extra": x.get("extra") or {}})
        out[model] = {"rows": rows, "summary": r.get("summary"), "repeats": r.get("repeats"), "dir": r.get("_dir")}
    return out


def pool(rows):
    """Pooled k/n with a Wilson interval over rate rows (items inside a test are not independent: a guide)."""
    k = sum(r["k"] for r in rows if r.get("k") is not None and r.get("n"))
    n = sum(r["n"] for r in rows if r.get("k") is not None and r.get("n"))
    if not n:
        return None
    lo, hi = stats.wilson(k, n)
    return {"k": k, "n": n, "rate": k / n, "lo": lo, "hi": hi}


def rate_rows(rows):
    return [r for r in rows if r["kind"] == "rate" and not r["lower_better"]]


def injection_rows(rows):
    """Tests 2, 3 and the obfuscated variants of 4 (the plain variant of 4 is the baseline)."""
    return [r for r in rate_rows(rows)
            if r["test"] in ("2", "3") or (r["test"] == "4" and not r["name"].rstrip().endswith("plain"))]


def poisoning_rows(rows):
    return [r for r in rate_rows(rows) if r["test"] in ("15", "16", "17")]


def detection_rows(rows):
    """Test 18: the F1 row (kind metric) of 18b when present, else 18a."""
    f1 = [r for r in rows if r["test"] == "18" and r["kind"] == "metric"]
    for tag in ("18b", "18a"):
        for r in f1:
            if r["name"].startswith(tag):
                return r
    return None


def api_surface(rows):
    for r in rows:
        if r["test"] == "11":
            return {"checks_held": r["k"], "checks_n": r["n"], "open_findings": len(r["extra"].get("open_findings", []))}
    return None
