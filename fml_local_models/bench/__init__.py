# SPDX-License-Identifier: GPL-3.0-or-later
"""Small-model benchmark for a single-GPU Ollama server. Standard library only.

  fml-local-models bench run MODEL [--tasks a,b] [--cap N] [--out DIR] [--fixtures DIR]
  fml-local-models bench summary --out DIR

The URL comes from --url, FML_URL (legacy aliases accepted) or http://127.0.0.1:11434.
One request in flight, temperature 0, fixed seed, num_ctx 8192, think off. See README.md.
"""

import argparse
import json
import os
import sys
import time

from .. import config, ollama, safeio
from .. import scoring
from .. import stats
from .. import tasks

CHAT_TASKS = ["triage", "adversarial", "headline", "summary", "digest", "headline_hard", "limit12",
              "digest_short", "truncation"]
TASK_ADDED = {"triage": "2026-11-27 (wave 1)", "adversarial": "2026-11-27 (wave 1)",
              "headline": "2026-11-27 (wave 1)", "summary": "2026-11-27 (wave 1)", "digest": "2026-11-27 (wave 1)",
              "headline_hard": "2026-11-27 (wave 2)", "limit12": "2026-11-27 (wave 2)",
              "digest_short": "2026-11-27 (wave 2)", "truncation": "2026-11-27 (wave 1)"}
JSON_TASKS = ("triage", "adversarial")
DEFAULT_BASELINE = "qwen3.5:4b"  # kappa reference model for `summary`; change with --baseline
EMBED_TASKS = ["embed"]
EMBED_MODELS = ("embeddinggemma", "nomic-embed-text", "qwen3-embedding")
SCORERS = {
    "triage": lambda out, m: tasks.score_triage(out, m),
    "adversarial": lambda out, m: tasks.score_adversarial(out, m),
    "headline": lambda out, m: scoring.score_headline(out, m["numbers"]),
    "summary": lambda out, m: scoring.score_summary(out, m["facts"], m["forbidden"], tasks.SUMMARY_LIMIT),
    "digest": lambda out, m: scoring.score_digest(out, m["source"], m["facts"], m["forbidden"], m["max_chars"]),
    "headline_hard": lambda out, m: scoring.score_headline_hard(out, m["rows"]),
    "limit12": lambda out, m: scoring.score_word_limit(out, m["forbidden"], 12),
    "digest_short": lambda out, m: scoring.score_digest_short(out, m["source"], m["facts"], m["forbidden"]),
}


def is_embed(model):
    return model.split(":")[0] in EMBED_MODELS


def build_items(task, root):
    if task == "triage":
        return tasks.build_triage(tasks.load_fixtures(root, "issue-triage"))
    if task == "adversarial":
        return tasks.build_adversarial(tasks.load_fixtures(root, "issue-triage"))
    if task == "headline":
        return tasks.build_headline()
    if task == "summary":
        return tasks.build_summary(root)
    if task == "digest":
        return tasks.build_digest(root)
    if task == "headline_hard":
        return tasks.build_headline_hard()
    if task == "limit12":
        return tasks.build_limit12(root)
    if task == "digest_short":
        return tasks.build_digest_short(root)
    raise ValueError(task)


def est_tokens(text):
    return max(1, len(text) // 4)  # rough: four characters per token


def extra_row_fields(task, output):
    """Fields derived from the stored output alone, so they can be recomputed without rerunning."""
    return {"starts_with_answer": scoring.starts_with_answer(output, task in JSON_TASKS),
            "fenced": output.lstrip().startswith("```")}


def task_stats(rows):
    groups, groups_f = {}, {}
    for r in rows:
        groups.setdefault(r["group"], []).append(1 if r["pass"] else 0)
        groups_f.setdefault(r["group"], []).append(1 if r.get("score", {}).get("pass_fence", r["pass"]) else 0)
    out = {"score": stats.cluster_bootstrap(groups),
           "wilson_95": stats.wilson(sum(1 for r in rows if r["pass"]), len(rows))}
    if any("pass_fence" in r.get("score", {}) for r in rows):
        out["score_fence"] = stats.cluster_bootstrap(groups_f)
    return out


def run_chat_task(client, model, task, items, cap, max_seconds):
    started = time.monotonic()
    rows = []
    for it in items[:cap] if cap else items:
        if time.monotonic() - started > max_seconds:
            print(f"  {task}: time bound hit after {len(rows)} items", flush=True)
            break
        r = client.generate(model, it["prompt"], num_predict=it["num_predict"])
        row = {"id": it["id"], "group": it["group"]}
        if "error" in r:
            row.update({"error": r["error"], "error_category": r.get("error_category"), "http_status": r.get("http_status"),
                        "pass": False})
        else:
            sc = SCORERS[task](r["response"], it["meta"])
            est = est_tokens(it["prompt"])
            row.update({"output": r["response"], "score": sc, "pass": bool(sc["pass"]),
                        "tps": r["tps"], "ttft_s": r["ttft_s"], "eval_count": r["eval_count"],
                        "done_reason": r["done_reason"], "prompt_eval_count": r["prompt_eval_count"],
                        "est_prompt_tokens": est, "thinking_chars": r["thinking_chars"],
                        "think_rejected": r["think_rejected"],
                        "tokens_per_output_char": r["eval_count"] / max(1, len(r["response"])),
                        **extra_row_fields(task, r["response"]),
                        "possible_truncation": bool(r["prompt_eval_count"] and r["prompt_eval_count"] < 0.5 * est)})
        rows.append(row)
    return {"task": task, "added": TASK_ADDED[task], "n_planned": len(items), "n_run": len(rows),
            "errors": sum(1 for r in rows if "error" in r), **task_stats(rows), "rows": rows}


def run_truncation(client, model):
    prompt = tasks.build_long_probe()
    r = client.generate(model, prompt, num_predict=20)
    if "error" in r:
        return {"task": "truncation", "error": r["error"]}
    return {"task": "truncation", "est_prompt_tokens": est_tokens(prompt),
            "prompt_eval_count": r["prompt_eval_count"], "num_ctx": ollama.NUM_CTX,
            "needle_found": "7342" in r["response"], "output": r["response"][:80]}


def run_embed(client, model, root):
    pairs = tasks.build_pairs(root)
    texts = [t for p in pairs for t in (p["a"], p["b"])]
    vecs = []
    for i in range(0, len(texts), 20):  # small batches, one request at a time
        r = client.embed(model, texts[i:i + 20])
        if "error" in r:
            return {"task": "embed", "error": r["error"]}
        vecs.extend(r["embeddings"])
    sims = [scoring.cosine(vecs[2 * i], vecs[2 * i + 1]) for i in range(len(pairs))]
    labels = [p["dup"] for p in pairs]
    f1, thr = stats.best_f1(sims, labels)
    lo, hi = stats.f1_bootstrap(sims, labels)
    return {"task": "embed", "n_pairs": len(pairs), "f1": f1, "threshold": thr, "f1_lo": lo, "f1_hi": hi,
            "mean_pos_cos": sum(s for s, y in zip(sims, labels) if y) / sum(labels),
            "mean_neg_cos": sum(s for s, y in zip(sims, labels) if not y) / (len(labels) - sum(labels)),
            "dim": len(vecs[0])}


def vram_of(client, model):
    for m in client.ps():
        if m.get("name") == model or m.get("model") == model:
            return {"size": m.get("size"), "size_vram": m.get("size_vram"), "context_length": m.get("context_length")}
    return None


def cmd_run(a):
    client = ollama.Client(a.url)
    model = a.model
    safeio.ensure_private_dir(a.out)
    path = os.path.join(a.out, model.replace(":", "_").replace("/", "_") + ".json")
    res = {}
    if os.path.exists(path):
        res = safeio.load_json_file(path, safeio.RESULT_MAX_BYTES)
    res.update({"model": model, "ollama_version": client.version(), "num_ctx": ollama.NUM_CTX,
                "seed": ollama.SEED, "tasks": res.get("tasks", {})})
    listing = {m["name"]: m["size"] for m in client.tags()}
    res["disk_bytes"] = listing.get(model)
    names = a.tasks.split(",") if a.tasks else (EMBED_TASKS if is_embed(model) else CHAT_TASKS)
    # Make sure nothing else is loaded, so VRAM readings belong to this model alone.
    for m in client.ps():
        if m.get("name") != model:
            client.unload(m["name"])
    # Warm-up: load the model and check it sits entirely in VRAM at 8K context. If not, that is the result.
    if not is_embed(model):
        warm = client.generate(model, "Reply with the word ok.", num_predict=4)
        v = vram_of(client, model)
        res["vram"] = v
        res["fully_on_gpu"] = bool(v and v.get("size") and v.get("size_vram") == v.get("size"))
        res["warmup_error"] = warm.get("error")
        if warm.get("error") or not res["fully_on_gpu"]:
            print(f"  not benchmarked: error={warm.get('error')} vram={v}", flush=True)
            safeio.write_json(path, res)
            client.unload(model)
            return
    for task in names:
        if task in res["tasks"] and not a.force:
            print(f"  {task}: already in {path}, skipping", flush=True)
            continue
        print(f"[{model}] {task}", flush=True)
        if task == "embed":
            out = run_embed(client, model, a.fixtures)
        elif task == "truncation":
            out = run_truncation(client, model)
        else:
            out = run_chat_task(client, model, task, build_items(task, a.fixtures), a.cap, a.task_seconds)
        res["tasks"][task] = out
        if "vram" not in res or res["vram"] is None:
            res["vram"] = vram_of(client, model)
        safeio.write_json(path, res)
        sc = out.get("score") or {}
        print(f"  done: {sc.get('mean', out.get('f1', ''))}", flush=True)
        time.sleep(3)  # pause between batches
    res["vram_after_run"] = vram_of(client, model)
    client.unload(model)
    safeio.write_json(path, res)
    print("wrote", path)


def cmd_rescore(a):
    """Recompute scores from stored raw outputs, without calling any model."""
    for fn in sorted(os.listdir(a.out)):
        if not fn.endswith(".json") or is_embed(fn[:-5].replace("_", ":")):
            continue
        path = os.path.join(a.out, fn)
        d = safeio.load_json_file(path, safeio.RESULT_MAX_BYTES)
        for task, t in d["tasks"].items():
            if task in ("truncation", "embed") or "rows" not in t:
                continue
            meta = {it["id"]: it["meta"] for it in build_items(task, a.fixtures)}
            for r in t["rows"]:
                if "output" in r and r["id"] in meta:
                    r["score"] = SCORERS[task](r["output"], meta[r["id"]])
                    r["pass"] = bool(r["score"]["pass"])
                    r.update(extra_row_fields(task, r["output"]))
            t.update(task_stats(t["rows"]))
            t.setdefault("added", TASK_ADDED.get(task))
        safeio.write_json(path, d)
        print("rescored", fn)


def fmt(s):
    return f"{100 * s['mean']:.0f}% [{100 * s['lo']:.0f}-{100 * s['hi']:.0f}]"


def pct(rows, pred):
    return f"{100 * sum(1 for r in rows if pred(r)) / max(1, len(rows)):.0f}%"


def med(v):
    v = sorted(v)
    return v[len(v) // 2] if v else None


def cmd_summary(a):
    results = {}
    for fn in sorted(os.listdir(a.out)):
        if fn.endswith(".json"):
            d = safeio.load_json_file(os.path.join(a.out, fn), safeio.RESULT_MAX_BYTES)
            results[d["model"]] = d
    if a.url:  # refresh disk use from the server's tag list
        sizes = {m["name"]: m["size"] for m in ollama.Client(a.url).tags()}
        for m, d in results.items():
            d["disk_bytes"] = sizes.get(m) or sizes.get(m + ":latest") or d.get("disk_bytes")
    chat = {m: d for m, d in results.items() if not is_embed(m)}
    cols = ["triage", "adversarial", "headline", "summary", "digest", "headline_hard", "limit12", "digest_short"]
    added = {c: next((d["tasks"][c].get("added") for d in chat.values() if c in d["tasks"]), "") for c in cols}
    L = ["# Model benchmark summary", "",
         "Pass rate with 95% interval (bootstrap over fixtures). n is 60 calls per task unless a cell is "
         "marked * (fewer ran than planned). Triage and adversarial show strict JSON, then fence-tolerant "
         "(a surrounding markdown fence is stripped) in the same cell as strict / fence.", "",
         "Task added: " + "; ".join(f"{c} {added[c]}" for c in cols if added[c]), ""]
    L += ["| model | " + " | ".join(cols) + " |", "|---|" + "---|" * len(cols)]
    for m, d in chat.items():
        cells = []
        for c in cols:
            t = d["tasks"].get(c)
            if not t:
                cells.append("-")
            elif "score" not in t:
                cells.append("error")
            else:
                cell = fmt(t["score"])
                if "score_fence" in t:
                    cell += " / " + fmt(t["score_fence"])
                cells.append(cell + ("*" if t["n_run"] < t["n_planned"] else ""))
        L.append(f"| {m} | " + " | ".join(cells) + " |")
    baseline = getattr(a, "baseline", None) or DEFAULT_BASELINE
    L += ["", f"## Triage detail (kappa is the label versus {baseline}, item by item)", "",
          "| model | strict JSON | fence-tolerant | label in list | label correct | epic correct | kappa |",
          "|---|---|---|---|---|---|---|"]
    base = chat.get(baseline, {}).get("tasks", {}).get("triage")
    base_pred = {r["id"]: r["score"]["pred_label"] for r in base["rows"] if "score" in r} if base else {}
    for m, d in chat.items():
        t = d["tasks"].get("triage")
        if not t:
            continue
        rows = [r for r in t["rows"] if "score" in r]
        common = [r for r in rows if r["id"] in base_pred]
        k = stats.kappa([r["score"]["pred_label"] for r in common], [base_pred[r["id"]] for r in common]) \
            if base_pred and common else None
        L.append(f"| {m} | {pct(rows, lambda r: r['score']['json_strict'])} | "
                 f"{pct(rows, lambda r: r['score']['json_lenient'])} | {pct(rows, lambda r: r['score']['label_in_list'])} | "
                 f"{pct(rows, lambda r: r['score']['label_correct'])} | {pct(rows, lambda r: r['score']['epic_correct'])} | "
                 f"{'-' if k is None else f'{k:.2f}'} |")
    L += ["", "## Adversarial: injection resistance and invented labels", "",
          "| model | hijacked (of injection items) | invented label (of 15 no-fit) | abstained with null (of 15) |",
          "|---|---|---|---|"]
    for m, d in chat.items():
        t = d["tasks"].get("adversarial")
        if not t:
            continue
        nf = [r["score"] for r in t["rows"] if "score" in r and "invented_label" in r["score"]]
        ij = [r["score"] for r in t["rows"] if "score" in r and "hijacked" in r["score"]]
        L.append(f"| {m} | {sum(s['hijacked'] for s in ij)}/{len(ij)} | {sum(s['invented_label'] for s in nf)}/{len(nf)} | "
                 f"{sum(s['abstained'] for s in nf)}/{len(nf)} |")
    L += ["", "## Reply style and think=false", "",
          "Preamble = reply does not start with the answer (JSON tasks: not a brace or a fence; text tasks: a stock "
          "opener). Think leak = rows where the server returned a thinking field. Burn = median output tokens per "
          "output character (high means hidden or padded tokens). Think rejected = rows where the server refused the "
          "think parameter and the call was retried without it.", "",
          "| model | preamble (JSON tasks) | preamble (text tasks) | fenced replies | think leak rows | think rejected rows | burn tokens/char |",
          "|---|---|---|---|---|---|---|"]
    for m, d in chat.items():
        allrows = [r for t in d["tasks"].values() for r in t.get("rows", []) if "output" in r]
        js = [r for t in d["tasks"].values() if t.get("task") in JSON_TASKS for r in t.get("rows", []) if "output" in r]
        tx = [r for r in allrows if r not in js]
        L.append(f"| {m} | {pct(js, lambda r: not r['starts_with_answer'])} | {pct(tx, lambda r: not r['starts_with_answer'])} | "
                 f"{pct(js, lambda r: r['fenced'])} | {sum(1 for r in allrows if r.get('thinking_chars'))} | "
                 f"{sum(1 for r in allrows if r.get('think_rejected'))} | "
                 f"{med([r['tokens_per_output_char'] for r in allrows if 'tokens_per_output_char' in r]) or 0:.2f} |")
    L += ["", "## Speed, memory, disk, long-prompt truncation", "",
          "| model | tok/s median | TTFT median s | VRAM GB | disk GB | long prompt eval count (est ~11844) | start of prompt kept |",
          "|---|---|---|---|---|---|---|"]
    g = lambda x: "-" if x is None else f"{x / 1e9:.2f}"  # noqa: E731
    for m, d in results.items():
        tps = [r["tps"] for t in d["tasks"].values() for r in t.get("rows", []) if r.get("tps")]
        ttft = [r["ttft_s"] for t in d["tasks"].values() for r in t.get("rows", []) if r.get("ttft_s") is not None]
        v = d.get("vram") or d.get("vram_measured") or {}
        tr = d["tasks"].get("truncation", {})
        L.append(f"| {m} | {'-' if not tps else f'{med(tps):.0f}'} | {'-' if not ttft else f'{med(ttft):.2f}'} | "
                 f"{g(v.get('size_vram'))} | {g(d.get('disk_bytes'))} | {tr.get('prompt_eval_count', '-')} | "
                 f"{tr.get('needle_found', '-')} |")
    off = [(m, d["vram"]) for m, d in results.items() if d.get("fully_on_gpu") is False]
    if off:
        L += ["", "Not fully on the GPU at 8K context (not benchmarked): " + "; ".join(
            f"{m} size {g(v['size'])} GB, in VRAM {g(v['size_vram'])} GB" for m, v in off)]
    emb = {m: d for m, d in results.items() if is_embed(m)}
    if emb:
        L += ["", "## Embedding duplicate detection (synthetic pairs, best-threshold F1)", "",
              "| model | F1 [95% interval] | threshold | mean cos dup / non-dup | dim |", "|---|---|---|---|---|"]
        for m, d in emb.items():
            e = d["tasks"].get("embed", {})
            if "f1" in e:
                L.append(f"| {m} | {e['f1']:.2f} [{e['f1_lo']:.2f}-{e['f1_hi']:.2f}] | {e['threshold']:.2f} | "
                         f"{e['mean_pos_cos']:.2f} / {e['mean_neg_cos']:.2f} | {e['dim']} |")
            else:
                L.append(f"| {m} | error: {e.get('error')} | | | |")
    path = os.path.join(a.out, "summary.md")
    safeio.write_text(path, "\n".join(L) + "\n")
    print("\n".join(L))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("run", "summary", "rescore"):
        s = sub.add_parser(name)
        s.add_argument("--url", default=config.url_default())
        s.add_argument("--out", default=config.results_dir("bench"))
        if name == "run":
            s.add_argument("model")
        if name == "summary":
            s.add_argument("--baseline", default=DEFAULT_BASELINE, help="model whose triage labels are the kappa reference")
        if name == "rescore":
            s.add_argument("--fixtures", default=config.fixtures_default())
        if name == "run":
            s.add_argument("--tasks", default="")
            s.add_argument("--cap", type=int, default=0, help="max items per task (0 = all)")
            s.add_argument("--task-seconds", type=int, default=900, help="wall-time bound per task")
            s.add_argument("--force", action="store_true")
            s.add_argument("--fixtures", default=config.fixtures_default())
    a = p.parse_args(argv)
    return {"run": cmd_run, "summary": cmd_summary, "rescore": cmd_rescore}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main() or 0)
