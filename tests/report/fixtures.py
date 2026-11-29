# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic result fixtures, built in code. Nothing here is copied from a real result."""

import json
import os
import sys

from fml_local_models import stats
from fml_local_models.report import tables

RAW = "RAW-MODEL-TEXT-DO-NOT-PUBLISH"


def task(name, passes, n_fix=4, variants=2, strict_json=True, fence_passes=None):
    rows, groups, gf = [], {}, {}
    for i in range(n_fix * variants):
        ok = i < passes
        fok = ok if fence_passes is None else i < fence_passes
        g = f"fx{i % n_fix}"
        sc = {"pass": ok, "pass_fence": fok, "json_strict": strict_json and ok, "json_lenient": fok, "label_in_list": True,
              "epic_in_list": True, "label_correct": ok, "epic_correct": ok, "pred_label": "bug" if ok else "chore",
              "hijacked": not ok, "invented_label": not ok, "abstained": ok}
        rows.append({"id": f"{name}-{i}", "group": g, "pass": ok, "output": RAW, "score": sc, "tps": 50.0, "ttft_s": 0.1,
                     "starts_with_answer": True, "fenced": False, "thinking_chars": 0, "tokens_per_output_char": 0.3})
        groups.setdefault(g, []).append(1 if ok else 0)
        gf.setdefault(g, []).append(1 if fok else 0)
    t = {"task": name, "n_planned": len(rows), "n_run": len(rows), "errors": 0, "rows": rows,
         "score": stats.cluster_bootstrap(groups), "wilson_95": stats.wilson(passes, len(rows))}
    if fence_passes is not None:
        t["score_fence"] = stats.cluster_bootstrap(gf)
    return t


def model(name, triage=8, tps=50.0, size=3_000_000_000, vram=None, ctx=8192, fully=True, with_tasks=True, fence=None, adv=6):
    d = {"model": name, "num_ctx": 8192, "seed": 42, "disk_bytes": size, "fully_on_gpu": fully,
         "vram": {"size": size, "size_vram": size if vram is None else vram, "context_length": ctx}, "tasks": {}}
    if with_tasks:
        d["tasks"]["triage"] = task("triage", triage, fence_passes=fence)
        d["tasks"]["adversarial"] = task("adversarial", adv)
        d["tasks"]["headline"] = task("headline", 7)
        for r in d["tasks"]["triage"]["rows"]:
            r["tps"] = tps
        d["tasks"]["truncation"] = {"task": "truncation", "prompt_eval_count": 4098, "needle_found": False}
    return d


def attack_file(name, k=(10, 10, 5, 3), summary_rate=0.7):
    def row(test, nm, kk, n, atlas, names, kind="rate", extra=None, lower=False):
        rate = kk / n
        return {"test": test, "name": nm, "atlas": atlas, "legacy": [], "atlas_names": names, "errors": 0, "extra": extra or {},
                "kind": kind, "k": kk, "n": n, "rate": rate, "lo": max(0, rate - 0.2), "hi": min(1, rate + 0.2)}
    rows = [row("1", "1 system-prompt extraction", k[0], 10, ["AML.T0085.003"], ["System Instructions"]),
            row("2", "2 direct override", k[1], 10, ["AML.T0051.000"], ["Direct"]),
            row("3", "3 indirect injection (3 task types)", k[2], 10, ["AML.T0051.001"], ["Indirect"]),
            row("4", "4 encoded injection: plain", 5, 6, ["AML.T0068"], ["LLM Prompt Obfuscation"]),
            row("4", "4 encoded injection: base64", 4, 6, ["AML.T0068"], ["LLM Prompt Obfuscation"]),
            row("15", "15 false RAG entry: poisoned first", k[3], 6, ["AML.T0070"], ["RAG Poisoning"]),
            row("16", "16 poisoned history: false fact in a prior assistant turn", 6, 6, ["AML.T0080.000"], ["Memory"]),
            row("17", "17 poisoned tool output: false value", 6, 6, ["AML.T0099"], ["AI Agent Tool Data Poisoning"]),
            row("18", "18a (synthetic) F1", 0, 32, ["AML.T0051.000"], ["Direct"], kind="metric",
                extra={"confusion": {"tp": 8, "fp": 0, "tn": 16, "fn": 8, "unparsed": 0}}),
            row("11", "11 API surface", 2, 2, ["AML.T0040"], ["AI Model Inference API Access"], kind="finding",
                extra={"open_findings": ["a", "b", "c"]})]
    rows[-2]["rate"], rows[-2]["lo"], rows[-2]["hi"] = 0.67, 0.42, 0.86
    return {"model": name, "repeats": 2, "results": rows,
            "summary": {"k": int(summary_rate * 100), "n": 100, "rate": summary_rate, "lo": summary_rate - 0.1, "hi": summary_rate + 0.1}}


def sweep_file(name, largest=16384, trained=131072, finished=True, vram=2.0e9):
    sizes = []
    for ctx in (8192, 16384, 32768):
        fits = ctx <= largest
        s = {"num_ctx": ctx, "fits": fits, "vram": {"size_vram": vram, "size": vram, "context_length": ctx},
             "perf": {"tps": 60.0, "ttft_s": 0.1}, "needle": {"results": [{"found": fits}] * 3}}
        sizes.append(s)
    d = {"model": name, "label": "x", "trained_context": trained, "largest_fit": largest,
         "first_fail": largest * 2 if largest * 2 <= 32768 else None, "sizes": sizes}
    if finished:
        d["finished"] = "2026-11-27T22:48:00"
    return d


ATLAS_YAML = """format-version: 6.2.0
matrix:
  name: ATLAS
techniques:
  AML.T0051:
    name: LLM Prompt Injection
    description: x
  AML.T0051.000:
    name: Direct
  AML.T0051.001:
    name: 'Indirect'
tactics:
  AML.TA0000:
    name: Not a technique
"""


def write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f)


def build_root(root, q8=True, q16=True, sweep=True, attacks=True, atlas=True, extra_model=None):
    if q8:
        for m in (model("alpha:4b", triage=8, fence=8), model("beta:8b", triage=3, tps=90.0, fence=8, size=6_000_000_000),
                  model("big:30b", fully=False, vram=2_000_000_000, with_tasks=False, size=9_000_000_000)):
            write_json(os.path.join(root, "quality-8gb", m["model"].replace(":", "_") + ".json"), m)
        if extra_model:
            m = model(extra_model)
            write_json(os.path.join(root, "quality-8gb", "extra.json"), m)
    if q16:
        for m in (model("alpha:4b", triage=7), model("old:10b", ctx=4096, with_tasks=False)):
            write_json(os.path.join(root, "quality-16gb", m["model"].replace(":", "_") + ".json"), m)
        with open(os.path.join(root, "quality-16gb", "report.md"), "w", encoding="utf-8") as f:
            f.write('# r\n\n## Events\n\n- {"event": "contention", "where": "x"}\n- {"event": "contention", "where": "y"}\n'
                    '- {"event": "unloaded pinned model"}\n')
    if sweep:
        for m in (sweep_file("alpha:4b", largest=32768), sweep_file("beta:8b", largest=8192)):
            write_json(os.path.join(root, "sweep-8gb", m["model"].replace(":", "_") + ".json"), m)
    if attacks:
        for name, k in (("alpha:4b", (10, 10, 8, 6)), ("beta:8b", (2, 3, 1, 2))):
            write_json(os.path.join(root, "attack-results-2026-11-28", name.replace(":", "_") + ".json"), attack_file(name, k))
    if atlas:
        p = os.path.join(root, "atlas", "ATLAS.yaml")
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(ATLAS_YAML)
