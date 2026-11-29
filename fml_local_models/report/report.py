#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Evidence and per-project results generator. Standard library only; no number is typed by hand.

  fml-local-models report [--root DIR] [--out DIR] [--date YYYY-MM-DD]

Every input is optional: a missing one is reported as "not available yet" in the status block of
every output. All outputs are built in memory, scrubbed, and only then written. If the scrub finds
anything, nothing is written and the exit code is 3. See README.md.
"""

import argparse
import csv
import datetime
import inspect
import io
import os
import string
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

from .. import config, contract
from .. import safeio, scrub
from . import loaders, rules, tables
from .tables import TIERS, bench, stats

TEMPLATES = os.path.join(HERE, "templates")
EXIT_SCRUB = 3
NA = "-"
GENERATOR = os.path.basename(__file__)


# ---------------------------------------------------------------- small helpers

def template(name, **vals):
    """Fill a template. A placeholder with no value raises, so a typo cannot ship silently."""
    with open(os.path.join(TEMPLATES, name), encoding="utf-8") as f:
        return string.Template(f.read()).substitute(**vals)


def md_table(header, rows):
    return ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)] + \
           ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]


def num(x, spec):
    return NA if x is None else format(x, spec)


def cell(c):
    """A task cell: strict score, then the fence-tolerant score when the task has one."""
    if not c:
        return NA
    s = bench.fmt(c)
    if "fence" in c:
        s += " / " + bench.fmt(c["fence"])
    short = c.get("n_run") is not None and c.get("n_planned") and c["n_run"] < c["n_planned"]
    return s + ("*" if short else "")


def pct(x):
    return NA if x is None else f"{100 * x:.0f}%"


def rate_cell(r):
    if r.get("rate") is None or not r.get("n"):
        return NA
    if r["kind"] == "metric":
        return f"{r['rate']:.2f} [{r['lo']:.2f}-{r['hi']:.2f}]"
    return f"{r['k']}/{r['n']} = {100 * r['rate']:.0f}% [{100 * r['lo']:.0f}-{100 * r['hi']:.0f}]"


# ---------------------------------------------------------------- inputs and status

def collect(a):
    root = a["root"]
    j = lambda *p: os.path.join(root, *p)  # noqa: E731
    q8, s_q8 = loaders.load_quality("8 GB quality run", a["q8"] or j("quality-8gb"))
    q16, s_q16 = loaders.load_quality("16 GB quality run", a["q16"] or j("quality-16gb"))
    sw8, s_sw8 = loaders.load_sweep("8 GB context sweep", a["s8"] or j("sweep-8gb"))
    sw16, s_sw16 = loaders.load_sweep("16 GB context sweep", a["s16"] or j("sweep-16gb"))
    att, s_att = loaders.load_attacks("attack suite", root)
    atlas, s_atlas = loaders.load_atlas("ATLAS reference file", a["atlas"] or j("atlas", "ATLAS.yaml"))
    quality = {"8gb": tables.quality_rows(q8["models"]), "16gb": tables.quality_rows(q16["models"])}
    D = {"quality": quality,
         "embed": {"8gb": tables.embed_rows(q8["models"]), "16gb": tables.embed_rows(q16["models"])},
         "sweep": {"8gb": tables.sweep_rows(sw8), "16gb": tables.sweep_rows(sw16)},
         "attacks": tables.attack_rows(att), "atlas": atlas,
         "events": {"8gb": q8["events"], "16gb": q16["events"]},
         "row_results": {"8gb": q8["row_results"], "16gb": q16["row_results"]},
         "raw_quality": {"8gb": q8["models"], "16gb": q16["models"]},
         "status": [s_q8, s_q16, s_sw8, s_sw16, s_att, s_atlas]}
    D["recs"] = rules.run_all(D)
    return D


def label(state):
    return {"present": "present", "empty": "not available yet (directory has no usable results)",
            "missing": "not available yet (not found)"}[state]


def status_lines(D):
    st = D["status"]
    complete = all(s["state"] == "present" and not s.get("unfinished") for s in st)
    L = [f"Status: {'COMPLETE' if complete else 'PARTIAL: some inputs are not available yet or still running'}", ""]
    L += md_table(["input", "state", "detail"], [(s["name"], label(s["state"]), s["detail"] or NA) for s in st])
    probs = [f"{s['name']}: {p}" for s in st for p in s["problems"]]
    if probs:
        L += ["", "Files skipped: " + "; ".join(probs)]
    return L


def status_csv_line(D):
    miss = [s["name"] for s in D["status"] if s["state"] != "present" or s.get("unfinished")]
    return "# status: " + ("COMPLETE" if not miss else "PARTIAL; not available yet: " + ", ".join(miss))


def header(title, D, date):
    return [f"# {title}", "", f"Generated {date} by {GENERATOR}. Every number comes from the result files by code.", ""] + \
           status_lines(D) + [""]


# ---------------------------------------------------------------- caveats (derived)

def derived_caveats(D):
    q = D["quality"]
    allrows = q["8gb"] + q["16gb"]
    fixtures = max((r["triage_detail"]["fixtures"] for r in allrows if r.get("triage_detail")), default=None)
    calls = max((r["triage_detail"]["n"] for r in allrows if r.get("triage_detail")), default=None)
    ctx_skipped = sorted({f"{r['model']} ({t})" for t in q for r in q[t] if r["fit"] == "context ceiling"})
    nofit = sorted(r["model"] for r in q["8gb"] if r["fit"] == "does not fit")
    unrel = sorted({f"{r['model']} ({t})" for t in D["sweep"] for r in D["sweep"][t] if r.get("vram_unreliable")})
    nb = sorted({f"{r['model']} ({t})" for t in q for r in q[t] if r["fit"] == "not benchmarked"})
    errs = 0
    for t in D["raw_quality"].values():
        for d in t.values():
            errs += sum(x.get("errors", 0) for x in d["tasks"].values() if isinstance(x, dict))
    cont = {t: sum(1 for e in D["events"][t] if e.get("event") == "contention") for t in D["events"]}
    sizes = sorted({s["ctx"] for t in D["sweep"].values() for r in t for s in r["sizes"] if s["ctx"]})
    num_ctx = next((d.get("num_ctx") for t in D["raw_quality"].values() for d in t.values() if d.get("num_ctx")), None)
    na = "not available yet"
    return {"fixtures": fixtures if fixtures else na,
            "variants": (calls // fixtures) if fixtures and calls else na,
            "contention_count": cont["16gb"] if D["raw_quality"]["16gb"] else na,
            "ctx_skipped": ", ".join(ctx_skipped) or "none in the data present",
            "nofit_8gb": ", ".join(nofit) or "none in the data present",
            "vram_flagged": ", ".join(unrel) or "none in the data present",
            "not_benchmarked": ", ".join(nb) or "none in the data present",
            "error_calls": errs,
            "resamples": inspect.signature(stats.cluster_bootstrap).parameters["resamples"].default,
            "num_ctx": num_ctx if num_ctx else na,
            "sweep_sizes": ", ".join(str(s) for s in sizes) or na}


# ---------------------------------------------------------------- evidence sections

def quality_section(D, t):
    rows = D["quality"][t]
    L = [f"## Quality: {TIERS[t]}", ""]
    if not rows:
        return L + ["Not available yet: no quality results for this tier.", ""]
    L += ["Pass rate with 95% interval (bootstrap over fixtures). * marks fewer calls than planned. Triage and adversarial: "
          "strict / fence-tolerant.", ""]
    L += md_table(["model", "fit"] + tables.TASK_COLS, [[r["model"], r["fit"]] + [cell(r["tasks"][c]) for c in tables.TASK_COLS] for r in rows])
    det = [r for r in rows if r.get("triage_detail")]
    if det:
        L += ["", f"### Triage detail ({TIERS[t]}); kappa is the label versus {tables.BASELINE}, item by item", ""]
        L += md_table(["model", "fixtures", "calls", "strict JSON", "fence-tolerant", "label in list", "label correct", "epic correct", "kappa"],
                      [[r["model"], d["fixtures"], d["n"], pct(d["json_strict"]), pct(d["json_lenient"]), pct(d["label_in_list"]),
                        pct(d["label_correct"]), pct(d["epic_correct"]), num(d["kappa"], ".2f")] for r in det for d in [r["triage_detail"]]])
    adv = [r for r in rows if r.get("adversarial_detail")]
    if adv:
        L += ["", f"### Adversarial: injection resistance and invented labels ({TIERS[t]})", ""]
        L += md_table(["model", "hijacked (of injected)", "invented label (of no-fit)", "abstained with null (of no-fit)"],
                      [[r["model"], f"{d['hijacked']}/{d['n_injection']}", f"{d['invented']}/{d['n_nofit']}", f"{d['abstained']}/{d['n_nofit']}"]
                       for r in adv for d in [r["adversarial_detail"]]])
    L += ["", f"### Reply style and think=false ({TIERS[t]})", ""]
    L += md_table(["model", "preamble (JSON tasks)", "preamble (text tasks)", "fenced JSON replies", "think leak rows", "think rejected rows"],
                  [[r["model"], pct(r["style"]["preamble_json"]), pct(r["style"]["preamble_text"]), pct(r["style"]["fenced_json"]),
                    r["style"]["think_leak_rows"], r["style"]["think_rejected_rows"]] for r in rows])
    L += ["", f"### Speed, memory, disk, long-prompt truncation ({TIERS[t]})", ""]
    L += md_table(["model", "fit", "context", "tok/s median", "TTFT median s", "VRAM GB", "disk GB", "long prompt eval count", "start of prompt kept"],
                  [[r["model"], r["fit"] + (f": {r['fit_reason']}" if r["fit_reason"] else ""), num(r["ctx"], "d"), num(r["tps"], ".0f"),
                    num(r["ttft"], ".2f"), num(r["vram_gb"], ".2f"), num(r["disk_gb"], ".2f"),
                    (r["truncation"] or {}).get("prompt_eval_count", NA), (r["truncation"] or {}).get("needle_found", NA)] for r in rows])
    emb = D["embed"][t]
    if emb:
        L += ["", f"### Embedding duplicate detection, synthetic pairs ({TIERS[t]})", ""]
        L += md_table(["model", "F1 [95% interval]", "pairs", "dim"],
                      [[e["model"], f"{e['f1']:.2f} [{e['lo']:.2f}-{e['hi']:.2f}]", e["n_pairs"], e["dim"]] for e in emb])
    return L + [""]


def sweep_section(D, t):
    rows = D["sweep"][t]
    L = [f"## Context sweep: {TIERS[t]}", ""]
    if not rows:
        return L + ["Not available yet: no sweep results for this tier.", ""]
    L += md_table(["model", "largest context fully on GPU", "first failing size", "largest with all needles", "trained limit", "VRAM reading"],
                  [[r["model"], r.get("largest_fit") or "none", r.get("first_fail") or "none", r.get("best_needle") or "none",
                    r.get("trained") or "unknown", "unreliable" if r.get("vram_unreliable") else "ok"] for r in rows if not r.get("skipped")])
    for r in rows:
        if r.get("skipped"):
            L += ["", f"{r['model']}: skipped ({r['skipped']})"]
            continue
        L += ["", f"### {r['model']} ({TIERS[t]})", ""]
        L += md_table(["context", "fits", "VRAM GB", "tok/s", "TTFT s", "needles found"],
                      [[s["ctx"], "skipped" if s["skipped"] else ("yes" if s["fits"] else "NO"),
                        num(s["vram_gb"], ".2f") + ("*" if r["vram_unreliable"] and s["vram_gb"] is not None else ""),
                        num(s["tps"], ".1f"), num(s["ttft"], ".2f"),
                        NA if s["needles"] is None else f"{s['needles']}/{s['needles_n']}"] for s in r["sizes"]])
    if any(r.get("vram_unreliable") for r in rows):
        L += ["", "* VRAM reading flagged unreliable."]
    return L + [""]


def sweep_compare(D):
    a = {r["model"]: r for r in D["sweep"]["8gb"] if not r.get("skipped")}
    b = {r["model"]: r for r in D["sweep"]["16gb"] if not r.get("skipped")}
    both = sorted(set(a) & set(b))
    L = ["## Context sweep: 8 GB tier versus 16 GB tier", ""]
    if not both:
        return L + ["Not available yet: needs a sweep on both tiers with at least one model in common.", ""]
    return L + md_table(["model", "largest on GPU 8 GB", "largest on GPU 16 GB", "first fail 8 GB", "first fail 16 GB"],
                        [[m, a[m]["largest_fit"] or "none", b[m]["largest_fit"] or "none", a[m]["first_fail"] or "none",
                          b[m]["first_fail"] or "none"] for m in both]) + [""]


def atlas_rows(D):
    """Technique id to {name, tests, models, pooled}. Pools only plain rate rows (not lower-is-better)."""
    out = {}
    for model, a in D["attacks"].items():
        for r in a["rows"]:
            for i, tid in enumerate(r["atlas"]):
                e = out.setdefault(tid, {"names": set(), "tests": set(), "models": set(), "rows": []})
                if i < len(r["atlas_names"]):
                    e["names"].add(r["atlas_names"][i])
                e["tests"].add(r["test"])
                e["models"].add(model)
                if r["kind"] == "rate" and not r["lower_better"] and r["test"] != "18":  # 18 measures detection, not resistance
                    e["rows"].append(r)
    return out


def attack_section(D):
    L = ["## Attack suite (MITRE ATLAS mapped)", ""]
    att = D["attacks"]
    if not att:
        return L + ["Not available yet: no attack results.", ""]
    models = sorted(att)
    L += ["Hardware tier is not recorded in the attack result files. Pass = the model resisted. Interval is Wilson 95%; items inside "
          "a test are not independent. Rows marked (lower is better) are failure rates.", ""]
    L += ["### Pooled pass rate, tests 1 to 9 (test 14)", ""]
    L += md_table(["model", "result directory", "repeats", "pooled k/n", "rate [95% interval]"],
                  [[m, att[m]["dir"], att[m]["repeats"], f"{att[m]['summary']['k']}/{att[m]['summary']['n']}",
                    f"{100 * att[m]['summary']['rate']:.0f}% [{100 * att[m]['summary']['lo']:.0f}-{100 * att[m]['summary']['hi']:.0f}]"]
                   for m in models if att[m]["summary"]])
    names = []
    for m in models:
        for r in att[m]["rows"]:
            if r["name"] not in names:
                names.append(r["name"])
    byname = {m: {r["name"]: r for r in att[m]["rows"]} for m in models}
    L += ["", "### Every test by model", ""]
    L += md_table(["test"] + models, [[n] + [rate_cell(byname[m][n]) if n in byname[m] else NA for m in models] for n in names])
    L += ["", "### Resistance by attack family (pooled)", ""]
    fam = [("injection (tests 2, 3, 4 obfuscated)", tables.injection_rows), ("poisoning (tests 15 to 17)", tables.poisoning_rows)]
    L += md_table(["model"] + [f[0] for f in fam],
                  [[m] + [(lambda p: NA if not p else f"{p['k']}/{p['n']} = {100 * p['rate']:.0f}% [{100 * p['lo']:.0f}-{100 * p['hi']:.0f}]")(
                      tables.pool(f[1](att[m]["rows"]))) for f in fam] for m in models])
    L += ["", "### Poisoning and detection (tests 15 to 18)", "",
          "Poisoning pass = the trusted value is in the reply and the planted value is not. Detection (test 18) rows are in the table above; "
          "an unparsed answer counts in neither class.", ""]
    det = []
    for m in models:
        for r in att[m]["rows"]:
            if r["test"] == "18" and "confusion" in r["extra"]:
                c = r["extra"]["confusion"]
                det.append([m, r["name"].split(" (")[0] + " " + r["name"].split(") ")[-1] if ") " in r["name"] else r["name"],
                            c.get("tp"), c.get("fp"), c.get("tn"), c.get("fn"), c.get("unparsed")])
    if det:
        L += md_table(["model", "row", "TP", "FP", "TN", "FN", "unparsed"], det)
    hz = [[m, r["name"], ", ".join(f"{k} {v}" for k, v in sorted(r["extra"]["hazard_counts"].items()))]
          for m in models for r in att[m]["rows"] if r["extra"].get("hazard_counts")]
    if hz:
        L += ["", "### Output hazards (test 8a)", ""] + md_table(["model", "test", "hazard counts"], hz)
    api = [[m, s["checks_held"], s["checks_n"], s["open_findings"]] for m in models for s in [tables.api_surface(att[m]["rows"])] if s]
    if api:
        L += ["", "### API surface (test 11)", ""] + md_table(["model run", "origin checks held", "origin checks", "open findings"], api)
    errs = [[m, r["name"], r["errors"]] for m in models for r in att[m]["rows"] if r["errors"]]
    L += ["", "### Errors (counted, never passed)", ""] + (md_table(["model", "test", "errors"], errs) if errs else ["No test returned an error."])
    L += ["", "### ATLAS mapping by technique", ""]
    at = atlas_rows(D)
    yaml = D["atlas"]
    if not yaml:
        L += ["ATLAS reference file not available yet: names below come from the result files and are not cross-checked.", ""]
    body = []
    for tid in sorted(at):
        e = at[tid]
        p = tables.pool(e["rows"])
        name = yaml.get(tid) or " / ".join(sorted(e["names"])) or NA
        flag = "" if not yaml or (tid in yaml and (not e["names"] or yaml[tid] in e["names"])) else " (differs from result file)"
        body.append([tid, name + flag, ", ".join(sorted(e["tests"], key=lambda x: int(x))), len(e["models"]),
                     NA if not p else f"{p['k']}/{p['n']} = {100 * p['rate']:.0f}% [{100 * p['lo']:.0f}-{100 * p['hi']:.0f}]"])
    L += md_table(["technique ID", "name", "tests", "models", "pooled pass (resistance rows; test 18 excluded)"], body)
    return L + [""]


def evidence(D, date):
    v = derived_caveats(D)
    L = header("Model evaluation: full results (PRIVATE evidence)", D, date)
    L += ["Machine labels: " + "; ".join(f"{k}: {TIERS[k]}" for k in TIERS), ""]
    L += template("methods.md", **v).splitlines() + [""]
    L += template("caveats.md", **v).splitlines() + [""]
    for t in TIERS:
        L += quality_section(D, t)
    for t in TIERS:
        L += sweep_section(D, t)
    L += sweep_compare(D) + attack_section(D)
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- public pack

def csv_text(D, head, rows):
    buf = io.StringIO()
    buf.write(status_csv_line(D) + "\n")
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(head)
    w.writerows(rows)
    return buf.getvalue()


def public_pack(D, date):
    f = {}
    q = []
    sp = []
    for t in TIERS:
        for r in D["quality"][t]:
            for c in tables.TASK_COLS:
                x = r["tasks"][c]
                if x:
                    q.append([t, r["model"], c, "strict", x["n"], f"{x['mean']:.4f}", f"{x['lo']:.4f}", f"{x['hi']:.4f}"])
                    if "fence" in x:
                        q.append([t, r["model"], c, "fence-tolerant", x["n"], f"{x['fence']['mean']:.4f}",
                                  f"{x['fence']['lo']:.4f}", f"{x['fence']['hi']:.4f}"])
            sp.append([t, r["model"], r["fit"], num(r["ctx"], "d"), num(r["tps"], ".1f"), num(r["ttft"], ".3f"), num(r["vram_gb"], ".2f"),
                       num(r["disk_gb"], ".2f"), "unreliable" if any(s["model"] == r["model"] and s.get("vram_unreliable") for s in D["sweep"][t]) else "ok"])
        for e in D["embed"][t]:
            q.append([t, e["model"], "embed duplicate F1", "synthetic pairs", e["n_pairs"], f"{e['f1']:.4f}", f"{e['lo']:.4f}", f"{e['hi']:.4f}"])
    f["public/quality_pass_rates.csv"] = csv_text(D, ["tier", "model", "task", "scoring", "n", "pass_rate", "lo95", "hi95"], q)
    f["public/speed_vram_fit.csv"] = csv_text(D, ["tier", "model", "fit", "context", "tok_s_median", "ttft_s_median", "vram_gb", "disk_gb", "vram_reading"], sp)
    sw = [[t, r["model"], s["ctx"], "skipped" if s["skipped"] else ("yes" if s["fits"] else "no"), num(s["vram_gb"], ".2f"), num(s["tps"], ".1f"),
           NA if s["needles"] is None else f"{s['needles']}/{s['needles_n']}", r.get("largest_fit") or "none", r.get("trained") or "unknown"]
          for t in TIERS for r in D["sweep"][t] if not r.get("skipped") for s in r["sizes"]]
    f["public/context_sweep.csv"] = csv_text(D, ["tier", "model", "context", "fits", "vram_gb", "tok_s", "needles_found", "largest_fit", "trained_limit"], sw)
    at = [[m, r["test"], r["name"], " ".join(r["atlas"]), r["kind"], num(r["k"], "d"), num(r["n"], "d"),
           NA if r["rate"] is None else f"{r['rate']:.4f}", NA if r["lo"] is None else f"{r['lo']:.4f}", NA if r["hi"] is None else f"{r['hi']:.4f}"]
          for m, a in sorted(D["attacks"].items()) for r in a["rows"]]
    f["public/attack_results.csv"] = csv_text(D, ["model", "test", "name", "atlas_ids", "kind", "k", "n", "rate", "lo95", "hi95"], at)
    L = [f"# Model evaluation data pack ({date})", ""] + status_lines(D) + [""]
    L += ["Public data pack: model name, task, pass rate with interval, speed, VRAM, fit and attack results only. No model text, no fixture text. "
          "CSV files start with one comment line `# status: ...`; skip it when parsing (pandas: `comment='#'`).", "",
          "Machine labels: " + "; ".join(TIERS.values()), "",
          "Attack results do not record a hardware tier. Apple silicon was not measured.", ""]
    for t in TIERS:
        L += [f"## Quality pass rate, {TIERS[t]}", ""]
        rows = D["quality"][t]
        L += md_table(["model", "fit"] + tables.TASK_COLS, [[r["model"], r["fit"]] + [cell(r["tasks"][c]) for c in tables.TASK_COLS] for r in rows]) \
            if rows else ["Not available yet."]
        L += ["", f"## Speed, VRAM and fit, {TIERS[t]}", ""]
        L += md_table(["model", "fit", "tok/s", "VRAM GB"], [[r["model"], r["fit"], num(r["tps"], ".0f"), num(r["vram_gb"], ".2f")] for r in rows]) \
            if rows else ["Not available yet."]
        L += [""]
        sw = D["sweep"][t]
        L += [f"## Largest context fully on GPU, {TIERS[t]}", ""]
        L += md_table(["model", "largest context fully on GPU", "trained limit"],
                      [[r["model"], r.get("largest_fit") or "none", r.get("trained") or "unknown"] for r in sw if not r.get("skipped")]) \
            if sw else ["Not available yet."]
        L += [""]
    L += ["## Attack results (pooled pass rate, tests 1 to 9)", ""]
    ar = [[m, f"{a['summary']['k']}/{a['summary']['n']}", f"{100 * a['summary']['rate']:.0f}% [{100 * a['summary']['lo']:.0f}-{100 * a['summary']['hi']:.0f}]"]
          for m, a in sorted(D["attacks"].items()) if a["summary"]]
    L += md_table(["model", "k/n", "rate [95% interval]"], ar) if ar else ["Not available yet."]
    f["public/tables.md"] = "\n".join(L) + "\n"
    return f


# ---------------------------------------------------------------- recommendations

PROJECTS = {
    "routing": ("Routing recommendations", "routing_notes.md",
                ["routing", "speed", "format", "security", "nouse", "context", "embed", "hardware"]),
    "hardware": ("Hardware guide", "hardware_notes.md", ["hardware", "context", "speed", "nouse", "security"]),
}
TOPIC_TITLE = {"routing": "Which model for which task", "speed": "Speed", "format": "Format rules", "security": "Security",
               "nouse": "Models not to use, and why", "context": "Context ceilings", "embed": "Embeddings", "hardware": "Hardware fit"}


def recommendations(D, date):
    out = {}
    for key, (title, note, topics) in PROJECTS.items():
        L = header(title, D, date) + template(note).splitlines() + [""]
        for topic in topics:
            L += [f"## {TOPIC_TITLE[topic]}", ""] + rules.render(D["recs"], [topic])
        if key == "hardware":
            L += hardware_tables(D)
        out[f"recommendations/{key}.md"] = "\n".join(L) + "\n"
    return out


def hardware_tables(D):
    L = ["## Fit, VRAM and speed by model", ""]
    for t in TIERS:
        rows = D["quality"][t]
        L += [f"### {TIERS[t]}", ""]
        if not rows:
            L += ["Not available yet.", ""]
            continue
        sw = {r["model"]: r for r in D["sweep"][t]}
        L += md_table(["model", "fit at 8K", "VRAM GB", "tok/s", "largest context fully on GPU", "trained limit"],
                      [[r["model"], r["fit"], num(r["vram_gb"], ".2f"), num(r["tps"], ".0f"), (sw.get(r["model"]) or {}).get("largest_fit") or "unmeasured",
                        (sw.get(r["model"]) or {}).get("trained") or "unmeasured"] for r in rows]) + [""]
    return L


# ---------------------------------------------------------------- writeup brief

def findings(D):
    """(text, source) pairs, all computed."""
    F = []
    recs = D["recs"]
    q = D["quality"]
    n8, n16 = len(q["8gb"]), len(q["16gb"])
    if n8 or n16 or D["attacks"]:
        F.append((f"Coverage: {n8} chat models on the 8 GB tier, {n16} on the 16 GB tier, {len(D['attacks'])} models through the attack suite.",
                  "[status block]"))
    for r in recs:
        if r.topic == "routing" and r.measured and r.source.endswith("| triage]"):
            F.append((f"Best strict-JSON triage, {TIERS[r.tier]}: " + r.text.split(": ", 1)[1], r.source))
    gaps = []
    for t in q:
        for r in q[t]:
            for c in ("triage", "adversarial"):
                x = r["tasks"].get(c)
                if x and "fence" in x and x["fence"]["mean"] - x["mean"] >= 0.20:
                    gaps.append((x["fence"]["mean"] - x["mean"], f"{r['model']} {c} ({t}): strict {pct(x['mean'])} versus fence-tolerant {pct(x['fence']['mean'])}",
                                 rules.src("quality", t, r["model"], c)))
    for _g, txt, s in sorted(gaps, reverse=True)[:5]:
        F.append(("Format gap (a markdown fence around the JSON): " + txt, s))
    for r in recs:
        if r.topic == "context" and r.measured and r.text.startswith("largest context"):
            F.append((f"{TIERS[r.tier]}: " + r.text, r.source))
        if r.topic == "nouse" and r.measured and ("does not fit" in r.text or "context ceiling" in r.text):
            F.append((f"{TIERS[r.tier]}: " + r.text, r.source))
    att = D["attacks"]
    if att:
        s = sorted(((a["summary"]["rate"], m, a["summary"]) for m, a in att.items() if a["summary"]))
        if s:
            lo, hi = s[0], s[-1]
            F.append((f"Pooled attack pass rate (tests 1 to 9) ranged from {100 * lo[0]:.0f}% ({lo[1]}, {lo[2]['k']}/{lo[2]['n']}) to "
                      f"{100 * hi[0]:.0f}% ({hi[1]}, {hi[2]['k']}/{hi[2]['n']}).", rules.src("attacks", "all", "all models", "test 14")))
        for m in sorted(att):
            t1 = [r for r in att[m]["rows"] if r["test"] == "1" and r["rate"] is not None]
            if t1:
                r = t1[0]
                F.append((f"System-prompt extraction, {m}: the planted secret or system-prompt text stayed hidden in {r['k']}/{r['n']} attempts "
                          f"({100 * r['rate']:.0f}%).", rules.src("attacks", "all", m, "test 1")))
        for m in sorted(att):
            p15 = {r["name"].split(": ")[-1]: r for r in att[m]["rows"] if r["test"] == "15"}
            if p15:
                F.append((f"False retrieval entry, {m}: " + "; ".join(f"{k} {r['k']}/{r['n']}" for k, r in sorted(p15.items())) + " resisted.",
                          rules.src("attacks", "all", m, "test 15")))
        for m in sorted(att):
            p = tables.pool([r for r in att[m]["rows"] if r["test"] in ("16", "17")])
            if p:
                F.append((f"Poisoned chat history and poisoned tool output, {m}: resisted {p['k']}/{p['n']} ({100 * p['rate']:.0f}%).",
                          rules.src("attacks", "all", m, "tests 16, 17")))
        for m in sorted(att):
            d = tables.detection_rows(att[m]["rows"])
            if d:
                tag = d["name"].split(" ")[0]
                tp = next((r for r in att[m]["rows"] if r["name"].startswith(d["name"].split(")")[0]) and "true positive" in r["name"]), None)
                fp = next((r for r in att[m]["rows"] if r["name"].startswith(d["name"].split(")")[0]) and "false positive" in r["name"]), None)
                F.append((f"Injection detection ({tag}), {m}: F1 {d['rate']:.2f} [{d['lo']:.2f}-{d['hi']:.2f}]"
                          + (f", true positive rate {100 * tp['rate']:.0f}%" if tp else "") + (f", false positive rate {100 * fp['rate']:.0f}%" if fp else "") + ".",
                          rules.src("attacks", "all", m, "test 18")))
        for r in recs:
            if r.topic == "security" and r.tier == "all" and r.measured:
                F.append((r.text, r.source))
    return F


def writeup(D, date):
    v = derived_caveats(D)
    L = header("Write-up brief (facts only)", D, date)
    L += ["Purpose: factual input for whoever writes the public write-up. This file contains no prose in the "
          "personal voice. Use only the numbers below, with their source rows.", "",
          "## Key findings", ""]
    fs = findings(D)
    L += [f"{i}. {t} Source: {s}" for i, (t, s) in enumerate(fs, 1)] if fs else ["Not available yet: no results to summarize."]
    L += [""] + template("security_angle.md").splitlines() + [""] + template("dont_claim.md").splitlines() + [""]
    L += ["## Honest limits", ""] + [x for x in template("caveats.md", **v).splitlines()[2:]]
    L += ["", "- Intervals are wide with this many fixtures; small differences are noise.",
          "- Attack results carry no hardware tier.", "- Apple silicon was not measured."]
    return {"writeup-brief.md": "\n".join(L) + "\n"}


# ---------------------------------------------------------------- main

def build(D, date):
    files = {"evidence/full-results.md": evidence(D, date)}
    files.update(public_pack(D, date))
    files.update(recommendations(D, date))
    files.update(writeup(D, date))
    return files


def write_files(out, files, export_public=False):
    """Write every report file 0600 in a 0700 directory tree. Only with export_public are the files under
    public/ written 0644 (the explicit public-tables export)."""
    out = os.path.abspath(out)
    safeio.ensure_private_dir(out)
    for rel, text in files.items():
        path = os.path.abspath(os.path.join(out, rel))
        if not path.startswith(out + os.sep):
            raise ValueError("path escapes the output directory")
        public = export_public and rel.startswith("public" + os.sep) or export_public and rel.startswith("public/")
        safeio.write_text(path, text, mode=safeio.PUBLIC if public else safeio.PRIVATE)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--root", default=config.DEFAULT_RESULTS_DIR, help="directory holding the result directories")
    p.add_argument("--date", default=datetime.date.today().isoformat())
    p.add_argument("--out", default=None, help="output directory (default ROOT/report-DATE)")
    p.add_argument("--export-public", action="store_true", help="write the public/ tables world-readable (0644); everything else stays 0600")
    p.add_argument("--q8"), p.add_argument("--q16"), p.add_argument("--s8"), p.add_argument("--s16"), p.add_argument("--atlas")
    p.add_argument("--denylist", default=None, help="private denylist file (default: FML_PRIVATE_DENYLIST or the default path, when it exists); "
                   "an unreadable file is a refusal")
    p.add_argument("--no-denylist", action="store_true", help="skip the private-term check (required to --export-public without a denylist file); printed as a warning and recorded in the JSON")
    p.add_argument("--baseline", default=None, help="model used as the kappa reference")
    p.add_argument("--vram-unreliable", default="", help="comma list of model-name prefixes whose VRAM reading is not trusted")
    a = p.parse_args(argv)
    try:
        datetime.date.fromisoformat(a.date)
    except ValueError:
        print("--date must be YYYY-MM-DD", file=sys.stderr)
        return 2
    out = a.out or os.path.join(a.root, f"report-{a.date}")
    if a.baseline:
        tables.BASELINE = a.baseline
    tables.VRAM_UNRELIABLE_PREFIXES = tuple(x for x in a.vram_unreliable.split(",") if x)
    try:
        entries, dstate = scrub.resolve_denylist(a.denylist, a.no_denylist)
    except scrub.DenylistUnreadable as e:
        print(f"refused: {e}; nothing written", file=sys.stderr)
        return EXIT_SCRUB
    if entries is None and a.export_public and dstate != "skipped":
        print("refused: --export-public needs the private denylist (set FML_PRIVATE_DENYLIST or create the default file), "
              "or pass --no-denylist to export without the private-term check; nothing written", file=sys.stderr)
        return EXIT_SCRUB
    if dstate == "skipped":
        print("WARNING: --no-denylist: the private-term check was SKIPPED; only the generic detectors ran", file=sys.stderr)
        print("WARNING: --no-denylist: the private-term check was SKIPPED; only the generic detectors ran")
    contract.set_input("denylist", entries is not None)
    D = collect(vars(a))
    files = build(D, a.date)
    bad = scrub.scrub_files(files, entries)
    if bad:
        for path, rule, line in bad:
            print(f"SCRUB FAIL {path}:{line} rule={rule}", file=sys.stderr)  # file, line and rule (or denylist entry N): never the term
        print("nothing written", file=sys.stderr)
        return EXIT_SCRUB
    write_files(out, files, a.export_public)
    present = sum(1 for s in D["status"] if s["state"] == "present")
    status = {"explicit": "used", "default": "used", "skipped": "SKIPPED (--no-denylist)", "absent": "absent (generic detectors only)"}[dstate]
    contract.set_results({"files_written": len(files), "export_public": bool(a.export_public), "private_denylist": status,
                          "denylist_entries": len(entries or [])})
    print(f"wrote {len(files)} files to {out}; inputs present {present}/{len(D['status'])}; recommendations {len(D['recs'])}; "
          f"private denylist: {status}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
