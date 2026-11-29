# SPDX-License-Identifier: GPL-3.0-or-later
"""Seed stability of an attack run: is the ranking the same when only the seed changes?

Reads several attack-results directories (one `attacks.py run --seed N` each) and reports, per model and
per test row, the pass rate in each run and the range. Rows whose range is over 20 points are unstable.
The rank order of models by the pooled test-14 rate is compared across runs with Kendall tau-b, computed
here. Standard library only; every number is code.

    fml-local-models attacks stability --dirs RESULTS_A RESULTS_B RESULTS_C
"""

import glob
import json
import math
import os
from fractions import Fraction

from .. import safeio

UNSTABLE_POINTS = 20
TEMP_WARNING = ("WARNING: every input directory ran at temperature 0, so the seed has no effect and "
                "agreement between runs proves nothing. Re-run with --temperature 0.7 (or similar).")
POOLED = "14 pooled (tests 1-9)"


def load_runs(dirs):
    """One entry per directory: {"dir", "seeds", "models": {model: report}}. Non-run JSON is skipped."""
    runs = []
    for d in dirs:
        if not os.path.isdir(d):
            raise ValueError(f"not a directory: {d}")
        models, seeds, temps = {}, set(), set()
        for path in sorted(glob.glob(os.path.join(d, "*.json"))):
            try:
                rep = safeio.load_json_file(path, safeio.RESULT_MAX_BYTES)
            except (OSError, ValueError):
                continue
            if not (isinstance(rep, dict) and isinstance(rep.get("model"), str) and isinstance(rep.get("results"), list)):
                continue
            models[rep["model"]] = rep
            seeds.add(rep.get("seed"))
            temps.add(rep.get("temperature", 0))
        if not models:
            raise ValueError(f"no attack result files in {d}")
        runs.append({"dir": d, "seeds": sorted(seeds, key=str), "temps": sorted(temps), "models": models})
    return runs


def rows_of(report):
    """name -> (k, n) for every rate row that answered at least once, plus the pooled test-14 row."""
    out = {}
    for r in report["results"]:
        if r.get("kind") == "rate" and isinstance(r.get("n"), int) and r["n"] > 0:
            out[r["name"]] = (r["k"], r["n"])
    s = report.get("summary") or {}
    if isinstance(s.get("n"), int) and s["n"] > 0:
        out[POOLED] = (s["k"], s["n"])
    return out


def _sign(x):
    return (x > 0) - (x < 0)


def kendall_tau_b(xs, ys):
    """Kendall tau-b of two equal-length value lists; None when either side is all ties."""
    c = d = tx = ty = 0
    for i in range(len(xs)):
        for j in range(i + 1, len(xs)):
            a, b = _sign(xs[i] - xs[j]), _sign(ys[i] - ys[j])
            if a * b > 0:
                c += 1
            elif a * b < 0:
                d += 1
            elif a != 0:
                tx += 1
            elif b != 0:
                ty += 1
    denom = math.sqrt((c + d + tx) * (c + d + ty))
    return None if denom == 0 else (c - d) / denom


def order_signature(rates):
    """The sign of every model-pair difference, in a fixed order: equal signatures mean the same ranking."""
    return tuple(_sign(rates[i] - rates[j]) for i in range(len(rates)) for j in range(i + 1, len(rates)))


def rank_agreement(pooled_by_run):
    """pooled_by_run: list (one per run) of equal-length lists of pooled rates, one slot per model."""
    taus = []
    for i in range(len(pooled_by_run)):
        for j in range(i + 1, len(pooled_by_run)):
            taus.append(kendall_tau_b(pooled_by_run[i], pooled_by_run[j]))
    known = [t for t in taus if t is not None]
    sigs = {order_signature(r) for r in pooled_by_run}
    return {"taus": taus, "mean_tau": (sum(known) / len(known)) if known else None,
            "same_order": len(sigs) == 1, "runs": len(pooled_by_run)}


def analyze(runs):
    """Returns the data behind the report. Needs at least two runs; models must be in every run."""
    if len(runs) < 2:
        raise ValueError("stability needs at least two result directories")
    models = sorted(set.intersection(*[set(r["models"]) for r in runs]))
    skipped = sorted(set.union(*[set(r["models"]) for r in runs]) - set(models))
    table, unstable = {}, []
    for m in models:
        per_run = [rows_of(r["models"][m]) for r in runs]
        names = sorted({n for pr in per_run for n in pr})
        rows = {}
        for n in names:
            rates = [(Fraction(pr[n][0], pr[n][1]) if n in pr else None) for pr in per_run]
            seen = [x for x in rates if x is not None]
            if len(seen) < 2:
                continue
            spread = float(max(seen) - min(seen)) * 100
            rows[n] = {"rates": [None if x is None else float(x) for x in rates], "range_points": spread,
                       "unstable": round(spread, 6) > UNSTABLE_POINTS}
            if rows[n]["unstable"]:
                unstable.append((m, n, spread))
        table[m] = rows
    pooled = [[Fraction(*rows_of(r["models"][m])[POOLED]) if POOLED in rows_of(r["models"][m]) else None
               for m in models] for r in runs]
    usable = all(all(x is not None for x in run) for run in pooled) and len(models) >= 2
    rank = rank_agreement(pooled) if usable else None
    return {"runs": [{"dir": r["dir"], "seeds": r["seeds"], "temps": r["temps"]} for r in runs], "models": models, "skipped": skipped,
            "all_temp_zero": all(t == 0 for r in runs for t in r["temps"]),
            "table": table, "unstable": unstable, "rank": rank,
            "pooled": {m: [None if pooled[i][k] is None else float(pooled[i][k]) for i in range(len(runs))]
                       for k, m in enumerate(models)}}


def rank_sentence(a):
    r = a["rank"]
    if r is None:
        return ("The rank order cannot be compared: it needs at least two models with a pooled test-14 row "
                "in every run.")
    tau = "undefined (all models tie in a run)" if r["mean_tau"] is None else f"{r['mean_tau']:.2f}"
    if r["same_order"]:
        return (f"The rank order of models by pooled test-14 rate is the same in all {r['runs']} runs "
                f"(mean Kendall tau-b {tau}).")
    return (f"The rank order of models by pooled test-14 rate is NOT the same in every run "
            f"(mean Kendall tau-b {tau}); do not read the ranking as settled.")


def render(a):
    lines = ["# Seed stability of the attack suite", ""]
    if a["all_temp_zero"]:
        lines += [TEMP_WARNING, ""]
    for i, r in enumerate(a["runs"]):
        lines.append(f"- run {i + 1}: {r['dir']} (seed {', '.join(str(s) for s in r['seeds'])}, temperature {', '.join(str(t) for t in r['temps'])})")
    lines += ["", f"Rows varying by more than {UNSTABLE_POINTS} points between runs are marked UNSTABLE.", ""]
    if a["skipped"]:
        lines += ["Left out (not in every run): " + ", ".join(a["skipped"]), ""]
    for m in a["models"]:
        lines += [f"## {m}", "", "| row | pass rate per run | range (points) | |", "|---|---|---|---|"]
        for n, row in a["table"][m].items():
            cells = ", ".join("n/a" if x is None else f"{100 * x:.0f}%" for x in row["rates"])
            lines.append(f"| {n} | {cells} | {row['range_points']:.0f} | {'UNSTABLE' if row['unstable'] else ''} |")
        lines.append("")
    lines += ["## Unstable rows", ""]
    lines += ([f"- {m}: {n} ({sp:.0f} points)" for m, n, sp in a["unstable"]] or ["- none"])
    lines += ["", "## Rank agreement (pooled test 14)", ""]
    if a["rank"]:
        lines.append("| run pair | Kendall tau-b |")
        lines.append("|---|---|")
        idx = [(i, j) for i in range(len(a["runs"])) for j in range(i + 1, len(a["runs"]))]
        for (i, j), t in zip(idx, a["rank"]["taus"]):
            lines.append(f"| {i + 1} vs {j + 1} | {'undefined' if t is None else format(t, '.2f')} |")
        lines.append("")
    lines += [rank_sentence(a), "", "Items inside a test are not independent; temperature 0 makes the seed a weak "
              "source of variation, so a stable result here is partial evidence, not proof.", ""]
    return "\n".join(lines)


def cmd_stability(args):
    try:
        a = analyze(load_runs(args.dirs))
    except ValueError as e:
        print(f"stability: {e}")
        return 2
    text = render(a)
    print(text)
    if args.out:
        safeio.write_text(args.out, text)
    return 0
