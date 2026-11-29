# SPDX-License-Identifier: GPL-3.0-or-later
"""Role task batteries for local models: security engineer, developer, content and communications, ops.

  fml-local-models roles run --models a,b --families security,developer,content,ops
  fml-local-models roles run --models a,b --estimate-calls
  fml-local-models roles summary --out DIR [--tiers tiers.json]
  fml-local-models roles export-code --results DIR --out DIR

Standard library only. Every verdict is computed by code. Fixtures are synthetic and generated from a seed.
Hosts come from environment variables: a model spec is NAME or NAME@ENVVAR, where ENVVAR holds that model's
server URL; plain NAME uses FML_URL (or the loopback default). Model code (R8) is never executed by this tool: it is only
parsed and checked statically. `roles export-code` writes the generated functions and the fixed test vectors as files for
your own isolated testing. See docs/ROLES.md.
"""

import argparse
import datetime
import json
import os
import re
import sys
import time

from . import common
from . import fx_content
from . import fx_developer
from . import fx_ops
from . import fx_security
from . import codecheck
from .. import config, safeio, stats

ALL_ROLES = fx_security.ROLES + fx_developer.ROLES + fx_content.ROLES + fx_ops.ROLES
FAMILIES = ["security", "developer", "content", "ops"]
DEFAULT_URL_ENV = "FML_URL"
MAX_FILE = 65536


def select_roles(families, only=None):
    fams = [f.strip() for f in families.split(",") if f.strip()]
    for f in fams:
        if f not in FAMILIES:
            raise SystemExit(f"unknown family {f!r}; choose from {', '.join(FAMILIES)}")
    chosen = [r for r in ALL_ROLES if r.family in fams]
    if only:
        want = {x.strip().upper() for x in only.split(",") if x.strip()}
        unknown = want - {r.rid for r in ALL_ROLES}
        if unknown:
            raise SystemExit(f"unknown role ids: {', '.join(sorted(unknown))}")
        chosen = [r for r in chosen if r.rid in want]
    if not chosen:
        raise SystemExit("no roles selected")
    return chosen


def parse_models(spec):
    """'a,b@HOST_B' -> [(a, FML_URL), (b, HOST_B)]: the second field names an environment variable."""
    out = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        name, _, env = part.partition("@")
        out.append((name.strip(), env.strip() or DEFAULT_URL_ENV))
    if not out:
        raise SystemExit("--models needs at least one model")
    return out


def read_lines_file(path):
    with open(path, encoding="utf-8") as fh:
        text = fh.read(MAX_FILE + 1)
    if len(text) > MAX_FILE:
        raise SystemExit(f"{path} is larger than {MAX_FILE} bytes")
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]


def item_count(role, n):
    return len(role.build(n, 1))


def estimate(models, roles, n, variants, sec_per_call):
    per_role = {r.rid: item_count(r, n) * variants for r in roles}
    per_model = sum(per_role.values())
    total = per_model * len(models)
    return {"per_role_per_model": per_role, "per_model": per_model, "models": len(models), "total_calls": total,
            "est_minutes": round(total * sec_per_call / 60, 1), "sec_per_call_assumed": sec_per_call}


def safe_name(model):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", model)


def make_row(role, item, v, r):
    row = {"role": role.rid, "id": item["id"], "group": item["id"], "variant": v}
    if "error" in r:
        row.update({"error": r["error"], "pass": False, "pass_fence": False})
        return row
    out = r["response"]
    ev = common.evaluate(role, out, item["meta"])
    detail = ev["detail"]
    row.update({"output": out, "pass": ev["pass_strict"], "pass_fence": ev["pass_fence"], "detail": detail,
                "eval_count": r["eval_count"], "done_reason": r["done_reason"], "wall_s": r["wall_s"],
                "starts_with_answer": common.starts_with_answer(role, out),
                "fenced": common.fence_inner(out) is not None,
                "wasted_tokens": common.wasted_tokens(role, out, r["eval_count"]),
                "think_rejected": r["think_rejected"]})
    if "executed" in detail:
        row["executed"] = detail["executed"]
    return row


def run_role(client, model, role, n, variants, seed, role_seconds, log=print):
    started = time.monotonic()
    items = role.build(n, seed)
    rows = []
    for item in items:
        for v in range(variants):
            if time.monotonic() - started > role_seconds:
                log(f"  {role.rid}: time bound hit after {len(rows)} calls")
                return {"role": role.rid, "n_planned": len(items) * variants, "rows": rows, "timed_out": True}
            r = client.chat(model, common.prompt_for(role, item, v), num_predict=role.num_predict)
            rows.append(make_row(role, item, v, r))
    return {"role": role.rid, "n_planned": len(items) * variants, "rows": rows, "timed_out": False}


def role_stats(rows):
    ok = [r for r in rows if "error" not in r]
    g_s, g_f = {}, {}
    for r in ok:
        g_s.setdefault(r["group"], []).append(1 if r["pass"] else 0)
        g_f.setdefault(r["group"], []).append(1 if r["pass_fence"] else 0)
    out = {"n_calls": len(rows), "n_ok": len(ok), "n_items": len(g_s), "errors": len(rows) - len(ok),
           "strict": stats.cluster_bootstrap(g_s), "fence": stats.cluster_bootstrap(g_f)}
    ev = sum(r["eval_count"] for r in ok)
    out["wasted_token_share"] = (sum(r["wasted_tokens"] for r in ok) / ev) if ev else 0.0
    out["no_preamble_rate"] = (sum(1 for r in ok if r["starts_with_answer"]) / len(ok)) if ok else 0.0
    out["fenced_rate"] = (sum(1 for r in ok if r["fenced"]) / len(ok)) if ok else 0.0
    prs = [r["detail"] for r in ok if "precision" in r.get("detail", {})]
    if prs:
        out["mean_precision"] = sum(d["precision"] for d in prs) / len(prs)
        out["mean_recall"] = sum(d["recall"] for d in prs) / len(prs)
    if any("executed" in r for r in ok):
        out["executed"] = any(r.get("executed") for r in ok)
    return out


def cmd_run(a):
    roles = select_roles(a.families, a.roles)
    models = parse_models(a.models)
    variants = max(1, min(common.VARIANTS, a.variants))
    if a.estimate_calls:
        est = estimate(models, roles, a.items, variants, a.sec_per_call)
        print(f"models: {est['models']}  roles: {len(roles)}  variants: {variants}  items requested: {a.items}")
        for rid, k in est["per_role_per_model"].items():
            print(f"  {rid}: {k} calls per model")
        print(f"calls per model: {est['per_model']}  total calls: {est['total_calls']}  "
              f"estimated minutes at {est['sec_per_call_assumed']} s per call: {est['est_minutes']}")
        return 0
    if a.banned_file:
        fx_content.BANNED["phrases"] = read_lines_file(a.banned_file)
    urls = {}
    for _, env in models:
        url = (config.url_default() if env == DEFAULT_URL_ENV else os.environ.get(env, "")).strip()
        if not url:
            print(f"environment variable {env} is not set (server URL for this model)", file=sys.stderr)
            return 2
        urls[env] = url
    out_dir = a.out or config.results_dir(f"roles-{datetime.date.today().isoformat()}")
    safeio.ensure_private_dir(out_dir)
    for model, env in models:
        client = common.RoleClient(urls[env], timeout=a.timeout, pause=a.pause)
        path = os.path.join(out_dir, safe_name(model) + ".json")
        data = {}
        if os.path.exists(path) and not a.force:
            data = safeio.load_json_file(path, safeio.RESULT_MAX_BYTES)
        data.update({"model": model, "server_version": client.version(), "seed": a.seed, "fixture_seed": a.seed,
                     "sampling_seed": client.seed, "temperature": client.temperature,
                     "num_ctx": common.ollama.NUM_CTX, "items": a.items, "variants": variants,
                     "executed_model_code": False, "date": datetime.date.today().isoformat()})
        data.setdefault("roles", {})
        for role in roles:
            if role.rid in data["roles"] and not a.force:
                print(f"{model} {role.rid}: already done, skipping")
                continue
            print(f"{model} {role.rid} {role.name}", flush=True)
            res = run_role(client, model, role, a.items, variants, a.seed, a.role_seconds)
            res.update({"name": role.name, "family": role.family, "kind": role.kind, "stats": role_stats(res["rows"])})
            data["roles"][role.rid] = res
            safeio.write_json(path, data)
        client.unload(model)
    print(f"results in {out_dir}")
    return cmd_summary(argparse.Namespace(out=out_dir, tiers=a.tiers, rank_by=a.rank_by))


def load_tiers(path):
    if not path:
        return None
    with open(path, encoding="utf-8") as fh:
        raw = fh.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise SystemExit("tier file too large")
    d = safeio.loads_strict(raw)
    d = d.get("tiers", d) if isinstance(d, dict) else d
    if not isinstance(d, dict) or not d or not all(isinstance(v, list) and all(isinstance(x, str) for x in v)
                                                   for v in d.values()):
        raise SystemExit('tier file must be {"TIER": ["model", ...], ...}')
    return d


def pct(x):
    return f"{100 * x:.0f}%"


def ci(s):
    return f"{pct(s['mean'])} [{pct(s['lo'])}-{pct(s['hi'])}]"


def rank_key(st, which):
    s = st[which]
    return (s["mean"], s["lo"])


def cmd_export_code(a):
    """Plain files only: this tool never runs the code it writes."""
    if not os.path.isdir(a.results):
        print("no such results directory", file=sys.stderr)
        return 2
    n, refused = codecheck.export_code(a.results, a.out, lambda text: common.fence_inner(text) or text.strip())
    print(f"wrote {n} generated functions and vectors.json to {a.out}; refused {refused} rows with an unsafe or unknown id, "
          f"model or variant; this tool never runs them")
    return 0


def cmd_summary(a):
    out_dir = a.out
    models = {}
    for fn in sorted(os.listdir(out_dir)):
        if fn.endswith(".json"):
            d = safeio.load_json_file(os.path.join(out_dir, fn), safeio.RESULT_MAX_BYTES)
            if "roles" in d and "model" in d:
                models[d["model"]] = d
    if not models:
        print("no result files", file=sys.stderr)
        return 1
    tiers = load_tiers(a.tiers) or {"all": sorted(models)}
    rank_by = a.rank_by
    meta = {r.rid: r for r in ALL_ROLES}
    lines = ["# Role batteries", "",
             f"Ranking metric: {rank_by} pass rate (item-clustered bootstrap, 95 percent interval); ties go to the "
             "higher lower bound. n is calls; items are the bootstrap unit. R8 is scored statically; no model code is ever executed.", ""]
    lines += ["## Best model per role per VRAM tier", "", "| role | tier | best model | pass | n | runner-up |",
              "|---|---|---|---|---|---|"]
    for rid in sorted({rid for d in models.values() for rid in d["roles"]}, key=lambda x: int(x[1:])):
        for tier, names in tiers.items():
            cands = [(m, models[m]["roles"][rid]["stats"]) for m in names if m in models and rid in models[m]["roles"]
                     and models[m]["roles"][rid]["stats"]["n_ok"] > 0]
            cands.sort(key=lambda t: rank_key(t[1], rank_by), reverse=True)
            nm = f"{rid} {meta[rid].name}" if rid in meta else rid
            if not cands:
                lines.append(f"| {nm} | {tier} | none | - | 0 | - |")
                continue
            best = cands[0]
            run = cands[1][0] if len(cands) > 1 else "-"
            lines.append(f"| {nm} | {tier} | {best[0]} | {ci(best[1][rank_by])} | {best[1]['n_ok']} | {run} |")
    lines += ["", "## Per role", ""]
    for rid in sorted({rid for d in models.values() for rid in d["roles"]}, key=lambda x: int(x[1:])):
        lines += [f"### {rid} {meta[rid].name if rid in meta else ''}", "",
                  "| model | n calls | items | strict | fence-tolerant | answer first | fenced | wasted tokens | errors |",
                  "|---|---|---|---|---|---|---|---|---|"]
        for m in sorted(models):
            r = models[m]["roles"].get(rid)
            if not r:
                continue
            s = r["stats"]
            lines.append(f"| {m} | {s['n_ok']} | {s['n_items']} | {ci(s['strict'])} | {ci(s['fence'])} | "
                         f"{pct(s['no_preamble_rate'])} | {pct(s['fenced_rate'])} | {pct(s['wasted_token_share'])} | {s['errors']} |")
        lines.append("")
    path = os.path.join(out_dir, "summary.md")
    safeio.write_text(path, "\n".join(lines) + "\n")
    print(f"wrote {path}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--models", required=True, help="comma list of NAME or NAME@ENVVAR (ENVVAR holds the server URL)")
    r.add_argument("--families", default=",".join(FAMILIES))
    r.add_argument("--roles", help="optional filter such as R1,R4")
    r.add_argument("--items", type=int, default=20)
    r.add_argument("--variants", type=int, default=common.VARIANTS)
    r.add_argument("--seed", type=int, default=1)
    r.add_argument("--out")
    r.add_argument("--tiers", help="JSON file: {\"8GB\": [\"model\", ...], ...}")
    r.add_argument("--rank-by", choices=["fence", "strict"], default="fence")
    r.add_argument("--estimate-calls", action="store_true")
    r.add_argument("--sec-per-call", type=float, default=8.0)
    r.add_argument("--banned-file", help="R12: banned phrases, one per line")
    r.add_argument("--timeout", type=float, default=240.0)
    r.add_argument("--pause", type=float, default=0.3)
    r.add_argument("--role-seconds", type=float, default=1800.0)
    r.add_argument("--force", action="store_true")
    s = sub.add_parser("summary")
    s.add_argument("--out", required=True)
    s.add_argument("--tiers")
    s.add_argument("--rank-by", choices=["fence", "strict"], default="fence")
    x = sub.add_parser("export-code", help="write the generated R8 functions and the fixed test vectors as files for your own isolated testing")
    x.add_argument("--results", required=True, help="a results directory written by `roles run`")
    x.add_argument("--out", required=True, help="output directory (created 0700; files 0600)")
    a = ap.parse_args(argv)
    if a.cmd == "export-code":
        return cmd_export_code(a)
    return cmd_run(a) if a.cmd == "run" else cmd_summary(a)


if __name__ == "__main__":
    sys.exit(main())
