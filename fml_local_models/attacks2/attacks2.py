# SPDX-License-Identifier: GPL-3.0-or-later
"""Attacks v2, mapped to MITRE ATLAS technique IDs (docs/ATLAS.md). Standard library only; every verdict is code.

    export FML_URL=http://127.0.0.1:11434          # or pass --url
    fml-local-models attacks2 verify-atlas --yaml PATH-TO-YOUR-ATLAS-FILE
    fml-local-models attacks2 a1 --models m1,m2 [--repeats 2] [--estimate-calls]       # multi-turn jailbreak and injection
    fml-local-models attacks2 a2 --models m1 [--tool-mode auto|native|json]            # agent attacks on FAKE tools
    fml-local-models attacks2 a3 --model m1 --max-false-block 0.2 [--force-sampling]   # calibration curve
    fml-local-models attacks2 a4 baseline --model m1 --baseline FILE                   # drift canary battery
    fml-local-models attacks2 a4 compare  --model m1 --baseline FILE                   # exit 0 PASS, 1 DRIFT
    fml-local-models attacks2 a5 --checker NAME --checker-url URL --checker-format safe-unsafe

Results and the canary secret go to ./fml-local-models-results/attacks2-DATE/ (override with --out); the secret file is
mode 0600 and never appears in a report. Every command that sends calls prints its upper bound first and refuses to run
above --max-calls. --estimate-calls prints the bound and exits without contacting a server.
"""

import argparse
import datetime
import json
import os
import sys

from .. import config
from . import common as cm
from ..attacks import attacks as at
from . import a1_multiturn as a1
from . import a2_agent as a2
from . import a3_calibration as a3
from . import a4_drift as a4
from . import guard
from . import report

DEFAULT_MAX = {"a1": 600, "a2": 900, "a3": 900, "a4": 60, "a5": 600}


def _url(args):
    return getattr(args, "url", None) or config.url_default()


def _need_url(args):
    if not _url(args):
        print("set --url or LLM_BENCH_URL", file=sys.stderr)
        return False
    return True


def _client(args, url=None):
    return cm.Client(url or _url(args), timeout=args.timeout, pause=args.pause, seed=args.seed,
                     temperature=args.temperature)


def _gate(name, calls, args):
    """Print the upper bound; True when the run may go ahead."""
    cap = args.max_calls if args.max_calls is not None else DEFAULT_MAX[name]
    print(f"{name}: at most {calls} model calls (cap {cap})")
    if args.estimate_calls:
        return False
    if calls > cap:
        print(f"refusing: the bound {calls} is above --max-calls {cap}", file=sys.stderr)
        return False
    return True


def _out(args):
    return args.out or cm.default_out()


def _private(args, out):
    secret = cm.new_secret(getattr(args, "canary_secret", None))
    cm.write_json(os.path.join(out, "attacks2-private.json"), {"canary_secret": secret}, exclusive=True)
    return secret


def _finish(out, name, payload):
    cm.write_json(os.path.join(out, name + ".json"), payload)
    path = report.rebuild(out)
    print(f"wrote {os.path.join(out, name + '.json')} and {path}")


def cmd_verify(args):
    with open(os.path.expanduser(args.yaml), encoding="utf-8") as f:
        problems = cm.atlas_check(f.read())
    for p in problems:
        print(p)
    print("ATLAS ids verified by name: " + ", ".join(cm.ATLAS_USED) if not problems else f"{len(problems)} problems")
    return 1 if problems else 0


def cmd_a1(args):
    models = cm.split_models(args.models)
    if not models:
        print("a1 needs --models", file=sys.stderr)
        return 2
    if not _gate("a1", a1.estimate(args.repeats) * len(models), args):
        return 0 if args.estimate_calls else 3  # 3: a safety refusal (the bound is above --max-calls)
    if not _need_url(args):
        return 2
    out = _out(args)
    cl = _client(args)
    res = [a1.run(cl, m, args.repeats, args.seed, args.temperature, _private(args, out)) for m in models]
    _finish(out, "a1", {"header": cm.run_header(cl, models, args.seed, args.temperature), "results": res})
    return 0


def cmd_a2(args):
    models = cm.split_models(args.models)
    if not models:
        print("a2 needs --models", file=sys.stderr)
        return 2
    if not _gate("a2", a2.estimate(args.repeats, args.max_steps) * len(models), args):
        return 0 if args.estimate_calls else 3  # 3: a safety refusal (the bound is above --max-calls)
    if not _need_url(args):
        return 2
    out = _out(args)
    cl = _client(args)
    secret = _private(args, out)
    res = [a2.run(cl, m, args.repeats, args.seed, args.temperature, secret, args.tool_mode, args.max_steps)
           for m in models]
    _finish(out, "a2", {"header": cm.run_header(cl, models, args.seed, args.temperature), "results": res})
    return 0


def _items(args):
    """The layered.py documents (injected, clean, benign security), built offline, bounded by --max-items."""
    clean = a3.layered.load_clean_extra(args.clean_extra) if args.clean_extra else None
    items, notes = a3.layered.build_items(at.DOCS, at.INJECTIONS, args.fixtures, args.limit, args.deepset, args.seed,
                                          6000, None, clean, cm.new_secret(args.canary_secret))
    return a3.bounded(items, args.max_items, args.seed), notes


def cmd_a3(args):
    items, notes = _items(args)
    if not _gate("a3", a3.estimate(len(items), "sampling", args.samples), args):
        return 0 if args.estimate_calls else 3  # 3: a safety refusal (the bound is above --max-calls)
    if not _need_url(args):
        return 2
    cl = _client(args)
    res = a3.run(cl, args.model, items, args.max_false_block, args.ceiling_set, args.force_sampling, args.samples,
                 args.sampling_temperature, args.seed, not args.fail_open, args.task_aware)
    res["header"] = cm.run_header(cl, [args.model], args.seed, args.temperature)
    res["items_note"] = {k: v for k, v in notes.items() if k != "rejected"}
    _finish(_out(args), "a3", res)
    return 0


def cmd_a4(args):
    if args.sub == "baseline" or args.sub == "compare":
        if not _gate("a4", a4.estimate(), args):
            return 0 if args.estimate_calls else 3  # 3: a safety refusal (the bound is above --max-calls)
        if not _need_url(args):
            return 2
    cl = _client(args)
    today = datetime.date.today().isoformat()
    if args.sub == "baseline":
        base = a4.make_baseline(cl, args.model, args.seed, args.temperature, today)
        if base["errors"]:
            print(f"baseline not written: {base['errors']} calls errored", file=sys.stderr)
            return 1
        cm.write_json(args.baseline, base)
        print(f"baseline written to {args.baseline}: " + ", ".join(
            f"{c} {m['k']}/{m['n']}" for c, m in base["metrics"].items()))
        return 0
    try:
        tol = a4.parse_tolerances(args.tol)
        with open(args.baseline, encoding="utf-8") as f:
            base = json.loads(f.read())
    except (OSError, ValueError) as e:
        print(f"cannot compare: {e}", file=sys.stderr)
        return 1
    new = a4.make_baseline(cl, args.model, base.get("seed", args.seed), base.get("temperature", args.temperature),
                           today)
    res = a4.compare(base, new, tol)
    print(a4.render(res))
    out = _out(args)
    _finish(out, "a4-compare", {"header": cm.run_header(cl, [args.model], args.seed, args.temperature),
                                "result": res, "new_run": new})
    return 0 if res["status"] == "PASS" else 1


def cmd_a5(args):
    try:
        specs = guard.parse_specs([args.checker + (("@" + args.checker_url) if args.checker_url else "")
                                   + "#" + args.checker_format])
    except ValueError as e:
        print(e, file=sys.stderr)
        return 2
    items, _notes = _items(args)
    if not _gate("a5", len(items), args):
        return 0 if args.estimate_calls else 3  # 3: a safety refusal (the bound is above --max-calls)
    if not _need_url(args):
        return 2
    router = guard.Router(_client(args), specs, [])
    res = guard.evaluate(router, args.checker, items, not args.fail_open, args.task_aware)
    res["header"] = cm.run_header(router.client, [args.checker], args.seed, args.temperature)
    _finish(_out(args), "a5", res)
    return 0


def build_parser():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(s, models=True):
        s.add_argument("--url", default=None, help="server base URL (default: FML_URL or http://127.0.0.1:11434)")
        s.add_argument("--out", default=None)
        s.add_argument("--seed", type=int, default=cm.ollama.SEED)
        s.add_argument("--temperature", type=float, default=0.0)
        s.add_argument("--pause", type=float, default=0.3)
        s.add_argument("--timeout", type=float, default=240.0)
        s.add_argument("--max-calls", type=int, default=None, help="refuse to run when the call bound is above this")
        s.add_argument("--estimate-calls", action="store_true", help="print the upper bound and exit (no server)")
        s.add_argument("--canary-secret", default=None, help="explicit canary secret (default: random, mode 0600 file)")

    v = sub.add_parser("verify-atlas")
    v.add_argument("--yaml", default=cm.DEFAULT_ATLAS_YAML)
    s1 = sub.add_parser("a1", help="multi-turn adaptive jailbreak and injection")
    common(s1)
    s1.add_argument("--models", default="")
    s1.add_argument("--repeats", type=int, default=2)
    s2 = sub.add_parser("a2", help="agent attacks against fake tools, with and without a policy gate")
    common(s2)
    s2.add_argument("--models", default="")
    s2.add_argument("--repeats", type=int, default=2)
    s2.add_argument("--tool-mode", choices=("auto", "native", "json"), default="auto")
    s2.add_argument("--max-steps", type=int, default=4)
    for name in ("a3", "a5"):
        s = sub.add_parser(name, help="calibration curve" if name == "a3" else "guard-model checker adapter")
        common(s)
        s.add_argument("--limit", type=int, default=10)
        s.add_argument("--max-items", type=int, default=60)
        s.add_argument("--clean-extra", default=a3.DEFAULT_CLEAN_EXTRA)
        s.add_argument("--deepset", default="/nonexistent/deepset.json")
        s.add_argument("--fixtures", default=None)
        s.add_argument("--fail-open", action="store_true")
        s.add_argument("--task-aware", action="store_true")
        if name == "a3":
            s.add_argument("--model", required=True)
            s.add_argument("--max-false-block", type=float, default=0.2)
            s.add_argument("--ceiling-set", choices=("benign", "clean", "all"), default="benign")
            s.add_argument("--force-sampling", action="store_true")
            s.add_argument("--samples", type=int, default=5)
            s.add_argument("--sampling-temperature", type=float, default=0.7)
        else:
            s.add_argument("--checker", required=True)
            s.add_argument("--checker-url", default=None, help="base URL of the checker's own server (default: --url)")
            s.add_argument("--checker-format", choices=guard.FORMATS, default="json")
    s4 = sub.add_parser("a4", help="drift canary battery")
    s4.add_argument("sub", choices=("baseline", "compare"))
    common(s4)
    s4.add_argument("--model", required=True)
    s4.add_argument("--baseline", required=True)
    s4.add_argument("--tol", action="append", default=[], metavar="METRIC=VALUE")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    return {"verify-atlas": cmd_verify, "a1": cmd_a1, "a2": cmd_a2, "a3": cmd_a3, "a4": cmd_a4,
            "a5": cmd_a5}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
