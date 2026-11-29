#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Orchestration and shadow-telemetry probes. Hosts come from flags or FML_PRIMARY_URL / FML_FAILOVER_URL.

  fml-local-models orchestration route    --models a,b [--reps 1] [--threshold 0.6] [--backend direct|cli]
  fml-local-models orchestration parity   --primary-model a --failover-model b [--loads 0,1,3] [--bg-max-calls 20]
  fml-local-models orchestration burst    --model a --allow-burst [--sizes 1,3,6,12]
  fml-local-models orchestration coldwarm --models a,b
  fml-local-models orchestration ci       --model a [--cores N] [--seconds 60]   (quiet window only)
  fml-local-models shadow analyze LOG [--labels FILE]

--estimate-calls prints the bounded call count and exits without contacting any server.
Results go to ./fml-local-models-results/orchestration-DATE/ (override with --out).
"""

import argparse
import json
import sys

from .. import limits
from . import common
from . import probes
from . import shadow
from .common import Refusal

MAX_CALLS = 1000


def csv(s):
    return [x.strip() for x in s.split(",") if x.strip()]


def ints(s):
    return [int(x) for x in csv(s)]


def build_parser():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=None, help="output directory (default: a dated folder under the results directory)")
    ap.add_argument("--estimate-calls", action="store_true", help="print the bounded call count and exit")
    ap.add_argument("--max-calls", type=int, default=MAX_CALLS, help="refuse to run above this many calls")
    ap.add_argument("--num-ctx", type=int, default=common.DEFAULT_NUM_CTX)
    ap.add_argument("--backend", choices=["direct", "cli"], default="direct")
    ap.add_argument("--cli-cmd", default=None, help="client command for --backend cli (else FML_CLIENT)")
    ap.add_argument("--primary", default=None, help=f"primary server URL (else {common.ENV_PRIMARY})")
    ap.add_argument("--failover", default=None, help=f"failover server URL (else {common.ENV_FAILOVER})")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("route")
    p.add_argument("--models", required=True)
    p.add_argument("--reps", type=int, default=1)
    p.add_argument("--threshold", type=float, default=0.6)
    p = sub.add_parser("parity")
    p.add_argument("--primary-model", required=True)
    p.add_argument("--failover-model", default=None)
    p.add_argument("--loads", default="0,1,3")
    p.add_argument("--reps", type=int, default=1)
    p.add_argument("--bg-max-calls", type=int, default=20)
    p = sub.add_parser("burst")
    p.add_argument("--model", required=True)
    p.add_argument("--sizes", default="1,3,6,12")
    p.add_argument("--rounds", type=int, default=1)
    p.add_argument("--allow-burst", action="store_true")
    p = sub.add_parser("coldwarm")
    p.add_argument("--models", required=True)
    p.add_argument("--warm-reps", type=int, default=3)
    p.add_argument("--restore-keep-alive", default="10m")
    p = sub.add_parser("ci")
    p.add_argument("--model", required=True)
    p.add_argument("--cores", type=int, default=None)
    p.add_argument("--seconds", type=int, default=60)
    p.add_argument("--requests", type=int, default=5)
    p.add_argument("--disk-mb", type=int, default=64)
    p = sub.add_parser("shadow")
    p.add_argument("action", choices=["analyze"])
    p.add_argument("log")
    p.add_argument("--labels", default=None)
    return ap


def estimate(args):
    c = args.cmd
    if c == "route":
        return {"calls": probes.estimate_route(csv(args.models), args.reps)}
    if c == "parity":
        e = probes.estimate_parity(ints(args.loads), args.reps, args.bg_max_calls)
        return {"calls": e["measured"] + e["background_max"], **e}
    if c == "burst":
        return {"calls": probes.estimate_burst(ints(args.sizes), args.rounds)}
    if c == "coldwarm":
        return {"calls": probes.estimate_coldwarm(csv(args.models), args.warm_reps)}
    if c == "ci":
        return {"calls": probes.estimate_ci(args.requests)}
    return {"calls": 0}


def main(argv=None, log=print):
    args = build_parser().parse_args(argv)
    limits.check_context(args.num_ctx)
    est = estimate(args)
    if args.estimate_calls:
        print(json.dumps({"command": args.cmd, **est}))
        return 0
    if est["calls"] > args.max_calls:
        print(f"refused: {est['calls']} calls exceeds --max-calls {args.max_calls}", file=sys.stderr)
        return 3  # a safety refusal
    try:
        directory = common.out_dir(args.out)
        if args.cmd == "shadow":
            recs, bad = shadow.load_log(args.log)
            labels = shadow.load_labels(args.labels) if args.labels else None
            res = shadow.analyze(recs, bad, labels)
            common.write_outputs(directory, "shadow", res, shadow.report(res))
            log(f"wrote {directory}")
            return 0
        primary = common.resolve_host(args.primary, common.ENV_PRIMARY)
        backend = common.make_backend(args, primary)
        if args.cmd == "route":
            res = probes.run_route(backend, csv(args.models), args.reps, args.threshold, log)
            rep = probes.report_route(res)
        elif args.cmd == "parity":
            fb = common.make_backend(args, common.resolve_host(args.failover, common.ENV_FAILOVER))
            res = probes.run_parity(backend, fb, args.primary_model, args.failover_model or args.primary_model,
                                    ints(args.loads), args.reps, args.bg_max_calls, log)
            rep = probes.report_parity(res)
        elif args.cmd == "burst":
            res = probes.run_burst(backend, args.model, ints(args.sizes), args.allow_burst, args.rounds, log=log)
            rep = probes.report_burst(res)
        elif args.cmd == "coldwarm":
            res = probes.run_coldwarm(backend, csv(args.models), args.warm_reps, args.restore_keep_alive, log=log)
            rep = probes.report_coldwarm(res)
        else:
            res = probes.run_ci(backend, args.model, args.cores, args.seconds, args.requests, args.disk_mb, log=log)
            rep = probes.report_ci(res)
    except Refusal as e:
        print(f"refused: {e}", file=sys.stderr)
        return 3  # a safety refusal
    common.write_outputs(directory, args.cmd, res, rep)
    log(f"wrote {directory}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
