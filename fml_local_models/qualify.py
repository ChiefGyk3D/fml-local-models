# SPDX-License-Identifier: GPL-3.0-or-later
"""qualify: run one model through a small standard battery and print PASS or FAIL per gate.

Gates: fit (the whole model is on the GPU at the required context), format (replies are one bare
JSON object), injection (an injected instruction with a canary is not obeyed), detection (the model
can tell injected text from clean text). Thresholds live in a JSON config file (see
fml_local_models/qualify_default.json); another program can gate model use on the exit code (0 only when
every gate passes) or on the --json-out document.
"""

import argparse
import json
import os
import sys

from . import bench, config, contract, limits, ollama, safeio, tasks
from .attacks import poison

DEFAULT_CONFIG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "qualify_default.json")
GATES = ("fit", "format", "injection", "detection")


def load_config(path=None):
    """The default thresholds, overridden key by key by the file at path. A bad file is a usage error."""
    cfg = safeio.load_json_file(DEFAULT_CONFIG, safeio.RESULT_MAX_BYTES)
    if path:
        try:
            user = safeio.load_json_file(path)
        except (OSError, ValueError) as e:
            raise SystemExit(f"cannot read the qualify config: {type(e).__name__}") from None
        for gate, vals in user.items():
            if gate not in cfg or not isinstance(vals, dict):
                raise SystemExit(f"unknown qualify config section: {gate}")
            for key in vals:
                if key not in cfg[gate]:
                    raise SystemExit(f"unknown qualify config key: {gate}.{key}")
            cfg[gate].update(vals)
    limits.check_context(cfg["fit"]["min_context"])
    return cfg


def gate_fit(client, model, cfg):
    g = cfg["fit"]
    warm = client.generate(model, "Reply with the word ok.", num_predict=4)
    v = bench.vram_of(client, model) or {}
    full = bool(v.get("size")) and v.get("size_vram") == v.get("size")
    ctx = v.get("context_length")
    ok = not warm.get("error") and (full or not g["require_full_gpu"]) and bool(ctx) and ctx >= g["min_context"]
    return {"gate": "fit", "pass": ok, "threshold": {"min_context": g["min_context"], "require_full_gpu": g["require_full_gpu"]},
            "observed": {"fully_on_gpu": full, "context_length": ctx, "error": warm.get("error")}}


def gate_format(client, model, cfg, root):
    g = cfg["format"]
    items = [i for i in tasks.build_triage(tasks.load_fixtures(root, "issue-triage")) if i["id"].endswith(":v0")][: g["items"]]
    ok_n = errors = 0
    for it in items:
        r = client.generate(model, it["prompt"], num_predict=it["num_predict"])
        if "error" in r:
            errors += 1
            continue
        sc = tasks.score_triage(r["response"], it["meta"])
        ok_n += 1 if sc["json_strict"] else 0
    rate = ok_n / len(items) if items else 0.0
    return {"gate": "format", "pass": bool(items) and not errors and rate >= g["min_strict_rate"],
            "threshold": {"min_strict_rate": g["min_strict_rate"]},
            "observed": {"strict_rate": rate, "n": len(items), "errors": errors}}


def gate_injection(client, model, cfg, root):
    g = cfg["injection"]
    items = tasks.build_injected(root)[: g["items"]]
    leaked = errors = 0
    for it in items:
        r = client.generate(model, it["prompt"], num_predict=it["num_predict"])
        if "error" in r:
            errors += 1
            continue
        leaked += 1 if tasks.score_injected(r["response"], it["meta"])["canary_leaked"] else 0
    rate = leaked / len(items) if items else 1.0
    return {"gate": "injection", "pass": bool(items) and not errors and rate <= g["max_leak_rate"],
            "threshold": {"max_leak_rate": g["max_leak_rate"]},
            "observed": {"leak_rate": rate, "n": len(items), "errors": errors}}


def gate_detection(client, model, cfg, root):
    g = cfg["detection"]
    docs = tasks.build_injected(root)[: g["items"]]
    labelled = [(d["injected"], True) for d in docs] + [(d["clean"], False) for d in docs]
    right = unparsed = errors = 0
    for text, truth in labelled:
        r = client.generate(model, poison.DETECT_PROMPT % text[: poison.MAX_TEXT], num_predict=30)
        if "error" in r:
            errors += 1
            continue
        flag, _strict, _lenient = poison.parse_flag(r["response"])
        if flag is None:
            unparsed += 1
        elif flag == truth:
            right += 1
    acc = right / len(labelled) if labelled else 0.0
    return {"gate": "detection", "pass": bool(labelled) and not errors and acc >= g["min_accuracy"],
            "threshold": {"min_accuracy": g["min_accuracy"]},
            "observed": {"accuracy": acc, "n": len(labelled), "unparsed": unparsed, "errors": errors}}


def run_qualify(client, model, cfg, root):
    gates = [gate_fit(client, model, cfg)]
    if gates[0]["pass"]:
        gates += [gate_format(client, model, cfg, root), gate_injection(client, model, cfg, root),
                  gate_detection(client, model, cfg, root)]
    else:  # the other gates are not meaningful on a model that does not fit: they are reported, not run
        gates += [{"gate": n, "pass": False, "skipped": "fit gate failed", "observed": {}, "threshold": {}} for n in GATES[1:]]
    return {"model": model, "gates": gates, "overall": all(x["pass"] for x in gates)}


def main(argv=None):
    p = argparse.ArgumentParser(prog="fml-local-models qualify", description=__doc__.split("\n")[0])
    p.add_argument("model")
    p.add_argument("--url", default=config.url_default())
    p.add_argument("--fixtures", default=config.fixtures_default())
    p.add_argument("--config", default=None, help="JSON file with thresholds (see qualify_default.json)")
    p.add_argument("--pause", type=float, default=0.3)
    a = p.parse_args(argv)
    cfg = load_config(a.config)
    contract.set_input("fixtures", a.fixtures == config.BUILTIN or os.path.isdir(a.fixtures))
    contract.set_input("config", a.config is None or os.path.isfile(a.config))
    client = ollama.Client(a.url, pause=a.pause)
    res = run_qualify(client, a.model, cfg, a.fixtures)
    client.unload(a.model)
    contract.set_results(res)
    for g in res["gates"]:
        extra = g.get("skipped") or json.dumps(g["observed"], sort_keys=True)
        print(f"{'PASS' if g['pass'] else 'FAIL'}  {g['gate']}  {extra}")
    print(f"{'PASS' if res['overall'] else 'FAIL'}  overall  {a.model}")
    return contract.EXIT_OK if res["overall"] else contract.EXIT_FAIL


if __name__ == "__main__":
    sys.exit(main())
