# SPDX-License-Identifier: GPL-3.0-or-later
"""The `fml-local-models` console entry: one argparse front door over the subpackages.

  fml-local-models bench|attacks|attacks2|layered|stability|sweep|window|longctx|orchestration|shadow|roles|
                  conformance|report|fixtures|qualify|scrub|version ... [--json-out FILE]

--json-out FILE (accepted by every subcommand) writes one JSON document (docs/CONTRACT.md). Exit
codes: 0 ok, 1 a test or gate failed, 2 usage (also a sealed-registry refusal of `layered`), 3 scrub or safety
refusal, 75 busy.
"""

import argparse
import importlib
import os
import sys

from . import __version__, config, contract, netio, safeio

SUBCOMMANDS = ("bench", "attacks", "attacks2", "layered", "stability", "sweep", "window", "longctx", "orchestration",
               "shadow", "roles", "conformance", "report", "fixtures", "qualify", "scrub", "version")


def _extract_json_out(argv):
    """Remove --json-out FILE (or --json-out=FILE) from argv. Returns (rest, path or None)."""
    rest, path, i = [], None, 0
    while i < len(argv):
        a = argv[i]
        if a == "--json-out":
            if i + 1 >= len(argv):
                raise SystemExit(2)
            path, i = argv[i + 1], i + 2
            continue
        if a.startswith("--json-out="):
            path = a.split("=", 1)[1]
        else:
            rest.append(a)
        i += 1
    return rest, path


def _flag_value(argv, name):
    for i, a in enumerate(argv):
        if a == name and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith(name + "="):
            return a.split("=", 1)[1]
    return None


def _call(fn, argv):
    """Run a subcommand main and turn its outcome into an exit code (and a message for the document)."""
    try:
        rc = fn(argv)
        return 0 if rc is None else int(rc), None
    except SystemExit as e:
        if e.code is None:
            return 0, None
        if isinstance(e.code, int):
            return e.code, None
        msg = str(e.code)
        print(msg, file=sys.stderr)
        return (contract.EXIT_REFUSED if msg.startswith(("refusing", "refused")) else contract.EXIT_USAGE), msg
    except netio.InvalidUrl as e:
        print(f"error: {e}", file=sys.stderr)
        return contract.EXIT_USAGE, str(e)
    except safeio.UnsafePath as e:
        print(f"refused: {e}", file=sys.stderr)
        return contract.EXIT_REFUSED, str(e)
    except safeio.JsonRefused as e:
        print(f"error: {e}", file=sys.stderr)
        return contract.EXIT_USAGE, str(e)
    except Exception as e:  # noqa: BLE001 - one line, no traceback, a failed run
        msg = f"{type(e).__name__}: {e}"
        print("error: " + msg, file=sys.stderr)
        return contract.EXIT_FAIL, msg


def _fixtures_main(argv):
    p = argparse.ArgumentParser(prog="fml-local-models fixtures", description="the bundled synthetic fixture corpus")
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate", help="write the synthetic corpus to a directory")
    g.add_argument("--out", required=True)
    g.add_argument("--seed", type=int, default=1)
    g.add_argument("--per-task", type=int, default=20)
    a = p.parse_args(argv)
    from . import fixtures
    if a.per_task < 17:
        raise SystemExit("--per-task must be at least 17 (the adversarial task needs 17 short issues)")
    files = fixtures.write_corpus(a.out, seed=a.seed, per_task=a.per_task)
    contract.set_input("out_dir", os.path.isdir(a.out))
    contract.set_results({"files": len(files), "tasks": list(fixtures.TASK_DIRS), "seed": a.seed})
    print(f"wrote {len(files)} synthetic fixtures to {a.out} (seed {a.seed})")
    return 0


def _version_main(argv):
    contract.set_results({"version": __version__})
    print(__version__)
    return 0


def _window_main(argv):
    from .window import restore, window
    if argv and argv[0] == "restore":
        return restore.main(argv[1:])
    if argv and argv[0] == "run":
        return window.main(argv[1:])
    raise SystemExit("usage: fml-local-models window run|restore ...")


def _loader(module, attr="main", prefix=()):
    """Import the module on first use and call its main with prefix + argv."""
    def go(argv):
        return getattr(importlib.import_module(module, __package__), attr)(list(prefix) + argv)
    return go


def _shadow_main(argv):
    """`shadow analyze LOG [--labels F] [--out DIR]`: the global --out of the orchestration parser goes first."""
    from .orchestration import orch
    out, rest, i = [], [], 0
    while i < len(argv):
        if argv[i] == "--out" and i + 1 < len(argv):
            out, i = ["--out", argv[i + 1]], i + 2
        elif argv[i].startswith("--out="):
            out, i = ["--out", argv[i].split("=", 1)[1]], i + 1
        else:
            rest.append(argv[i])
            i += 1
    return orch.main(out + ["shadow"] + rest)


def _dispatch_table():
    return {"bench": _loader(".bench"), "attacks": _loader(".attacks.attacks"), "sweep": _loader(".sweep.sweep"),
            "attacks2": _loader(".attacks2.attacks2"), "layered": _loader(".attacks.attacks", prefix=("layered",)),
            "stability": _loader(".attacks.attacks", prefix=("stability",)), "longctx": _loader(".longctx.longctx"),
            "orchestration": _loader(".orchestration.orch"), "shadow": _shadow_main, "roles": _loader(".roles.roles"),
            "window": _window_main, "conformance": _loader(".conformance.conformance"),
            "report": _loader(".report.report"), "fixtures": _fixtures_main, "qualify": _loader(".qualify"), "scrub": _loader(".scrub"),
            "version": _version_main}


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0 if argv else contract.EXIT_USAGE
    if argv[0] not in SUBCOMMANDS:
        print(f"unknown subcommand {argv[0]!r}; one of: {', '.join(SUBCOMMANDS)}", file=sys.stderr)
        return contract.EXIT_USAGE
    name = argv[0]
    try:
        rest, json_out = _extract_json_out(argv[1:])
    except SystemExit:
        print("--json-out needs a file path", file=sys.stderr)
        return contract.EXIT_USAGE
    contract.reset()
    fixtures_dir = _flag_value(rest, "--fixtures") or config.fixtures_default()
    contract.set_input("fixtures", fixtures_dir == config.BUILTIN or os.path.isdir(fixtures_dir))
    code, msg = _call(_dispatch_table()[name], rest)
    if json_out:
        out_dir = _flag_value(rest, "--out")
        results = contract._state["results"]
        if results is None:
            results = contract.summarize_dir(out_dir) if out_dir else {}
        tool = " ".join([name] + [x for x in rest[:1] if not x.startswith("-")])
        doc = contract.document(tool, code, __version__, results=results, message=msg)
        try:
            contract.write_json(json_out, doc)
        except safeio.UnsafePath as e:
            print(f"refused: cannot write --json-out: {e}", file=sys.stderr)
            return contract.EXIT_REFUSED if code == 0 else code
        except OSError as e:
            print(f"cannot write --json-out: {type(e).__name__}", file=sys.stderr)
            return contract.EXIT_USAGE if code == 0 else code
    return code


if __name__ == "__main__":
    sys.exit(main())
