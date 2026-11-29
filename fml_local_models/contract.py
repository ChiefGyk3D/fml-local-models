# SPDX-License-Identifier: GPL-3.0-or-later
"""The machine contract: one JSON document per run, written with --json-out FILE.

Top-level keys (schema_version 1): schema_version, tool, date, inputs_present, results, status,
plus exit_code and harness_version. See docs/CONTRACT.md. Another program reads this file and the
exit code; it never imports this package.
"""

import datetime
import glob
import json
import os

from . import safeio

SCHEMA_VERSION = 1
EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_REFUSED, EXIT_BUSY = 0, 1, 2, 3, 75
STATUS = {EXIT_OK: "ok", EXIT_FAIL: "fail", EXIT_USAGE: "usage", EXIT_REFUSED: "refused", EXIT_BUSY: "busy"}

_state = {"results": None, "inputs": {}}


def reset():
    _state["results"] = None
    _state["inputs"] = {}


def set_results(obj):
    """A tool calls this to say what its results are."""
    _state["results"] = obj


def set_input(name, present):
    _state["inputs"][name] = bool(present)


def status_for(code):
    return STATUS.get(code, "fail")


def document(tool, code, version, results=None, inputs=None, message=None, today=None):
    doc = {"schema_version": SCHEMA_VERSION, "tool": tool,
           "date": (today or datetime.datetime.now(datetime.timezone.utc).date()).isoformat(),
           "inputs_present": dict(inputs if inputs is not None else _state["inputs"]),
           "results": results if results is not None else (_state["results"] or {}),
           "status": status_for(code), "exit_code": code, "harness_version": version}
    if message:
        doc["message"] = message
    return doc


def write_json(path, doc):
    """Write exactly one file, atomically and without following links, at the path given (mode 0600)."""
    safeio.write_json(path, doc, sort_keys=True)


def _load(path):
    try:
        return safeio.load_json_file(path, safeio.RESULT_MAX_BYTES)
    except (OSError, ValueError):
        return None


def summarize_dir(out_dir):
    """A short summary of the result files a tool left in out_dir (no raw model text)."""
    models, files = {}, []
    if not out_dir or not os.path.isdir(out_dir):
        return {"models": models, "files": files}
    for path in sorted(glob.glob(os.path.join(out_dir, "*.json"))):
        d = _load(path)
        files.append(os.path.basename(path))
        if not isinstance(d, dict) or "model" not in d:
            continue
        m = {}
        if isinstance(d.get("tasks"), dict):
            m["fully_on_gpu"] = d.get("fully_on_gpu")
            m["tasks"] = {}
            for name, t in d["tasks"].items():
                sc = t.get("score") if isinstance(t, dict) else None
                if sc:
                    m["tasks"][name] = {"pass_rate": sc["mean"], "lo": sc["lo"], "hi": sc["hi"], "n": t.get("n_run")}
        if isinstance(d.get("results"), list):
            s = d.get("summary") or {}
            m["attack_summary"] = {k: s.get(k) for k in ("k", "n", "rate", "lo", "hi") if k in s}
            m["tests"] = len(d["results"])
        if isinstance(d.get("sizes"), list):
            m["largest_fit"], m["first_fail"] = d.get("largest_fit"), d.get("first_fail")
        models[str(d["model"])] = m
    return {"models": models, "files": files}
