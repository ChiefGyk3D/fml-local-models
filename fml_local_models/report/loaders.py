# SPDX-License-Identifier: GPL-3.0-or-later
"""Optional input loaders. A missing, empty or unreadable input is reported, never raised.

Every loader returns (data, status). status is a dict: name, state (present | empty | missing),
detail. Problems with single files are collected in status["problems"] by file name only.
"""

import glob
import json
import os
import re

from .. import safeio

MAX_BYTES = 200 * 1024 * 1024  # one result file; larger is skipped and reported


def status(name, state, detail="", problems=None):
    return {"name": name, "state": state, "detail": detail, "problems": problems or []}


def read_json(path, problems):
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > MAX_BYTES:
            problems.append(os.path.basename(path) + ": not a regular file or too large")
            return None
        return safeio.load_json_file(path, MAX_BYTES)
    except (OSError, ValueError):
        problems.append(os.path.basename(path) + ": unreadable or not JSON")
        return None


def _json_files(d):
    try:
        return sorted(f for f in os.listdir(d) if f.endswith(".json"))
    except OSError:
        return []


def load_quality(name, path):
    """A bench.py results directory: model JSON files, optional report.md (window events)."""
    out = {"models": {}, "events": [], "row_results": {}}
    if not path or not os.path.isdir(path):
        return out, status(name, "missing", "directory not found")
    problems = []
    for fn in _json_files(path):
        d = read_json(os.path.join(path, fn), problems)
        if isinstance(d, dict) and "model" in d and isinstance(d.get("tasks"), dict):
            out["models"][d["model"]] = d
    rp = os.path.join(path, "report.md")
    if os.path.isfile(rp):
        try:
            with open(rp, encoding="utf-8") as f:
                text = f.read()
        except OSError:
            text = ""
            problems.append("report.md: unreadable")
        for line in text.splitlines():
            if line.startswith("- {"):
                try:
                    ev = json.loads(line[2:])
                    if isinstance(ev, dict):
                        out["events"].append(ev)
                except ValueError:
                    pass
            elif line.startswith("| ") and line.count("|") >= 8:
                cells = [c.strip() for c in line.strip().strip("|").split("|")]
                if cells[0] not in ("row", "---") and len(cells) >= 7:
                    out["row_results"][cells[0]] = cells[-1]
    if not out["models"]:
        return out, status(name, "empty", "no usable model JSON", problems)
    return out, status(name, "present", f"{len(out['models'])} models", problems)


def load_sweep(name, path):
    """A sweep directory: one JSON per model with a sizes list."""
    out = {}
    if not path or not os.path.isdir(path):
        return out, status(name, "missing", "directory not found")
    problems = []
    for fn in _json_files(path):
        if fn in ("ps-start.json", "tags-start.json"):
            continue
        d = read_json(os.path.join(path, fn), problems)
        if isinstance(d, dict) and "model" in d and isinstance(d.get("sizes"), list):
            out[d["model"]] = d
    if not out:
        return out, status(name, "empty", "no usable sweep JSON", problems)
    unfinished = sorted(m for m, d in out.items() if not d.get("finished"))
    st = status(name, "present", f"{len(out)} models" + (f", {len(unfinished)} still running" if unfinished else ""), problems)
    st["unfinished"] = len(unfinished)
    return out, st


def load_attacks(name, root):
    """All attack-results-* directories under root. Per model the newest directory wins."""
    out, dirs = {}, []
    problems = []
    for d in sorted(glob.glob(os.path.join(root, "attack-results-*"))):
        if not os.path.isdir(d):
            continue
        n = 0
        for fn in _json_files(d):
            r = read_json(os.path.join(d, fn), problems)
            if isinstance(r, dict) and "model" in r and isinstance(r.get("results"), list):
                r["_dir"] = os.path.basename(d)
                out[r["model"]] = r  # sorted dirs: a later directory replaces an earlier one
                n += 1
        dirs.append((os.path.basename(d), n))
    if not dirs:
        return out, status(name, "missing", "no attack-results directory")
    detail = ", ".join(f"{d}: {n} files" for d, n in dirs)
    if not out:
        return out, status(name, "empty", detail, problems)
    return out, status(name, "present", f"{len(out)} models; {detail}", problems)


TECH_KEY = re.compile(r"^  (AML\.T\d{4}(?:\.\d{3})?):\s*$")
NAME_LINE = re.compile(r"^    name:\s*(.+?)\s*$")


def _unquote(s):
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        s = s[1:-1].replace("''", "'")
    return s


def load_atlas(name, path):
    """Technique id to name from the techniques section of the ATLAS YAML (no YAML library needed)."""
    out = {}
    if not path or not os.path.isfile(path):
        return out, status(name, "missing", "file not found")
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError:
        return out, status(name, "missing", "unreadable")
    in_tech, cur = False, None
    for line in lines:
        if line and not line.startswith(" "):
            in_tech = line.rstrip() == "techniques:"
            cur = None
            continue
        if not in_tech:
            continue
        m = TECH_KEY.match(line)
        if m:
            cur = m.group(1)
            continue
        m = NAME_LINE.match(line)
        if m and cur and cur not in out:
            out[cur] = _unquote(m.group(1))
    if not out:
        return out, status(name, "empty", "no techniques parsed")
    return out, status(name, "present", f"{len(out)} techniques")
