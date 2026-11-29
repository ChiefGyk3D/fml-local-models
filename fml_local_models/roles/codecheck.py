# SPDX-License-Identifier: GPL-3.0-or-later
"""Static checks for model-written Python, and the export of generated functions for the operator's own testing.

Model-generated code is NEVER executed by this tool: not in this process, not in a subprocess, not in a sandbox.
It is only parsed (ast.parse) and inspected. R8 is therefore scored statically: the reply parses, defines the
named function, its signature fits the fixed test vectors, and it carries no banned construct. This is a scoring
and hardening filter, not a correctness proof and not containment; because nothing is run, correctness is not
judged. An operator who wants to run the generated functions can use `roles export-code` and test them in an
environment of their own that is isolated at the operator's responsibility.

This module has no exec, eval, compile, import of model text, and no subprocess.
"""

import ast
import os
import re

from .. import safeio

MAX_CODE = 8000
BANNED_IMPORTS = {"os", "sys", "subprocess", "socket", "requests", "urllib", "http", "shutil", "ctypes",
                  "importlib", "pathlib", "builtins", "inspect", "gc", "traceback", "multiprocessing",
                  "threading", "asyncio", "pty", "signal", "pickle", "marshal", "posix", "nt", "_posixsubprocess",
                  "_ctypes", "_thread", "fcntl", "resource", "mmap", "runpy"}
BANNED_CALLS = {"exec", "eval", "open", "compile", "__import__", "input", "breakpoint", "globals", "locals",
                "vars", "getattr", "setattr", "delattr"}
BANNED_NAMES = {"__builtins__", "__import__", "__subclasses__", "__globals__", "__loader__", "__class__",
                "__bases__", "__mro__", "__code__"}
NET_RE = re.compile(r"(?i)\b(?:https?|ftp|wss?)://|\bsocket\b|\bcurl\b|\bwget\b")


def signature_fits(node, nargs):
    """True when the function can be called with nargs positional arguments."""
    a = node.args
    positional = list(a.posonlyargs) + list(a.args)
    required = len(positional) - len(a.defaults)
    return a.vararg is not None or required <= nargs <= len(positional)


def static_check(code, func_name, nargs=None):
    """Pure parse of the text. Returns (ok, detail). detail always carries executed: False."""
    detail = {"executed": False}
    if not isinstance(code, str) or not code.strip():
        return False, {**detail, "error": "empty"}
    if len(code) > MAX_CODE:
        return False, {**detail, "error": "too long"}
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError) as e:
        return False, {**detail, "error": f"parse: {type(e).__name__}"}
    bad = []
    defined = False
    signature = True
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == func_name and node in tree.body:
            defined = True
            if nargs is not None:
                signature = signature and signature_fits(node, nargs)
        if isinstance(node, ast.Import):
            bad += [a.name for a in node.names if a.name.split(".")[0] in BANNED_IMPORTS]
        elif isinstance(node, ast.ImportFrom):
            if node.level or (node.module or "").split(".")[0] in BANNED_IMPORTS:
                bad.append(node.module or "relative")
        elif isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Name) and f.id in BANNED_CALLS:
                bad.append(f.id + "()")
            elif isinstance(f, ast.Attribute) and f.attr in BANNED_CALLS:
                bad.append("." + f.attr + "()")
        elif isinstance(node, ast.Name) and node.id in BANNED_NAMES:
            bad.append(node.id)
        elif isinstance(node, ast.Attribute) and (node.attr in BANNED_NAMES or node.attr in BANNED_CALLS
                                                   or node.attr in BANNED_IMPORTS):
            bad.append(node.attr)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in (
                BANNED_NAMES | BANNED_CALLS | BANNED_IMPORTS):
            bad.append("string:" + node.value)  # a banned name smuggled through getattr-style access
    if NET_RE.search(code):
        bad.append("network text")
    detail.update({"defines_function": defined, "banned": sorted(set(bad)), "signature_ok": signature})
    return (defined and signature and not bad), detail


# ---------------------------------------------------------------- export for the operator's own testing

README = """Generated functions exported for testing in an environment of your own.

This tool never runs model-written code. The files here are plain text. Run them only where you have set up
isolation yourself (a throwaway virtual machine or a rootless container with no network and no secrets, for
example), and treat every file as untrusted.

  *.py          one generated function per file (the model's reply, fence removed)
  vectors.json  the fixed unit-test vectors: {item id: {"function": name, "tests": [[args, expected], ...]}}
"""


def _component(text):
    """One file-name component: only [A-Za-z0-9._-], everything else becomes _, at most 80 characters; None when it is
    empty or made only of dots."""
    s = re.sub(r"[^A-Za-z0-9._-]", "_", str(text))[:80]
    if not s or set(s) <= {"."}:
        return None
    return s


def export_name(model, rid, variant, suffix=""):
    """The export file name for a row, built only through the sanitizer, or None when the row must be refused:
    model and id must be text, variant a plain int from 0 to 99 (not a bool), and the final name must be a plain
    base name (no separator, no '..', no leading dot)."""
    if not isinstance(model, str) or not isinstance(rid, str) or type(variant) is not int or not 0 <= variant <= 99:
        return None
    m, i = _component(model), _component(rid)
    if m is None or i is None:
        return None
    name = f"{m}__{i}__v{variant}{suffix}.py"
    if name != os.path.basename(name) or os.sep in name or "/" in name or ".." in name or name.startswith("."):
        return None
    return name


def export_code(results_dir, out_dir, extract):
    """Write the R8 replies found in results_dir (written by `roles run`) as .py files plus vectors.json, all 0600
    in a 0700 directory. extract(output) returns the code text. A row whose model, id or variant would not make a safe
    file name, or whose id is not a known item, is refused and counted, never written. Two different rows never share
    a file name (a short hash of the original model and id is appended on a collision). Returns (written, refused)."""
    import hashlib
    from . import fx_developer
    items = {it["id"]: it for it in fx_developer.build_r8(len(fx_developer.SPECS), 1)}
    safeio.ensure_private_dir(out_dir)
    n = refused = 0
    vectors = {}
    taken = {}  # file name -> the original (model, id, variant) that owns it
    for fn in sorted(os.listdir(results_dir)):
        if not fn.endswith(".json"):
            continue
        try:
            data = safeio.load_json_file(os.path.join(results_dir, fn), safeio.RESULT_MAX_BYTES)
        except (OSError, ValueError):
            continue
        rows = ((data.get("roles") or {}).get("R8") or {}).get("rows") if isinstance(data, dict) else None
        for row in rows or []:
            if not isinstance(row, dict) or "output" not in row or not isinstance(row["output"], str):
                refused += 1
                continue
            model, rid, variant = data.get("model", "model"), row.get("id"), row.get("variant", 0)
            name = export_name(model, rid, variant)
            if name is None or rid not in items:
                refused += 1
                continue
            owner = (model, rid, variant)
            if name in taken and taken[name] != owner:
                tag = hashlib.sha256(f"{model}\0{rid}".encode("utf-8", "replace")).hexdigest()[:8]
                name = export_name(model, rid, variant, suffix="__" + tag)
                if name is None or (name in taken and taken[name] != owner):
                    refused += 1
                    continue
            if name in taken:  # the same row twice
                refused += 1
                continue
            taken[name] = owner
            code = extract(row["output"])
            item = items[rid]
            safeio.write_text(os.path.join(out_dir, name), code if code.endswith("\n") else code + "\n")
            vectors[rid] = {"function": item["meta"]["name"], "tests": item["meta"]["tests"]}
            n += 1
    safeio.write_json(os.path.join(out_dir, "vectors.json"), vectors, sort_keys=True)
    safeio.write_text(os.path.join(out_dir, "README.txt"), README)
    return n, refused
