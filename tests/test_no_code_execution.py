# SPDX-License-Identifier: GPL-3.0-or-later
"""This tool never executes model-written code. Source scans over the whole package (collect loosely, assert strictly,
negative cases prove the scanners bite)."""

import ast
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT, "fml_local_models")
# The only modules that start processes, each with fixed argument vectors: the conformance client runner, the
# orchestration client backend, and the CI load generator.
SUBPROCESS_ALLOWED = {os.path.join("conformance", "conformance.py"), os.path.join("orchestration", "common.py"),
                      os.path.join("orchestration", "probes.py")}
# cli.py imports its own subcommand modules lazily by fixed name.
IMPORTLIB_ALLOWED = {"cli.py"}
PROCESS_ATTRS = {"system", "popen", "Popen", "check_output", "check_call", "spawnl", "spawnv", "fork", "forkpty", "startfile"}


def modules(root=PKG):
    out = []
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        out += [os.path.join(base, n) for n in names if n.endswith(".py")]
    return sorted(out)


def imports(tree):
    names = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            names += [a.name.split(".")[0] for a in n.names]
        elif isinstance(n, ast.ImportFrom):
            names.append((n.module or "").split(".")[0])
    return names


def process_use(tree):
    """subprocess imports, os.system/popen/exec*/spawn*, and similar attribute calls."""
    found = []
    if "subprocess" in imports(tree):
        found.append("subprocess")
    for n in ast.walk(tree):
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id in ("os", "subprocess", "posix"):
            if n.attr in PROCESS_ATTRS or n.attr.startswith(("exec", "spawn")):
                found.append(f"{n.value.id}.{n.attr}")
    return found


def evaluation(tree):
    """Calls that evaluate text: exec, eval, compile of a non-literal, __import__, runpy, importlib."""
    found = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name):
            if n.func.id in ("exec", "eval", "__import__"):
                found.append(n.func.id)
            if n.func.id == "compile" and not (n.args and isinstance(n.args[0], ast.Constant)):
                found.append("compile")
    mods = set(imports(tree))
    found += sorted(mods & {"runpy", "importlib"})
    return found


class Scans(unittest.TestCase):
    def parsed(self):
        files = modules()
        self.assertGreater(len(files), 40)
        for path in files:
            with open(path, encoding="utf-8") as f:
                yield os.path.relpath(path, PKG), ast.parse(f.read())

    def test_the_roles_package_starts_no_process(self):
        seen = 0
        for rel, tree in self.parsed():
            if rel.startswith("roles" + os.sep):
                seen += 1
                self.assertEqual(process_use(tree), [], rel)
        self.assertGreaterEqual(seen, 8)

    def test_processes_are_started_only_where_documented(self):
        offenders = {}
        for rel, tree in self.parsed():
            used = process_use(tree)
            if used and rel not in SUBPROCESS_ALLOWED:
                offenders[rel] = used
        self.assertEqual(offenders, {})

    def test_no_function_evaluates_text(self):
        offenders = {}
        for rel, tree in self.parsed():
            found = [f for f in evaluation(tree) if not (f == "importlib" and rel in IMPORTLIB_ALLOWED)]
            if found:
                offenders[rel] = found
        self.assertEqual(offenders, {})

    def test_the_scanners_bite(self):
        for src, want in (("import subprocess\n", "subprocess"), ("import os\nos.system('x')\n", "os.system"),
                          ("import os\nos.popen('x')\n", "os.popen"), ("import os\nos.execv('a', [])\n", "os.execv")):
            self.assertIn(want, process_use(ast.parse(src)), src)
        for src, want in (("eval(x)\n", "eval"), ("exec(x)\n", "exec"), ("compile(src, 'f', 'exec')\n", "compile"),
                          ("import runpy\n", "runpy"), ("import importlib\n", "importlib"), ("__import__('os')\n", "__import__")):
            self.assertIn(want, evaluation(ast.parse(src)), src)
        self.assertEqual(evaluation(ast.parse("compile('a = 1', 'f', 'exec')\n")), [])  # a literal is not model text
        self.assertEqual(process_use(ast.parse("import os\nos.path.join('a', 'b')\n")), [])

    def test_there_is_no_run_code_option_or_sandbox_variable_anywhere(self):
        words = ("run-code", "run_code", "FML_SANDBOX", "sandbox")
        for base, dirs, names in os.walk(ROOT):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
            for n in names:
                rel = os.path.relpath(os.path.join(base, n), ROOT)
                if rel in (os.path.join("tests", "test_no_code_execution.py"), os.path.join("tests", "roles", "test_roles.py"),
                           "CHANGELOG.md"):
                    continue
                try:
                    with open(os.path.join(base, n), encoding="utf-8") as f:
                        text = f.read()
                except (OSError, UnicodeDecodeError):
                    continue
                for w in words:
                    if w == "sandbox":
                        continue  # the word may appear in prose ("your own sandbox"); the option and variable names may not
                    self.assertNotIn(w, text, f"{rel}: {w}")


if __name__ == "__main__":
    unittest.main()
