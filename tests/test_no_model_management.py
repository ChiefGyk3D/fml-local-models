# SPDX-License-Identifier: GPL-3.0-or-later
"""The package has no model-management request at all: no pull, delete, create, copy or push endpoint, however the
string is built (literal, concatenation, f-string, bytes, a loop over the words). Guard tests collect loosely
(every .py file), assert strictly (something was scanned) and prove the scanner bites on planted samples."""

import ast
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORDS = ("pull", "delete", "create", "copy", "push")
ENDPOINT = re.compile(r"/api/(?:" + "|".join(WORDS) + r")\b|/api/blobs", re.I)
# Older per-suite tests that name the endpoints on purpose, as negative cases for their own source scans.
EXEMPT_TESTS = {os.path.join("tests", p) for p in (
    "test_no_model_management.py", "test_repo_hygiene.py", "test_transport.py", os.path.join("orchestration", "test_orch.py"),
    os.path.join("attacks2", "test_a1.py"), os.path.join("longctx", "test_longctx.py"),
    os.path.join("roles", "test_roles.py"), os.path.join("window", "test_window.py"),
    os.path.join("sweep", "test_sweep.py"))}


def fold(node):
    """The constant text of a string or bytes expression, with {} for any unknown part; None if not constant-ish."""
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bytes):
            return node.value.decode("latin-1")
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        left, right = fold(node.left), fold(node.right)
        if isinstance(node.op, ast.Add):
            return (left if left is not None else "{}") + (right if right is not None else "{}") \
                if (left is not None or right is not None) else None
        return left
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in node.values)
    return None


def findings(source):
    """Problems in one module's source text: endpoint strings, indirect construction, and pull-like methods."""
    tree = ast.parse(source)
    found, word_consts, api_prefix = [], False, False
    for node in ast.walk(tree):
        text = fold(node)
        if text is not None:
            if ENDPOINT.search(text):
                found.append("endpoint string")
            if re.search(r"/api/(\{\}|%s)?$", text) or re.search(r"/api/\{\}", text):
                api_prefix = True
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            v = node.value.decode("latin-1") if isinstance(node.value, bytes) else node.value
            if v.strip().lower() in WORDS:
                word_consts = True
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in WORDS + ("pull_model", "delete_model"):
            found.append("method " + node.name)
        if isinstance(node, ast.Attribute) and node.attr in ("pull", "pull_model", "delete_model"):
            found.append("attribute " + node.attr)
    if api_prefix and word_consts:
        found.append("an /api/ prefix built next to the endpoint words")
    return found


def python_files():
    out = []
    for base, dirs, names in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
        out += [os.path.join(base, n) for n in names if n.endswith(".py")]
    return sorted(out)


class Scan(unittest.TestCase):
    def test_no_module_builds_a_model_management_request(self):
        files = python_files()
        self.assertGreater(len(files), 100)
        bad = {}
        for path in files:
            rel = os.path.relpath(path, ROOT)
            if rel in EXEMPT_TESTS:
                continue
            with open(path, encoding="utf-8") as f:
                got = findings(f.read())
            if got:
                bad[rel] = got
        self.assertEqual(bad, {})

    def test_the_scanner_bites_on_every_style_of_construction(self):
        samples = {
            "literal": 'x = "/api/' + 'pull"',
            "concatenation": 'x = "/api/" + "pull"',
            "fstring": 'x = f"{base}/api/' + 'delete"',
            "bytes": 'x = b"/api/' + 'push"',
            "percent": 'x = "/api/' + 'copy" % ()',
            "loop": 'for w in ("pull", "delete"):\n    url = "/api/" + w\n',
            "format-loop": 'for w in ["create"]:\n    url = f"/api/{w}"\n',
            "method": "class C:\n    def pull(self, name):\n        pass\n",
            "call": "client.pull('m')\n",
            "blobs": 'x = "/api/blobs/sha256:00"',
        }
        for name, src in samples.items():
            with self.subTest(style=name):
                self.assertTrue(findings(src), src)

    def test_the_scanner_passes_ordinary_code(self):
        for src in ('x = "/api/generate"', 'url = base + "/api/" + name', 'msg = "pull request"', "def create_item():\n    pass\n"):
            self.assertEqual(findings(src), [], src)

    def test_the_client_and_the_cli_expose_no_pull(self):
        from fml_local_models import bench, ollama
        self.assertFalse(hasattr(ollama.Client, "pull"))
        with self.assertRaises(SystemExit) as cm:
            bench.main(["pull", "some-model", "--url", "http://127.0.0.1:9"])
        self.assertEqual(cm.exception.code, 2)  # an unknown subcommand: argparse usage error


if __name__ == "__main__":
    unittest.main()
