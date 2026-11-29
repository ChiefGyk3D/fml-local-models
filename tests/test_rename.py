# SPDX-License-Identifier: GPL-3.0-or-later
"""The rename script, and the guard that the placeholder name is gone from the repository."""

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "tools", "rename.py")
PLACEHOLDER_KEBAB = "llm" + "-harness"  # built from parts: this file must not carry the placeholder
PLACEHOLDER_SNAKE = "llm" + "_harness"

spec = importlib.util.spec_from_file_location("rename_tool", SCRIPT)
rename = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rename)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


class RenameTree(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="fml-rename-")
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "r")
        write(os.path.join(self.root, "old_name", "__init__.py"), "import old_name\nNAME = 'old-name'\n")
        write(os.path.join(self.root, "old-name-results", "x.txt"), "keep old-name text\n")
        write(os.path.join(self.root, "docs", "a.md"), "run old-name now; python3 -m old_name\n")
        write(os.path.join(self.root, ".git", "config"), "old-name stays in .git\n")
        with open(os.path.join(self.root, "blob.bin"), "wb") as f:
            f.write(b"\xff\xfeold-name\x00")

    def test_rewrites_text_renames_paths_and_leaves_git_and_binary_alone(self):
        res = rename.rename_tree(self.root, "old-name", "new-name")
        self.assertIn(os.path.join("docs", "a.md"), res["files_rewritten"])
        with open(os.path.join(self.root, "docs", "a.md"), encoding="utf-8") as f:
            self.assertEqual(f.read(), "run new-name now; python3 -m new_name\n")
        with open(os.path.join(self.root, "new_name", "__init__.py"), encoding="utf-8") as f:
            self.assertEqual(f.read(), "import new_name\nNAME = 'new-name'\n")
        self.assertTrue(os.path.isdir(os.path.join(self.root, "new-name-results")))
        self.assertFalse(os.path.exists(os.path.join(self.root, "old_name")))
        with open(os.path.join(self.root, ".git", "config"), encoding="utf-8") as f:
            self.assertIn("old-name", f.read())
        with open(os.path.join(self.root, "blob.bin"), "rb") as f:
            self.assertEqual(f.read(), b"\xff\xfeold-name\x00")

    def test_second_run_changes_nothing(self):
        rename.rename_tree(self.root, "old-name", "new-name")
        again = rename.rename_tree(self.root, "old-name", "new-name")
        self.assertEqual(again, {"files_rewritten": [], "renamed": []})

    def test_dry_run_touches_nothing(self):
        res = rename.rename_tree(self.root, "old-name", "new-name", dry_run=True)
        self.assertTrue(res["renamed"])
        self.assertTrue(os.path.isdir(os.path.join(self.root, "old_name")))
        with open(os.path.join(self.root, "docs", "a.md"), encoding="utf-8") as f:
            self.assertIn("old-name", f.read())

    def test_bad_names_are_refused(self):
        for old, new in (("old-name", "New_Name"), ("old-name", "-x"), ("old-name", "a--b"), ("old-name", "old-name"), ("1x", "y")):
            with self.subTest(new=new):
                with self.assertRaises(ValueError):
                    rename.rename_tree(self.root, old, new)

    def test_refuses_to_rename_onto_an_existing_path(self):
        os.makedirs(os.path.join(self.root, "new_name"))
        with self.assertRaises(FileExistsError):
            rename.rename_tree(self.root, "old-name", "new-name")

    def test_command_line_exit_codes(self):
        p = subprocess.run([sys.executable, "-B", SCRIPT, "--from", "old-name", "--to", "Bad", "--root", self.root],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)
        p = subprocess.run([sys.executable, "-B", SCRIPT, "--from", "old-name", "--to", "new-name", "--root", self.root],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)


class WholeRepository(unittest.TestCase):
    def test_a_renamed_copy_of_the_repo_still_runs(self):
        with tempfile.TemporaryDirectory(prefix="fml-copy-") as d:
            copy = os.path.join(d, "repo")
            shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".git", "__pycache__", "*-results"))
            p = subprocess.run([sys.executable, "-B", os.path.join(copy, "tools", "rename.py"), "--from", self.current_name(),
                                "--to", "zz-test-name", "--root", copy], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertTrue(os.path.isdir(os.path.join(copy, "zz_test_name")))
            env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": copy, "HOME": d}
            v = subprocess.run([sys.executable, "-B", "-m", "zz_test_name", "version"], env=env, cwd=d,
                               capture_output=True, text=True)
            self.assertEqual(v.returncode, 0, v.stderr)
            self.assertRegex(v.stdout.strip(), r"^\d+\.\d+\.\d+$")

    @staticmethod
    def current_name():
        for n in os.listdir(ROOT):
            if os.path.isfile(os.path.join(ROOT, n, "cli.py")) and os.path.isfile(os.path.join(ROOT, n, "qualify.py")):
                return n.replace("_", "-")
        raise AssertionError("package directory not found")


def placeholder_hits(root):
    """(files scanned, relative paths whose name or text carries the placeholder name)."""
    hits, scanned = [], 0
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
        for n in names + dirs:
            if PLACEHOLDER_KEBAB in n or PLACEHOLDER_SNAKE in n:
                hits.append(os.path.relpath(os.path.join(base, n), root))
        for n in names:
            try:
                with open(os.path.join(base, n), encoding="utf-8") as f:
                    text = f.read()
            except (OSError, UnicodeDecodeError):
                continue
            scanned += 1
            if PLACEHOLDER_KEBAB in text or PLACEHOLDER_SNAKE in text:
                hits.append(os.path.relpath(os.path.join(base, n), root))
    return scanned, hits


class NoPlaceholder(unittest.TestCase):
    def test_the_placeholder_name_is_gone(self):
        """After the final rename no file, path or text carries the placeholder. Skipped only while it is still the project name."""
        if os.path.isdir(os.path.join(ROOT, PLACEHOLDER_SNAKE)):
            self.skipTest("the project still uses the placeholder name")
        scanned, hits = placeholder_hits(ROOT)
        self.assertGreater(scanned, 40)
        self.assertEqual(hits, [])

    def test_the_guard_bites(self):
        with tempfile.TemporaryDirectory() as d:
            write(os.path.join(d, "clean.md"), "nothing here\n")
            self.assertEqual(placeholder_hits(d), (1, []))
            write(os.path.join(d, "x.md"), "mentions " + PLACEHOLDER_KEBAB + "\n")
            write(os.path.join(d, PLACEHOLDER_SNAKE, "m.py"), "x = 1\n")
            scanned, hits = placeholder_hits(d)
            self.assertEqual(sorted(hits), sorted(["x.md", PLACEHOLDER_SNAKE]))


if __name__ == "__main__":
    unittest.main()
