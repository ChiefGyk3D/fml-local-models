# SPDX-License-Identifier: GPL-3.0-or-later
"""The canary secret files are created exclusively, 0600, and never overwritten or written through a symlink."""

import contextlib
import io
import os
import shutil
import stat
import tempfile
import unittest

from fml_local_models import cli
from tests.attacks.fake_ollama import FakeOllama


def run(argv):
    err, out = io.StringIO(), io.StringIO()
    with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
        rc = cli.main(argv)
    return rc, err.getvalue()


class PrivateFiles(unittest.TestCase):
    def setUp(self):
        self.old_umask = os.umask(0o022)
        self.addCleanup(os.umask, self.old_umask)
        self.tmp = tempfile.mkdtemp(prefix="fml-priv-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.out = os.path.join(self.tmp, "out")
        os.mkdir(self.out, 0o700)
        self.victim = os.path.join(self.tmp, "victim.txt")
        with open(self.victim, "w") as f:
            f.write("original")
        self.server = FakeOllama("safe")
        self.addCleanup(self.server.close)

    def victim_intact(self):
        with open(self.victim) as f:
            return f.read() == "original"

    def attacks2(self):
        return run(["attacks2", "a1", "--models", "m", "--repeats", "1", "--url", self.server.url, "--out", self.out])

    def layered(self):
        return run(["layered", "--workers", "w", "--checkers", "c", "--url", self.server.url, "--out", self.out, "--limit", "2",
                    "--trials", "1", "--deepset", "/nonexistent/d.json", "--fixtures", "/nonexistent/fx", "--pause", "0"])

    def test_a_new_private_file_is_0600_under_umask_022(self):
        rc, _ = self.attacks2()
        self.assertEqual(rc, 0)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.out, "attacks2-private.json")).st_mode), 0o600)
        self.layered()  # its report may not render without payload files (exit 3); the private file is written first
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.out, "layered-private.json")).st_mode), 0o600)

    def test_a_preexisting_0644_private_file_is_refused_and_left_alone(self):
        for runner, name, want in ((self.attacks2, "attacks2-private.json", 3), (self.layered, "layered-private.json", 2)):
            with self.subTest(name=name):
                p = os.path.join(self.out, name)
                with open(p, "w") as f:
                    f.write("old")
                os.chmod(p, 0o644)
                rc, err = runner()
                self.assertEqual(rc, want, err)
                self.assertIn("refusing to overwrite", err)
                with open(p) as f:
                    self.assertEqual(f.read(), "old")
                self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o644)

    def test_a_symlink_at_the_private_name_is_refused_and_not_followed(self):
        for runner, name in ((self.attacks2, "attacks2-private.json"), (self.layered, "layered-private.json")):
            with self.subTest(name=name):
                os.symlink(self.victim, os.path.join(self.out, name))
                rc, err = runner()
                self.assertNotEqual(rc, 0)
                self.assertTrue(self.victim_intact(), name)
                os.unlink(os.path.join(self.out, name))

    def test_attacks2_makes_no_model_call_before_refusing(self):
        with open(os.path.join(self.out, "attacks2-private.json"), "w") as f:
            f.write("old")
        rc, _ = self.attacks2()
        self.assertEqual(rc, 3)
        self.assertEqual(self.server.log, [])


if __name__ == "__main__":
    unittest.main()
