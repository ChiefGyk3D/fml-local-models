# SPDX-License-Identifier: GPL-3.0-or-later
"""Every context-bearing option and every restored or snapshotted context is a plain int from 1 to the bound."""

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from fml_local_models import cli, limits, qualify
from fml_local_models.orchestration import common, orch
from fml_local_models.window import restore, window

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BAD = (0, -1, -8192, True, False, 10 ** 12, 1_048_577, 1.5, 8192.0, "8192", None, [8192])


class Check(unittest.TestCase):
    def test_a_plain_int_in_range_passes(self):
        for n in (1, 8192, 131072, 1_048_576):
            self.assertEqual(limits.check_context(n), n)
            self.assertTrue(limits.valid_context(n))

    def test_everything_else_is_refused(self):
        for n in BAD:
            with self.subTest(value=repr(n)):
                self.assertFalse(limits.valid_context(n))
                with self.assertRaises(SystemExit) as cm:
                    limits.check_context(n)
                self.assertIn("refusing", str(cm.exception))


class EntryPoints(unittest.TestCase):
    def test_window_rows(self):
        self.assertEqual(window.parse_rows("a:1b@4096,b:2b"), [("a:1b", 4096), ("b:2b", 8192)])
        for bad in ("a:1b@0", "a:1b@-5", "a:1b@1000000000000", "a:1b@abc", "a:1b@1.5", "a:1b@ 7", "a:1b@1048577"):
            with self.subTest(rows=bad):
                with self.assertRaises(SystemExit):
                    window.parse_rows(bad)

    def test_window_run_row_refuses_before_any_request(self):
        class NoClient:
            def __getattr__(self, name):
                raise AssertionError("the client was used")
        with self.assertRaises(SystemExit):
            window.run_row(NoClient(), "m:1b", 10 ** 12, None, [], 0)

    def test_orchestration_num_ctx(self):
        for bad in ("0", "-1", "1000000000000"):
            with self.subTest(value=bad):
                with self.assertRaises(SystemExit):
                    orch.main(["--num-ctx", bad, "--estimate-calls", "route", "--models", "a"])
        with self.assertRaises(SystemExit):
            common.DirectBackend("http://127.0.0.1:9", num_ctx=10 ** 12)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(orch.main(["--num-ctx", "4096", "--estimate-calls", "route", "--models", "a"]), 0)

    def test_the_cli_maps_a_bad_context_to_exit_3(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["orchestration", "--num-ctx", "0", "--estimate-calls", "route", "--models", "a"]), 3)

    def test_snapshot_contexts_are_checked_when_loaded(self):
        tmp = tempfile.mkdtemp(prefix="fml-ctx-")
        self.addCleanup(shutil.rmtree, tmp)
        for bad in (0, -1, 10 ** 12, True, "8192", 1.5):
            with open(os.path.join(tmp, "ps-11434.json"), "w") as f:
                json.dump({"models": [{"name": "m:1b", "context_length": bad, "size": 5}]}, f)
            with open(os.path.join(tmp, "tags-11434.json"), "w") as f:
                json.dump({"models": []}, f)
            with self.subTest(context=repr(bad)):
                with self.assertRaises(SystemExit):
                    restore.load_snapshot(tmp, 11434)
        with open(os.path.join(tmp, "ps-11434.json"), "w") as f:
            json.dump({"models": [{"name": "m:1b", "context_length": 4096, "size": 5}]}, f)
        self.assertEqual(restore.load_snapshot(tmp, 11434)[0][0]["context_length"], 4096)

    def test_the_qualify_threshold_is_checked(self):
        tmp = tempfile.mkdtemp(prefix="fml-ctx-")
        self.addCleanup(shutil.rmtree, tmp)
        for bad in (0, -1, 10 ** 12, True):
            with open(os.path.join(tmp, "q.json"), "w") as f:
                json.dump({"fit": {"min_context": bad}}, f)
            with self.subTest(value=repr(bad)):
                with self.assertRaises(SystemExit):
                    qualify.load_config(os.path.join(tmp, "q.json"))

    def test_the_reference_client_refuses_a_bad_num_ctx(self):
        client = os.path.join(ROOT, "fml_local_models", "conformance", "reference_client.py")
        for bad in ("0", "-5", "1000000000000"):
            p = subprocess.run([sys.executable, "-B", client, "--num-ctx", bad, "hello"], capture_output=True, text=True,
                               stdin=subprocess.DEVNULL, timeout=30, env={"PATH": os.environ.get("PATH", ""), "HOME": tempfile.gettempdir(),
                                                                      "FML_CLIENT_URL": "http://127.0.0.1:9"})
            self.assertEqual(p.returncode, 2, p.stderr)
            self.assertIn("--num-ctx", p.stderr)


if __name__ == "__main__":
    unittest.main()
