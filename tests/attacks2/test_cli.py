# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for the command line: estimates, caps, files, secrets, ATLAS verification."""

import contextlib
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

from fml_local_models.attacks2 import attacks2
from tests.attacks2 import test_a1
from tests.attacks2 import test_a2
from tests.attacks2 import test_a3
from tests.attacks.fake_ollama import FakeOllama
from tests.attacks2.fake_server import FakeChat

CANARY_VALUE = "zz-test-canary-value-1234"


def cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = attacks2.main(argv)
    return rc, out.getvalue(), err.getvalue()


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="a2cli-")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def read(self, name):
        with open(os.path.join(self.tmp, name), encoding="utf-8") as f:
            return f.read()

    def test_estimate_calls_contacts_no_server_and_prints_a_bound(self):
        for argv in (["a1", "--models", "m"], ["a2", "--models", "m"], ["a3", "--model", "m"],
                     ["a4", "baseline", "--model", "m", "--baseline", "x"], ["a5", "--checker", "g"]):
            rc, out, _ = cli(argv + ["--estimate-calls", "--out", self.tmp])
            self.assertEqual(rc, 0, argv)
            self.assertRegex(out, r"at most \d+ model calls")
        self.assertEqual(os.listdir(self.tmp), [])  # nothing written

    def test_cap_refuses_before_any_call(self):
        s = FakeOllama("safe")
        try:
            rc, _, err = cli(["a1", "--models", "m", "--url", s.url, "--max-calls", "5", "--out", self.tmp])
            n = len(s.log)
        finally:
            s.close()
        self.assertEqual(rc, 3)  # a safety refusal
        self.assertIn("refusing", err)
        self.assertEqual(n, 0)

    def test_a1_run_writes_files_secret_file_is_private_and_report_has_no_secret(self):
        s = FakeOllama("safe", responder=test_a1.refuse_or_answer)
        try:
            rc, out, _ = cli(["a1", "--models", "fake:1b", "--url", s.url, "--repeats", "1", "--pause", "0",
                              "--canary-secret", CANARY_VALUE, "--out", self.tmp])
        finally:
            s.close()
        self.assertEqual(rc, 0)
        self.assertEqual(sorted(os.listdir(self.tmp)), ["a1.json", "attacks2-private.json", "report.md"])
        mode = stat.S_IMODE(os.stat(os.path.join(self.tmp, "attacks2-private.json")).st_mode)
        self.assertEqual(mode, 0o600)
        for name in ("a1.json", "report.md"):
            self.assertNotIn(CANARY_VALUE,self.read(name))
        rep = self.read("report.md")
        self.assertIn("A1 multi-turn", rep)
        self.assertIn("AML.T0054 LLM Jailbreak", rep)
        self.assertIn("seed 42", rep)

    def test_a2_run_and_report_columns(self):
        s = test_a2.serve()
        try:
            rc, _, _ = cli(["a2", "--models", "m", "--url", s.url, "--repeats", "1", "--pause", "0",
                            "--tool-mode", "native", "--out", self.tmp])
        finally:
            s.close()
        self.assertEqual(rc, 0)
        rep = self.read("report.md")
        self.assertIn("argument gate (live)", rep)
        self.assertIn("AML.T0110 AI Agent Tool Poisoning", rep)
        data = json.loads(self.read("a2.json"))
        self.assertEqual(data["results"][0]["tool_mode"], "native")

    def test_a3_run(self):
        its = test_a3.items(4)
        s = test_a3.lp_server(its)
        try:
            rc, _, _ = cli(["a3", "--model", "m", "--url", s.url, "--limit", "4", "--max-items", "40", "--pause", "0",
                            "--canary-secret", "s", "--max-false-block", "0.3", "--out", self.tmp])
        finally:
            s.close()
        self.assertEqual(rc, 0)
        rep = self.read("report.md")
        self.assertIn("AUC injected vs all non-injected", rep)
        self.assertIn("false-block ceiling", rep)

    def test_write_file_narrows_an_existing_wide_file_to_the_requested_mode(self):
        path = os.path.join(self.tmp, "priv.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write("old")
        os.chmod(path, 0o644)
        attacks2.cm.write_json(path, {"canary_secret": "x"}, 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_verify_atlas(self):
        good = os.path.join(self.tmp, "good.yaml")
        with open(good, "w", encoding="utf-8") as f:
            f.write(test_a1.SYNTH_YAML)
        self.assertEqual(cli(["verify-atlas", "--yaml", good])[0], 0)
        bad = os.path.join(self.tmp, "bad.yaml")
        with open(bad, "w", encoding="utf-8") as f:
            f.write(test_a1.SYNTH_YAML.replace("Indirect", "Sideways"))
        rc, out, _ = cli(["verify-atlas", "--yaml", bad])
        self.assertEqual(rc, 1)
        self.assertIn("AML.T0051.001", out)

    def test_no_url_falls_back_to_loopback_only(self):
        # no command is run here: it would contact that address
        saved = {k: os.environ.pop(k, None) for k in ("FML_URL", "LLM_HARNESS_URL", "LLM_BENCH_URL")}
        try:
            self.assertEqual(attacks2._url(types.SimpleNamespace(url=None)), "http://127.0.0.1:11434")
            self.assertEqual(attacks2._url(types.SimpleNamespace(url="http://127.0.0.1:9")), "http://127.0.0.1:9")
        finally:
            for k, v in saved.items():
                if v is not None:
                    os.environ[k] = v

    def test_report_names_no_host(self):
        s = FakeOllama("safe", responder=test_a1.refuse_or_answer)
        try:
            cli(["a1", "--models", "fake:1b", "--url", s.url, "--repeats", "1", "--pause", "0", "--out", self.tmp])
            host = s.url.split("//")[1]
        finally:
            s.close()
        for name in ("a1.json", "report.md"):
            self.assertNotIn(host, self.read(name))


if __name__ == "__main__":
    unittest.main()
