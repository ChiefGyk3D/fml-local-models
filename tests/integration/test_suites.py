# SPDX-License-Identifier: GPL-3.0-or-later
"""Integration: the newer suites through the real CLI as a subprocess (no server needed: call estimates, refusals,
and the offline analyzers). Each run writes only into its output directory and returns the documented exit code."""

import json
import os
import unittest

from fml_local_models.orchestration import shadow
from tests.integration.test_cli import CliCase


class Suites(CliCase):
    def doc_path(self):
        return os.path.join(self.out, "doc.json")

    def test_estimates_make_no_request_and_return_the_contract(self):
        cases = [
            ("roles", ["roles", "run", "--models", "a", "--estimate-calls"]),
            ("longctx", ["longctx", "--models", "a", "--estimate-calls"]),
            ("orchestration", ["orchestration", "--estimate-calls", "route", "--models", "a,b"]),
            ("attacks2", ["attacks2", "a1", "--models", "m", "--estimate-calls"]),
            ("layered", ["layered", "--workers", "w", "--checkers", "c", "--limit", "4", "--estimate-calls"]),
        ]
        for name, args in cases:
            with self.subTest(tool=name):
                # port 9 on loopback: nothing listens; an estimate must not need a server
                p = self.run_cli(*args, "--json-out", self.doc_path(), url="http://127.0.0.1:9")
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assert_contract(self.doc(), 0, "ok")
        self.assert_nothing_outside()

    def test_call_bound_above_the_cap_is_a_safety_refusal(self):
        p = self.run_cli("orchestration", "--max-calls", "1", "--out", self.out, "route", "--models", "a,b",
                         "--json-out", self.doc_path(), url="http://127.0.0.1:9")
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assert_contract(self.doc(), 3, "refused")
        p = self.run_cli("attacks2", "a1", "--models", "m", "--max-calls", "1", "--out", self.out,
                         "--json-out", os.path.join(self.out, "b.json"), url="http://127.0.0.1:9")
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assert_contract(self.doc("b.json"), 3, "refused")
        self.assert_nothing_outside()

    def test_layered_input_errors_and_sealed_refusals_exit_2(self):
        missing = os.path.join(self.out, "no-such-frozen.json")
        p = self.run_cli("layered", "--evaluate-sealed", missing, "--json-out", self.doc_path(), url="http://127.0.0.1:9")
        self.assertEqual(p.returncode, 2, p.stderr)
        d = self.doc()
        self.assert_contract(d, 2, "usage")
        p = self.run_cli("layered", "--workers", "", "--checkers", "", "--json-out", os.path.join(self.out, "b.json"))
        self.assertEqual(p.returncode, 2)
        self.assert_nothing_outside()

    def test_stability_needs_two_runs(self):
        os.makedirs(os.path.join(self.out, "one"))
        p = self.run_cli("stability", "--dirs", os.path.join(self.out, "one"), "--json-out", self.doc_path())
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assert_contract(self.doc(), 2, "usage")

    def test_shadow_analyzer_reads_a_hash_only_log(self):
        log = os.path.join(self.out, "shadow.jsonl")
        for i in range(3):
            shadow.write_record(log, "docs", "summarize", f"secret text {i}", "benign", False, False, 0.1)
        with open(log, encoding="utf-8") as f:
            self.assertNotIn("secret text", f.read())  # the text is hashed and counted, never stored
        res = os.path.join(self.out, "res")
        p = self.run_cli("shadow", "analyze", log, "--out", res, "--json-out", self.doc_path())
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assert_contract(self.doc(), 0, "ok")
        self.assertTrue(os.path.isfile(os.path.join(res, "shadow.json")))
        with open(os.path.join(res, "shadow.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f)["records"], 3)
        self.assert_nothing_outside()


if __name__ == "__main__":
    unittest.main()
