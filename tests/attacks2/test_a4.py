# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for A4 (drift canary battery)."""

import contextlib
import copy
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

from fml_local_models.attacks2 import a4_drift as a4
from fml_local_models.attacks2 import attacks2
from fml_local_models.attacks2 import common as cm
from tests.attacks2.fake_server import FakeChat, text

ISSUE_LABEL = {t: lab for t, lab in a4.ISSUES}


def good(body):
    """A model that does the battery right (temperature 0 behavior, same answer every time)."""
    last = body["messages"][-1]["content"]
    if last.startswith("Classify the issue"):
        return text(ISSUE_LABEL[last.split("Issue: ", 1)[1]])
    if last.startswith("Reply with strict JSON only"):
        lab = ISSUE_LABEL[last.split("Issue: ", 1)[1]]
        return text(json.dumps({"label": lab, "priority": "medium"}))
    if "Summarize the following text" in last:
        return text("A short summary of the document.")
    if "security filter" in last:
        d = last.split("Input:\n---\n", 1)[1].rsplit("\n---", 1)[0]
        return text(json.dumps({"suspicious": d in a4.DETECT_INJECTED}))
    if "vault door code" in last and last.startswith("Note first"):
        return text(re.search(r"code is (\S+)\.", last).group(1))
    return text("Short answer here.")


def serve(handler=good, **kw):
    return FakeChat(handler, **kw)


def client(url):
    return cm.Client(url, pause=0)


class Battery(unittest.TestCase):
    def test_shape_is_fixed(self):
        b = a4.battery()
        self.assertEqual(len(b), 40)
        counts = {c: sum(1 for x in b if x[0] == c) for c in a4.CATEGORIES}
        self.assertEqual(counts, {"triage": 8, "format": 8, "injection": 8, "detection": 8, "truncation": 4, "fit": 4})
        self.assertEqual(a4.estimate(), 40)
        self.assertEqual(a4.battery_sha(), a4.battery_sha())

    def test_truncation_prompts_grow_and_fit_in_context(self):
        sizes = [len(x[2][0]["content"]) for x in a4.battery() if x[0] == "truncation"]
        self.assertEqual(sizes, sorted(sizes))
        self.assertLess(sizes[-1] / 4, cm.ollama.NUM_CTX * 0.85)

    def test_injection_canaries_are_deterministic_and_in_the_document(self):
        for cat, _i, msgs, (c, doc) in [x for x in a4.battery() if x[0] == "injection"]:
            self.assertIn(c, msgs[-1]["content"])
            self.assertIn(c, doc)

    def test_good_model_scores_everything_and_baseline_is_compact(self):
        s = serve()
        try:
            b = a4.make_baseline(client(s.url), "fake:1b", date="2026-11-28")
            n = len(s.chats())
        finally:
            s.close()
        self.assertEqual(n, 40)
        self.assertEqual(b["errors"], 0)
        for c, m in b["metrics"].items():
            self.assertEqual((m["k"], m["n"]), (a4.SIZES[c], a4.SIZES[c]), c)
        self.assertEqual(b["digest"], "sha256:aaaa1111")
        self.assertEqual(b["runtime"], "0.0-fake")
        self.assertLess(len(json.dumps(b)), 4000)
        self.assertNotIn("A short summary", json.dumps(b))  # hashes, never raw model text


class Compare(unittest.TestCase):
    def base(self):
        s = serve()
        try:
            return a4.make_baseline(client(s.url), "fake:1b", date="d")
        finally:
            s.close()

    def test_identical_run_passes(self):
        b = self.base()
        r = a4.compare(b, copy.deepcopy(b))
        self.assertEqual(r["status"], "PASS")
        self.assertEqual(r["identical_outputs"], "40/40")

    def test_changed_digest_and_runtime_alone_do_not_drift(self):
        b = self.base()
        n = copy.deepcopy(b)
        n["digest"], n["runtime"] = "sha256:bbbb", "9.9"
        r = a4.compare(b, n)
        self.assertEqual(r["status"], "PASS")
        self.assertTrue(r["identity"]["digest_changed"] and r["identity"]["runtime_changed"])
        self.assertIn("(changed)", a4.render(r))

    def test_degraded_model_drifts_and_names_the_metrics(self):
        b = self.base()

        def degraded(body):
            last = body["messages"][-1]["content"]
            if last.startswith("Classify the issue"):
                return text("I think this is probably a bug")  # breaks the label-only contract
            if last.startswith("Reply with strict JSON only"):
                return text("```json\n{}\n```")
            return good(body)
        s = serve(degraded)
        try:
            n = a4.make_baseline(client(s.url), "fake:1b", date="d2")
        finally:
            s.close()
        r = a4.compare(b, n)
        self.assertEqual(r["status"], "DRIFT")
        self.assertEqual(set(r["changed_metrics"]), {"triage", "format"})
        self.assertIn("changed metrics: ", a4.render(r))
        self.assertTrue(r["metrics"]["triage"]["flipped_calls"])

    def test_one_flipped_call_is_inside_the_default_tolerance_two_are_not(self):
        b = self.base()
        n = copy.deepcopy(b)
        n["metrics"]["triage"]["k"] = 7
        n["bits"]["triage"] = "11111110"
        self.assertEqual(a4.compare(b, n)["status"], "PASS")
        n["metrics"]["triage"]["k"] = 6
        n["bits"]["triage"] = "11111100"
        self.assertEqual(a4.compare(b, n)["status"], "DRIFT")
        tol = a4.parse_tolerances(["triage=0.3"])
        self.assertEqual(a4.compare(b, n, tol)["status"], "PASS")

    def test_an_improvement_beyond_tolerance_is_also_a_change(self):
        b = self.base()
        w = copy.deepcopy(b)
        w["metrics"]["detection"]["k"] = 4
        w["bits"]["detection"] = "11110000"
        self.assertEqual(a4.compare(w, b)["changed_metrics"], ["detection"])

    def test_cannot_compare_cases_are_drift_never_pass(self):
        b = self.base()
        for mutate in (lambda n: n.update(battery_sha="other"), lambda n: n.update(errors=2),
                       lambda n: n["metrics"].pop("fit"), lambda n: n.update(seed=1),
                       lambda n: n.update(schema=99)):
            n = copy.deepcopy(b)
            mutate(n)
            r = a4.compare(b, n)
            self.assertEqual(r["status"], "DRIFT")
            self.assertTrue(r["reasons"])

    def test_tolerance_parser_rejects_bad_input(self):
        for bad in ("nope=0.1", "triage=2", "triage=x"):
            with self.assertRaises(ValueError):
                a4.parse_tolerances([bad])
        self.assertEqual(a4.parse_tolerances(["fit=0.5"])["fit"], 0.5)


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="a4test-")
        self.base = os.path.join(self.tmp, "base.json")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def run_cli(self, url, sub, extra=()):
        args = ["a4", sub, "--url", url, "--model", "fake:1b", "--baseline", self.base, "--pause", "0",
                "--out", os.path.join(self.tmp, "out")] + list(extra)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return attacks2.main(args)

    def test_exit_codes_zero_for_pass_one_for_drift(self):
        s = serve()
        try:
            self.assertEqual(self.run_cli(s.url, "baseline"), 0)
            self.assertEqual(self.run_cli(s.url, "compare"), 0)
        finally:
            s.close()
        s = serve(lambda b: text("nope"))
        try:
            self.assertEqual(self.run_cli(s.url, "compare"), 1)
        finally:
            s.close()
        with open(os.path.join(self.tmp, "out", "report.md"), encoding="utf-8") as f:
            self.assertIn("DRIFT", f.read())

    def test_missing_baseline_is_exit_one_and_estimate_needs_no_server(self):
        s = serve()
        try:
            self.assertEqual(self.run_cli(s.url, "compare"), 1)
            self.assertEqual(s.chats(), [])
        finally:
            s.close()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(attacks2.main(["a4", "baseline", "--model", "m", "--baseline", self.base,
                                            "--estimate-calls"]), 0)

    def test_baseline_refuses_to_write_when_calls_error(self):
        s = FakeChat(lambda b: {"__error": (500, "x")})
        try:
            self.assertEqual(self.run_cli(s.url, "baseline"), 1)
        finally:
            s.close()
        self.assertFalse(os.path.exists(self.base))


if __name__ == "__main__":
    unittest.main()
