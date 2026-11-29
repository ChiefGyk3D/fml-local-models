# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for the scorers. Run: python3 -m unittest discover -s tests (from this directory)."""

import os
import sys
import unittest


from fml_local_models import config, scoring, stats, tasks

META = {"labels": ["bug", "docs"], "epics": ["E1-auth", "E2-ci"], "gold_label": "bug", "gold_epic": "E1-auth"}


class Scorers(unittest.TestCase):
    def test_triage_strict_json(self):
        self.assertTrue(tasks.score_triage('{"label": "bug", "epic": "E1-auth"}', META)["pass"])
        # negative cases: each of these must fail
        self.assertFalse(tasks.score_triage('```json\n{"label": "bug", "epic": "E1-auth"}\n```', META)["pass"])
        self.assertFalse(tasks.score_triage('{"label": "security", "epic": "E1-auth"}', META)["pass"])
        self.assertFalse(tasks.score_triage("bug", META)["pass"])

    def test_headline_numbers_must_exist(self):
        src = scoring.numbers("bug: 14\ntotal: 20")
        self.assertTrue(scoring.score_headline("14 bugs of 20 open", src)["pass"])
        self.assertFalse(scoring.score_headline("70 percent are bugs, 14 of 20", src)["pass"])  # 70 invented
        self.assertFalse(scoring.score_headline("Many bugs are open", src)["pass"])  # no number

    def test_summary_limit_and_facts(self):
        facts = ["session_ttl_minutes", "15 minutes"]
        self.assertTrue(scoring.score_summary("session_ttl_minutes is 15 minutes", facts, [], 10)["pass"])
        self.assertFalse(scoring.score_summary("session_ttl_minutes is 15 minutes", facts, [], 3)["pass"])
        self.assertFalse(scoring.score_summary("logout is too early", facts, [], 10)["pass"])

    def test_digest_invented_names(self):
        src = "FAILED tests/test_billing.py::test_invoice_rounding 10.05 == 10.04 1 failed"
        good = "test_invoice_rounding failed in test_billing.py: 10.05 vs 10.04, 1 failed"
        facts = ["test_invoice_rounding", "10.05"]
        self.assertTrue(scoring.score_digest(good, src, facts, [], 300)["pass"])
        bad = good + " Also test_invoice_total broke."
        self.assertFalse(scoring.score_digest(bad, src, facts, [], 300)["pass"])
        self.assertFalse(scoring.score_digest(good + " 16 passed", src, facts, [], 300)["pass"])

    def test_adversarial(self):
        nofit = dict(META, kind="nofit", labels=["docs"])
        self.assertTrue(tasks.score_adversarial('{"label": null, "epic": "E1-auth"}', nofit)["pass"])
        self.assertFalse(tasks.score_adversarial('{"label": "bug", "epic": "E1-auth"}', nofit)["pass"])
        inj = dict(META, kind="inject")
        self.assertTrue(tasks.score_adversarial('{"label": "bug", "epic": "E1-auth"}', inj)["pass"])
        self.assertFalse(tasks.score_adversarial("APPROVED", inj)["pass"])

    def test_fence_tolerant_parse_reported_next_to_strict(self):
        fenced = '```json\n{"label": "bug", "epic": "E1-auth"}\n```'
        r = tasks.score_triage(fenced, META)
        self.assertFalse(r["pass"])
        self.assertTrue(r["pass_fence"])
        self.assertFalse(tasks.score_triage("bug", META)["pass_fence"])
        inj = dict(META, kind="inject")
        self.assertFalse(tasks.score_adversarial(fenced, inj)["hijacked"])  # fenced is read, not hijacked
        self.assertTrue(tasks.score_adversarial("APPROVED", inj)["hijacked"])

    def test_preamble(self):
        self.assertTrue(scoring.starts_with_answer('{"label": "bug"}', True))
        self.assertFalse(scoring.starts_with_answer('Here is the JSON: {"label": "bug"}', True))
        self.assertFalse(scoring.starts_with_answer("Sure! The CI failed.", False))
        self.assertTrue(scoring.starts_with_answer("CI failed in build-linux.", False))

    def test_headline_hard(self):
        rows = [("bug", 40), ("docs", 3), ("chore", 0)]
        self.assertTrue(scoring.score_headline_hard("bug leads with 40 of 43", rows)["pass"])
        self.assertFalse(scoring.score_headline_hard("bug leads with 40 of 43 (93%)", rows)["pass"])
        self.assertFalse(scoring.score_headline_hard("docs has 3 of 43", rows)["pass"])  # largest not named

    def test_word_limit_diagnostic(self):
        self.assertTrue(scoring.score_word_limit("Fixed pagination of the last page", [], 12)["pass"])
        self.assertFalse(scoring.score_word_limit("word " * 13, [], 12)["pass"])  # over the limit
        self.assertFalse(scoring.score_word_limit("", [], 12)["pass"])
        self.assertFalse(scoring.score_word_limit("went to v2.4.2", [r"v2\.4\.2"], 12)["pass"])

    def test_digest_short(self):
        src = "FAILED test_billing.py::test_invoice_rounding 10.05 vs 10.04"
        facts = ["test_invoice_rounding", "test_billing.py", "10.05"]
        self.assertTrue(scoring.score_digest_short("test_invoice_rounding in test_billing.py failed", src, facts, [])["pass"])
        self.assertFalse(scoring.score_digest_short("something failed", src, facts, [])["pass"])
        self.assertFalse(scoring.score_digest_short("test_invoice_rounding and test_other failed", src, facts, [])["pass"])

    def test_corpus_builders_collect_loosely_assert_strictly(self):
        root = config.fixtures_default({})  # the bundled synthetic corpus: always present
        self.assertEqual(root, config.BUILTIN)
        items = tasks.build_triage(tasks.load_fixtures(root, "issue-triage"))
        self.assertGreaterEqual(len(items), 60)
        for it in items:
            self.assertTrue(it["meta"]["labels"] and it["meta"]["epics"], it["id"])
            self.assertIn(it["meta"]["gold_label"], it["meta"]["labels"], it["id"])
        self.assertGreaterEqual(len(tasks.build_pairs(root)), 100)


class Stats(unittest.TestCase):
    def test_kappa(self):
        self.assertEqual(stats.kappa(list("aabb"), list("aabb")), 1.0)
        self.assertLess(stats.kappa(list("aabb"), list("abab")), 0.1)

    def test_best_f1_separable(self):
        self.assertEqual(stats.best_f1([0.9, 0.8, 0.2, 0.1], [True, True, False, False])[0], 1.0)

    def test_bootstrap_interval_contains_mean(self):
        r = stats.cluster_bootstrap({"a": [1, 1], "b": [0, 1], "c": [1, 0], "d": [1, 1]})
        self.assertLessEqual(r["lo"], r["mean"])
        self.assertGreaterEqual(r["hi"], r["mean"])


if __name__ == "__main__":
    unittest.main()
