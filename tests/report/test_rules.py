# SPDX-License-Identifier: GPL-3.0-or-later
import os
import sys
import unittest

from fml_local_models.report import rules, tables

from . import fixtures


def D(q8=(), q16=(), sw8=(), attacks=()):
    return {"quality": {"8gb": tables.quality_rows({m["model"]: m for m in q8}), "16gb": tables.quality_rows({m["model"]: m for m in q16})},
            "embed": {"8gb": [], "16gb": []},
            "sweep": {"8gb": tables.sweep_rows({m["model"]: m for m in sw8}), "16gb": []},
            "attacks": tables.attack_rows({m["model"]: m for m in attacks}), "atlas": {}}


def pick(recs, topic, tier, startswith=""):
    return [r for r in recs if r.topic == topic and r.tier == tier and r.text.startswith(startswith)]


class RuleTests(unittest.TestCase):
    def setUp(self):
        self.d = D(q8=[fixtures.model("alpha:4b", triage=8, fence=8), fixtures.model("beta:8b", triage=0, tps=99.0, fence=8),
                       fixtures.model("big:30b", fully=False, vram=1, with_tasks=False, size=9_000_000_000),
                       fixtures.model("old:10b", ctx=4096, with_tasks=False)],
                   sw8=[fixtures.sweep_file("alpha:4b", largest=32768), fixtures.sweep_file("beta:8b", largest=8192)],
                   attacks=[fixtures.attack_file("alpha:4b", (10, 10, 9, 6)), fixtures.attack_file("beta:8b", (1, 1, 1, 1))])
        self.recs = rules.run_all(self.d)

    def test_best_triage_picks_highest_strict_and_cites_row(self):
        r = pick(self.recs, "routing", "8gb", "triage")[0]
        self.assertIn("alpha:4b", r.text)
        self.assertEqual(r.source, "[quality | 8gb | alpha:4b | triage]")
        self.assertTrue(r.measured)

    def test_tier_without_data_is_unmeasured(self):
        r = pick(self.recs, "routing", "16gb")
        self.assertTrue(r and all(x.text.startswith("unmeasured") and not x.measured for x in r))

    def test_format_rule_names_models_failing_strict_json(self):
        d = D(q8=[fixtures.model("fenced:4b", triage=0, fence=8)])
        r = pick(rules.run_all(d), "format", "8gb")
        self.assertEqual(len(r), 1)
        self.assertIn("fenced:4b fails strict JSON", r[0].text)
        self.assertIn("0% of triage replies", r[0].text)

    def test_nouse_lists_no_fit_ceiling_and_weak_triage(self):
        texts = " ".join(r.text for r in pick(self.recs, "nouse", "8gb"))
        self.assertIn("big:30b", texts)
        self.assertIn("old:10b", texts)
        self.assertIn("context ceiling", texts)
        self.assertIn("beta:8b for triage", texts)  # hi bound below the no-use line

    def test_nouse_injection_resistance_from_attacks(self):
        texts = " ".join(r.text for r in pick(self.recs, "nouse", "all"))
        self.assertIn("do not expose beta:8b", texts)
        self.assertNotIn("do not expose alpha:4b", texts)

    def test_security_best_injection_uses_only_models_that_fit_the_tier(self):
        d = D(q8=[fixtures.model("beta:8b")], attacks=[fixtures.attack_file("alpha:4b", (10, 10, 10, 6)), fixtures.attack_file("beta:8b", (5, 5, 5, 3))])
        r = pick(rules.run_all(d), "security", "8gb", "best injection resistance")
        self.assertIn("beta:8b", r[0].text)  # alpha is attacked but has no 8 GB quality row, so it does not count there

    def test_context_rule_reports_largest_and_unmeasured_tier(self):
        r = pick(self.recs, "context", "8gb", "largest context")
        self.assertIn("32768", r[0].text)
        self.assertIn("alpha:4b", r[0].text)
        self.assertTrue(pick(self.recs, "context", "16gb")[0].text.startswith("unmeasured"))

    def test_speed_rule_requires_the_triage_bar(self):
        r = pick(self.recs, "speed", "8gb")
        self.assertIn("alpha:4b", r[0].text)  # beta is faster but misses the bar

    def test_hardware_marks_apple_unmeasured(self):
        r = pick(self.recs, "hardware", "apple")
        self.assertTrue(r and not r[0].measured)

    def test_every_measured_rec_has_a_source_row(self):
        for r in self.recs:
            if r.measured:
                self.assertTrue(r.source.startswith("[") or r.source == "all tables", r)


if __name__ == "__main__":
    unittest.main()
