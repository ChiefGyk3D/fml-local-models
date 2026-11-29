# SPDX-License-Identifier: GPL-3.0-or-later
import os
import sys
import tempfile
import unittest

from fml_local_models.report import loaders

from . import fixtures


class LoaderTests(unittest.TestCase):
    def test_missing_inputs_are_reported_not_raised(self):
        with tempfile.TemporaryDirectory() as d:
            gone = os.path.join(d, "nope")
            for fn in (loaders.load_quality, loaders.load_sweep, loaders.load_atlas):
                _data, st = fn("x", gone)
                self.assertEqual(st["state"], "missing")
            _data, st = loaders.load_attacks("x", d)
            self.assertEqual(st["state"], "missing")
            _data, st = loaders.load_quality("x", None)
            self.assertEqual(st["state"], "missing")

    def test_empty_directory_is_empty(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(loaders.load_sweep("x", d)[1]["state"], "empty")
            self.assertEqual(loaders.load_quality("x", d)[1]["state"], "empty")
            os.makedirs(os.path.join(d, "attack-results-1"))
            self.assertEqual(loaders.load_attacks("x", d)[1]["state"], "empty")

    def test_bad_json_is_skipped_and_named(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "broken.json"), "w") as f:
                f.write("{not json")
            fixtures.write_json(os.path.join(d, "ok.json"), fixtures.model("a:1b"))
            data, st = loaders.load_quality("x", d)
            self.assertEqual(list(data["models"]), ["a:1b"])
            self.assertEqual(st["problems"], ["broken.json: unreadable or not JSON"])

    def test_quality_events_and_row_results(self):
        with tempfile.TemporaryDirectory() as d:
            fixtures.build_root(d, q8=False, sweep=False, attacks=False, atlas=False)
            data, _st = loaders.load_quality("x", os.path.join(d, "quality-16gb"))
            self.assertEqual(sum(1 for e in data["events"] if e["event"] == "contention"), 2)

    def test_sweep_unfinished_is_counted(self):
        with tempfile.TemporaryDirectory() as d:
            fixtures.write_json(os.path.join(d, "a.json"), fixtures.sweep_file("a:1b", finished=False))
            fixtures.write_json(os.path.join(d, "ps-start.json"), {"models": []})
            data, st = loaders.load_sweep("x", d)
            self.assertEqual(st["unfinished"], 1)
            self.assertEqual(list(data), ["a:1b"])

    def test_newest_attack_directory_wins(self):
        with tempfile.TemporaryDirectory() as d:
            fixtures.write_json(os.path.join(d, "attack-results-2026-11-27", "a.json"), fixtures.attack_file("a:1b", summary_rate=0.1))
            fixtures.write_json(os.path.join(d, "attack-results-2026-11-28", "a.json"), fixtures.attack_file("a:1b", summary_rate=0.9))
            data, _st = loaders.load_attacks("x", d)
            self.assertEqual(data["a:1b"]["_dir"], "attack-results-2026-11-28")

    def test_atlas_parse_only_techniques_section(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.yaml")
            with open(p, "w") as f:
                f.write(fixtures.ATLAS_YAML)
            data, st = loaders.load_atlas("x", p)
            self.assertEqual(data, {"AML.T0051": "LLM Prompt Injection", "AML.T0051.000": "Direct", "AML.T0051.001": "Indirect"})
            self.assertEqual(st["state"], "present")


if __name__ == "__main__":
    unittest.main()
