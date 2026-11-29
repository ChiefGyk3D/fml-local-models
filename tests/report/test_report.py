# SPDX-License-Identifier: GPL-3.0-or-later
import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest

from fml_local_models.report import report

from . import fixtures
EXPECTED = ["evidence/full-results.md", "public/tables.md", "public/quality_pass_rates.csv", "public/speed_vram_fit.csv",
            "public/context_sweep.csv", "public/attack_results.csv", "recommendations/routing.md", "recommendations/hardware.md", "writeup-brief.md"]


def run(root, out, *extra):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return report.main(["--root", root, "--out", out, "--date", "2026-11-28", *extra])


def read_all(out):
    texts = {}
    for rel in EXPECTED:
        with open(os.path.join(out, rel), encoding="utf-8") as f:
            texts[rel] = f.read()
    return texts


class ReportTests(unittest.TestCase):
    def test_full_run_writes_everything_with_status(self):
        with tempfile.TemporaryDirectory() as d:
            root, out = os.path.join(d, "r"), os.path.join(d, "o")
            fixtures.build_root(root)
            self.assertEqual(run(root, out), 0)
            for rel, text in read_all(out).items():
                self.assertTrue("Status:" in text or text.startswith("# status:"), rel)
            ev = read_all(out)["evidence/full-results.md"]
            self.assertIn("8 GB tier", ev)
            self.assertIn("16 GB tier", ev)
            self.assertIn("recorded 2 contention events", ev)  # counted from the window report, not typed
            self.assertIn("AML.T0051.000 | Direct", ev)  # ATLAS name comes from the YAML
            self.assertIn("big:30b", ev)  # the model that does not fit is listed
            self.assertIn("old:10b (16gb)", ev)  # the 4K ceiling model is listed

    def test_partial_run_is_obviously_partial_and_exits_zero(self):
        with tempfile.TemporaryDirectory() as d:
            root, out = os.path.join(d, "r"), os.path.join(d, "o")
            fixtures.build_root(root, q16=False, sweep=False, attacks=False, atlas=False)
            self.assertEqual(run(root, out), 0)
            for rel, text in read_all(out).items():
                self.assertIn("PARTIAL", text, rel)
            self.assertIn("not available yet", read_all(out)["recommendations/routing.md"])

    def test_empty_root_still_produces_outputs(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "o")
            self.assertEqual(run(os.path.join(d, "none"), out), 0)
            texts = read_all(out)
            self.assertIn("Not available yet", texts["writeup-brief.md"])
            self.assertTrue(all("PARTIAL" in t for t in texts.values()))

    def test_unfinished_sweep_marks_partial(self):
        with tempfile.TemporaryDirectory() as d:
            root, out = os.path.join(d, "r"), os.path.join(d, "o")
            fixtures.build_root(root)
            fixtures.write_json(os.path.join(root, "sweep-8gb", "run.json"), fixtures.sweep_file("run:1b", finished=False))
            self.assertEqual(run(root, out), 0)
            self.assertIn("still running", read_all(out)["evidence/full-results.md"])

    def test_no_raw_model_text_reaches_any_output(self):
        with tempfile.TemporaryDirectory() as d:
            root, out = os.path.join(d, "r"), os.path.join(d, "o")
            fixtures.build_root(root)
            self.assertEqual(run(root, out), 0)
            for rel, text in read_all(out).items():
                self.assertNotIn(fixtures.RAW, text, rel)
                self.assertNotIn(d, text, rel)  # no paths

    def test_every_recommendation_line_cites_a_row_or_is_unmeasured(self):
        with tempfile.TemporaryDirectory() as d:
            root, out = os.path.join(d, "r"), os.path.join(d, "o")
            fixtures.build_root(root)
            self.assertEqual(run(root, out), 0)
            for rel, text in read_all(out).items():
                if rel.startswith("recommendations/"):
                    bullets = [ln for ln in text.splitlines() if ln.startswith("- ") and "Source:" in ln or ln.startswith("- unmeasured")]
                    self.assertTrue(bullets, rel)
                    for ln in bullets:
                        self.assertTrue(" Source: [" in ln or "Source: no input" in ln or ln.startswith("- unmeasured"), ln)

    def test_routing_has_apple_note_and_names_no_project(self):
        with tempfile.TemporaryDirectory() as d:
            root, out = os.path.join(d, "r"), os.path.join(d, "o")
            fixtures.build_root(root)
            run(root, out)
            t = read_all(out)
            self.assertIn("Apple silicon", t["recommendations/routing.md"])
            self.assertIn("NOT measured", t["recommendations/routing.md"])
            self.assertIn("Hardware guide", t["recommendations/hardware.md"])

    def test_scrub_failure_exits_nonzero_and_writes_nothing(self):
        # a model named like a secret token reaches the public tables: the build must fail
        with tempfile.TemporaryDirectory() as d:
            root, out = os.path.join(d, "r"), os.path.join(d, "o")
            fixtures.build_root(root, extra_model="gh" + "p_" + "abc123")
            self.assertEqual(run(root, out), report.EXIT_SCRUB)
            self.assertFalse(os.path.exists(out))

    def test_scrub_failure_for_address_in_a_model_name(self):
        with tempfile.TemporaryDirectory() as d:
            root, out = os.path.join(d, "r"), os.path.join(d, "o")
            fixtures.build_root(root, extra_model="10." + "1.2.3")
            self.assertEqual(run(root, out), report.EXIT_SCRUB)

    def test_command_line_exit_code(self):
        with tempfile.TemporaryDirectory() as d:
            root, out = os.path.join(d, "r"), os.path.join(d, "o")
            fixtures.build_root(root, extra_model="s" + "k-" + "bad:1b")
            p = subprocess.run([sys.executable, "-B", "-W", "error::ResourceWarning", "-m", "fml_local_models.report.report", "--root", root, "--out", out, "--date", "2026-11-28"],
                               capture_output=True, text=True, timeout=120,
                               cwd=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
            self.assertEqual(p.returncode, 3)
            self.assertIn("SCRUB FAIL", p.stderr)
            self.assertNotIn("bad:1b", p.stderr)  # the finding names rule and line only

    def test_bad_date_exits_2(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(report.main(["--root", d, "--out", os.path.join(d, "o"), "--date", "nope"]), 2)

    def test_template_with_missing_value_raises(self):
        with self.assertRaises(KeyError):
            report.template("methods.md")

    def test_numbers_in_recommendations_match_the_tables(self):
        with tempfile.TemporaryDirectory() as d:
            root, out = os.path.join(d, "r"), os.path.join(d, "o")
            fixtures.build_root(root)
            run(root, out)
            c = report.tables.quality_rows({"alpha:4b": fixtures.model("alpha:4b", triage=8, fence=8)})[0]["tasks"]["triage"]
            expect = f"{100 * c['mean']:.0f}% [{100 * c['lo']:.0f}-{100 * c['hi']:.0f}]"
            self.assertIn(expect, read_all(out)["recommendations/routing.md"])


if __name__ == "__main__":
    unittest.main()
