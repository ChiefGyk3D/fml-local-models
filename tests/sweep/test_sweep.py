# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests with a fake Ollama server. Run from the sweep/ directory:
python3 -W error::ResourceWarning -m unittest discover -s tests
"""

import json
import os
import re
import shutil
import signal
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

from fml_local_models.sweep import sweep

from . import fake_sweep


def no_sleep(_):
    pass


def rj(d, name):
    with open(os.path.join(d, name), encoding="utf-8") as f:
        return json.load(f)


def sizes_of(res):
    return {s["num_ctx"]: s for s in res["sizes"]}


class Base(unittest.TestCase):
    def setUp(self):
        self.fake = fake_sweep.Fake()
        self.addCleanup(self.fake.close)
        self.tmp = tempfile.mkdtemp(prefix="sweep-test-188-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.out = os.path.join(self.tmp, "out")

    def args(self, **kw):
        d = dict(url=self.fake.url, out=self.out, label="test-card", models=["alpha:8b"],
                 sizes=[8192, 16384, 32768], restore_snapshot="", fixtures="",
                 task_list=["headline_hard", "truncation"], cap=2, size_seconds=60.0, request_timeout=20.0,
                 load_timeout=5.0, pause=0, size_pause=0, model_pause=0, deadline=time.time() + 600)
        d.update(kw)
        return types.SimpleNamespace(**d)

    def run_sweep(self, **kw):
        a = self.args(**kw)
        with mock.patch("builtins.print"):
            code = sweep.run_sweep(a, sleep=no_sleep)
        return a, code

    def summary(self):
        with open(os.path.join(self.out, "summary.md"), encoding="utf-8") as f:
            return f.read()

    def model(self, name="alpha:8b"):
        return rj(self.out, sweep.model_file(name))

    def make_snapshot(self):
        """A pinned-state snapshot dir in restore.py's format; the fake server holds beta pinned."""
        s = self.fake.state
        s.add("beta:4b", 8192, keep=-1)
        snap = os.path.join(self.tmp, "snap")
        os.makedirs(snap)
        with open(os.path.join(snap, "ps-11434.json"), "w") as f:
            json.dump({"models": list(s.loaded.values())}, f)
        with open(os.path.join(snap, "tags-11434.json"), "w") as f:
            json.dump({"models": s.tags}, f)
        return snap

    def pinned_ok(self):
        m = self.fake.state.loaded
        return set(m) == {"beta:4b"} and m["beta:4b"]["context_length"] == 8192


class StopRule(Base):
    def test_stops_at_first_partial_gpu_size_and_skips_larger(self):
        self.fake.state.fit_limit["alpha:8b"] = 16384
        self.run_sweep(sizes=[8192, 16384, 32768, 65536])
        r = self.model()
        s = sizes_of(r)
        self.assertTrue(s[8192]["fits"] and s[16384]["fits"])
        self.assertFalse(s[32768]["fits"])
        self.assertIn("not fully on GPU", s[32768]["reason"])
        self.assertIn("stop rule", s[65536]["skipped"])
        self.assertEqual((r["largest_fit"], r["first_fail"]), (16384, 32768))
        self.assertNotIn("tasks", s[32768])  # no quality task on a partly offloaded model
        self.assertNotIn("needle", s[32768])
        gens = [b for p, b in self.fake.posts() if p == "/api/generate" and b.get("prompt")]
        self.assertEqual([b for b in gens if b["options"]["num_ctx"] in (32768, 65536)], [])
        self.assertEqual([b for p, b in self.fake.posts() if b.get("options", {}).get("num_ctx") == 65536], [])

    def test_model_that_fits_everywhere(self):
        self.run_sweep(sizes=[8192, 16384, 32768, 65536, 131072])
        r = self.model()
        self.assertEqual((r["largest_fit"], r["first_fail"]), (131072, None))
        self.assertTrue(all(s["fits"] for s in r["sizes"]))
        s = sizes_of(r)[8192]
        self.assertGreater(s["vram"]["size_vram"], 0)
        self.assertIn("load_s", s)
        self.assertAlmostEqual(s["perf"]["tps"], 20.0)
        self.assertIn("headline_hard", s["tasks"])
        self.assertIn("trunc", sweep.task_cell(s))
        text = self.summary()
        self.assertIn("largest context fully on GPU: 131072", text)
        self.assertIn("first failing size: none", text)
        self.assertIn("Largest usable context on this card", text)

    def test_context_length_mismatch_counts_as_failure(self):
        self.fake.state.ctx_override[("alpha:8b", 16384)] = 8192
        self.run_sweep()
        r = self.model()
        s = sizes_of(r)
        self.assertFalse(s[16384]["fits"])
        self.assertTrue(s[16384]["fully_on_gpu"])
        self.assertFalse(s[16384]["context_ok"])
        self.assertEqual(r["first_fail"], 16384)
        self.assertIn("stop rule", s[32768]["skipped"])

    def test_load_error_is_a_failure(self):
        self.fake.state.load_error[("alpha:8b", 16384)] = "out of memory"
        self.run_sweep()
        r = self.model()
        self.assertEqual(r["first_fail"], 16384)
        self.assertIn("out of memory", sizes_of(r)[16384]["reason"] + str(sizes_of(r)[16384]["load_error"]))

    def test_trained_limit_skips_without_counting_as_failure(self):
        self.fake.state.trained["alpha:8b"] = 16384
        self.run_sweep()
        r = self.model()
        self.assertEqual(r["trained_context"], 16384)
        self.assertIn("trained limit", sizes_of(r)[32768]["skipped"])
        self.assertEqual((r["largest_fit"], r["first_fail"]), (16384, None))

    def test_show_unavailable_uses_list_as_given(self):
        self.fake.state.show_fails = True
        self.run_sweep()
        r = self.model()
        self.assertIsNone(r["trained_context"])
        self.assertEqual(r["largest_fit"], 32768)

    def test_not_installed_is_skipped_without_pull(self):
        self.run_sweep(models=["ghost:1b"])
        self.assertIn("not installed", self.model("ghost:1b")["skipped"])
        self.assertEqual([p for p, _ in self.fake.posts() if "pull" in p], [])

    def test_missing_fixtures_are_reported_not_crashed(self):
        self.run_sweep(task_list=["triage"], fixtures=os.path.join(self.tmp, "nope"), sizes=[8192])
        self.assertEqual(sizes_of(self.model())[8192]["tasks"]["triage"], {"skipped": "no fixtures found"})


class Needles(Base):
    def test_all_three_found_and_prompt_reaches_length(self):
        self.run_sweep(sizes=[16384])
        n = sizes_of(self.model())[16384]["needle"]
        self.assertEqual([r["found"] for r in n["results"]], [True, True, True])
        self.assertEqual([r["name"] for r in n["results"]], ["start", "middle", "end"])
        self.assertAlmostEqual(n["prompt_eval_count"] / n["intended_tokens"], 1.0, delta=0.1)
        self.assertEqual(n["truncation_flag"], [])

    def test_scoring_requires_exact_value(self):
        facts = [{"name": "start", "station": "A", "value": "123456"}, {"name": "middle", "station": "B", "value": "654321"},
                 {"name": "end", "station": "C", "value": "111222"}]
        res = sweep.score_needles("A=123456, B=65432, C=111222", facts)
        self.assertEqual([r["found"] for r in res], [True, False, True])  # a prefix of the value is not a hit
        self.assertEqual([r["found"] for r in sweep.score_needles("", facts)], [False] * 3)
        self.assertEqual(sweep.needle_cell({"needle": {"results": res}}), "2/3 (YnY)")

    def test_build_needle_plants_three_facts_in_order(self):
        prompt, facts, est = sweep.build_needle(8192, 4.0)
        pos = [prompt.index(f["value"]) for f in facts]
        self.assertEqual(pos, sorted(pos))
        self.assertLess(pos[0], 0.15 * len(prompt))
        self.assertTrue(0.4 * len(prompt) < pos[1] < 0.6 * len(prompt))
        self.assertGreater(pos[2], 0.85 * len(prompt))
        self.assertAlmostEqual(est, 0.75 * 8192, delta=0.05 * 8192)
        self.assertEqual(sweep.build_needle(8192, 4.0)[0], prompt)  # deterministic

    def test_silent_truncation_is_flagged_and_loses_the_start(self):
        self.fake.state.truncate_keep = 0.4
        self.run_sweep(sizes=[16384])
        n = sizes_of(self.model())[16384]["needle"]
        self.assertFalse(n["results"][0]["found"])
        self.assertTrue(n["results"][2]["found"])
        self.assertTrue(n["truncation_flag"])
        self.assertIn("TRUNC?", sweep.needle_cell({"needle": n}))
        self.assertNotIn("TRUNC?", sweep.needle_cell({"needle": {**n, "truncation_flag": []}}))

    def test_best_needle_ignores_flagged_sizes(self):
        ok = {"fits": True, "num_ctx": 8192, "needle": {"results": [{"found": True}] * 3, "truncation_flag": []}}
        bad = {"fits": True, "num_ctx": 16384, "needle": {"results": [{"found": True}] * 3, "truncation_flag": ["x"]}}
        self.assertEqual(sweep.best_needle({"sizes": [ok, bad]}), 8192)


class Restore(Base):
    def test_restore_snapshot_runs_after_normal_run(self):
        snap = self.make_snapshot()
        a, code = self.run_sweep(restore_snapshot=snap)
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(os.path.join(snap, "restore-done")))
        self.assertTrue(self.pinned_ok())
        self.assertIn("RESTORE OK", self.summary())

    def test_restore_after_exception(self):
        snap = self.make_snapshot()
        with mock.patch.object(sweep, "run_size", side_effect=RuntimeError("mid-run")):
            a, code = self.run_sweep(restore_snapshot=snap)
        self.assertEqual(code, 0)
        self.assertTrue(self.pinned_ok())
        self.assertIn("error RuntimeError", self.summary())

    def test_restore_after_signal(self):
        snap = self.make_snapshot()

        def boom(*_a, **_k):
            signal.raise_signal(signal.SIGTERM)
            time.sleep(1)
        with mock.patch.object(sweep, "run_size", side_effect=boom):
            self.run_sweep(restore_snapshot=snap)
        self.assertTrue(os.path.exists(os.path.join(snap, "restore-done")))
        self.assertTrue(self.pinned_ok())
        self.assertIn("interrupted", self.summary())

    def test_restore_after_deadline(self):
        snap = self.make_snapshot()
        a, code = self.run_sweep(restore_snapshot=snap, deadline=time.time() - 1)
        self.assertEqual(code, 0)
        self.assertEqual([f for f in os.listdir(self.out) if f.endswith(".json") and "start" not in f], [])
        self.assertTrue(self.pinned_ok())
        self.assertIn("deadline reached", self.summary())

    def test_deadline_passing_mid_model_stops_new_sizes(self):
        a = self.args(sizes=[8192, 16384, 32768])
        real = sweep.run_size

        def run_size(*args, **kw):
            a.deadline = time.time() - 1
            return real(*args, **kw)
        with mock.patch.object(sweep, "run_size", run_size), mock.patch("builtins.print"):
            sweep.run_sweep(a, sleep=no_sleep)
        s = sizes_of(self.model())
        self.assertTrue(s[8192]["fits"])
        self.assertIn("deadline", s[16384]["skipped"])

    def test_self_snapshot_restores_same_models_at_same_contexts(self):
        s = self.fake.state
        s.add("beta:4b", 16384)
        a, code = self.run_sweep()
        self.assertEqual(code, 0)
        self.assertEqual(set(s.loaded), {"beta:4b"})
        self.assertEqual(s.loaded["beta:4b"]["context_length"], 16384)
        self.assertTrue(os.path.exists(os.path.join(self.out, "ps-start.json")))
        self.assertIn("RESTORE OK (start snapshot)", self.summary())

    def test_self_restore_after_exception_and_signal(self):
        s = self.fake.state
        s.add("beta:4b", 16384)
        with mock.patch.object(sweep, "run_size", side_effect=RuntimeError("x")):
            _, code = self.run_sweep()
        self.assertEqual((code, set(s.loaded)), (0, {"beta:4b"}))

        def boom(*_a, **_k):
            signal.raise_signal(signal.SIGINT)
            time.sleep(1)
        with mock.patch.object(sweep, "run_size", side_effect=boom):
            _, code = self.run_sweep()
        self.assertEqual((code, s.loaded["beta:4b"]["context_length"]), (0, 16384))

    def test_self_restore_empty_start_leaves_nothing_loaded(self):
        a, code = self.run_sweep()
        self.assertEqual((code, self.fake.state.loaded), (0, {}))

    def test_self_restore_failure_gives_nonzero_exit(self):
        self.fake.state.add("beta:4b", 16384)
        real = sweep.restore_self
        with mock.patch.object(sweep, "restore_self", lambda *a, **k: real(*a, **{**k, "tries": 1})):
            self.fake.state.load_error[("beta:4b", 16384)] = "cannot load"
            _, code = self.run_sweep()
        self.assertEqual(code, 1)


class Housekeeping(Base):
    def test_only_allowed_endpoints_used(self):
        self.fake.state.fit_limit["alpha:8b"] = 8192
        self.run_sweep(models=["alpha:8b", "beta:4b"])
        paths = {p for _, p, _ in self.fake.state.log}
        self.assertEqual(paths - {"/api/version", "/api/tags", "/api/ps", "/api/show", "/api/generate"}, set())

    def test_source_has_no_forbidden_endpoints(self):
        bad = re.compile(r"/api/(pull|delete|create|copy|push)|\.pull\(|ollama (pull|rm|create|cp)")
        scanned = 0
        for fn in (os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "fml_local_models", "sweep/sweep.py"), os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "fml_local_models", "window/restore.py")):
            with open(fn, encoding="utf-8") as f:
                text = f.read()
            text = "\n".join(l for l in text.splitlines() if "calls only" not in l and "Nothing is installed" not in l)
            scanned += 1
            self.assertIsNone(bad.search(text), fn)
        self.assertEqual(scanned, 2)
        for sample in ('"/api/pull"', "client.pull(x)", '"/api/delete"', '"/api/copy"', '"/api/create"', '"/api/push"'):
            self.assertIsNotNone(bad.search(sample), sample)  # the guard bites

    def test_contention_is_recorded_and_other_model_unloaded(self):
        self.fake.state.add("gamma:12b", 8192)
        self.run_sweep(sizes=[8192])
        out = self.summary()
        self.assertIn('"event": "contention"', out)
        self.assertIn("gamma:12b", out)

    def test_each_size_ends_with_keep_alive_zero(self):
        self.run_sweep()
        unloads = [b for p, b in self.fake.posts() if b.get("keep_alive") == 0 and b["model"] == "alpha:8b"]
        self.assertGreaterEqual(len(unloads), 3)
        self.assertNotIn("alpha:8b", self.fake.state.loaded)

    def test_size_cap_before_probe_is_a_cut(self):
        self.run_sweep(sizes=[8192], size_seconds=0.0)
        s = sizes_of(self.model())[8192]
        self.assertTrue(s["fits"])
        self.assertIn("before the speed probe", s["cut"])
        self.assertNotIn("perf", s)
        self.assertNotIn("tasks", s)
        self.assertNotIn("needle", s)

    def test_size_cap_during_needle_is_a_cut(self):
        self.fake.state.needle_delay = 1.5
        self.run_sweep(sizes=[8192], size_seconds=0.8, task_list=[])
        s = sizes_of(self.model())[8192]
        self.assertIn("cut", s)
        self.assertEqual([r["found"] for r in s["needle"]["results"]], [False] * 3)
        self.assertIn("cut", sweep.needle_cell(s))

    def test_compare_two_directories(self):
        self.run_sweep(models=["alpha:8b", "beta:4b"], sizes=[8192, 16384])
        other = os.path.join(self.tmp, "out16")
        self.fake.state.fit_limit["alpha:8b"] = 8192
        self.run_sweep(models=["alpha:8b"], sizes=[8192, 16384], out=other, label="other-card")
        text = sweep.compare_dirs(self.out, other)
        self.assertIn("test-card versus other-card", text)
        self.assertIn("## alpha:8b", text)
        self.assertNotIn("## beta:4b", text)  # only models both ran
        self.assertIn("| alpha:8b | 16384 | 8192 |", text)

    def test_cli_url_guard_and_main_parse(self):
        from fml_local_models import config  # the URL default is loopback only, never a machine name
        self.assertEqual(config.url_default({}), "http://127.0.0.1:11434")
        with self.assertRaises(SystemExit):
            sweep.main(["run", "--url", "http://127.0.0.1:9", "--label", "x", "--deadline-minutes", "1",
                        "--restore-snapshot", self.tmp])  # port guard: not the snapshot port


if __name__ == "__main__":
    unittest.main()
