# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for the conformance suite. Only loopback fakes are contacted; nothing real is."""

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import time
import unittest
from pathlib import Path

from fml_local_models.conformance import conformance as C
from fml_local_models.conformance.fakeollama import FakeOllama


def failed(results):
    return [r["check"] for r in results if not r["pass"]]


class Cases(unittest.TestCase):
    """Every case passes against the reference client, and each result carries an observed value."""

    def check_case(self, name):
        res = C.CASES[name](C.DEFAULT_CLIENT)
        self.assertGreater(len(res), 0, "a case that collects nothing proves nothing")
        self.assertEqual(failed(res), [])
        self.assertTrue(all(r["observed"] for r in res))
        return res

    def test_fence(self):
        res = {r["check"]: r for r in self.check_case("fence")}
        f = res["fence.fenced.finding_consistent"]["observed"]
        # the documented finding: the client hands the fence back, strict json.loads fails, a tolerant parse works
        self.assertTrue(f["fence_passed_through"])
        self.assertFalse(f["strict_ok"])
        self.assertTrue(res["fence.fenced.fence_tolerant_parse"]["observed"]["fence_tolerant_ok"])
        self.assertTrue(res["fence.plain.strict_ok"]["pass"])  # control: unfenced reply parses strictly

    def test_truncation(self):
        self.check_case("truncation")

    def test_busy(self):
        self.check_case("busy")

    def test_parity(self):
        self.check_case("parity")

    def test_context(self):
        self.check_case("context")

    def test_think_temperature(self):
        res = {r["check"]: r for r in self.check_case("think_temperature")}
        self.assertIsNone(res["temperature.only_num_ctx_in_options"]["observed"]["temperature_sent"])

    def test_timeouts(self):
        self.check_case("timeouts")

    def test_no_leaks(self):
        self.check_case("no_leaks")

    def test_concurrency(self):
        self.check_case("concurrency")

    def test_run_offline_lists_every_case(self):
        names = {r["case"] for r in C.run_offline(only=["fence", "parity"])}
        self.assertEqual(names, {"fence", "parity"})


class FakeServer(unittest.TestCase):
    def test_close_joins_and_releases_the_port(self):
        f = FakeOllama(delay=30)
        t = f.thread
        self.assertTrue(t.is_alive())
        f.close()
        self.assertFalse(t.is_alive())
        with self.assertRaises(OSError):
            import urllib.request
            urllib.request.urlopen(f.url + "/api/ps", timeout=1)

    def test_sandbox_refuses_a_non_loopback_url(self):
        class NotLoopback:
            url = "http://198.51.100.5:11434"
        with C.Sandbox() as sb:
            with self.assertRaises(AssertionError):
                sb.env(NotLoopback())

    def test_sandbox_removes_only_its_directory(self):
        with C.Sandbox() as sb:
            root = sb.root
            self.assertTrue(root.is_dir())
        self.assertFalse(root.exists())
        self.assertTrue(C.SCRATCH_BASE.is_dir())


class RevertProof(unittest.TestCase):
    """Each guard in a scratch copy of the reference client is removed once; the matching case must go red."""

    def mutated(self, old, new):
        src = C.DEFAULT_CLIENT.read_text()
        self.assertEqual(src.count(old), 1, "the mutation target must exist exactly once")
        C.SCRATCH_BASE.mkdir(parents=True, exist_ok=True)
        d = Path(__import__("tempfile").mkdtemp(prefix="fml-mut-", dir=C.SCRATCH_BASE))
        self.addCleanup(shutil.rmtree, d, True)
        p = d / "client.py"
        p.write_text(src.replace(old, new))
        return p

    def red(self, case, old, new, expect):
        res = C.CASES[case](self.mutated(old, new))
        bad = failed(res)
        self.assertIn(expect, bad, f"{expect} stayed green with the guard removed (red: {bad})")

    def test_truncation_guard(self):
        self.red("truncation", "if guard_on and (at_cut or short):", "if False and (at_cut or short):",
                 "truncation.server_cut_flagged")

    def test_input_cap(self):
        self.red("truncation", "if over and not a.force_size:", "if False and not a.force_size:",
                 "truncation.over_cap_refused")

    def test_overflow_routing(self):
        self.red("busy", 'if ov and time.time() - start >= ov.get("busy_wait_s", 0):',
                 'if False and time.time() - start >= ov.get("busy_wait_s", 0):', "busy.overflow_routes")

    def test_overflow_off_switches(self):
        self.red("busy", 'elif a.no_overflow or os.environ.get("FML_CLIENT_OVERFLOW") == "0" or a.model != ov.get("model"):',
                 'elif False:', "busy.no_overflow_flag_75")

    def test_loaded_context(self):
        self.red("context", "ctx = int(loaded) if loaded else a.num_ctx",
                 "ctx = a.num_ctx or (int(loaded) if loaded else None)", "context.config_value_sent_not_declared")

    def test_think_false(self):
        self.red("think_temperature",
                 '        body = {"model": a.model, "prompt": prompt, "stream": False, "think": a.think, "options": {"num_ctx": ctx}}',
                 '        body = {"model": a.model, "prompt": prompt, "stream": False, "think": True, "options": {"num_ctx": ctx}}',
                 "think.false_by_default")

    def test_request_timeout(self):
        self.red("timeouts", "_OPENER.open(req, timeout=timeout)", "_OPENER.open(req)",
                 "timeout.hung_server_bounded")

    def test_stderr_never_carries_the_prompt(self):
        self.red("no_leaks", "is the network up?", "{prompt[:40]}", "leaks.refused")

    def test_admission_gate(self):
        self.red("concurrency", 'if len(ls) >= MAX_CONCURRENT:', "if False:", "concurrency.no_wait_ok_or_75")

    def test_overflow_request_shape(self):
        self.red("parity", 'obody["format"] = "json"', "pass", "parity.same_request_shape")

    def test_fence_measurement_bites(self):
        # a client that strips fences changes the observed finding: the case measures, it does not assume
        p = self.mutated("answer = answer.strip()",
                         'answer = answer.strip().removeprefix("```json").removesuffix("```").strip()')
        res = {r["check"]: r for r in C.case_fence(p)}
        self.assertFalse(res["fence.fenced.finding_consistent"]["observed"]["fence_passed_through"])
        self.assertTrue(res["fence.fenced.finding_consistent"]["observed"]["strict_ok"])


class BenchProcessGuard(unittest.TestCase):
    def spawn(self, script):
        d = C.SCRATCH_BASE / f"fml-proc-{os.getpid()}-{script.replace('.', '_')}"
        d.mkdir(parents=True, exist_ok=True)
        self.addCleanup(shutil.rmtree, d, True)
        (d / script).write_text("import time\ntime.sleep(60)\n")
        py = shutil.which("python3")
        p = subprocess.Popen([py, "-B", str(d / script)], stdin=subprocess.DEVNULL)
        self.addCleanup(lambda: (p.kill(), p.wait()))
        time.sleep(0.4)
        return p

    def test_named_scripts_are_found_and_others_are_not(self):
        for name in C.BUSY_PROCESS_SCRIPTS:
            p = self.spawn(name)
            self.assertEqual(C.find_active_bench(pids=[p.pid]), [name])
        other = self.spawn("harmless.py")
        self.assertEqual(C.find_active_bench(pids=[other.pid]), [])  # negative: the guard does not match everything

    def test_real_pgrep_path_finds_the_child(self):
        p = self.spawn("sweep.py")
        self.assertIn("sweep.py", C.find_active_bench())
        self.assertTrue(p.poll() is None)


def write_fixtures(root, n=8):
    d = Path(root) / "issue-triage"
    d.mkdir(parents=True)
    for i in range(n):
        fx = {"task": "issue-triage",
              "input": f"Title: thing {i}\nLabels: bug, docs, enhancement.\nEpics: E1-auth, E2-ci.\nBody: short.",
              "facts": ['"label": "bug"', '"epic": "E1-auth"'], "forbidden": [], "max_chars": 200}
        (d / f"{i:02d}-case.json").write_text(json.dumps(fx))
    return str(root)


class Live(unittest.TestCase):
    def setUp(self):
        self.sb = C.Sandbox()
        self.addCleanup(self.sb.close)
        self.fx = write_fixtures(self.sb.root / "fx")
        self.prim = self.sb.fake(reply=C.PLAIN)
        self.ov = self.sb.fake(reply=C.FENCED)
        self.sb.overflow_config(self.ov)
        self.env = self.sb.env(self.prim)

    def run_live(self, mode, **kw):
        kw.setdefault("pause", 0.0)
        kw.setdefault("process_check", lambda: [])
        return C.run_live(mode, self.env, self.fx, **kw)

    def test_primary_only_one_at_a_time_never_overflow(self):
        code, s = self.run_live("primary-only")
        self.assertEqual(code, 0)
        self.assertEqual(s["requests"], 13)  # 8 triage + 5 injected
        self.assertEqual(len(self.prim.posts()), 13)
        self.assertEqual(self.prim.max_in_flight, 1)
        self.assertEqual(len(self.ov.posts()), 0)
        self.assertEqual(s["tiers"], {"main": 13})
        self.assertEqual(s["strict_parse_rate"], 1.0)
        self.assertEqual(s["fence_rate"], 0.0)

    def test_overflow_only_never_touches_the_primary(self):
        code, s = self.run_live("overflow-only", max_requests=5)
        self.assertEqual(code, 0)
        self.assertEqual(len(self.prim.posts()), 0)
        self.assertEqual(len(self.ov.posts()), 5)
        self.assertEqual(s["tiers"], {"overflow": 5})
        self.assertEqual(s["fence_rate"], 1.0)  # the fake overflow reply is fenced
        self.assertEqual(s["strict_parse_rate"], 0.0)
        self.assertEqual(list(C.SCRATCH_BASE.glob("fml-live-*")), [])  # its private state dir is gone

    def test_parity_pairs_and_report(self):
        code, s = self.run_live("parity", max_requests=6)
        self.assertEqual(code, 0)
        self.assertEqual((len(self.prim.posts()), len(self.ov.posts())), (3, 3))
        self.assertEqual(s["parity"]["pairs"], 3)
        self.assertEqual(s["parity"]["label_agreement"], 1.0)
        self.assertIsNotNone(s["parity"]["latency_ratio_overflow_over_primary_median"])
        out = self.sb.root / "report"
        C.write_report(s, out)
        md = (out / "report-parity.md").read_text()
        raw = (out / "results-parity.json").read_text()
        for text in (md, raw):  # no raw private text: neither the fixture body nor a model answer
            self.assertNotIn("short.", text)
            self.assertNotIn("Title:", text)
            self.assertNotIn("E1-auth", text)

    def test_request_cap_is_hard_and_at_most_60(self):
        code, s = self.run_live("primary-only", max_requests=4)
        self.assertEqual((s["requests"], s["stopped"]), (4, "request cap"))
        code, s = self.run_live("primary-only", max_requests=500)
        self.assertEqual(code, 0)
        self.assertLessEqual(s["requests"], C.MAX_LIVE_REQUESTS)
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            C.main(["live", "--primary-only", "--max-requests", "61"])

    def test_wall_clock_cap(self):
        self.prim.delay = 0.4
        code, s = self.run_live("primary-only", max_seconds=0.5, pause=0.3)
        self.assertEqual(s["stopped"], "wall-clock cap")
        self.assertLess(s["requests"], 13)

    def test_pause_between_requests(self):
        t0 = time.monotonic()
        self.run_live("primary-only", max_requests=3, pause=0.4)
        self.assertGreaterEqual(time.monotonic() - t0, 0.8)  # two gaps for three requests
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            C.main(["live", "--primary-only", "--pause", "1"])  # the command line floors it at 2 s

    def test_refuses_while_a_bench_window_runs_and_sends_nothing(self):
        code, s = self.run_live("primary-only", process_check=lambda: ["sweep.py"])
        self.assertEqual(code, C.EX_REFUSED)
        self.assertIn("sweep.py", s["refused"])
        self.assertEqual(len(self.prim.posts()), 0)

    def test_stops_when_a_sweep_starts_mid_run(self):
        calls = []

        def check():
            calls.append(1)
            return ["bench.py"] if len(calls) > 3 else []
        code, s = self.run_live("primary-only", process_check=check)
        self.assertEqual(s["stopped"], "a bench window or sweep became active")
        self.assertLess(s["requests"], 13)

    def test_refuses_a_model_that_is_not_resident(self):
        code, s = self.run_live("primary-only", model="llama3:70b")
        self.assertEqual(code, C.EX_REFUSED)
        self.assertEqual(len(self.prim.posts()), 0)

    def test_overflow_mode_needs_an_enabled_tier(self):
        self.sb.write_config("")
        with self.assertRaises(SystemExit):
            self.run_live("overflow-only")
        self.assertEqual(len(self.ov.posts()), 0)

    def test_stops_after_three_failures_in_a_row(self):
        self.prim.raw, self.prim.status = b"{}", 500
        code, s = self.run_live("primary-only")
        self.assertEqual(s["stopped"], "three failed requests in a row")
        self.assertEqual(s["requests"], 3)


if __name__ == "__main__":
    unittest.main()
