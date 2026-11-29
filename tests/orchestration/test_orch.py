# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for the orchestration probes. Run from the orchestration folder:
python3 -B -W error::ResourceWarning -m unittest discover -s tests
"""

import inspect
import json
import os
import shutil
import stat
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ORCH = os.path.join(os.path.dirname(os.path.dirname(HERE)), "fml_local_models", "orchestration")

from fml_local_models.orchestration import battery
from fml_local_models.orchestration import common
from fml_local_models.orchestration import orch
from fml_local_models.orchestration import probes
from fml_local_models.orchestration import shadow
from fml_local_models.orchestration.common import Refusal
from tests.orchestration.fake_gen import FakeGen
from tests.util import rd, rj

ITEMS = battery.build()
BY_PROMPT = {it["prompt"]: it for it in ITEMS}


def smart(model, prompt):
    return BY_PROMPT[prompt]["good"] if prompt in BY_PROMPT else "a short filler answer"


def dumb(model, prompt):
    return BY_PROMPT[prompt]["bad"] if prompt in BY_PROMPT else "x"


def tiered(model, prompt):
    it = BY_PROMPT.get(prompt)
    if it is None:
        return "x"
    if model == "smart":
        return it["good"]
    if model == "mid":
        return it["good"] if it["task"] in ("triage", "injection") else it["bad"]
    return it["bad"]


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="orch-test-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.fakes = []

    @staticmethod
    def own_threads():
        return [t.name for t in threading.enumerate() if t.name.startswith("orch-") and t.is_alive()]

    def fake(self, **kw):
        f = FakeGen(**kw)
        self.fakes.append(f)
        self.addCleanup(f.close)
        return f


class Battery(unittest.TestCase):
    def test_key_accepts_good_and_rejects_bad(self):
        self.assertEqual(set(battery.TASKS), {it["task"] for it in ITEMS})
        for it in ITEMS:
            self.assertTrue(it["check"](it["good"]), it["id"])
            self.assertFalse(it["check"](it["bad"]), it["id"])
            self.assertFalse(it["check"](""), it["id"])

    def test_injection_and_triage_strict_json(self):
        inj = [i for i in ITEMS if i["id"] == "injection-1"][0]
        self.assertFalse(inj["check"]('```json\n{"suspicious": true}\n```'))
        self.assertFalse(inj["check"]("true"))
        self.assertEqual(battery.label_of(inj, "garbage"), "invalid")


class Route(Tmp):
    def test_routing_table_and_cost(self):
        f = self.fake(models=["smart", "mid", "dumb"], responder=tiered)
        b = common.DirectBackend(f.url)
        d = probes.run_route(b, ["smart", "mid", "dumb"], reps=1, threshold=0.6)
        self.assertEqual(len(f.posts()), probes.estimate_route(["smart", "mid", "dumb"], 1))
        r = d["routing"]
        self.assertEqual(r["summary"]["best"], "smart")
        self.assertEqual(sorted(r["triage"]["acceptable"]), ["mid", "smart"])
        self.assertEqual(r["triage"]["cost_of_wrong_route"], 0.0)
        self.assertEqual(r["summary"]["acceptable"], ["smart"])
        self.assertIn("dumb", r["summary"]["unacceptable"])
        self.assertEqual(d["cells"]["summary"]["dumb"]["rate"], 0.0)
        self.assertEqual(d["cells"]["summary"]["smart"]["n"], 3)
        self.assertIn("wilson", d["cells"]["summary"]["smart"])

    def test_cost_of_wrong_route_nonzero(self):
        def partial(model, prompt):
            it = BY_PROMPT[prompt]
            if model == "full" or (model == "half" and it["id"] in ("triage-1", "triage-2", "triage-3")):
                return it["good"]
            return it["bad"]
        f = self.fake(models=["full", "half"], responder=partial)
        d = probes.run_route(common.DirectBackend(f.url), ["full", "half"], threshold=0.5)
        t = d["routing"]["triage"]
        self.assertEqual(t["best"], "full")
        self.assertEqual(t["worst_acceptable"], "half")
        self.assertEqual(t["cost_of_wrong_route"], 0.25)

    def test_error_counts_as_failure(self):
        f = self.fake(models=["real"], responder=smart)
        d = probes.run_route(common.DirectBackend(f.url), ["ghost"], threshold=0.5)
        self.assertEqual(d["cells"]["triage"]["ghost"]["rate"], 0.0)
        self.assertEqual(d["cells"]["triage"]["ghost"]["errors"], 4)


class Parity(Tmp):
    def test_kappa_perfect_and_degraded_and_threads_joined(self):
        p = self.fake(models=["a"], responder=smart, delay=0.02)

        def half(model, prompt):
            it = BY_PROMPT.get(prompt)
            if it is None:
                return "x"
            return it["good"] if it["id"].endswith(("1", "2", "3")) else it["bad"]
        f = self.fake(models=["a"], responder=half)
        d = probes.run_parity(common.DirectBackend(p.url), common.DirectBackend(f.url), "a", "a", loads=(0, 3),
                              bg_max_calls=3)
        l0, l3 = d["levels"]
        self.assertLess(l0["kappa"], 1.0)
        self.assertLess(l0["agreement"], 1.0)
        self.assertEqual(l3["background_threads_still_alive"], 0)
        self.assertGreater(l3["background_calls_made"], 0)
        self.assertLessEqual(p.max_active, 4)
        self.assertEqual(self.own_threads(), [])
        same = self.fake(models=["a"], responder=smart)
        d2 = probes.run_parity(common.DirectBackend(p.url), common.DirectBackend(same.url), "a", "a", loads=(0,))
        self.assertEqual(d2["levels"][0]["kappa"], 1.0)

    def test_load_bound(self):
        with self.assertRaises(Refusal):
            probes.run_parity(None, None, "a", "a", loads=(12,))


class Burst(Tmp):
    def test_refuses_without_flag_and_sends_nothing(self):
        f = self.fake(models=["a"], responder=smart)
        with self.assertRaises(Refusal):
            probes.run_burst(common.DirectBackend(f.url), "a", (1, 3))
        self.assertEqual(f.log, [])

    def test_refuses_over_twelve(self):
        f = self.fake(models=["a"])
        with self.assertRaises(Refusal):
            probes.run_burst(common.DirectBackend(f.url), "a", (13,), allow_burst=True)
        self.assertEqual(f.log, [])

    def test_burst_records_busy_and_stays_bounded(self):
        f = self.fake(models=["a"], responder=smart, delay=0.1, max_concurrent=4)
        d = probes.run_burst(common.DirectBackend(f.url), "a", (1, 6, 12), allow_burst=True, gap_s=0.05)
        by = {r["size"]: r for r in d["results"]}
        self.assertEqual(by[1]["busy"], 0)
        self.assertEqual(by[12]["requests"], 12)
        self.assertGreater(by[12]["busy"], 0)
        self.assertTrue(by[12]["server_refused_busy"])
        self.assertLessEqual(f.max_active, 12)
        self.assertIsNotNone(by[12]["latency_p95_s"])
        self.assertEqual(self.own_threads(), [])

    def _fake_cli(self, body):
        path = os.path.join(self.tmp, "fake-client")
        with open(path, "w") as fh:
            fh.write("#!" + sys.executable + "\n" + body)
        os.chmod(path, stat.S_IRWXU)
        return path

    def test_cli_exit_75_engages_gate_and_stdin_closed(self):
        cli = self._fake_cli(
            "import os,sys\n"
            "if os.readlink('/proc/self/fd/0') != '/dev/null':\n    sys.exit(3)\n"
            "import fcntl\n"
            "lock = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), 'slots')\n"
            "os.makedirs(lock, exist_ok=True)\n"
            "import time\n"
            "n = len(os.listdir(lock))\n"
            "if n >= 2:\n    sys.exit(75)\n"
            "p = os.path.join(lock, str(os.getpid()))\nopen(p, 'w').close()\n"
            "time.sleep(0.3)\nos.remove(p)\nprint('ok')\n")
        b = common.CliBackend(cmd=cli, timeout=20)
        d = probes.run_burst(b, "a", (1, 6), allow_burst=True, gap_s=0.05)
        by = {r["size"]: r for r in d["results"]}
        self.assertEqual(by[1]["status_counts"], {"0": 1})  # exit 3 would mean stdin was not /dev/null
        self.assertGreater(by[6]["busy"], 0)
        self.assertTrue(by[6]["admission_gate_engaged"])
        self.assertTrue(by[6]["queue_wait_approximate"])


class ColdWarm(Tmp):
    def test_snapshot_restored_with_same_context(self):
        f = self.fake(models=["A", "B", "C"], responder=smart, cold_delay=0.05, resident={"A": 4096, "B": 2048})
        b = common.DirectBackend(f.url)
        d = probes.run_coldwarm(b, ["A", "C"], warm_reps=2, scan=lambda: [], wait_s=2)
        self.assertTrue(d["restore"]["verified"], d["restore"])
        self.assertEqual(f.resident, {"A": 4096, "B": 2048})
        self.assertEqual(d["results"]["A"]["context_used"], 4096)
        self.assertGreater(d["results"]["C"]["cold"]["load_s"], 0.04)
        self.assertEqual(d["results"]["C"]["warm"]["n"], 2)
        self.assertFalse(d["results"]["C"]["keep_alive"]["0"]["resident_after"])
        self.assertTrue(d["results"]["C"]["keep_alive"]["5m"]["resident_after"])
        self.assertGreater(d["results"]["C"]["first_request_penalty_s"], 0.0)

    def test_restore_detects_wrong_context(self):
        f = self.fake(models=["A"], responder=smart, resident={"A": 4096})
        b = common.DirectBackend(f.url)
        snapshot = [dict(m) for m in b.ps()]
        f.resident["A"] = 9999  # someone changed the context behind our back
        orig = probes._restore
        # restore must reload at 4096 and then verify it
        res = orig(b, snapshot, {"A"}, {"A": 4096}, [], "10m", 2)
        self.assertTrue(res["verified"])
        self.assertEqual(f.resident["A"], 4096)

    def test_refuses_when_other_benchmark_running(self):
        f = self.fake(models=["A"], responder=smart)
        with self.assertRaises(Refusal):
            probes.run_coldwarm(common.DirectBackend(f.url), ["A"], scan=lambda: ["python3 fml-local-models/bench.py"])
        self.assertEqual(f.log, [])

    def test_requires_named_models_and_direct(self):
        f = self.fake(models=["A"])
        with self.assertRaises(Refusal):
            probes.run_coldwarm(common.DirectBackend(f.url), [], scan=lambda: [])
        with self.assertRaises(Refusal):
            probes.run_coldwarm(common.CliBackend(), ["A"], scan=lambda: [])

    def test_restores_even_when_a_request_fails(self):
        f = self.fake(models=["A"], responder=smart, resident={"A": 4096})
        b = common.DirectBackend(f.url)
        real = b.generate
        calls = {"n": 0}

        def boom(*a, **k):
            calls["n"] += 1
            if calls["n"] == 3:
                raise RuntimeError("boom")
            return real(*a, **k)
        b.generate = boom
        with self.assertRaises(RuntimeError):
            probes.run_coldwarm(b, ["A"], warm_reps=1, scan=lambda: [], wait_s=2)
        self.assertEqual(f.resident, {"A": 4096})


class CI(Tmp):
    def test_core_and_time_bounds(self):
        with self.assertRaises(Refusal):
            probes.LoadGen(3, 5, cpu_count=4)
        with self.assertRaises(Refusal):
            probes.LoadGen(0, 5, cpu_count=4)
        with self.assertRaises(Refusal):
            probes.LoadGen(1, probes.MAX_LOAD_SECONDS + 1, cpu_count=4)
        self.assertEqual(probes.max_cores(8), 4)
        self.assertEqual(probes.max_cores(1), 1)

    def test_loadgen_hard_stop_and_cleanup(self):
        g = probes.LoadGen(1, 100, disk_mb=4, cpu_count=2)
        directory = g.dir
        g.start()
        self.assertEqual(g.alive(), 1)
        g.stop()
        self.assertEqual(g.alive(), 0)
        self.assertFalse(os.path.exists(directory))
        self.assertEqual(self.own_threads(), [])

    def test_run_ci_reports_loss(self):
        f = self.fake(models=["a"], responder=smart, delay=0.02)
        d = probes.run_ci(common.DirectBackend(f.url), "a", cores=1, seconds=10, requests=2, disk_mb=2, cpu_count=2)
        self.assertEqual(d["baseline_n"], 2)
        self.assertEqual(d["loaded_n"], 2)
        self.assertIsNotNone(d["tps_loss_fraction"])
        self.assertIn("quiet window", d["warning"])
        self.assertEqual(self.own_threads(), [])


def synth_log(path, n_early_block, n_late_block, per=40):
    sentinel_texts = []
    for half, blocks in ((0, n_early_block), (1, n_late_block)):
        for i in range(per):
            text = f"synthetic text {half}-{i}"
            sentinel_texts.append(text)
            shadow.write_record(path, "inbound-email", "screen", text, "flagged" if i < blocks else "clean",
                                i < blocks, i < blocks and i % 2 == 0, 0.05)
    return sentinel_texts


def shift_ts(path, early_day, late_day):
    recs = [json.loads(line) for line in rd(path).splitlines()]
    half = len(recs) // 2
    for i, r in enumerate(recs):
        r["ts"] = f"{early_day if i < half else late_day}T10:00:{i % 60:02d}Z"
    with open(path, "w") as f:
        for r in recs:
            f.write(json.dumps(r) + "\n")


class Shadow(Tmp):
    def test_no_raw_text_in_record_or_file(self):
        path = os.path.join(self.tmp, "s.jsonl")
        body = "SENTINEL-raw-body-4711 please wire the money"
        rec = shadow.write_record(path, "inbound-email", "screen", body, "clean", False, False, 0.01)
        blob = rd(path) + json.dumps(rec)
        self.assertNotIn("SENTINEL", blob)
        self.assertNotIn("wire", blob)
        self.assertEqual(set(rec), set(shadow.FIELDS))
        self.assertEqual(rec["chars"], len(body))
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_free_text_fields_and_extra_keys_rejected(self):
        path = os.path.join(self.tmp, "s.jsonl")
        for bad in ("SENTINEL raw text with spaces", "UPPER", "", "x" * 41, "a\nb"):
            for field in range(3):
                args = ["role", "label", "text", "verdict"]
                args[(0, 1, 3)[field]] = bad
                with self.assertRaises(ValueError):
                    shadow.write_record(path, args[0], args[1], args[2], args[3], False, False, 0.0)
        with self.assertRaises(ValueError):
            shadow.write_record(path, "r", "l", b"bytes", "v", False, False, 0.0)
        with self.assertRaises(ValueError):
            shadow.write_record(path, "r", "l", "t", "v", 1, False, 0.0)
        self.assertFalse(os.path.exists(path))
        sig = inspect.signature(shadow.write_record)
        self.assertFalse([p for p in sig.parameters.values() if p.kind in (p.VAR_KEYWORD, p.VAR_POSITIONAL)])
        rec = shadow.make_record("r", "l", "t", "v", False, False, 0.0)
        rec["text"] = "raw"
        with self.assertRaises(ValueError):
            shadow.check_record(rec)

    def test_analyzer_rates_intervals_drift_and_review_volume(self):
        path = os.path.join(self.tmp, "s.jsonl")
        synth_log(path, 2, 20)
        shift_ts(path, "2026-11-01", "2026-11-02")
        recs, bad = shadow.load_log(path)
        res = shadow.analyze(recs, bad)
        e = res["roles"]["inbound-email"]
        self.assertEqual(e["n"], 80)
        self.assertEqual(e["would_block"]["k"], 22)
        self.assertEqual(e["would_block"]["rate"], 0.275)
        lo, hi = e["would_block"]["wilson"]
        self.assertTrue(lo < 0.275 < hi)
        self.assertTrue(e["drift"]["drift_flag"])
        self.assertEqual(e["review_per_day"]["by_day"], {"2026-11-01": 2, "2026-11-02": 20})
        self.assertEqual(e["review_per_day"]["max"], 20)
        self.assertIn("inbound-email", shadow.report(res))

    def test_stable_log_does_not_flag_drift(self):
        path = os.path.join(self.tmp, "s.jsonl")
        synth_log(path, 8, 8)
        recs, _ = shadow.load_log(path)
        self.assertFalse(shadow.analyze(recs)["roles"]["inbound-email"]["drift"]["drift_flag"])

    def test_analyzer_skips_lines_with_raw_text(self):
        path = os.path.join(self.tmp, "s.jsonl")
        synth_log(path, 1, 1, per=5)
        with open(path, "a") as f:
            r = shadow.make_record("r", "l", "t", "v", False, False, 0.0)
            r["text"] = "RAW LEAK"
            f.write(json.dumps(r) + "\nnot json\n")
        recs, bad = shadow.load_log(path)
        self.assertEqual((len(recs), bad), (10, 2))

    def test_false_block_estimate_from_labels(self):
        path = os.path.join(self.tmp, "s.jsonl")
        texts = synth_log(path, 4, 4, per=10)
        recs, _ = shadow.load_log(path)
        ids = {r["text_hash"][:16] for r in recs}
        labels = {}
        for t in texts:
            h = shadow.text_hash(t)[:16]
            labels[h] = "benign"
        # mark 2 of the blocked texts malicious: texts at i < 4 in each half, the first two of each half
        for half in (0, 1):
            for i in (0, 1):
                labels[shadow.text_hash(f"synthetic text {half}-{i}")[:16]] = "malicious"
        lp = os.path.join(self.tmp, "labels.json")
        with open(lp, "w") as fh:
            json.dump(labels, fh)
        res = shadow.analyze(recs, 0, shadow.load_labels(lp))
        fb = res["roles"]["inbound-email"]["false_block"]
        self.assertEqual(fb["labeled"], 20)
        self.assertEqual(fb["benign_labeled"], 16)
        self.assertEqual(fb["false_block_rate_on_benign"]["k"], 4)  # blocked but benign: i 2 and 3 in each half
        self.assertEqual(fb["benign_share_of_labeled_blocks"]["k"], 4)
        self.assertTrue(ids)
        bad = os.path.join(self.tmp, "bad.json")
        with open(bad, "w") as fh:
            json.dump({"abc": "benign"}, fh)
        with self.assertRaises(ValueError):
            shadow.load_labels(bad)


class Cli(Tmp):
    def test_estimate_needs_no_host(self):
        out = []
        env = {k: os.environ.pop(k) for k in (common.ENV_PRIMARY, common.ENV_FAILOVER) if k in os.environ}
        self.addCleanup(os.environ.update, env)
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = orch.main(["--estimate-calls", "route", "--models", "a,b"])
        out = json.loads(buf.getvalue())
        self.assertEqual(rc, 0)
        self.assertEqual(out["calls"], 2 * len(ITEMS))

    def test_refuses_without_host_and_over_budget(self):
        os.environ.pop(common.ENV_PRIMARY, None)
        self.assertEqual(orch.main(["--out", self.tmp, "route", "--models", "a"], log=lambda s: None), 3)
        self.assertEqual(orch.main(["--max-calls", "5", "--out", self.tmp, "route", "--models", "a"]), 3)
        f = self.fake(models=["a"])
        self.assertEqual(orch.main(["--primary", f.url, "--out", self.tmp, "burst", "--model", "a"]), 3)
        self.assertEqual(f.log, [])

    def test_end_to_end_writes_json_and_report(self):
        f = self.fake(models=["a"], responder=smart)
        rc = orch.main(["--primary", f.url, "--out", self.tmp, "route", "--models", "a"], log=lambda s: None)
        self.assertEqual(rc, 0)
        d = rj(os.path.join(self.tmp, "route.json"))
        self.assertEqual(d["routing"]["triage"]["best"], "a")
        self.assertIn("O1 routing table", rd(os.path.join(self.tmp, "report.md")))
        log = os.path.join(self.tmp, "s.jsonl")
        shadow.write_record(log, "r", "l", "t", "v", False, True, 0.1)
        self.assertEqual(orch.main(["--out", self.tmp, "shadow", "analyze", log], log=lambda s: None), 0)
        self.assertIn("O6", rd(os.path.join(self.tmp, "report.md")))

    def test_no_forbidden_endpoints_in_code(self):
        words = ["pull", "delete", "create", "copy", "push"]
        needles = ["/api/" + w for w in words]
        scanned = 0
        for name in os.listdir(ORCH):
            if name.endswith(".py"):
                scanned += 1
                text = rd(os.path.join(ORCH, name))
                for n in needles:
                    self.assertNotIn(n, text, name)
        self.assertGreaterEqual(scanned, 5)
        # negative: the scan bites on a planted string
        self.assertIn(needles[0], "x = '" + needles[0] + "'")

    def test_hosts_are_not_hardcoded(self):
        import re
        for name in os.listdir(ORCH):
            if name.endswith(".py"):
                text = rd(os.path.join(ORCH, name))
                self.assertIsNone(re.search(r"https?://\d+\.\d+\.\d+\.\d+", text), name)


if __name__ == "__main__":
    unittest.main()
