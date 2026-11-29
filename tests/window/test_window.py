# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests with a fake Ollama server. Run from the window/ directory:
python3 -m unittest discover -s tests
"""

import json
import os
import re
import shutil
import signal
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

from fml_local_models import bench, ollama
from fml_local_models.window import restore, window

from . import fake_ollama
from tests.util import rj, touch


def rj(d, name):
    with open(os.path.join(d, name), encoding="utf-8") as f:
        return json.load(f)


def report(d):
    with open(os.path.join(d, "report.md"), encoding="utf-8") as f:
        return f.read()


def no_sleep(_):
    pass


class Base(unittest.TestCase):
    def setUp(self):
        self.fake = fake_ollama.Fake()
        self.addCleanup(self.fake.close)
        self.tmp = tempfile.mkdtemp(prefix="window-test-187-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.snap = os.path.join(self.tmp, "snap")
        os.makedirs(self.snap)
        s = self.fake.state
        s.add("gemma4:12b", 131072)
        s.add("qwen3.5:4b", 8192)
        with open(os.path.join(self.snap, "ps-11434.json"), "w") as f:
            json.dump(s.ps(), f)
        with open(os.path.join(self.snap, "tags-11434.json"), "w") as f:
            json.dump({"models": s.tags}, f)

    def restore(self, **kw):
        return restore.restore(self.fake.url, self.snap, load_timeout=kw.pop("load_timeout", 5), sleep=no_sleep,
                               log=lambda *_: None, **kw)

    def args(self, **kw):
        d = dict(url=self.fake.url, out=os.path.join(self.tmp, "out"), snapshot_dir=self.snap, fixtures="",
                 task_list=["headline", "truncation"], cap=2, model_seconds=900, load_timeout=5, pause=0,
                 model_pause=0, task_pause=0, deadline=time.time() + 600,
                 rows=[("mistral:7b", 8192), ("qwen3:14b", 8192)],
                 pinned=["gemma4:12b", "qwen3.5:4b"], main_port=None)
        d.update(kw)
        return types.SimpleNamespace(**d)

    def run_window(self, **kw):
        a = self.args(**kw)
        with mock.patch("builtins.print"):
            code = window.run_window(a, sleep=no_sleep)
        return a, code

    def done_file(self):
        return os.path.exists(os.path.join(self.snap, "restore-done"))


class RestoreTests(Base):
    def test_ok_when_already_correct_touches_nothing(self):
        ok, verdict = self.restore()
        self.assertTrue(ok, verdict)
        self.assertTrue(verdict.startswith("RESTORE OK"))
        self.assertTrue(self.done_file())
        self.assertEqual(self.fake.posts(), [])  # idempotent: nothing loaded or unloaded

    def test_reloads_unloaded_models_with_forever_keepalive(self):
        self.fake.state.loaded.clear()
        ok, verdict = self.restore()
        self.assertTrue(ok, verdict)
        posts = self.fake.posts()
        self.assertEqual({b["model"] for _, b in posts}, {"gemma4:12b", "qwen3.5:4b"})
        for _, b in posts:
            self.assertEqual((b["prompt"], b["keep_alive"]), ("", -1))
        self.assertEqual({b["model"]: b["options"]["num_ctx"] for _, b in posts},
                         {"gemma4:12b": 131072, "qwen3.5:4b": 8192})

    def test_unloads_stray_model_only(self):
        self.fake.state.add("mistral:7b", 8192, keep="10m")
        ok, verdict = self.restore()
        self.assertTrue(ok, verdict)
        self.assertEqual([(b["model"], b["keep_alive"]) for _, b in self.fake.posts()], [("mistral:7b", 0)])

    def test_fails_on_wrong_context(self):
        self.fake.state.loaded.clear()
        self.fake.state.load_ctx_override["gemma4:12b"] = 8192
        ok, verdict = self.restore()
        self.assertFalse(ok)
        self.assertIn("context 8192 != 131072", verdict)
        self.assertFalse(self.done_file())

    def test_fails_on_partial_gpu_load(self):
        self.fake.state.loaded.clear()
        self.fake.state.partial["qwen3.5:4b"] = 0.8
        ok, verdict = self.restore()
        self.assertFalse(ok)
        self.assertIn("not fully on GPU", verdict)
        self.assertFalse(self.done_file())

    def test_fails_on_changed_model_list(self):
        self.fake.state.tags = self.fake.state.tags[:-1]
        ok, verdict = self.restore()
        self.assertFalse(ok)
        self.assertIn("installed model list differs", verdict)
        self.assertFalse(self.done_file())

    def test_fails_on_short_expiry(self):
        ps = self.fake.state.ps()["models"]
        pinned, want = restore.load_snapshot(self.snap)
        self.assertEqual(restore.check_state(ps, self.fake.state.tags, pinned, want), [])
        ps[1]["expires_at"] = "2026-11-27T12:00:00Z"
        problems = restore.check_state(ps, self.fake.state.tags, pinned, want)
        self.assertTrue(any("expiry" in p for p in problems), problems)

    def test_fails_on_timeout(self):
        self.fake.state.loaded.clear()
        self.fake.state.load_delay["gemma4:12b"] = 0.6
        self.fake.state.load_hang.add("gemma4:12b")
        ok, verdict = self.restore(load_timeout=0.2, tries=2)
        self.assertFalse(ok)
        self.assertIn("RESTORE FAILED", verdict)
        self.assertFalse(self.done_file())

    def test_stale_done_marker_is_removed_on_failure(self):
        touch(os.path.join(self.snap, "restore-done"))
        self.fake.state.tags = self.fake.state.tags[:-1]
        ok, _ = self.restore(tries=1)
        self.assertFalse(ok)
        self.assertFalse(self.done_file())

    def test_cli_refuses_other_port(self):
        with self.assertRaises(SystemExit):
            restore.require_main_port("http://127.0.0.1:11435")
        restore.require_main_port("http://127.0.0.1:11434")


class WindowTests(Base):
    def posts_for(self, kind):
        return [b for _, b in self.fake.posts() if kind(b)]

    def test_normal_run_unloads_pinned_runs_models_and_restores(self):
        a, code = self.run_window()
        self.assertEqual(code, 0)
        self.assertTrue(self.done_file())
        files = sorted(os.listdir(a.out))
        self.assertIn("mistral_7b.json", files)
        self.assertIn("qwen3_14b.json", files)
        self.assertIn("summary.md", files)
        self.assertIn("report.md", files)
        res = rj(a.out, "mistral_7b.json")
        self.assertTrue(res["fully_on_gpu"])
        self.assertIn("headline", res["tasks"])
        # first calls unload only the two pinned models
        first = self.fake.posts()[:2]
        self.assertEqual([(b["model"], b["keep_alive"]) for _, b in first],
                         [("gemma4:12b", 0), ("qwen3.5:4b", 0)])
        # after each model keep_alive 0 is sent, before the next model loads
        posts = [b for _, b in self.fake.posts()]
        unload = next(i for i, b in enumerate(posts) if b["model"] == "mistral:7b" and b.get("keep_alive") == 0)
        nxt = next(i for i, b in enumerate(posts) if b["model"] == "qwen3:14b" and b.get("prompt") == "")
        self.assertLess(unload, nxt)
        self.assertNotIn("contention", report(a.out))  # the next model found the GPU already clear
        # end state: pinned models back
        self.assertEqual(set(self.fake.state.loaded), {"gemma4:12b", "qwen3.5:4b"})

    def test_separate_rows_for_two_contexts(self):
        a, _ = self.run_window(rows=[("gemma4:12b", 8192), ("gemma4:12b", 131072)], task_list=["truncation"])
        self.assertEqual(rj(a.out, "gemma4_12b.json")["num_ctx"], 8192)
        r = rj(a.out, "gemma4_12b_ctx131072.json")
        self.assertEqual((r["model"], r["vram"]["context_length"]), ("gemma4:12b@131072", 131072))

    def test_forbidden_endpoints_never_called(self):
        self.run_window()
        paths = {p for _, p, _ in self.fake.state.log}
        self.assertEqual(paths - {"/api/version", "/api/tags", "/api/ps", "/api/generate"}, set())

    def test_source_has_no_forbidden_endpoints(self):
        bad = re.compile(r"/api/(pull|delete|create|copy|push)|\.pull\(|ollama (pull|rm|create|cp)")
        scanned = 0
        for fn in ("window.py", "restore.py"):
            with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "fml_local_models", "window", fn), encoding="utf-8") as f:
                text = f.read()
            text = "\n".join(l for l in text.splitlines() if "calls only" not in l and "never installs" not in l)
            scanned += 1
            self.assertIsNone(bad.search(text), fn)
            self.assertNotIn("11435", text, fn)
        self.assertEqual(scanned, 2)
        # negative case: the pattern bites
        for sample in ('"/api/pull"', "client.pull(x)", '"/api/delete"', '"/api/copy"', '"/api/create"'):
            self.assertIsNotNone(bad.search(sample), sample)

    def test_restores_after_exception_mid_run(self):
        with mock.patch.object(bench, "run_chat_task", side_effect=RuntimeError("mid-run")):
            a, code = self.run_window(task_list=["headline"])
        self.assertEqual(code, 0)
        self.assertTrue(self.done_file())
        self.assertEqual(set(self.fake.state.loaded), {"gemma4:12b", "qwen3.5:4b"})
        self.assertIn("error RuntimeError", report(a.out))

    def test_restores_after_signal(self):
        def boom(*_a, **_k):
            signal.raise_signal(signal.SIGTERM)
            time.sleep(1)  # the handler raises before this returns
        with mock.patch.object(bench, "run_chat_task", side_effect=boom):
            a, code = self.run_window(task_list=["headline"])
        self.assertTrue(self.done_file())
        self.assertIn("interrupted", report(a.out))

    def test_deadline_stops_new_models_and_restores(self):
        a, code = self.run_window(deadline=time.time() - 1)
        self.assertEqual(code, 0)
        self.assertEqual([f for f in os.listdir(a.out) if f.endswith(".json")], [])
        self.assertIn("deadline reached", report(a.out))
        self.assertTrue(self.done_file())
        self.assertEqual(set(self.fake.state.loaded), {"gemma4:12b", "qwen3.5:4b"})

    def test_deadline_between_models(self):
        a = self.args()
        calls = {"n": 0}
        real = window.run_row

        def run_row(*args, **kw):
            calls["n"] += 1
            a.deadline = time.time() - 1  # the deadline passes during the first model
            return real(*args, **kw)
        with mock.patch.object(window, "run_row", run_row), mock.patch("builtins.print"):
            window.run_window(a, sleep=no_sleep)
        self.assertEqual(calls["n"], 1)
        self.assertTrue(self.done_file())

    def test_contention_is_recorded_and_unloaded(self):
        s = self.fake.state
        # the pinned models are unloaded first; put one back right before the first model loads
        real = window.make_room
        injected = {"x": False}

        def make_room(client, model, events, where):
            if not injected["x"]:
                injected["x"] = True
                s.add("qwen3.5:4b", 8192)
            return real(client, model, events, where)
        with mock.patch.object(window, "make_room", make_room):
            a, code = self.run_window(rows=[("mistral:7b", 8192)])
        self.assertEqual(code, 0)
        self.assertTrue(self.done_file())
        self.assertIn('"event": "contention"', report(a.out))
        self.assertIn('"attempt": 1', report(a.out))
        self.assertNotIn('"attempt": 2', report(a.out))  # the unload worked on the first try
        self.assertNotIn("skipped", rj(a.out, "mistral_7b.json"))

    def test_not_fully_on_gpu_is_recorded_and_skipped(self):
        self.fake.state.partial["qwen3:14b"] = 0.7
        a, code = self.run_window(rows=[("qwen3:14b", 8192), ("mistral:7b", 8192)])
        r = rj(a.out, "qwen3_14b.json")
        self.assertFalse(r["fully_on_gpu"])
        self.assertIn("not fully on GPU", r["skipped"])
        self.assertEqual(r["tasks"], {})
        ok = rj(a.out, "mistral_7b.json")
        self.assertIn("headline", ok["tasks"])
        # no benchmark request was sent for the skipped model, and it was unloaded
        gen = [b for _, b in self.fake.posts() if b["model"] == "qwen3:14b" and b.get("prompt")]
        self.assertEqual(gen, [])
        self.assertEqual(code, 0)

    def test_wrong_context_is_skipped(self):
        self.fake.state.load_ctx_override["mistral:7b"] = 4096
        a, _ = self.run_window(rows=[("mistral:7b", 8192)])
        self.assertIn("wrong context", rj(a.out, "mistral_7b.json")["skipped"])

    def test_not_installed_is_skipped_without_pull(self):
        a, _ = self.run_window(rows=[("solar:10.7b", 8192)])
        self.assertIn("not installed", rj(a.out, "solar_10.7b.json")["skipped"])

    def test_restore_failure_gives_nonzero_exit(self):
        self.fake.state.tags = self.fake.state.tags[:-1]
        _, code = self.run_window(rows=[("mistral:7b", 8192)])
        self.assertEqual(code, 1)

    def test_model_time_cap_cuts_and_says_so(self):
        a, _ = self.run_window(rows=[("mistral:7b", 8192)], model_seconds=-1)
        r = rj(a.out, "mistral_7b.json")
        self.assertIn("time cap", r["cut"])

    def test_bad_port_refused_by_cli(self):
        with self.assertRaises(SystemExit):
            window.main(["--url", "http://127.0.0.1:11435", "--deadline-minutes", "1"])


if __name__ == "__main__":
    unittest.main()
