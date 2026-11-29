# SPDX-License-Identifier: GPL-3.0-or-later
"""The reference client validates configured contexts like --num-ctx, and writes its state with the full safe-writer discipline
(short writes, fsync of file and directory, no symlinked component, directories created relative to an open parent)."""

import importlib.util
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from fml_local_models.conformance.fakeollama import FakeOllama

CLIENT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fml_local_models", "conformance",
                      "reference_client.py")
spec = importlib.util.spec_from_file_location("reference_client_hardening", CLIENT)
ref = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ref)

MODEL = "qwen3.5:4b"
BAD_VALUES = {"zero": "0", "negative": "-5", "bool": "true", "float": "8192.5", "numeric string": '"8192"', "over the limit": "1000000000000",
              "just over": "1048577"}


class ConfiguredContexts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fml-refctx-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.home = os.path.join(self.tmp, "home")
        os.mkdir(self.home)
        self.primary = FakeOllama(reply="ok")
        self.addCleanup(self.primary.close)
        self.overflow = FakeOllama(reply="from-overflow")
        self.addCleanup(self.overflow.close)

    def run_client(self, toml, *args):
        cfg = os.path.join(self.tmp, "config.toml")
        with open(cfg, "w") as f:
            f.write(toml)
        env = {"PATH": os.environ.get("PATH", ""), "HOME": self.home, "FML_CLIENT_URL": self.primary.url, "FML_CLIENT_CONFIG": cfg}
        return subprocess.run([sys.executable, "-B", CLIENT, *args, "Triage."], env=env, cwd=self.tmp, capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=60)

    def test_a_bad_primary_context_is_refused_before_any_request(self):
        for label, value in BAD_VALUES.items():
            with self.subTest(value=label):
                p = self.run_client(f'[models."{MODEL}"]\nnum_ctx = {value}\n')
                self.assertEqual(p.returncode, 2, p.stderr)
                self.assertIn("num_ctx", p.stderr)
        self.assertEqual(self.primary.posts(), [])

    def test_a_bad_overflow_context_is_refused_before_any_request(self):
        for label, value in BAD_VALUES.items():
            with self.subTest(value=label):
                toml = (f'[overflow]\nenabled = true\nurl = "{self.overflow.url}"\nmodel = "{MODEL}"\nnum_ctx = {value}\nbusy_wait_s = 0\n')
                p = self.run_client(toml)
                self.assertEqual(p.returncode, 2, p.stderr)
                self.assertIn("overflow num_ctx", p.stderr)
        self.assertEqual(self.primary.posts() + self.overflow.posts(), [])

    def test_a_bad_overflow_context_is_refused_even_when_the_tier_is_disabled(self):
        for label, value in BAD_VALUES.items():
            with self.subTest(value=label):
                toml = (f'[overflow]\nenabled = false\nurl = "{self.overflow.url}"\nmodel = "{MODEL}"\nnum_ctx = {value}\n')
                p = self.run_client(toml)
                self.assertEqual(p.returncode, 2, p.stderr)
                self.assertIn("overflow num_ctx", p.stderr)
        self.assertEqual(self.primary.posts() + self.overflow.posts(), [])
        p = self.run_client(f'[overflow]\nenabled = false\nurl = "{self.overflow.url}"\nmodel = "{MODEL}"\nnum_ctx = 4096\n')
        self.assertEqual(p.returncode, 0, p.stderr)  # a valid value in a disabled tier is fine

    def test_good_contexts_still_work(self):
        p = self.run_client(f'[models."{MODEL}"]\nnum_ctx = 6144\n')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.primary.posts()[0]["body"]["options"]["num_ctx"], 6144)
        p = self.run_client(f'[models."{MODEL}"]\nnum_ctx = 1048576\n')
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_the_check_function(self):
        for ok in (1, 8192, 1_048_576):
            self.assertTrue(ref.valid_ctx(ok))
        for bad in (0, -1, True, False, 1.0, "8192", None, 1_048_577, 10 ** 12):
            self.assertFalse(ref.valid_ctx(bad), repr(bad))


class StateWriter(unittest.TestCase):
    def setUp(self):
        self.old = os.umask(0o022)
        self.addCleanup(os.umask, self.old)
        self.tmp = tempfile.mkdtemp(prefix="fml-refstate-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.old_home = os.environ.get("HOME")
        os.environ["HOME"] = self.tmp
        self.addCleanup(lambda: os.environ.__setitem__("HOME", self.old_home) if self.old_home else os.environ.pop("HOME", None))

    def test_short_writes_are_looped_until_every_byte_is_written(self):
        d = os.path.join(self.tmp, "d")
        os.mkdir(d, 0o700)
        data = b'{"leases": [' + b"1, " * 200 + b'2]}'
        real = os.write

        def short(fd, buf):
            return real(fd, bytes(buf)[:3])
        with mock.patch("os.write", short):
            ref._write_private(os.path.join(d, "state.json"), data)
        with open(os.path.join(d, "state.json"), "rb") as f:
            self.assertEqual(f.read(), data)

    def test_zero_or_negative_progress_fails_fast_instead_of_hanging(self):
        from fml_local_models import safeio
        d = os.path.join(self.tmp, "d")
        os.mkdir(d, 0o700)
        for bad in (0, -1, "len+1", "huge"):
            for writer, path in ((ref._write_private, os.path.join(d, "state.json")),
                                 (lambda p, data: safeio.write_bytes(p, data), os.path.join(d, "result.json"))):
                calls = []

                def stuck(fd, buf, bad=bad, calls=calls):
                    calls.append(1)
                    if len(calls) > 50:
                        raise AssertionError("the write loop did not stop on an unusable write count")
                    if bad == "len+1":
                        return len(buf) + 1  # more than was left to write
                    if bad == "huge":
                        return 10 ** 9
                    return bad
                with mock.patch("os.write", stuck):
                    with self.assertRaises(OSError):
                        writer(path, b"data that never gets written")
                self.assertLessEqual(len(calls), 2)
                self.assertEqual([n for n in os.listdir(d) if n.endswith(".tmp")], [])  # no temporary file left behind
                self.assertFalse(os.path.exists(path))

    def test_the_file_and_then_the_directory_are_fsynced(self):
        d = os.path.join(self.tmp, "d")
        os.mkdir(d, 0o700)
        kinds = []
        real = os.fsync

        def spy(fd):
            kinds.append("dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file")
            return real(fd)
        with mock.patch("os.fsync", spy):
            ref._write_private(os.path.join(d, "state.json"), b"{}")
        self.assertEqual(kinds, ["file", "dir"])

    def test_a_symlinked_state_directory_is_refused(self):
        real_dir = os.path.join(self.tmp, "elsewhere")
        os.mkdir(real_dir)
        base = os.path.join(self.tmp, ".local", "state")
        os.makedirs(base)
        os.symlink(real_dir, os.path.join(base, "fml-client"))
        with self.assertRaises(SystemExit) as cm:
            ref.state_dir()
        self.assertEqual(cm.exception.code, 2)
        self.assertEqual(os.listdir(real_dir), [])
        with self.assertRaises(OSError):
            ref._write_private(os.path.join(base, "fml-client", "state.json"), b"{}")
        self.assertEqual(os.listdir(real_dir), [])

    def test_a_symlinked_ancestor_is_refused_too(self):
        real_dir = os.path.join(self.tmp, "elsewhere")
        os.makedirs(os.path.join(real_dir, "state"))
        os.symlink(real_dir, os.path.join(self.tmp, ".local"))
        with self.assertRaises(SystemExit):
            ref.state_dir()
        self.assertEqual(os.listdir(os.path.join(real_dir, "state")), [])

    def test_a_normal_path_works_and_directories_are_created_0700(self):
        d = ref.state_dir()
        self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(d)).st_mode), 0o700)
        g = ref.Gate()
        self.assertTrue(g.acquire("m", 8192, 60))
        g.release()
        self.assertEqual(stat.S_IMODE(os.stat(g.path).st_mode), 0o600)
        ref.log_row({"tier": "main", "reason": "ok"})
        log = os.path.join(self.tmp, ".local", "share", "fml-client", "calls.jsonl")
        self.assertEqual(stat.S_IMODE(os.stat(log).st_mode), 0o600)

    def test_a_symlink_at_the_call_log_is_not_followed(self):
        victim = os.path.join(self.tmp, "victim.txt")
        with open(victim, "w") as f:
            f.write("original")
        share = os.path.join(self.tmp, ".local", "share", "fml-client")
        os.makedirs(share)
        os.symlink(victim, os.path.join(share, "calls.jsonl"))
        with self.assertRaises(OSError):
            ref.log_row({"tier": "main", "reason": "ok"})
        with open(victim) as f:
            self.assertEqual(f.read(), "original")


if __name__ == "__main__":
    unittest.main()
