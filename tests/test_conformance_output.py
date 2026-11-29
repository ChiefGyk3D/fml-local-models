# SPDX-License-Identifier: GPL-3.0-or-later
"""Conformance live results and the reference client's state file are written by the safe writer: 0600 in a 0700
directory, atomic, never through a symlink."""

import importlib.util
import json
import os
import shutil
import stat
import tempfile
import unittest

from fml_local_models.conformance import conformance as C

CLIENT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fml_local_models", "conformance",
                      "reference_client.py")
spec = importlib.util.spec_from_file_location("reference_client_state", CLIENT)
ref = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ref)


def mode(p):
    return stat.S_IMODE(os.lstat(p).st_mode)


SUMMARY = {"mode": "parity", "requests": 2, "ok": 2, "wall_s": 1.0, "stopped": None, "exit_codes": {"0": 2}, "tiers": {"main": 1, "overflow": 1},
           "fence_rate": 0.0, "strict_parse_rate": 1.0, "label_correct_rate": 1.0, "by_asked": {}, "records": []}


class Base(unittest.TestCase):
    def setUp(self):
        self.old = os.umask(0o022)
        self.addCleanup(os.umask, self.old)
        self.tmp = tempfile.mkdtemp(prefix="fml-confout-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.victim = os.path.join(self.tmp, "victim.txt")
        with open(self.victim, "w") as f:
            f.write("original")

    def intact(self):
        with open(self.victim) as f:
            return f.read() == "original"


class LiveResults(Base):
    def test_modes_under_umask_022(self):
        out = os.path.join(self.tmp, "res", "live")
        C.write_report(SUMMARY, out)
        self.assertEqual(mode(out), 0o700)
        for name in ("results-parity.json", "report-parity.md"):
            self.assertEqual(mode(os.path.join(out, name)), 0o600, name)
        with open(os.path.join(out, "results-parity.json")) as f:
            self.assertEqual(json.load(f)["mode"], "parity")

    def test_a_symlinked_result_file_is_replaced_not_followed(self):
        out = os.path.join(self.tmp, "res")
        os.mkdir(out, 0o700)
        for name in ("results-parity.json", "report-parity.md"):
            os.symlink(self.victim, os.path.join(out, name))
        C.write_report(SUMMARY, out)
        self.assertTrue(self.intact())
        for name in ("results-parity.json", "report-parity.md"):
            self.assertFalse(os.path.islink(os.path.join(out, name)))

    def test_a_symlinked_output_directory_is_refused(self):
        real = os.path.join(self.tmp, "real")
        os.mkdir(real)
        link = os.path.join(self.tmp, "link")
        os.symlink(real, link)
        with self.assertRaises(OSError):
            C.write_report(SUMMARY, link)
        self.assertEqual(os.listdir(real), [])


class ReferenceClientState(Base):
    def test_the_state_file_is_private_atomic_and_never_followed(self):
        d = os.path.join(self.tmp, "state")
        os.mkdir(d, 0o700)
        target = os.path.join(d, "state.json")
        os.symlink(self.victim, target)
        ref._write_private(target, b'{"leases": []}')
        self.assertTrue(self.intact())
        self.assertFalse(os.path.islink(target))
        self.assertEqual(mode(target), 0o600)
        self.assertEqual([n for n in os.listdir(d) if n.endswith(".tmp")], [])
        ref._write_private(target, b'{"leases": [1]}')
        with open(target) as f:
            self.assertEqual(json.load(f), {"leases": [1]})

    def test_the_gate_still_works_through_the_safe_writer(self):
        old_home = os.environ.get("HOME")
        os.environ["HOME"] = self.tmp
        self.addCleanup(lambda: os.environ.__setitem__("HOME", old_home) if old_home else os.environ.pop("HOME", None))
        g = ref.Gate()
        self.assertTrue(g.acquire("m", 8192, 60))
        self.assertFalse(ref.Gate().acquire("m", 8192, 60))  # one lease is held: a second caller is refused
        g.release()
        self.assertEqual(mode(g.path), 0o600)
        self.assertTrue(ref.Gate().acquire("m", 8192, 60))


if __name__ == "__main__":
    unittest.main()
