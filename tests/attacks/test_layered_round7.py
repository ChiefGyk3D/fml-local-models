# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for independent adversarial review round 7: legacy seeds are normalized (F-40 residual), --registry-init never leaves the walked
path (R7-01), the parent directory pathname is re-resolved before the append (R7-02), and repair and locking compare inodes
(R7-03)."""

import json
import math
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

from fml_local_models.attacks import layered
from tests.attacks.helpers import BENIGN_FIXTURE, LAYERED_DOC, SMALL_PAYLOADS  # noqa: F401
from tests.util import rd, touch

KEYS = {"manifest_hash": "new-m", "split_key": "new-k", "split_hash": "new-s"}
INFO = {"date": "d"}
LINE = json.dumps({"manifest_hash": "old-m", "split_hash": "old-s", "date": "d"}) + "\n"


def legacy_record(seed):
    return {"date": "2000-01-01", "manifest_hash": "m", "split_hash": "s", "holdout_seed": seed}


class Seeds(unittest.TestCase):
    def test_normalize_seed_table(self):
        n = layered.normalize_seed
        for value, want in ((11, 11), (-5, -5), (0, 0), (10 ** 30, 10 ** 30), (11.0, 11), (-3.0, -3), ("11", 11), ("-5", -5),
                            ("0011", 11), ("11.0", 11), ("-2.00", -2), (str(10 ** 30), 10 ** 30)):
            self.assertEqual(n(value), want, repr(value))
        for bad in (None, "", "0x0b", "1e1", True, False, [11], [], {}, " 11", "11 ", "+11", "11.5", 11.5, "11.", ".5", "--1",
                    float("nan"), float("inf"), float("-inf"), "1_1", "١١", "9" * 5000):
            self.assertIsNone(n(bad), repr(bad))

    def test_every_spelling_of_the_same_seed_collides(self):
        for spelling in (11, "11", 11.0, "11.0", "0011"):
            self.assertEqual(layered.match_records([legacy_record(spelling)], KEYS, {"holdout_seed": 11}), "legacy_split",
                             repr(spelling))
        for seed in (-7, 10 ** 30):
            for spelling in (seed, str(seed), float(seed) if abs(seed) < 10 ** 15 else seed):
                self.assertEqual(layered.match_records([legacy_record(spelling)], KEYS, {"holdout_seed": seed}), "legacy_split")

    def test_a_different_readable_seed_is_allowed(self):
        for spelling in (12, "12", 12.0, "-11", 110):
            self.assertIsNone(layered.match_records([legacy_record(spelling)], KEYS, {"holdout_seed": 11}), repr(spelling))

    def test_an_unreadable_legacy_seed_binds_to_any_seed(self):
        bad = (None, "", "0x0b", "1e1", True, False, [11], " 11", "11.5", 11.5, float("nan"), float("inf"))
        for spelling in bad:
            for seed in (11, 12, 0):
                self.assertEqual(layered.match_records([legacy_record(spelling)], KEYS, {"holdout_seed": seed}),
                                 "legacy_unparseable", (spelling, seed))
        rec = legacy_record(11)
        del rec["holdout_seed"]
        self.assertEqual(layered.match_records([rec], KEYS, {"holdout_seed": 5}), "legacy_unparseable", "a missing seed too")

    def test_records_with_a_split_key_or_a_repair_marker_are_not_legacy(self):
        self.assertIsNone(layered.match_records([dict(legacy_record("junk"), split_key="k")], KEYS, {"holdout_seed": 1}))
        self.assertIsNone(layered.match_records([dict(legacy_record("junk"), repair=True)], KEYS, {"holdout_seed": 1}))

    def test_through_the_registry_file(self):
        d = tempfile.mkdtemp(prefix="layered204-")
        self.addCleanup(shutil.rmtree, d, True)
        reg = os.path.join(d, "reg.jsonl")
        with open(reg, "w") as f:
            f.write(json.dumps(legacy_record("11.0"), sort_keys=True) + "\n")
        self.assertEqual(layered.register_sealed(reg, KEYS, INFO, legacy={"holdout_seed": 11}), (False, "legacy_split"))
        self.assertEqual(layered.register_sealed(reg, KEYS, INFO, legacy={"holdout_seed": 12}), (True, None))
        self.assertTrue(math.isfinite(1.0))


class Dirs(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="layered204-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.addCleanup(self.clear_hooks)

    @staticmethod
    def clear_hooks():
        layered._BEFORE_APPEND = layered._BEFORE_LOCK = layered._BEFORE_RENAME = None

    def p(self, *parts):
        return os.path.join(self.dir, *parts)


class RegistryInit(Dirs):
    def test_init_creates_missing_components_one_at_a_time_with_mode_0700(self):
        path = self.p("a", "b", "reg.jsonl")
        old = os.umask(0)
        try:
            self.assertEqual(layered.register_sealed(path, KEYS, INFO, init=True), (True, None))
        finally:
            os.umask(old)
        for d in (self.p("a"), self.p("a", "b")):
            self.assertEqual(oct(os.stat(d).st_mode & 0o777), "0o700")

    def test_init_never_follows_a_symlink_or_creates_anything_outside(self):
        os.mkdir(self.p("base"))
        os.mkdir(self.p("outside"))
        os.symlink(self.p("outside"), self.p("base", "link"))
        with self.assertRaises(layered.RegistryError):
            layered.register_sealed(self.p("base", "link", "new", "reg.jsonl"), KEYS, INFO, init=True)
        self.assertEqual(os.listdir(self.p("outside")), [], "nothing was created through the link")
        self.assertEqual(os.listdir(self.p("base")), ["link"])

    def test_init_does_not_call_makedirs_on_the_raw_path(self):
        import inspect
        self.assertNotIn("makedirs", inspect.getsource(layered.open_dir).replace("os.makedirs is never", ""))

    def test_without_init_a_missing_directory_is_still_refused(self):
        with self.assertRaises(layered.RegistryError):
            layered.register_sealed(self.p("nope", "reg.jsonl"), KEYS, INFO)
        self.assertFalse(os.path.exists(self.p("nope")))


class ParentDirectoryRace(Dirs):
    def test_a_parent_directory_renamed_and_replaced_before_the_append_writes_nothing(self):
        d = self.p("d")
        os.mkdir(d)
        reg = os.path.join(d, "reg.jsonl")
        with open(reg, "w") as f:
            f.write(LINE)

        def swap():
            os.rename(d, d + ".moved")
            os.mkdir(d)
        layered._BEFORE_APPEND = swap
        with self.assertRaises(layered.RegistryError) as cm:
            layered.register_sealed(reg, KEYS, INFO)
        self.assertIn("renamed or replaced", str(cm.exception))
        self.assertEqual(rd(os.path.join(d + ".moved", "reg.jsonl")), LINE, "the old registry was not appended to")
        self.assertEqual(os.listdir(d), [], "the replacement directory holds nothing")

    def test_an_unchanged_parent_still_registers(self):
        reg = self.p("reg.jsonl")
        layered._BEFORE_APPEND = lambda: None
        self.assertEqual(layered.register_sealed(reg, KEYS, INFO), (True, None))


class RepairAndLockRaces(Dirs):
    def damaged(self):
        reg = self.p("reg.jsonl")
        with open(reg, "w") as f:
            f.write(LINE + "garbage\n")
        return reg

    def test_a_registry_replaced_between_the_read_and_the_rename_changes_nothing(self):
        reg = self.damaged()

        def replace():
            os.rename(reg, reg + ".x")
            with open(reg, "w") as f:
                f.write("someone else's file\n")
        layered._BEFORE_RENAME = replace
        with self.assertRaises(layered.RegistryError) as cm:
            layered.repair_registry(reg, "d")
        self.assertIn("replaced, renamed or re-linked", str(cm.exception))
        self.assertEqual(sorted(os.listdir(self.dir)), ["reg.jsonl", "reg.jsonl.lock", "reg.jsonl.x"],
                         "the temp file and the copy this repair created were removed")
        self.assertEqual(rd(reg), "someone else's file\n")
        self.assertEqual(rd(reg + ".x"), LINE + "garbage\n")

    def test_a_new_hard_link_between_the_read_and_the_rename_is_refused(self):
        reg = self.damaged()
        layered._BEFORE_RENAME = lambda: os.link(reg, self.p("alias"))
        with self.assertRaises(layered.RegistryError):
            layered.repair_registry(reg, "d")
        self.assertEqual(rd(reg), LINE + "garbage\n")
        self.assertFalse([f for f in os.listdir(self.dir) if ".new-" in f or ".corrupt-" in f])

    def test_an_undisturbed_repair_still_works(self):
        reg = self.damaged()
        layered._BEFORE_RENAME = lambda: None
        self.assertTrue(layered.repair_registry(reg, "d")["repaired"])
        self.assertEqual(len(layered.read_registry(reg)[0]), 2)

    def test_a_lock_file_replaced_while_locking_is_refused(self):
        lock = self.p("reg.jsonl.lock")

        def swap():
            os.unlink(lock)
            touch(lock)
        layered._BEFORE_LOCK = swap
        with self.assertRaises(layered.RegistryError) as cm:
            layered.register_sealed(self.p("reg.jsonl"), KEYS, INFO)
        self.assertIn("lock file", str(cm.exception))
        self.assertFalse(os.path.exists(self.p("reg.jsonl")), "nothing was registered")

    def test_an_undisturbed_lock_works(self):
        layered._BEFORE_LOCK = lambda: None
        self.assertEqual(layered.register_sealed(self.p("reg.jsonl"), KEYS, INFO), (True, None))


class Docs(unittest.TestCase):
    def test_docs_state_what_is_closed_and_what_remains(self):
        with open(LAYERED_DOC) as f:
            text = " ".join(f.read().split())
        for want in ("bind mount is accepted and not detected","case-insensitive", "advisory", "narrow the window","re-resolved", "mkdir", "unreadable legacy seed",
                     "ASCII decimal digits", "operator and root"):
            self.assertIn(want, text)


if __name__ == "__main__":
    unittest.main()
