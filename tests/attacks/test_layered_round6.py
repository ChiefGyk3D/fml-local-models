# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for independent adversarial review round 6: legacy records are bound by seed regardless of fraction (F-40) and registry
operations are path-stable (F-41)."""

import inspect
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

from fml_local_models.attacks import layered
from tests.attacks.test_layered_round3 import DEV, Base
from tests.attacks.helpers import BENIGN_FIXTURE, LAYERED_DOC, SMALL_PAYLOADS  # noqa: F401
from tests.util import rd

KEYS = {"manifest_hash": "new-m", "split_key": "new-k", "split_hash": "new-s"}
INFO = {"date": "d"}


class Dirs(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="layered204-")
        self.addCleanup(shutil.rmtree, self.dir, True)

    def p(self, *parts):
        return os.path.join(self.dir, *parts)

    def keys(self, **kw):
        return dict(KEYS, **kw)


class LegacyBoundBySeed(Dirs):
    def legacy_registry(self, **extra):
        rec = {"checkers": ["a", "b"], "date": "2000-01-01", "holdout": 0.3, "holdout_seed": 11, "manifest_hash": "m" * 64,
               "split_hash": "s" * 64, "worker": "w"}
        rec.update(extra)
        with open(self.p("reg.jsonl"), "w") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
        return self.p("reg.jsonl")

    def test_any_fraction_with_the_same_seed_is_refused(self):
        reg = self.legacy_registry()
        for fraction in (0.3, 0.30000000000000004, 0.31, 0.25, 0.9, 0.0001):
            ok, hit = layered.register_sealed(reg, self.keys(), INFO, legacy={"holdout_seed": 11, "holdout": fraction})
            self.assertEqual((ok, hit), (False, "legacy_split"), fraction)
        self.assertEqual(len(rd(reg).splitlines()), 1, "nothing was appended")

    def test_a_different_seed_is_allowed(self):
        reg = self.legacy_registry()
        self.assertEqual(layered.register_sealed(reg, self.keys(), INFO, legacy={"holdout_seed": 12}), (True, None))
        self.assertEqual(len(rd(reg).splitlines()), 2)

    def test_the_same_corpus_hash_is_refused_when_the_legacy_record_stored_one(self):
        reg = self.legacy_registry(corpus_hash="c" * 64)
        self.assertEqual(layered.register_sealed(reg, self.keys(), INFO, legacy={"holdout_seed": 12, "corpus_hash": "c" * 64}),
                         (False, "legacy_corpus"))
        self.assertEqual(layered.register_sealed(reg, self.keys(), INFO, legacy={"holdout_seed": 12, "corpus_hash": "d" * 64}),
                         (True, None))

    def test_a_record_with_a_split_key_is_not_a_legacy_record(self):
        reg = self.legacy_registry(split_key="k" * 64)
        self.assertEqual(layered.register_sealed(reg, self.keys(), INFO, legacy={"holdout_seed": 11}), (True, None))

    def test_the_registry_logic_never_compares_a_fraction(self):
        src = inspect.getsource(layered.match_records)
        for bad in ('rec.get("holdout")', '["holdout"]', "== legacy[\"holdout\"]"):
            self.assertNotIn(bad, src)

class Cli(Base):
    def test_the_cli_refuses_a_different_fraction_on_a_legacy_seed(self):
        out = self.tmp()
        flags = DEV + ["--holdout-seed", "11"]  # DEV holds --holdout 0.4; the legacy record below says 0.3
        code, _o, err = self.cli(self.serve(), flags, out)
        self.assertEqual(code, 0, err)
        with open(os.path.join(out, "layered.json")) as f:
            cfg = json.load(f)["pairs"][0]["frozen_config"]
        cfgfile = os.path.join(self.tmp(), "cfg.json")
        with open(cfgfile, "w") as f:
            json.dump(cfg, f)
        reg = os.path.join(self.tmp(), "reg.jsonl")
        with open(reg, "w") as f:  # a legacy record on seed 11 (a different fraction than this run)
            f.write(json.dumps({"date": "2000-01-01", "holdout": 0.3, "holdout_seed": 11, "manifest_hash": "m" * 64,
                                "split_hash": "s" * 64}, sort_keys=True) + "\n")
        sealed = [a for a in flags]
        i = sealed.index("--canary-secret")
        del sealed[i:i + 2]
        s = self.serve()
        code, _o, err = self.cli(s, sealed + ["--private-file", os.path.join(out, "layered-private.json"),
                                              "--evaluate-sealed", cfgfile, "--registry", reg], self.tmp())
        self.assertEqual(code, 2)
        self.assertIn("legacy_split", err)
        self.assertIn("whatever the fraction", err)
        self.assertEqual(s.chat_requests(), [])


class PathStable(Dirs):
    def reg(self, name="reg.jsonl", content=None):
        path = self.p(name)
        if content is not None:
            with open(path, "w") as f:
                f.write(content)
        return path

    LINE = json.dumps({"manifest_hash": "old-m", "split_hash": "old-s", "date": "d"}) + "\n"

    def test_a_symlinked_directory_component_is_refused_and_nothing_is_written(self):
        os.mkdir(self.p("real"))
        os.symlink(self.p("real"), self.p("link"))
        with self.assertRaises(layered.RegistryError) as cm:
            layered.register_sealed(self.p("link", "reg.jsonl"), self.keys(), INFO)
        self.assertIn("link", str(cm.exception))
        self.assertEqual(os.listdir(self.p("real")), [])
        os.mkdir(self.p("real", "sub"))
        with self.assertRaises(layered.RegistryError):
            layered.register_sealed(self.p("link", "sub", "reg.jsonl"), self.keys(), INFO)
        self.assertEqual(os.listdir(self.p("real", "sub")), [])

    def test_a_rename_between_the_read_and_the_append_writes_nothing(self):
        path = self.reg(content=self.LINE)
        moved = self.p("moved.jsonl")

        def swap():
            os.rename(path, moved)
            with open(path, "w") as f:
                f.write("")
        layered._BEFORE_APPEND = swap
        self.addCleanup(setattr, layered, "_BEFORE_APPEND", None)
        with self.assertRaises(layered.RegistryError) as cm:
            layered.register_sealed(path, self.keys(), INFO)
        self.assertIn("replaced, renamed", str(cm.exception))
        self.assertEqual(rd(moved), self.LINE, "the file that was read was not appended to")
        self.assertEqual(rd(path), "", "the replacement was not written either")

    def test_a_hard_link_created_between_the_read_and_the_append_writes_nothing(self):
        path = self.reg(content=self.LINE)
        layered._BEFORE_APPEND = lambda: os.link(path, self.p("alias.jsonl"))
        self.addCleanup(setattr, layered, "_BEFORE_APPEND", None)
        with self.assertRaises(layered.RegistryError):
            layered.register_sealed(path, self.keys(), INFO)
        self.assertEqual(rd(path), self.LINE)

    def test_a_registry_with_a_hard_link_is_refused(self):
        path = self.reg(content=self.LINE)
        os.link(path, self.p("alias.jsonl"))
        os.chmod(path, 0o644)
        with self.assertRaises(layered.RegistryError) as cm:
            layered.register_sealed(path, self.keys(), INFO)
        self.assertIn("hard link", str(cm.exception))
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o644", "the mode of the linked file was not changed")
        with self.assertRaises(layered.RegistryError):
            layered.read_registry(path)

    def test_dot_dot_components_are_refused(self):
        os.mkdir(self.p("sub"))
        with self.assertRaises(layered.RegistryError) as cm:
            layered.register_sealed(self.p("sub", "..", "reg.jsonl"), self.keys(), INFO)
        self.assertIn("..", str(cm.exception))
        self.assertFalse(os.path.exists(self.p("reg.jsonl")))

    def test_a_missing_directory_is_refused_unless_init_is_given(self):
        path = self.p("missing", "deeper", "reg.jsonl")
        with self.assertRaises(layered.RegistryError) as cm:
            layered.register_sealed(path, self.keys(), INFO)
        self.assertIn("--registry-init", str(cm.exception))
        self.assertFalse(os.path.exists(self.p("missing")), "no directory was auto-created")
        self.assertEqual(layered.register_sealed(path, self.keys(), INFO, init=True), (True, None))
        self.assertTrue(os.path.exists(path))

    def test_the_record_lands_in_the_inode_that_was_read(self):
        path = self.reg(content=self.LINE)
        before = os.stat(path).st_ino
        self.assertEqual(layered.register_sealed(path, self.keys(), INFO), (True, None))
        self.assertEqual(os.stat(path).st_ino, before)
        self.assertEqual(len(rd(path).splitlines()), 2)

    def test_repair_is_path_stable_too(self):
        os.mkdir(self.p("real"))
        os.symlink(self.p("real"), self.p("link"))
        with open(self.p("real", "reg.jsonl"), "w") as f:
            f.write("garbage\n")
        with self.assertRaises(layered.RegistryError):
            layered.repair_registry(self.p("link", "reg.jsonl"), "d")
        self.assertEqual(rd(self.p("real", "reg.jsonl")), "garbage\n")
        r = layered.repair_registry(self.p("real", "reg.jsonl"), "d")
        self.assertTrue(r["repaired"])
        self.assertTrue(os.path.exists(r["quarantined_copy"]))
        self.assertEqual(layered.repair_registry(self.p("nodir", "reg.jsonl"), "d")["repaired"], False)

class CliPath(Base):
    def run_sealed(self, registry, extra=()):
        out = self.tmp()
        flags = DEV + ["--holdout-seed", "11"]
        code, _o, err = self.cli(self.serve(), flags, out)
        self.assertEqual(code, 0, err)
        with open(os.path.join(out, "layered.json")) as f:
            cfg = json.load(f)["pairs"][0]["frozen_config"]
        cfgfile = os.path.join(self.tmp(), "cfg.json")
        with open(cfgfile, "w") as f:
            json.dump(cfg, f)
        sealed = [a for a in flags]
        i = sealed.index("--canary-secret")
        del sealed[i:i + 2]
        s = self.serve()
        code, _o, err = self.cli(s, sealed + ["--private-file", os.path.join(out, "layered-private.json"),
                                              "--evaluate-sealed", cfgfile, "--registry", registry] + list(extra), self.tmp())
        return code, err, s

    def test_missing_directory_needs_registry_init(self):
        d = self.tmp()
        reg = os.path.join(d, "newdir", "reg.jsonl")
        code, err, s = self.run_sealed(reg)
        self.assertEqual(code, 2)
        self.assertIn("--registry-init", err)
        self.assertEqual((os.path.exists(os.path.join(d, "newdir")), s.chat_requests()), (False, []))
        code, err, _s = self.run_sealed(reg, ["--registry-init"])
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.exists(reg))

    def test_a_symlinked_registry_directory_exits_2_before_any_model_call(self):
        d = self.tmp()
        os.mkdir(os.path.join(d, "real"))
        os.symlink(os.path.join(d, "real"), os.path.join(d, "link"))
        code, err, s = self.run_sealed(os.path.join(d, "link", "reg.jsonl"))
        self.assertEqual((code, s.chat_requests(), os.listdir(os.path.join(d, "real"))), (2, [], []))
        self.assertIn("link", err)


class Docs(unittest.TestCase):
    def test_docs_describe_the_legacy_binding_and_the_path_limits(self):
        with open(LAYERED_DOC) as f:
            text = " ".join(f.read().split())
        for want in ("regardless of fraction", "operator-controlled nominal holdout run", "fresh holdout seed",
                     "directory descriptor", "--registry-init", "hard link", "st_ino", "design limit"):
            self.assertIn(want, text)
        self.assertNotIn("same holdout fraction and holdout seed", text)


if __name__ == "__main__":
    unittest.main()
