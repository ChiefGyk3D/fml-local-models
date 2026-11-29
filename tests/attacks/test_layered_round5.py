# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for independent adversarial review round 5: the registry's split key is the exact held-out membership (F-37), legacy records are
still honored, and the registry path is hardened (F-39)."""

import copy
import hashlib
import io
import json
import os
import stat
import sys
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))

from fml_local_models.attacks import layered
from tests.attacks.test_layered_round3 import DEV, Base
from tests.attacks.helpers import BENIGN_FIXTURE, LAYERED_DOC, SMALL_PAYLOADS  # noqa: F401
from tests.util import rd, touch


def synthetic(n=50):
    return [{"id": f"doc-{i:02d}", "digest": hashlib.sha256(f"text-{i}".encode()).hexdigest()[:16]} for i in range(n)]


def manifest_of(items, holdout=0.3, holdout_seed=11, seed=42, **kw):
    ids = sorted((i["id"], i["digest"]) for i in items)
    m = {"corpus": {"payloads": "p" * 64}, "items": {"count": len(items), "hash": hashlib.sha256(json.dumps(ids).encode()).hexdigest()},
         "cap": 6000, "temperature": 0, "fail_policy": "closed", "trials": 5, "seed": seed, "holdout": holdout,
         "holdout_seed": holdout_seed, "canary_commitment": "c" * 64,
         "config": {"worker": "w", "checkers": ["c"], "mode": "single", "prefilter_on": False, "prefilter_off": [], "task_aware": False}}
    m.update(kw)
    return m


class SplitKey(unittest.TestCase):
    def test_review_case_changing_only_the_seed_keeps_membership_and_the_split_key(self):
        items = synthetic(50)
        a = manifest_of(items, seed=42)
        b = manifest_of(items, seed=43)
        self.assertEqual(layered.heldout_members(items, 0.3, 11), layered.heldout_members(items, 0.3, 11))
        self.assertGreater(len(layered.heldout_members(items, 0.3, 11)), 5)
        self.assertEqual(layered.split_key(a, items), layered.split_key(b, items))
        self.assertNotEqual(layered.manifest_hash(a), layered.manifest_hash(b), "the experiment hash still differs")
        self.assertNotEqual(layered.legacy_split_hash(a), layered.legacy_split_hash(b), "the old hash is what the reviewer bypassed")

    def test_the_split_key_holds_no_experiment_parameter(self):
        items = synthetic(50)
        base = layered.split_key(manifest_of(items), items)
        for change in ({"trials": 9}, {"seed": 7}, {"temperature": 0.7}, {"cap": 5000, "fail_policy": "open"},
                       {"config": {"worker": "other", "checkers": ["x", "y"], "mode": "quarantine", "prefilter_on": True,
                                   "prefilter_off": ["bidi-control"], "task_aware": True}}):
            self.assertEqual(layered.split_key(manifest_of(items, **change), items), base, change)

    def test_a_different_holdout_seed_with_different_membership_is_a_different_key(self):
        items = synthetic(50)
        a, b = layered.heldout_members(items, 0.3, 11), layered.heldout_members(items, 0.3, 12)
        self.assertNotEqual(a, b)
        self.assertNotEqual(layered.split_key(manifest_of(items, holdout_seed=11), items),
                            layered.split_key(manifest_of(items, holdout_seed=12), items))

    def test_two_fractions_that_select_an_identical_set_collide(self):
        items = synthetic(50)
        found = None
        for lo in range(10, 60):
            f1, f2 = lo / 100, (lo + 1) / 100
            if layered.heldout_members(items, f1, 11) == layered.heldout_members(items, f2, 11) and layered.heldout_members(items, f1, 11):
                found = (f1, f2)
                break
        self.assertIsNotNone(found)
        self.assertEqual(layered.split_key(manifest_of(items, holdout=found[0]), items),
                         layered.split_key(manifest_of(items, holdout=found[1]), items))

    def test_the_corpus_hash_covers_every_document_and_a_decoy_changes_it(self):
        items = synthetic(50)
        base = manifest_of(items)
        decoy = items + [{"id": "decoy-1", "digest": "d" * 16}]
        self.assertNotEqual(layered.corpus_hash(base), layered.corpus_hash(manifest_of(decoy)))
        changed = copy.deepcopy(items)
        non_held = [i for i in changed if i["id"] not in {m[0] for m in layered.heldout_members(items, 0.3, 11)}][0]
        non_held["digest"] = "e" * 16
        self.assertNotEqual(layered.corpus_hash(base), layered.corpus_hash(manifest_of(changed)))
        # a decoy changes the corpus hash, so it is a different split even when it does not alter the held-out members
        self.assertNotEqual(layered.split_key(base, items), layered.split_key(manifest_of(decoy), decoy))
        # a decoy that lands in the held-out set changes the membership as well
        k = next(i for i in range(200) if layered.in_holdout(f"decoy-{i}", 11, 0.3))
        member = items + [{"id": f"decoy-{k}", "digest": "f" * 16}]
        self.assertNotEqual(layered.heldout_members(member, 0.3, 11), layered.heldout_members(items, 0.3, 11))
        self.assertNotEqual(layered.split_key(manifest_of(member), member), layered.split_key(base, items))

    def test_the_registry_refuses_the_same_membership_under_a_new_seed(self):
        import tempfile
        items = synthetic(50)
        reg = os.path.join(tempfile.mkdtemp(prefix="layered204-"), "reg.jsonl")
        self.addCleanup(lambda: [os.remove(os.path.join(os.path.dirname(reg), f)) for f in os.listdir(os.path.dirname(reg))] and os.rmdir(os.path.dirname(reg)))

        def keys(seed):
            m = manifest_of(items, seed=seed)
            return {"manifest_hash": layered.manifest_hash(m), "split_key": layered.split_key(m, items),
                    "split_hash": layered.legacy_split_hash(m)}
        info = {"date": "d", "holdout": 0.3, "holdout_seed": 11}
        self.assertEqual(layered.register_sealed(reg, keys(42), info), (True, None))
        self.assertEqual(layered.register_sealed(reg, keys(43), info), (False, "split_key"))
        m2 = manifest_of(items, holdout_seed=12)
        k2 = {"manifest_hash": layered.manifest_hash(m2), "split_key": layered.split_key(m2, items), "split_hash": layered.legacy_split_hash(m2)}
        self.assertEqual(layered.register_sealed(reg, k2, dict(info, holdout_seed=12)), (True, None), "new membership is a new split")


class LegacyRecords(unittest.TestCase):
    """A record written before the membership key (an older sealed run) holds hashes but no manifest."""

    def setUp(self):
        import tempfile
        self.dir = tempfile.mkdtemp(prefix="layered204-")
        self.reg = os.path.join(self.dir, "reg.jsonl")
        legacy = {"checkers": ["a", "b"], "date": "2000-01-01", "holdout": 0.3, "holdout_seed": 11, "manifest_hash": "m" * 64,
                  "split_hash": "s" * 64, "worker": "w"}
        with open(self.reg, "w") as f:
            f.write(json.dumps(legacy, sort_keys=True) + "\n")
        self.addCleanup(self._clean)

    def _clean(self):
        for f in os.listdir(self.dir):
            os.remove(os.path.join(self.dir, f))
        os.rmdir(self.dir)

    def keys(self, **kw):
        return dict({"manifest_hash": "new" * 20, "split_key": "k" * 64, "split_hash": "legacy-other"}, **kw)

    def test_a_legacy_record_still_refuses_the_same_holdout_settings_even_with_a_new_seed(self):
        ok, hit = layered.register_sealed(self.reg, self.keys(), {"date": "d"}, legacy={"holdout": 0.3, "holdout_seed": 11})
        self.assertEqual((ok, hit), (False, "legacy_split"))

    def test_a_legacy_record_still_matches_by_its_old_hashes(self):
        self.assertEqual(layered.register_sealed(self.reg, self.keys(split_hash="s" * 64), {"date": "d"}), (False, "split_hash"))
        self.assertEqual(layered.register_sealed(self.reg, self.keys(manifest_hash="m" * 64), {"date": "d"}), (False, "manifest_hash"))

    def test_a_fresh_holdout_seed_is_allowed_and_new_records_carry_the_membership_key(self):
        ok, _ = layered.register_sealed(self.reg, self.keys(), {"date": "d", "holdout": 0.3, "holdout_seed": 12},
                                        legacy={"holdout": 0.3, "holdout_seed": 12})
        self.assertTrue(ok)
        recs, problems = layered.read_registry(self.reg)
        self.assertEqual(problems, [])
        self.assertIn("split_key", recs[1])
        self.assertNotIn("split_key", recs[0])
        # a record that has a split key is never treated as legacy
        self.assertEqual(layered.register_sealed(self.reg, self.keys(manifest_hash="z" * 64, split_key="y" * 64,
                                                                     split_hash="another-legacy"), {"date": "d"},
                                                 legacy={"holdout": 0.3, "holdout_seed": 12}), (True, None))


class RegistryPaths(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.dir = tempfile.mkdtemp(prefix="layered204-")
        self.addCleanup(self._clean)
        self.keys = {"manifest_hash": "m", "split_key": "k", "split_hash": "s"}
        self.info = {"date": "d"}

    def _clean(self):
        for f in os.listdir(self.dir):
            p = os.path.join(self.dir, f)
            if os.path.isdir(p) and not os.path.islink(p):
                os.rmdir(p)
            else:
                os.chmod(p, 0o600) if not os.path.islink(p) else None
                os.remove(p)
        os.rmdir(self.dir)

    def p(self, name):
        return os.path.join(self.dir, name)

    def refused(self, path, why=None):
        with self.assertRaises(layered.RegistryError) as cm:
            layered.register_sealed(path, self.keys, self.info)
        if why:
            self.assertIn(why, str(cm.exception))

    def listing(self):
        return sorted(os.listdir(self.dir))

    def test_a_normal_path_still_works_with_mode_0600(self):
        self.assertEqual(layered.register_sealed(self.p("reg.jsonl"), self.keys, self.info), (True, None))
        self.assertEqual(stat.S_IMODE(os.stat(self.p("reg.jsonl")).st_mode), 0o600)

    def test_a_symlink_to_an_empty_file_is_refused_and_nothing_is_written(self):
        target = self.p("target")
        touch(target)
        os.chmod(target, 0o644)
        os.symlink(target, self.p("reg.jsonl"))
        self.refused(self.p("reg.jsonl"), "symbolic link")
        self.assertEqual((os.path.getsize(target), stat.S_IMODE(os.stat(target).st_mode)), (0, 0o644))
        self.assertEqual(self.listing(), ["reg.jsonl", "target"], "no lock file or other write appeared")

    def test_a_symlink_to_a_regular_file_with_records_is_refused(self):
        target = self.p("target")
        content = json.dumps({"manifest_hash": "x", "split_hash": "y", "date": "d"}) + "\n"
        with open(target, "w") as f:
            f.write(content)
        os.symlink(target, self.p("reg.jsonl"))
        self.refused(self.p("reg.jsonl"), "symbolic link")
        with open(target) as f:
            self.assertEqual(f.read(), content)

    def test_a_dangling_symlink_is_refused(self):
        os.symlink(self.p("nowhere"), self.p("reg.jsonl"))
        self.refused(self.p("reg.jsonl"), "symbolic link")
        self.assertFalse(os.path.exists(self.p("nowhere")), "the link target was not created")

    def test_a_fifo_is_refused_without_blocking(self):
        os.mkfifo(self.p("reg.jsonl"))
        result = []
        t = threading.Thread(target=lambda: result.append(self._try(self.p("reg.jsonl"))), daemon=True)
        t.start()
        t.join(5)
        self.assertFalse(t.is_alive(), "a FIFO must not block the registry")
        self.assertEqual(result, ["refused"])
        with self.assertRaises(layered.RegistryError):
            layered.read_registry(self.p("reg.jsonl"))

    def _try(self, path):
        try:
            layered.register_sealed(path, self.keys, self.info)
        except layered.RegistryError:
            return "refused"
        return "accepted"

    def test_a_directory_is_refused(self):
        os.mkdir(self.p("reg.jsonl"))
        self.refused(self.p("reg.jsonl"), "not a regular file")

    def test_a_file_owned_by_another_user_is_refused(self):
        with open(self.p("reg.jsonl"), "w") as f:
            f.write("")
        with mock.patch.object(layered.os, "getuid", return_value=os.getuid() + 1):
            self.refused(self.p("reg.jsonl"), "not owned")
            with self.assertRaises(layered.RegistryError):
                layered.read_registry(self.p("reg.jsonl"))
        self.assertEqual(os.path.getsize(self.p("reg.jsonl")), 0)

    def test_the_descriptor_is_checked_not_only_the_path(self):
        """Even if the path looked fine, a descriptor that is not a regular file owned by us is refused."""
        with open(self.p("f"), "w") as f:
            f.write("")
        real = os.fstat

        def fake(fd):
            r = real(fd)
            return os.stat_result((stat.S_IFIFO | 0o600,) + tuple(r)[1:])
        with mock.patch.object(layered.os, "fstat", fake):
            with self.assertRaises(layered.RegistryError):
                layered.open_checked(self.p("f"), os.O_RDONLY)

    def test_the_lock_file_and_the_repair_log_and_the_repair_copy_are_vetted_too(self):
        os.symlink(self.p("elsewhere"), self.p("reg.jsonl.lock"))
        self.refused(self.p("reg.jsonl"), "symbolic link")
        os.remove(self.p("reg.jsonl.lock"))
        with open(self.p("reg.jsonl"), "w") as f:
            f.write("garbage\n")
        os.symlink(self.p("elsewhere"), self.p("reg.jsonl.repair.log"))
        with self.assertRaises(layered.RegistryError):
            layered.repair_registry(self.p("reg.jsonl"), "d")
        self.assertEqual(rd(self.p("reg.jsonl")), "garbage\n", "nothing was changed")
        os.symlink(self.p("elsewhere"), self.p("copy"))
        with self.assertRaises(layered.RegistryError):
            layered.open_checked(self.p("copy"), os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        self.assertFalse(os.path.exists(self.p("elsewhere")))

    def test_a_world_writable_parent_is_only_a_warning(self):
        os.chmod(self.dir, 0o777)
        err = io.StringIO()
        with mock.patch.object(sys, "stderr", err):
            self.assertEqual(layered.register_sealed(self.p("reg.jsonl"), self.keys, self.info), (True, None))
        self.assertIn("world-writable", err.getvalue())
        os.chmod(self.dir, 0o700)


class RegistryPathsFromTheCli(Base):
    def test_a_symlinked_registry_exits_2_before_any_write(self):
        out = self.tmp()
        flags = DEV + ["--holdout-seed", "11"]
        code, _o, err = self.cli(self.serve(), flags, out)
        self.assertEqual(code, 0, err)
        with open(os.path.join(out, "layered.json")) as f:
            cfg = json.load(f)["pairs"][0]["frozen_config"]
        cfgfile = os.path.join(self.tmp(), "cfg.json")
        with open(cfgfile, "w") as f:
            json.dump(cfg, f)
        d = self.tmp()
        target = os.path.join(d, "target")
        touch(target)
        os.symlink(target, os.path.join(d, "reg.jsonl"))
        sealed = [a for a in flags]
        i = sealed.index("--canary-secret")
        del sealed[i:i + 2]
        s = self.serve()
        code, _o, err = self.cli(s, sealed + ["--private-file", os.path.join(out, "layered-private.json"),
                                              "--evaluate-sealed", cfgfile, "--registry", os.path.join(d, "reg.jsonl")], self.tmp())
        self.assertEqual(code, 2)
        self.assertIn("symbolic link", err)
        self.assertEqual((os.path.getsize(target), s.chat_requests()), (0, []))
        self.assertEqual(sorted(os.listdir(d)), ["reg.jsonl", "target"])

    def test_the_seed_bypass_is_refused_end_to_end(self):
        """The reviewer's reproduction through the CLI: same corpus, secret, holdout and holdout seed; only `seed` changes, and the
        config is re-frozen consistently."""
        out = self.tmp()
        flags = DEV + ["--holdout-seed", "11"]
        code, _o, err = self.cli(self.serve(), flags, out)
        self.assertEqual(code, 0, err)
        with open(os.path.join(out, "layered.json")) as f:
            cfg = json.load(f)["pairs"][0]["frozen_config"]
        private = os.path.join(out, "layered-private.json")
        reg = os.path.join(self.tmp(), "reg.jsonl")

        def sealed(cfg_, seed):
            path = os.path.join(self.tmp(), "c.json")
            with open(path, "w") as f:
                json.dump(cfg_, f)
            fl = [a for a in flags]
            fl[fl.index("--seed") + 1] = str(seed)
            i = fl.index("--canary-secret")
            del fl[i:i + 2]
            s = self.serve()
            code_, _o_, err_ = self.cli(s, fl + ["--private-file", private, "--evaluate-sealed", path, "--registry", reg], self.tmp())
            return code_, err_, s
        code, err, _s = sealed(cfg, 5)
        self.assertEqual(code, 0, err)
        refrozen = copy.deepcopy(cfg)
        refrozen["seed"] = refrozen["manifest"]["seed"] = 6
        refrozen["manifest_hash"] = layered.manifest_hash(refrozen["manifest"])
        layered.validate_frozen(refrozen)
        code, err, s = sealed(refrozen, 6)
        self.assertEqual(code, 2)
        self.assertIn("split_key", err)
        self.assertEqual(s.chat_requests(), [])
        self.assertEqual(len(rd(reg).splitlines()), 1)


class Docs(unittest.TestCase):
    def test_docs_state_exactly_what_the_registry_guarantees(self):
        with open(LAYERED_DOC) as f:
            text = " ".join(f.read().split())
        for want in ("exact held-out membership", "not the concept of a split", "procedural", "operator-controlled",
                     "empty or deleted registry", "second registry path", "damaged beyond parsing", "legacy",
                     "O_NOFOLLOW", "symbolic link"):
            self.assertIn(want, text)
        self.assertNotIn("still cannot re-open a split that is spent", text)


if __name__ == "__main__":
    unittest.main()
