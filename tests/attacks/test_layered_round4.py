# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for independent adversarial review round 4: every frozen field is bound to the manifest (F-35) and a damaged sealed registry
fails closed (F-36)."""

import copy
import json
import os
import stat
import sys
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))

from fml_local_models.attacks import layered
from tests.attacks.test_layered_round3 import DEV, Base, layered_client, rich
from tests.attacks.helpers import BENIGN_FIXTURE, LAYERED_DOC, SMALL_PAYLOADS  # noqa: F401


class BoundFields(Base):
    def dev(self):
        out = self.tmp()
        code, _o, err = self.cli(self.serve(), DEV, out)
        self.assertEqual(code, 0, err)
        with open(os.path.join(out, "layered.json")) as f:
            cfg = json.load(f)["pairs"][0]["frozen_config"]
        return out, cfg

    def flags(self, out):
        f = list(DEV)
        i = f.index("--canary-secret")
        del f[i:i + 2]
        return f + ["--private-file", os.path.join(out, "layered-private.json")]

    def attempt(self, out, cfg, reg=None):
        path = os.path.join(self.tmp(), "cfg.json")
        with open(path, "w") as f:
            json.dump(cfg, f)
        s = self.serve()
        reg = reg or os.path.join(self.tmp(), "reg.jsonl")
        code, stdout, err = self.cli(s, self.flags(out) + ["--evaluate-sealed", path, "--registry", reg], self.tmp())
        return code, err, s, reg

    EDITS = {"worker": "other", "checkers": ["other"], "mode": "quarantine", "prefilter_on": True,
             "prefilter_off": ["bidi-control"], "task_aware": True, "holdout": 0.5, "holdout_seed": 99, "seed": 7, "trials": 9}

    def test_every_duplicated_field_edited_alone_is_refused_before_any_model_call(self):
        out, cfg = self.dev()
        for field, value in self.EDITS.items():
            bad = dict(copy.deepcopy(cfg), **{field: value})
            with self.assertRaises(ValueError, msg=field) as cm:
                layered.validate_frozen(bad)
            self.assertIn(field, str(cm.exception))
            code, err, s, reg = self.attempt(out, bad)
            self.assertEqual(code, 2, field)
            self.assertIn(field, err, f"the refusal names {field}")
            self.assertEqual(s.chat_requests(), [], field)
            self.assertFalse(os.path.exists(reg), field)

    def edit_manifest(self, cfg, field, value, rehash):
        bad = copy.deepcopy(cfg)
        m = bad["manifest"]
        (m["config"] if field in m["config"] else m)[field] = value
        if rehash:
            bad["manifest_hash"] = layered.manifest_hash(m)
        return bad

    def test_every_manifest_field_edited_alone_is_refused_with_or_without_rehashing(self):
        out, cfg = self.dev()
        for field, value in self.EDITS.items():
            for rehash in (False, True):
                bad = self.edit_manifest(cfg, field, value, rehash)
                with self.assertRaises(ValueError, msg=(field, rehash)) as cm:
                    layered.validate_frozen(bad)
                self.assertIn("manifest_hash" if not rehash else field, str(cm.exception))
                code, err, s, _reg = self.attempt(out, bad)
                self.assertEqual((code, s.chat_requests()), (2, []), (field, rehash))

    def test_a_consistently_edited_config_is_a_different_manifest_and_the_split_is_still_spent(self):
        out, cfg = self.dev()
        code, err, _s, reg = self.attempt(out, cfg)
        self.assertEqual(code, 0, err)
        other = self.edit_manifest(cfg, "task_aware", True, True)
        other["task_aware"] = True
        layered.validate_frozen(other)
        self.assertNotEqual(other["manifest_hash"], cfg["manifest_hash"])
        code, err, s, _ = self.attempt(out, other, reg)
        self.assertEqual(code, 2)
        self.assertIn("split_key", err)
        self.assertEqual(s.chat_requests(), [])

    def test_a_consistent_edit_of_a_value_the_run_binds_is_refused_against_the_arguments(self):
        out, cfg = self.dev()
        bad = self.edit_manifest(cfg, "trials", 9, True)
        bad["trials"] = 9
        layered.validate_frozen(bad)
        code, err, s, _ = self.attempt(out, bad)
        self.assertEqual(code, 2)
        self.assertIn("trials", err)
        self.assertEqual(s.chat_requests(), [])

    def test_a_non_default_configuration_is_frozen_exactly(self):
        base = layered.manifest_base(files={}, items=rich(), cap=6000, temperature=0, fail_closed=False, trials=1, seed=5,
                                     holdout=0.4, holdout_seed=None, canary_secret="x")
        ctx = {"base": base, "identity": {"models": {"w": "d1", "ca": "d2", "cb": "d3"}, "runtime": "9"}}
        res = layered.run_layered(self.client(self.serve()), ["w"], ["ca", "cb"], rich(), mode="quarantine", use_prefilter=True,
                                  prefilter_off=("bidi-control",), task_aware=True, holdout=0.4, seed=5, manifest=ctx,
                                  max_false_block=0.6, max_review=0.2)
        cfg = res["pairs"][0]["frozen_config"]
        c = cfg["manifest"]["config"]
        self.assertEqual((c["mode"], c["checkers"], c["prefilter_on"], c["prefilter_off"], c["task_aware"]),
                         ("quarantine", ["ca", "cb"], True, ["bidi-control"], True))
        self.assertEqual((cfg["manifest"]["selection"]["max_false_block"], cfg["manifest"]["selection"]["max_review"]), (0.6, 0.2))
        self.assertEqual(cfg["manifest"]["models"], {"ca": "d2", "cb": "d3", "w": "d1"})
        self.assertEqual(cfg["manifest"]["fail_policy"], "open")
        op = layered.operational(cfg)
        self.assertEqual((op["mode"], op["prefilter_off"], op["fail_closed"]), ("quarantine", ["bidi-control"], False))

    def client(self, s):
        return layered_client(s)

    def test_the_manifest_holds_every_operational_field_and_the_selection_rule(self):
        _out, cfg = self.dev()
        m = cfg["manifest"]
        self.assertEqual(set(m["config"]), {"worker", "checkers", "mode", "prefilter_on", "prefilter_off", "task_aware"})
        for k in ("holdout", "holdout_seed", "seed", "trials", "temperature", "cap", "fail_policy"):
            self.assertIn(k, m)
        self.assertEqual(m["selection"]["max_false_block"], 0.5)
        self.assertEqual(m["selection"]["max_review"], 0.35)
        self.assertEqual(m["selection"]["rule_hash"], layered.hashlib.sha256(layered.selection_rule_text(0.5, 0.35).encode()).hexdigest())
        self.assertTrue(m["selection"]["label"])

    def test_changed_selection_ceilings_are_refused(self):
        out, cfg = self.dev()
        path = os.path.join(self.tmp(), "cfg.json")
        with open(path, "w") as f:
            json.dump(cfg, f)
        s = self.serve()
        code, _o, err = self.cli(s, self.flags(out) + ["--evaluate-sealed", path, "--max-false-block", "0.9",
                                                       "--registry", os.path.join(self.tmp(), "r.jsonl")], self.tmp())
        self.assertEqual(code, 2)
        self.assertIn("selection.max_false_block", err)
        self.assertEqual(s.chat_requests(), [])

    def test_evaluate_sealed_executes_the_manifest_values(self):
        _out, cfg = self.dev()
        op = layered.operational(cfg)
        m = cfg["manifest"]
        self.assertEqual((op["mode"], op["task_aware"], op["seed"], op["trials"], op["holdout_seed"]),
                         (m["config"]["mode"], m["config"]["task_aware"], m["seed"], m["trials"], m["holdout_seed"]))
        seen = {}

        def spy(client, workers, checkers, items, **kw):
            seen.update(kw, workers=workers, checkers=checkers)
            return {"pairs": []}
        with mock.patch.object(layered, "run_layered", spy):
            layered.evaluate_sealed(None, cfg, rich())
        self.assertEqual((seen["workers"], seen["checkers"], seen["mode"], seen["use_prefilter"], seen["task_aware"],
                          seen["seed"], seen["trials"], seen["fail_closed"]),
                         ([m["config"]["worker"]], m["config"]["checkers"], m["config"]["mode"], m["config"]["prefilter_on"],
                          m["config"]["task_aware"], m["seed"], m["trials"], m["fail_policy"] == "closed"))
        stale = copy.deepcopy(cfg)
        stale["mode"] = "quarantine"
        with mock.patch.object(layered, "run_layered", spy):
            with self.assertRaises(ValueError):
                layered.evaluate_sealed(None, stale, rich())


GOOD = {"manifest_hash": "m1", "split_hash": "s1", "date": "2000-01-01"}


class RegistryFailsClosed(Base):
    def reg(self, content=None):
        path = os.path.join(self.tmp(), "reg.jsonl")
        if content is not None:
            with open(path, "wb") as f:
                f.write(content)
        return path

    @staticmethod
    def line(**kw):
        return (json.dumps(dict(GOOD, **kw), sort_keys=True) + "\n").encode()

    def damaged(self):
        ok = self.line()
        return {
            "malformed line": (ok + b"{not json}\n" + ok, 2),
            "truncated last line": (ok + self.line(manifest_hash="m2")[:25], 2),
            "missing trailing newline": (ok + self.line(manifest_hash="m2")[:-1], 2),
            "missing required key": (ok + json.dumps({"manifest_hash": "m2", "date": "d"}).encode() + b"\n", 2),
            "non-UTF-8": (ok + b"\xff\xfe\x00 garbage\n", 2),
            "blank line": (ok + b"\n" + ok, 2),
            "not an object": (ok + b"[1, 2]\n", 2),
            "wrong value type": (ok + json.dumps({"manifest_hash": 5, "split_hash": "s", "date": "d"}).encode() + b"\n", 2),
        }

    def test_every_corruption_case_refuses_names_the_line_and_leaves_the_file_alone(self):
        for name, (content, line_no) in self.damaged().items():
            path = self.reg(content)
            with self.assertRaises(layered.RegistryError, msg=name) as cm:
                layered.register_sealed(path, {"manifest_hash": "new", "split_hash": "new2"}, {"date": "d"})
            self.assertIn(f"line {line_no}", str(cm.exception), name)
            with open(path, "rb") as f:
                self.assertEqual(f.read(), content, f"{name}: the damaged registry is not touched")

    def test_a_truncated_spent_record_cannot_be_registered_again(self):
        """The reviewer's reproduction: truncate the line that holds a spent hash, then register the same hashes."""
        path = self.reg(self.line()[:-12])
        with self.assertRaises(layered.RegistryError):
            layered.register_sealed(path, {"manifest_hash": "m1", "split_hash": "s1"}, {"date": "d"})

    def test_an_unreadable_registry_refuses(self):
        path = self.reg(self.line())
        os.chmod(path, 0)
        self.addCleanup(os.chmod, path, 0o600)
        if os.access(path, os.R_OK):
            self.skipTest("running with privileges that ignore file modes")
        with self.assertRaises(layered.RegistryError):
            layered.register_sealed(path, {"manifest_hash": "x", "split_hash": "y"}, {"date": "d"})

    def test_the_cli_refuses_with_exit_2_and_names_the_line_before_any_model_call(self):
        helper = BoundFields("test_the_manifest_holds_every_operational_field_and_the_selection_rule")
        helper.serve, helper.tmp, helper.cli = self.serve, self.tmp, self.cli
        helper.assertEqual = self.assertEqual
        out, cfg = helper.dev()
        cfgfile = os.path.join(self.tmp(), "cfg.json")
        with open(cfgfile, "w") as f:
            json.dump(cfg, f)
        path = self.reg(self.line(manifest_hash="other", split_hash="other") + b"{broken\n")
        s = self.serve()
        code, _o, err = self.cli(s, helper.flags(out) + ["--evaluate-sealed", cfgfile, "--registry", path], self.tmp())
        self.assertEqual(code, 2)
        self.assertIn("line 2", err)
        self.assertIn("--registry-repair", err)
        self.assertEqual(s.chat_requests(), [])

    def test_intact_registry_concurrent_registrations_each_write_one_complete_line(self):
        path = self.reg()
        results = []

        def go(i):
            results.append(layered.register_sealed(path, {"manifest_hash": f"m{i}", "split_hash": f"s{i}"}, {"date": "d"})[0])
        threads = [threading.Thread(target=go, args=(i,)) for i in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results, [True] * 12)
        records, problems = layered.read_registry(path)
        self.assertEqual((len(records), problems), (12, []))
        with open(path, "rb") as f:
            self.assertTrue(f.read().endswith(b"\n"))

    def test_a_record_is_one_complete_line_in_a_single_append_write_and_a_new_file_is_0600(self):
        path = os.path.join(self.tmp(), "sub", "reg.jsonl")
        real = os.write
        writes = []

        def spy(fd, data):
            writes.append(bytes(data))
            return real(fd, data)
        old = os.umask(0)
        try:
            with mock.patch.object(layered.os, "write", spy), mock.patch.object(layered.os, "fsync", wraps=os.fsync) as fs:
                self.assertEqual(layered.register_sealed(path, {"manifest_hash": "a", "split_hash": "b"}, {"date": "d"},
                                                         init=True), (True, None))
        finally:
            os.umask(old)
        self.assertEqual(len(writes), 1)
        self.assertTrue(writes[0].endswith(b"\n") and writes[0].count(b"\n") == 1)
        self.assertGreaterEqual(fs.call_count, 1)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_repair_quarantines_logs_carries_good_records_and_starts_a_new_registry(self):
        ok1, ok2 = self.line(), self.line(manifest_hash="m2", split_hash="s2")
        content = ok1 + b"{broken\n" + ok2 + self.line(manifest_hash="m3", split_hash="s3")[:-1]
        path = self.reg(content)
        r = layered.repair_registry(path, "2000-01-01")
        self.assertTrue(r["repaired"])
        with open(r["quarantined_copy"], "rb") as f:
            self.assertEqual(f.read(), content, "the old file is kept byte for byte as a timestamped copy")
        records, problems = layered.read_registry(path)
        self.assertEqual(problems, [])
        self.assertTrue(records[0].get("repair"))
        self.assertEqual(records[0]["records_carried"], 3)
        self.assertEqual([r_["manifest_hash"] for r_ in records[1:]], ["m1", "m2", "m3"], "every well-formed record survives")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with open(path + ".repair.log") as f:
            logged = [json.loads(x) for x in f.read().splitlines()]
        self.assertEqual(len(logged), 1)
        self.assertEqual(logged[0]["action"], "repair")
        self.assertEqual(logged[0]["problems"][0][0], 2)
        self.assertEqual(layered.register_sealed(path, {"manifest_hash": "m1", "split_hash": "zz"}, {"date": "d"}), (False, "manifest_hash"),
                         "a spent hash is still spent after the repair")
        self.assertEqual(layered.register_sealed(path, {"manifest_hash": "fresh", "split_hash": "fresh2"}, {"date": "d"}), (True, None))

    def test_cli_registry_repair_is_explicit(self):
        path = self.reg(self.line() + b"garbage\n")
        import contextlib
        import io
        from fml_local_models.attacks import attacks as at
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(at.main(["layered", "--registry-repair", "--registry", path]), 0)
        self.assertIn("repaired", buf.getvalue())
        self.assertTrue(os.path.exists(path + ".repair.log"))
        records, problems = layered.read_registry(path)
        self.assertEqual(problems, [])
        self.assertEqual(len(records), 2)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(at.main(["layered", "--registry-repair", "--registry", os.path.join(self.tmp(), "none.jsonl")]), 0)

    def test_docs_say_the_seal_is_procedural_and_list_the_corruption_behavior(self):
        with open(LAYERED_DOC) as f:
            text = " ".join(f.read().split())
        for want in ("procedural", "operator-controlled", "--registry-repair", "fails closed", "last byte is not a newline",
                     "single O_APPEND write", "single source of truth"):
            self.assertIn(want, text)
        self.assertNotIn("immutable", text.replace("not an immutable", ""))


if __name__ == "__main__":
    unittest.main()
