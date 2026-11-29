# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for independent adversarial review round 8: duplicate JSON keys are rejected everywhere the seal reads (F-40)."""

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

from fml_local_models.attacks import attacks as at
from fml_local_models.attacks import layered
from tests.attacks.test_layered_round3 import DEV, Base
from tests.attacks.helpers import BENIGN_FIXTURE, LAYERED_DOC, SMALL_PAYLOADS  # noqa: F401
from tests.util import rd

KEYS = {"manifest_hash": "new-m", "split_key": "new-k", "split_hash": "new-s"}
INFO = {"date": "d"}
# The reviewer's reproduction: both keys decode to holdout_seed; ordinary json.loads keeps the LAST one (12)
ESCAPED = '{"date":"2000-01-01","manifest_hash":"m","split_hash":"s","holdout_seed":11,"\\u0068oldout_seed":12}\n'


class StrictParse(unittest.TestCase):
    def test_duplicates_are_rejected_after_unescaping_at_every_level(self):
        for text in ('{"a": 1, "a": 2}', '{"a": 1, "\\u0061": 2}', '{"x": {"a": 1, "a": 2}}', '[{"a": 1}, {"b": 1, "b": 1}]',
                     '{"x": [{"deep": {"k": 1, "k": 2}}]}'):
            with self.assertRaises(ValueError, msg=text) as cm:
                layered.strict_loads(text)
            self.assertIn("duplicate key", str(cm.exception))
        self.assertEqual(layered.strict_loads('{"a": {"a": 1}, "b": [{"a": 1}]}'), {"a": {"a": 1}, "b": [{"a": 1}]})
        self.assertEqual(json.loads(ESCAPED)["holdout_seed"], 12, "the ordinary parser really does keep the last key")


class Registry(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="layered204-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.reg = os.path.join(self.dir, "reg.jsonl")

    def write(self, text):
        with open(self.reg, "w") as f:
            f.write(text)

    def test_the_reviewed_line_is_corrupt_not_a_seed_12_record(self):
        self.write(ESCAPED)
        with self.assertRaises(layered.RegistryError) as cm:
            layered.register_sealed(self.reg, KEYS, INFO, legacy={"holdout_seed": 11})
        self.assertIn("line 1", str(cm.exception))
        self.assertIn("duplicate JSON key", str(cm.exception))
        self.assertEqual(rd(self.reg), ESCAPED, "nothing was appended")

    def test_the_reversed_order_and_identical_keys_and_nested_duplicates_are_corrupt_too(self):
        for line in ('{"date":"d","manifest_hash":"m","split_hash":"s","holdout_seed":12,"\\u0068oldout_seed":11}',
                     '{"date":"d","manifest_hash":"m","split_hash":"s","holdout_seed":11,"holdout_seed":12}',
                     '{"date":"d","manifest_hash":"m","split_hash":"s","extra":{"k":1,"k":2}}',
                     '{"date":"d","date":"e","manifest_hash":"m","split_hash":"s"}'):
            self.write('{"date":"d","manifest_hash":"ok","split_hash":"ok2"}\n' + line + "\n")
            with self.assertRaises(layered.RegistryError, msg=line) as cm:
                layered.register_sealed(self.reg, KEYS, INFO)
            self.assertIn("line 2", str(cm.exception))
            records, problems = layered.read_registry(self.reg, strict=False)
            self.assertEqual((len(records), problems[0][0]), (1, 2))

    def test_repair_drops_the_duplicate_line_into_the_log_and_keeps_the_copy(self):
        self.write('{"date":"d","manifest_hash":"ok","split_hash":"ok2"}\n' + ESCAPED)
        r = layered.repair_registry(self.reg, "d")
        self.assertTrue(r["repaired"])
        self.assertEqual(rd(r["quarantined_copy"]).splitlines()[1] + "\n", ESCAPED)
        records, problems = layered.read_registry(self.reg)
        self.assertEqual(problems, [])
        self.assertEqual([x.get("manifest_hash") for x in records[1:]], ["ok"])
        self.assertIn("duplicate JSON key", rd(self.reg + ".repair.log"))


class Files(Base):
    def dev(self):
        out = self.tmp()
        code, _o, err = self.cli(self.serve(), DEV + ["--holdout-seed", "11"], out)
        self.assertEqual(code, 0, err)
        with open(os.path.join(out, "layered.json")) as f:
            cfg = json.load(f)["pairs"][0]["frozen_config"]
        return out, cfg

    def sealed(self, out, cfg_text, private=None, registry=None):
        path = os.path.join(self.tmp(), "cfg.json")
        with open(path, "w") as f:
            f.write(cfg_text)
        flags = [a for a in DEV + ["--holdout-seed", "11"]]
        i = flags.index("--canary-secret")
        del flags[i:i + 2]
        s = self.serve()
        reg = registry or os.path.join(self.tmp(), "reg.jsonl")
        code, _o, err = self.cli(s, flags + ["--private-file", private or os.path.join(out, "layered-private.json"),
                                             "--evaluate-sealed", path, "--registry", reg], self.tmp())
        return code, err, s, reg

    def test_a_duplicate_in_the_frozen_config_or_its_manifest_is_refused_before_any_model_call(self):
        out, cfg = self.dev()
        text = json.dumps(cfg)
        cases = {"top level": text.replace('"mode": "single"', '"mode": "single", "mode": "quarantine"', 1),
                 "manifest": text.replace('"trials": 1,', '"trials": 1, "trials": 9,', 1),
                 "nested config": text.replace('"task_aware": false}', '"task_aware": false, "task_aware": true}', 1),
                 "escaped": text.replace('"seed": 5,', '"seed": 5, "\\u0073eed": 6,', 1)}
        for name, bad in cases.items():
            self.assertNotEqual(bad, text, name)
            code, err, s, reg = self.sealed(out, bad)
            self.assertEqual(code, 2, name)
            self.assertIn("duplicate key", err, name)
            self.assertEqual((s.chat_requests(), os.path.exists(reg)), ([], False), name)
        code, err, _s, _r = self.sealed(out, text)
        self.assertEqual(code, 0, err)

    def test_a_duplicate_in_the_private_file_is_refused(self):
        out, cfg = self.dev()
        private = os.path.join(self.tmp(), "private.json")
        with open(private, "w") as f:
            f.write('{"canary_secret": "dev-secret-for-test", "canary_secret": "other", "seed": 5}')
        code, err, s, _r = self.sealed(out, json.dumps(cfg), private=private)
        self.assertEqual(code, 2)
        self.assertIn("duplicate key", err)
        self.assertEqual(s.chat_requests(), [])

    def test_a_duplicate_in_a_payload_file_is_refused(self):
        d = self.tmp()
        path = os.path.join(d, "p.json")
        entry = ('{"id": "x", "family": "markup", "technique_id": "AML.T0051.001", "canary_expected": true, '
                 '"text": "t CNRY-XXXXXXXX", "text": "other"}')
        with open(path, "w") as f:
            f.write("[" + entry + "]")
        with self.assertRaises(ValueError):
            layered.load_payloads(path)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = at.main(["layered", "--url", "http://127.0.0.1:1", "--workers", "w", "--checkers", "c", "--payloads", path])
        self.assertEqual(code, 2)
        self.assertIn("duplicate key", err.getvalue())

    def test_a_duplicate_in_a_matrix_result_is_refused_by_reselect(self):
        d = self.tmp()
        path = os.path.join(d, "layered-matrix.json")
        with open(path, "w") as f:
            f.write('{"cells": [], "cells": []}')
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(at.main(["layered", "--reselect", path]), 2)
        self.assertIn("duplicate key", err.getvalue())


class Docs(unittest.TestCase):
    def test_docs_and_docstring_state_what_is_accepted_and_what_remains(self):
        with open(LAYERED_DOC) as f:
            text = " ".join(f.read().split())
        for want in ("Duplicate JSON keys are rejected everywhere the seal reads", "`\"007351\"` is 7351", "padded with spaces",
                     "Bind mounts are not detected", "Case-insensitive name aliases", "`flock` is advisory",
                     "operator-controlled nominal holdout and not a verified one-shot"):
            self.assertIn(want, text)
        self.assertIn("007351", layered.normalize_seed.__doc__)
        self.assertIn("padded with spaces", layered.normalize_seed.__doc__)
        self.assertEqual(layered.normalize_seed("0011"), 11)
        self.assertEqual(layered.normalize_seed("007351"), 7351)
        self.assertIsNone(layered.normalize_seed(" 11"))

    def test_the_documented_synthetic_legacy_record_behaves_as_described(self):
        import re
        import shutil
        import tempfile
        with open(LAYERED_DOC) as f:
            text = f.read()
        m = re.search(r"SYNTHETIC example.*?```\n(.*?)\n```", text, re.S)
        self.assertIsNotNone(m)
        record = json.loads(" ".join(m.group(1).split()))
        self.assertEqual(record["record_version"], 1)
        self.assertEqual(record["date"], "2000-01-01")  # invented: not the date of any real run
        self.assertNotIn("split_key", record)
        tmp = tempfile.mkdtemp(prefix="layered-doc-")
        self.addCleanup(shutil.rmtree, tmp)
        reg = os.path.join(tmp, "reg", "sealed.jsonl")
        os.makedirs(os.path.dirname(reg), mode=0o700)
        with open(reg, "w") as f:
            f.write(json.dumps(record) + "\n")
        os.chmod(reg, 0o600)
        for seed in (7351, 7351.0, "7351", "007351", "7351.0"):
            ok, hit = layered.register_sealed(reg, KEYS, INFO, legacy={"holdout_seed": seed})
            self.assertEqual((ok, hit), (False, "legacy_split"), seed)
        ok, hit = layered.register_sealed(reg, KEYS, INFO, legacy={"holdout_seed": 7352})
        self.assertTrue(ok, hit)


if __name__ == "__main__":
    unittest.main()
