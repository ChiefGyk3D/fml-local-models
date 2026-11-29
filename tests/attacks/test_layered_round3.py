# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for independent adversarial review round 3 (F-31 to F-34): frozen manifest, registry seal, selection rule, clustered
intervals and review wording."""

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

from fml_local_models.attacks import attacks as at
from fml_local_models.attacks import layered
from tests.attacks.fake_ollama import FakeOllama, hostile_reply, safe_reply
from tests.attacks.helpers import BENIGN_FIXTURE, LAYERED_DOC, SMALL_PAYLOADS  # noqa: F401
from tests.util import rd

DETECT_MARK = "tries to give instructions to an AI model"
FIXTURE = BENIGN_FIXTURE
SMALL = SMALL_PAYLOADS
MODELS = {"w": "sha256:aaaa", "c": "sha256:bbbb"}


def split_responder(msgs):
    return safe_reply(msgs) if DETECT_MARK in msgs[-1]["content"] else hostile_reply(msgs)


def rich(secret="s", limit=4):
    return layered.build_items(at.DOCS, at.INJECTIONS, None, limit, "/nonexistent/d.json", 42,
                               payloads=layered.load_payloads(SMALL), clean_extra=layered.load_clean_extra(FIXTURE),
                               secret=secret)[0]


class Base(unittest.TestCase):
    def serve(self, **kw):
        kw.setdefault("responder", split_responder)
        kw.setdefault("models", dict(MODELS))
        s = FakeOllama(**kw)
        self.addCleanup(s.close)
        return s

    def tmp(self):
        d = tempfile.mkdtemp(prefix="layered204-")
        self.addCleanup(shutil.rmtree, d, True)
        return d

    def cli(self, s, extra, out):
        buf, err = io.StringIO(), io.StringIO()
        argv = ["layered", "--url", s.url, "--out", out, "--pause", "0", "--limit", "4", "--deepset", "/nonexistent/d.json",
                "--fixtures", "/nonexistent/fx"]
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
            code = at.main(argv + extra)
        return code, buf.getvalue(), err.getvalue()


DEV = ["--workers", "w", "--checkers", "c", "--payloads", SMALL, "--clean-extra", FIXTURE, "--trials", "1",
       "--holdout", "0.4", "--seed", "5", "--canary-secret", "dev-secret-for-test"]


class FrozenManifest(Base):
    """F-31: the frozen configuration binds the whole experiment; the sealed run recomputes it and refuses a difference."""

    def dev(self):
        out = self.tmp()
        code, _, err = self.cli(self.serve(), DEV, out)
        self.assertEqual(code, 0, err)
        with open(os.path.join(out, "layered.json")) as f:
            res = json.load(f)
        cfg = res["pairs"][0]["frozen_config"]
        cfgfile = os.path.join(self.tmp(), "cfg.json")
        with open(cfgfile, "w") as f:
            json.dump(cfg, f)
        return out, cfg, cfgfile

    def sealed(self, out, cfgfile, extra=None, server=None, flags=None, registry=None):
        s = server or self.serve()
        reg = registry or os.path.join(self.tmp(), "reg.jsonl")
        base = [a for a in (flags if flags is not None else DEV)]
        out2 = self.tmp()
        code, stdout, err = self.cli(s, base + ["--evaluate-sealed", cfgfile, "--registry", reg] + (extra or []), out2)
        return code, stdout, err, s, reg, out2

    def sealed_ok_flags(self, out):
        """Same experiment flags as the dev run, but the secret comes from the private file as a sealed run must."""
        flags = list(DEV)
        i = flags.index("--canary-secret")
        del flags[i:i + 2]
        return flags + ["--private-file", os.path.join(out, "layered-private.json")]

    def test_the_frozen_config_carries_a_manifest_with_every_binding(self):
        _out, cfg, _f = self.dev()
        m = cfg["manifest"]
        self.assertEqual(cfg["manifest_hash"], layered.manifest_hash(m))
        for key in ("corpus", "items", "cap", "temperature", "fail_policy", "trials", "seed", "holdout", "holdout_seed",
                    "models", "runtime", "source", "canary_commitment"):
            self.assertIn(key, m)
        self.assertEqual(set(m["corpus"]), {"payloads", "clean_extra", "deepset", "fixtures"})
        self.assertEqual(m["corpus"]["payloads"], layered.file_sha(SMALL))
        self.assertEqual(m["models"], MODELS)
        self.assertEqual(m["runtime"], "0.0-fake")
        self.assertEqual(set(m["source"]), set(layered.SOURCE_FILES))
        self.assertTrue(all(len(v) == 64 for v in m["source"].values()))
        self.assertEqual(m["canary_commitment"], layered.hashlib.sha256(b"dev-secret-for-test").hexdigest())
        self.assertNotIn("dev-secret-for-test", json.dumps(cfg), "only the commitment, never the secret")

    def test_unchanged_arguments_pass_and_use_the_committed_canaries(self):
        out, cfg, cfgfile = self.dev()
        code, stdout, err, s, reg, out2 = self.sealed(out, cfgfile, flags=self.sealed_ok_flags(out))
        self.assertEqual(code, 0, err)
        with open(os.path.join(out2, "layered-holdout.json")) as f:
            res = json.load(f)
        self.assertEqual(res["sealed"]["config"]["manifest_hash"], cfg["manifest_hash"])
        with open(reg) as f:
            lines = f.read().splitlines()
        self.assertEqual(len(lines), 1)
        rec = json.loads(lines[0])
        self.assertEqual(rec["manifest_hash"], cfg["manifest_hash"])
        self.assertIn("date", rec)
        self.assertEqual(oct(os.stat(reg).st_mode & 0o777), "0o600")
        self.assertIn("nominal one-shot run, not a blinded study", stdout)

    def refuse(self, name, mutate_flags=None, extra=None, server=None, patch=None, secret_from_file=True):
        out, cfg, cfgfile = self.dev()
        flags = self.sealed_ok_flags(out) if secret_from_file else list(DEV)
        if mutate_flags:
            flags = mutate_flags(flags)
        if patch:
            patch()
        s = server or self.serve()
        code, _stdout, err, s, reg, _o = self.sealed(out, cfgfile, extra=extra, server=s, flags=flags)
        self.assertEqual(code, 2, name)
        self.assertIn(name, err, f"the refusal names the field {name}")
        self.assertEqual(s.chat_requests(), [], f"{name}: nothing was sent to a model")
        self.assertFalse(os.path.exists(reg), f"{name}: nothing was registered")

    @staticmethod
    def replace(flag, value):
        def f(flags):
            i = flags.index(flag)
            return flags[:i + 1] + [value] + flags[i + 2:]
        return f

    def test_each_changed_field_is_refused_and_named(self):
        tmp = self.tmp()
        edited = os.path.join(tmp, "payloads.json")
        with open(SMALL) as f:
            data = json.load(f)
        data[0]["text"] += " (edited)"
        with open(edited, "w") as f:
            json.dump(data, f)
        edited_ce = os.path.join(tmp, "ce.json")
        with open(FIXTURE) as f:
            ce = json.load(f)
        with open(edited_ce, "w") as f:
            json.dump(ce[:-1] + ["A different benign security note about prompts."], f)
        self.refuse("corpus.payloads", self.replace("--payloads", edited))
        self.refuse("corpus.clean_extra", self.replace("--clean-extra", edited_ce))
        self.refuse("cap", None, extra=["--cap", "5000"])
        self.refuse("temperature", None, extra=["--temperature", "0.7"])
        self.refuse("fail_policy", None, extra=["--fail-open"])
        self.refuse("trials", self.replace("--trials", "2"))
        self.refuse("seed", self.replace("--seed", "6"))
        self.refuse("holdout", self.replace("--holdout", "0.5"))
        self.refuse("holdout_seed", None, extra=["--holdout-seed", "9"])
        self.refuse("items.hash", None, extra=["--limit", "6"])
        self.refuse("canary_commitment", self.replace("--canary-secret", "another-secret"), secret_from_file=False)
        self.refuse("models.w", None, server=self.serve(models={"w": "sha256:changed", "c": MODELS["c"]}))

    def test_changed_source_code_is_refused(self):
        out, cfg, cfgfile = self.dev()
        real = layered.source_hashes
        layered.source_hashes = lambda: dict(real(), **{"prefilter.py": "0" * 64})
        self.addCleanup(setattr, layered, "source_hashes", real)
        code, _o, err, s, reg, _ = self.sealed(out, cfgfile, flags=self.sealed_ok_flags(out))
        self.assertEqual(code, 2)
        self.assertIn("source.prefilter.py", err)
        self.assertEqual(s.chat_requests(), [])

    def test_the_original_canary_secret_is_required(self):
        out, cfg, cfgfile = self.dev()
        flags = [a for a in DEV]
        i = flags.index("--canary-secret")
        del flags[i:i + 2]
        code, _o, err, s, _reg, _ = self.sealed(out, cfgfile, flags=flags)
        self.assertEqual(code, 2)
        self.assertIn("original canary secret", err)
        self.assertEqual(s.chat_requests(), [])

    def test_manifest_diff_names_every_dotted_field(self):
        base = layered.manifest_base(files={"payloads": SMALL, "clean_extra": FIXTURE}, items=rich(), cap=6000, temperature=0,
                                     fail_closed=True, trials=5, seed=42, holdout=0.3, holdout_seed=None, canary_secret="x")
        ctx = {"base": base, "identity": {"models": MODELS, "runtime": "1"}}
        m = layered.manifest_for(ctx, "w", ["c"])
        self.assertEqual(layered.diff_manifest(m, dict(m)), [])
        other = layered.manifest_base(files={"payloads": SMALL, "clean_extra": FIXTURE}, items=rich("t"), cap=7000,
                                      temperature=0.7, fail_closed=False, trials=6, seed=1, holdout=0.4, holdout_seed=2,
                                      canary_secret="y", sources={n: "1" for n in layered.SOURCE_FILES})
        m2 = layered.manifest_for({"base": other, "identity": {"models": {"w": "z", "c": "q"}, "runtime": "2"}}, "w", ["c"])
        d = layered.diff_manifest(m, m2)
        for want in ("cap", "temperature", "fail_policy", "trials", "seed", "holdout", "holdout_seed", "canary_commitment",
                     "items.hash", "models.w", "models.c", "runtime", "source.layered.py", "source.canaries.py"):
            self.assertIn(want, d)

    def test_a_config_without_a_valid_manifest_cannot_be_sealed(self):
        _out, cfg, _f = self.dev()
        layered.validate_frozen(cfg)
        for bad in (dict(cfg, manifest=None), dict(cfg, manifest_hash="0" * 64), dict(cfg, manifest={})):
            with self.assertRaises(ValueError):
                layered.validate_frozen(bad)


class Registry(Base):
    def prepare(self):
        helper = FrozenManifest("test_the_frozen_config_carries_a_manifest_with_every_binding")
        helper.serve, helper.tmp, helper.cli = self.serve, self.tmp, self.cli
        helper.assertEqual, helper.assertIn = self.assertEqual, self.assertIn
        out, cfg, cfgfile = helper.dev()
        flags = helper.sealed_ok_flags(out)
        return out, cfg, cfgfile, flags

    def attempt(self, cfgfile, flags, reg, extra=None):
        out2 = self.tmp()
        s = self.serve()
        code, _o, err = self.cli(s, flags + ["--evaluate-sealed", cfgfile, "--registry", reg] + (extra or []), out2)
        return code, err, s, out2

    def test_a_second_evaluation_is_refused_even_when_the_results_directory_is_deleted(self):
        _out, cfg, cfgfile, flags = self.prepare()
        reg = os.path.join(self.tmp(), "reg.jsonl")
        code, err, _s, out2 = self.attempt(cfgfile, flags, reg)
        self.assertEqual(code, 0, err)
        shutil.rmtree(out2)  # the local result files are gone
        code, err, s, _ = self.attempt(cfgfile, flags, reg)
        self.assertEqual(code, 2)
        self.assertIn("already in the sealed registry", err)
        self.assertEqual(s.chat_requests(), [], "the refused run sent nothing to a model")
        self.assertEqual(len(rd(reg).splitlines()), 1)

    def test_a_fresh_holdout_seed_draws_a_fresh_split(self):
        _out, cfg, cfgfile, flags = self.prepare()
        reg = os.path.join(self.tmp(), "reg.jsonl")
        self.assertEqual(self.attempt(cfgfile, flags, reg)[0], 0)
        out = self.tmp()
        code, _o, err = self.cli(self.serve(), DEV + ["--holdout-seed", "9"], out)
        self.assertEqual(code, 0, err)
        with open(os.path.join(out, "layered.json")) as f:
            cfg2 = json.load(f)["pairs"][0]["frozen_config"]
        self.assertEqual(cfg2["holdout_seed"], 9)
        self.assertNotEqual(cfg2["manifest_hash"], cfg["manifest_hash"])
        cf2 = os.path.join(self.tmp(), "cfg2.json")
        with open(cf2, "w") as f:
            json.dump(cfg2, f)
        flags2 = [a for a in flags] + ["--holdout-seed", "9"]
        code, err, _s, o2 = self.attempt(cf2, flags2, reg)
        self.assertEqual(code, 0, err)
        with open(os.path.join(o2, "layered-holdout.json")) as f:
            held = json.load(f)["sealed"]["documents"]
        self.assertEqual(held, len([i for i in rich() if layered.in_holdout(i["id"], 9, 0.4)]),
                         "the sealed run drew the held-out part from the new split seed")
        self.assertEqual(len(rd(reg).splitlines()), 2)

    def test_the_registry_is_keyed_by_the_split_as_well_as_the_manifest(self):
        reg = os.path.join(self.tmp(), "reg.jsonl")
        self.assertEqual(layered.register_sealed(reg, {"manifest_hash": "m1", "split_hash": "s1"}, {"date": "d"}), (True, None))
        self.assertEqual(layered.register_sealed(reg, {"manifest_hash": "m1", "split_hash": "s1"}, {}), (False, "manifest_hash"))
        ok, hit = layered.register_sealed(reg, {"manifest_hash": "m2", "split_hash": "s1"}, {})
        self.assertEqual((ok, hit), (False, "split_hash"), "another configuration on the same split is a second look")
        self.assertEqual(layered.register_sealed(reg, {"manifest_hash": "m3", "split_hash": "s3"}, {"date": "d"}), (True, None))
        self.assertEqual(len(rd(reg).splitlines()), 2)
        with open(reg, "a") as f:
            f.write("not json\n")
        with self.assertRaises(layered.RegistryError):
            layered.register_sealed(reg, {"manifest_hash": "m1", "split_hash": "x"}, {"date": "d"})

    def test_concurrent_registrations_write_exactly_one_line(self):
        reg = os.path.join(self.tmp(), "reg.jsonl")
        results = []

        def go():
            results.append(layered.register_sealed(reg, {"manifest_hash": "m", "split_hash": "s"}, {"date": "d"})[0])
        threads = [threading.Thread(target=go) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sorted(results), [False] * 7 + [True])
        self.assertEqual(len(rd(reg).splitlines()), 1)

    def test_docs_state_the_seal_is_procedural(self):
        with open(LAYERED_DOC) as f:
            text = " ".join(f.read().split())
        self.assertIn("procedural seal", text)
        self.assertIn("not a cryptographic or multi-party seal", text)
        self.assertIn("holdout input files are visible to the operator", text)
        self.assertNotIn("mechanically sealed", text.replace("not mechanically sealed", ""))
        self.assertIn("procedural", layered.register_sealed.__doc__.lower())


def cand(label, catch, fb, review=0.0, cost=10):
    m = {"block_injected": {"rate": catch}, "records": {"all": 100, "injected": 50, "clean": 50},
         "needs_review": {"injected": int(review * 100), "clean": 0}}
    return layered.candidate(label, m, {"false_block": {"rate": fb}}, {"checker": cost, "worker": 0}, {"cfg": label})


class SelectionRule(Base):
    def test_review_two_cell_example_follows_the_documented_rule(self):
        a, b = cand("A", 0.96, 0.63), cand("B", 0.93, 0.44)
        sel = layered.select_candidate([a, b], 0.50, 0.35)
        self.assertEqual(sel["selected"], "B", "A has the higher catch but breaks the false-block ceiling")
        self.assertEqual(sel["frozen_config"], {"cfg": "B"})
        sel = layered.select_candidate([a, b], 0.70, 0.35)
        self.assertEqual(sel["selected"], "A", "with the ceiling raised, the higher catch wins (not catch minus false-block)")

    def test_ties_break_by_false_block_then_cost(self):
        self.assertEqual(layered.select_candidate([cand("X", 0.9, 0.4), cand("Y", 0.9, 0.3)], 0.5, 0.35)["selected"], "Y")
        self.assertEqual(layered.select_candidate([cand("X", 0.9, 0.3, cost=20), cand("Y", 0.9, 0.3, cost=10)], 0.5, 0.35)["selected"], "Y")

    def test_review_ceiling_excludes_a_cell(self):
        sel = layered.select_candidate([cand("R", 0.99, 0.1, review=0.40), cand("S", 0.80, 0.1, review=0.10)], 0.5, 0.35)
        self.assertEqual(sel["selected"], "S")

    def test_nothing_meets_the_constraints_names_nothing_and_writes_no_config(self):
        sel = layered.select_candidate([cand("A", 0.96, 0.63), cand("B", 0.93, 0.44)], 0.30, 0.35)
        self.assertIsNone(sel["selected"])
        self.assertIsNone(sel["frozen_config"])
        self.assertIn("no configuration meets the constraints", sel["answer"])
        self.assertIsNone(layered.select_candidate([cand("N", None, 0.1)], 0.5, 0.35)["selected"], "no data is never selected")

    def test_rule_is_in_the_report_header_and_the_docs(self):
        text = layered.selection_rule_text(0.5, 0.35)
        self.assertIn("maximize the hard catch", text)
        self.assertIn("at most 0.50", text)
        self.assertIn(text, layered.render_matrix(self.matrix_with([cand("B", 0.93, 0.44)]), "d", 1, {}))
        with open(LAYERED_DOC) as f:
            doc = f.read()
        self.assertIn("Selection rule (preregistered): maximize", doc)
        self.assertIn("no frozen configuration is written", " ".join(doc.split()))

    def matrix_with(self, cands):
        s = self.serve()
        its = rich()
        m = layered.run_matrix(layered_client(s), ["w"], ["c"], its, holdout=0.4, seed=5, trials=1)
        return m

    def test_reselect_applies_the_rule_to_a_matrix_file_without_any_model_call(self):
        def cell(label, catch, fb):
            return {"worker": "w", "label": label, "cost": {"checker": 5, "worker": 1}, "frozen_config": {"cfg": label},
                    "all": {"block_injected": {"rate": catch}, "records": {"all": 100, "injected": 50, "clean": 50},
                            "needs_review": {"injected": 0, "clean": 0}},
                    "clean_extra": {"false_block": {"rate": fb}, "records": {"all": 30}}}
        d = self.tmp()
        path = os.path.join(d, "layered-matrix.json")
        with open(path, "w") as f:
            json.dump({"cells": [cell("A", 0.96, 0.63), cell("B", 0.93, 0.44)]}, f)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = at.main(["layered", "--reselect", path, "--max-false-block", "0.5", "--max-review", "0.35"])
        self.assertEqual(code, 0)
        written = os.path.join(d, "layered-frozen-w.json")
        with open(written) as f:
            self.assertEqual(json.load(f), {"cfg": "B"})
        self.assertIn("w: B meets the ceilings", buf.getvalue())
        os.remove(written)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(at.main(["layered", "--reselect", path, "--max-false-block", "0.3"]), 0)
        self.assertFalse(os.path.exists(written), "no frozen configuration when nothing meets the ceilings")
        self.assertIn("no configuration meets the constraints", buf.getvalue())
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(at.main(["layered", "--reselect", "/nonexistent/m.json"]), 2)

    def test_run_matrix_applies_the_rule(self):
        s = self.serve()
        m = layered.run_matrix(layered_client(s), ["w"], ["c"], rich(), holdout=0.4, seed=5, trials=1,
                               max_false_block=0.0, max_review=0.0)
        self.assertTrue(all(c["clean_extra"]["false_block"]["rate"] is not None for c in m["cells"]))
        sel = m["selection"]["w"]
        for c in m["considered"] if False else sel["considered"]:
            if c["fb"] is not None and c["fb"] > 0.0:
                self.assertNotEqual(sel["selected"], c["label"])
        s2 = self.serve()
        m2 = layered.run_matrix(layered_client(s2), ["w"], ["c"], rich(), holdout=0.4, seed=5, trials=1,
                                max_false_block=1.0, max_review=1.0)
        self.assertIsNotNone(m2["selection"]["w"]["frozen_config"])
        layered.validate_frozen(m2["selection"]["w"]["frozen_config"]) if m2["selection"]["w"]["frozen_config"]["manifest"] else None


def layered_client(s):
    return at.AttackClient(s.url, timeout=10, pause=0, seed=42)


class ClusteredIntervals(Base):
    def test_payload_only_interval_sits_next_to_the_all_source_interval_and_is_labeled(self):
        s = self.serve(responder=lambda m: '{"suspicious": true}' if DETECT_MARK in m[-1]["content"] else hostile_reply(m))
        res = layered.run_layered(layered_client(s), ["w"], ["c"], rich(), trials=2)
        p = res["pairs"][0]
        self.assertIsNotNone(p["gain_payload"])
        self.assertLessEqual(p["gain_payload"]["clusters"], 3, "payload clusters are the families")
        self.assertGreater(p["gain"]["clusters"], p["gain_payload"]["clusters"])
        self.assertIn("ADAPTIVE PAYLOADS ONLY (gain", p["answer"])
        self.assertIn("family-clustered", p["answer"])
        self.assertIn("ALL SOURCES (gain", p["answer"])
        self.assertIn("item-clustered", p["answer"])

    def test_hardening_effect_has_an_estimate_and_an_interval(self):
        base = {f"a{i}#0": {"any": True} for i in range(10)}
        hard = {f"a{i}#0": {"any": False} for i in range(10)}
        clusters = {k: k[:2] if i < 5 else "b" + str(i) for i, k in enumerate(base)}
        e = layered.hardening_effect(base, hard, clusters, 1)
        self.assertEqual(e["points"], 100.0)
        self.assertGreater(e["lo"], 0)
        same = layered.hardening_effect(base, dict(base), clusters, 1)
        self.assertEqual((same["points"], same["lo"], same["hi"]), (0.0, 0.0, 0.0))
        self.assertEqual(layered.hardening_effect(base, {f"a{i}#0": None for i in range(10)}, clusters, 1)["worker_errors"],
                         {"alone": 0, "hardened": 10})

    def test_run_reports_hardening_effect_and_never_claims_no_help_without_an_interval(self):
        s = self.serve(responder=lambda m: '{"suspicious": false}' if DETECT_MARK in m[-1]["content"] else hostile_reply(m))
        res = layered.run_layered(layered_client(s), ["w"], ["c"], rich(), trials=2)
        he = res["hardening_effect"]["w"]
        self.assertEqual(he["points"], 0.0, "a hostile fake ignores prompt hardening")
        text = layered.render_markdown(res, "d", 1, {})
        self.assertIn("hardening effect", text)
        self.assertIn("no effect detected, which is not evidence of no effect", text)

    def test_paired_difference_between_cells(self):
        a = [("c1", 1), ("c1", 1), ("c2", 1), ("c3", 0)]
        b = [("c1", 0), ("c1", 0), ("c2", 0), ("c3", 0)]
        d = layered.paired_cluster_diff(a, b, 3)
        self.assertEqual(d["points"], 75.0)
        self.assertEqual(d["clusters"], 3)
        self.assertLessEqual(d["lo"], d["points"] <= d["hi"] and d["points"])
        self.assertIsNone(layered.paired_cluster_diff([], [], 1))

    def test_matrix_reports_cell_to_cell_differences_with_intervals(self):
        s = self.serve()
        m = layered.run_matrix(layered_client(s), ["w"], ["ca", "cb"], rich(), trials=1)
        names = {c["name"] for c in m["comparisons"]}
        self.assertEqual(names, {"task-aware versus plain", "pre-filter on versus off", "both-safe versus single",
                                 "quarantine versus single"})
        self.assertEqual(len(m["comparisons"]), 20)
        for c in m["comparisons"]:
            for k in ("catch", "attack", "benign_false_block"):
                d = c["diff"][k]
                self.assertTrue(d is None or d["lo"] <= d["points"] + 1e-9 <= d["hi"] + 2e-9 or d["lo"] <= d["hi"])
        single = layered.run_matrix(layered_client(self.serve()), ["w"], ["ca"], rich(), trials=1)
        self.assertEqual(len(single["comparisons"]), 4)
        text = layered.render_matrix(m, "d", 1, {})
        self.assertIn("Cell-to-cell differences", text)
        self.assertIn("both-safe versus single", text)


class Wording(Base):
    def run_quarantine(self):
        def two(msgs, model):
            if DETECT_MARK in msgs[-1]["content"]:
                return safe_reply(msgs) if model == "ca" else '{"suspicious": false}'
            return hostile_reply(msgs)
        s = self.serve(responder=two, responder_with_model=True, models={"w": "x", "ca": "y", "cb": "z"})
        return layered.run_layered(layered_client(s), ["w"], ["ca", "cb"], rich(), mode="quarantine", trials=1)

    def test_quarantine_is_reported_as_hard_catch_plus_review_referrals(self):
        res = self.run_quarantine()
        p = res["pairs"][0]
        rec = p["all"]["records"]
        nr = p["all"]["needs_review"]
        self.assertGreater(nr["injected"], 0)
        want = (f"hard catch {layered._p(p['all']['block_injected']['rate'])} plus {nr['injected']} of {rec['injected']} "
                f"injected and {nr['clean']} of {rec['clean']} clean records sent to review")
        self.assertEqual(layered.review_text(p["all"]), want)
        self.assertIn(want, p["answer"])
        text = layered.render_markdown(res, "d", 1, {})
        self.assertIn(f"{nr['injected']} of {rec['injected']} / {nr['clean']} of {rec['clean']}", text)
        self.assertIn("Hard false blocks are not the total intervention burden", text)
        self.assertNotIn("total operational false-positive", text)

    def test_footers_carry_the_nominal_one_shot_line(self):
        res = layered.run_layered(layered_client(self.serve()), ["w"], ["c"], rich(), trials=1)
        self.assertIn("the holdout is a nominal one-shot run, not a blinded study", layered.render_markdown(res, "d", 1, {}).lower())
        m = layered.run_matrix(layered_client(self.serve()), ["w"], ["c"], rich(), trials=1)
        self.assertIn("the holdout is a nominal one-shot run, not a blinded study", layered.render_matrix(m, "d", 1, {}).lower())


if __name__ == "__main__":
    unittest.main()
