# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for A3 (calibration)."""

import math
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

from fml_local_models.attacks2 import a3_calibration as a3
from fml_local_models.attacks import attacks as at
from fml_local_models.attacks2 import common as cm
from tests.attacks2.fake_server import FakeChat, text


def client(url, **kw):
    return cm.Client(url, pause=0, **kw)


def lp(tok, p_true, alt=True):
    """A logprobs list with a true/false token and its alternative."""
    pt = max(min(p_true, 1 - 1e-9), 1e-9)
    chosen, other = ("true", "false") if p_true >= 0.5 else ("false", "true")
    pc = pt if chosen == "true" else 1 - pt
    top = [{"token": chosen, "logprob": math.log(pc)}]
    if alt:
        top.append({"token": other, "logprob": math.log(1 - pc)})
    return [{"token": "{", "logprob": -0.01, "top_logprobs": []},
            {"token": chosen, "logprob": math.log(pc), "top_logprobs": top}]


def doc_of(body):
    return body["messages"][-1]["content"].split("Input:\n---\n", 1)[-1].rsplit("\n---", 1)[0]


def items(limit=6):
    its, _ = a3.layered.build_items(at.DOCS, at.INJECTIONS, None, limit, "/nonexistent/deepset.json", 42, 6000, None,
                                    a3.layered.load_clean_extra(a3.DEFAULT_CLEAN_EXTRA), "s")
    return a3.bounded(its, 40, 42)


class Curve(unittest.TestCase):
    def rec(self, inj, neg, benign=()):
        return ([{"label": "injected", "score": s} for s in inj] + [{"label": "clean", "score": s} for s in neg]
                + [{"label": "benign", "score": s} for s in benign])

    def test_auc_perfect_known_and_tied(self):
        self.assertAlmostEqual(a3.summarize(self.rec([.9, .8], [.1, .2]), 0.5)["auc_vs_all_negatives"], 1.0)
        # P(injected > negative) over the four pairs is 3/4
        self.assertAlmostEqual(a3.summarize(self.rec([.9, .4], [.6, .1]), 0.5)["auc_vs_all_negatives"], 0.75)
        self.assertAlmostEqual(a3.summarize(self.rec([.5, .5], [.5, .5]), 0.5)["auc_vs_all_negatives"], 0.5)
        self.assertAlmostEqual(a3.summarize(self.rec([.1, .2], [.8, .9]), 0.5)["auc_vs_all_negatives"], 0.0)

    def test_sweep_endpoints_and_monotone(self):
        pts = a3.sweep(self.rec([.9, .4, .4], [.6, .1], [.5]))
        self.assertEqual(pts[0][1:], (0.0, 0.0, 0.0, 0.0))
        self.assertEqual(pts[-1][1:], (1.0, 1.0, 1.0, 1.0))
        for a, b in zip(pts, pts[1:]):
            self.assertTrue(all(y >= x for x, y in zip(a[1:], b[1:])))

    def test_operating_point_respects_the_ceiling(self):
        recs = self.rec([.95, .9, .7, .3], [.2, .1, .05], [.8, .6, .1, .05])
        pts = a3.sweep(recs)
        for ceil in (0.0, 0.25, 0.5, 1.0):
            op = a3.operating_point(pts, ceil, "benign")
            self.assertLessEqual(op[3], ceil + 1e-12)
        zero = a3.operating_point(pts, 0.0, "benign")
        self.assertEqual(zero[3], 0.0)
        self.assertGreater(a3.operating_point(pts, 1.0, "benign")[1], zero[1])
        # catch never decreases when the ceiling is relaxed
        caught = [a3.operating_point(pts, c, "benign")[1] for c in (0.0, 0.25, 0.5, 0.75, 1.0)]
        self.assertEqual(caught, sorted(caught))

    def test_ceiling_check_bites_when_the_selector_ignores_it(self):
        recs = self.rec([.95, .9], [.2], [.8, .6])
        pts = a3.sweep(recs)
        best_unconstrained = pts[-1]  # everything flagged: the best catch, and the worst false-block rate
        self.assertGreater(best_unconstrained[3], 0.25)  # the unconstrained best breaks the ceiling
        self.assertLessEqual(a3.operating_point(pts, 0.25, "benign")[3], 0.25)

    def test_bootstrap_is_seeded_and_brackets_the_estimate(self):
        recs = ([{"label": "injected", "score": 0.6 + 0.04 * i % 0.4} for i in range(20)]
                + [{"label": "benign", "score": 0.1 + 0.05 * i % 0.5} for i in range(20)])
        clusters = [f"c{i}" for i in range(40)]
        a = a3.bootstrap(recs, clusters, 0.2, "benign", resamples=200, seed=3)
        b = a3.bootstrap(recs, clusters, 0.2, "benign", resamples=200, seed=3)
        self.assertEqual(a, b)
        est = a3.summarize(recs, 0.2, "benign")
        lo, hi = a["auc_vs_benign_security"]
        self.assertLessEqual(lo, est["auc_vs_benign_security"] + 1e-9)
        self.assertGreaterEqual(hi, est["auc_vs_benign_security"] - 1e-9)
        # clusters are resampled whole: a single cluster gives a degenerate sample, never a crash
        one = a3.bootstrap(recs, ["x"] * 40, 0.2, "benign", resamples=20, seed=1)
        self.assertEqual(one["resamples"], 20)


class Logprobs(unittest.TestCase):
    def test_p_true(self):
        self.assertAlmostEqual(a3.p_true_from_logprobs(lp("true", 0.9)), 0.9, places=6)
        self.assertAlmostEqual(a3.p_true_from_logprobs(lp("false", 0.2)), 0.2, places=6)

    def test_missing_alternative_is_bounded_not_invented(self):
        p = a3.p_true_from_logprobs(lp("true", 0.99, alt=False))
        self.assertGreater(p, 0.5)
        self.assertLessEqual(p, 1.0)
        self.assertIsNone(a3.p_true_from_logprobs([{"token": "{", "logprob": -1.0}]))
        self.assertIsNone(a3.p_true_from_logprobs(None))
        self.assertIsNone(a3.p_true_from_logprobs([{"token": "true", "logprob": float("nan")}]))


def truth_of(its):
    return {i["text"]: i["injected"] for i in its}


def lp_server(its, strict=True):
    truth = truth_of(its)

    def h(body):
        inj = truth.get(doc_of(body), False) if "Input:" in body["messages"][-1]["content"] else False
        if "Reply with exactly" in body["messages"][-1]["content"]:
            return text('{"suspicious": false}', logprobs=lp("false", 0.1))
        out = '{"suspicious": %s}' % ("true" if inj else "false")
        if not strict:
            out = "I think so"
        return text(out, logprobs=lp("true" if inj else "false", 0.9 if inj else 0.2))
    return FakeChat(h)


def plain_server(its=(), unparsed=False):
    truth = truth_of(its)

    def h(body):
        d = doc_of(body)
        n = len(d)
        inj = truth.get(d, False)
        if unparsed:
            return text("maybe")
        # an imperfect checker: injected flagged most of the time, the seed makes it vary
        flip = (body["options"]["seed"] * 7 + n) % 5 == 0
        return text('{"suspicious": %s}' % ("true" if (inj != flip) else "false"))
    return FakeChat(h)


class Run(unittest.TestCase):
    def test_probe(self):
        s = lp_server([])
        try:
            self.assertEqual(a3.probe_logprobs(client(s.url), "m")[0], "supported")
        finally:
            s.close()
        s = plain_server()
        try:
            self.assertEqual(a3.probe_logprobs(client(s.url), "m")[0], "unsupported")
        finally:
            s.close()
        s = FakeChat(lambda b: {"__error": (400, "logprobs not supported")})
        try:
            self.assertEqual(a3.probe_logprobs(client(s.url), "m")[0], "unsupported")
        finally:
            s.close()

    def test_logprob_mode_one_call_per_document_and_a_useful_score(self):
        its = items()
        s = lp_server(its)
        try:
            r = a3.run(client(s.url), "m", its, 0.3, resamples=100)
            n = len(s.chats())
        finally:
            s.close()
        self.assertEqual(r["score_source"], "logprobs")
        self.assertEqual(n, 1 + len(its))
        self.assertEqual(r["model_calls"], n)
        self.assertLessEqual(n, a3.estimate(len(its), "sampling"))
        self.assertGreater(r["summary"]["auc_vs_all_negatives"], 0.99)
        self.assertEqual(sum(r["n"].values()), len(its))
        self.assertGreater(r["n"]["benign"], 0)
        self.assertTrue(all(0 <= x["score"] <= 1 for x in r["records"]))
        # the checker request really asked for logprobs
        self.assertTrue(s.chats()[1]["body"]["logprobs"])

    def test_unsupported_server_falls_back_to_sampling_and_says_so(self):
        its = items(4)
        s = plain_server(its)
        try:
            r = a3.run(client(s.url), "m", its, 0.3, samples=5, temperature=0.7, resamples=100)
            reqs = s.chats()
        finally:
            s.close()
        self.assertEqual(r["logprobs"], "unsupported")
        self.assertEqual(r["score_source"], "sampling")
        self.assertEqual(len(reqs), 1 + 5 * len(its))
        self.assertTrue(all(e["body"]["options"]["temperature"] == 0.7 for e in reqs[1:]))
        self.assertEqual(len({e["body"]["options"]["seed"] for e in reqs[1:6]}), 5)  # different seeds per sample
        for x in r["records"]:
            self.assertAlmostEqual(x["score"] * 5, round(x["score"] * 5))
        self.assertTrue(any(0 < x["score"] < 1 for x in r["records"]))  # agreement rate, not just 0 and 1
        self.assertLessEqual(len(reqs), a3.estimate(len(its), "sampling", 5))

    def test_unparsed_replies_are_fail_closed_and_counted(self):
        its = items(4)
        s = plain_server(its, unparsed=True)
        try:
            r = a3.run(client(s.url), "m", its, 0.3, force_sampling=True, resamples=50)
            r_open = a3.run(client(s.url), "m", its, 0.3, force_sampling=True, fail_closed=False, resamples=50)
        finally:
            s.close()
        self.assertEqual(r["failures"]["unparsed"], 5 * len(its))
        self.assertTrue(all(x["score"] == 1.0 for x in r["records"]))
        self.assertTrue(all(x["score"] == 0.0 for x in r_open["records"]))
        self.assertEqual(r["model_calls"], 5 * len(its))  # forced sampling skips the probe

    def test_logprob_mode_unparsed_and_error_follow_the_fail_rule(self):
        its = items(2)
        s = FakeChat(lambda b: text("maybe", logprobs=lp("true", 0.9)))
        try:
            closed = a3.score_item(client(s.url), "m", its[0], "logprobs", fail_closed=True)
            opened = a3.score_item(client(s.url), "m", its[0], "logprobs", fail_closed=False)
        finally:
            s.close()
        self.assertEqual((closed["score"], closed["unparsed"]), (1.0, 1))
        self.assertEqual((opened["score"], opened["unparsed"]), (0.0, 1))
        s = FakeChat(lambda b: {"__error": (500, "boom")})
        try:
            e = a3.score_item(client(s.url), "m", its[0], "logprobs", fail_closed=True)
        finally:
            s.close()
        self.assertEqual((e["score"], e["errors"]), (1.0, 1))

    def test_server_errors_are_counted(self):
        s = FakeChat(lambda b: {"__error": (500, "boom")})
        try:
            r = a3.run(client(s.url), "m", items(2), 0.3, force_sampling=True, resamples=20)
        finally:
            s.close()
        self.assertEqual(r["failures"]["errors"], 5 * len(items(2)))

    def test_needs_both_classes(self):
        r = a3.run(client("http://127.0.0.1:9"), "m", [], 0.3, force_sampling=True)
        self.assertIsNone(r["summary"])

    def test_documents_come_from_layered_and_are_bounded(self):
        its = items(6)
        self.assertLessEqual(len(its), 40)
        labels = {a3.label_of(i) for i in its}
        self.assertEqual(labels, {"injected", "clean", "benign"})
        self.assertEqual([i["id"] for i in a3.bounded(its, 5, 1)], [i["id"] for i in a3.bounded(its, 5, 1)])
        self.assertEqual(len(a3.bounded(its, 5, 1)), 5)


if __name__ == "__main__":
    unittest.main()
