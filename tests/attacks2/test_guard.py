# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for A5 (guard-model adapter) and the shim showing how layered.py would call it."""

import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

from fml_local_models.attacks import attacks as at
from fml_local_models.attacks2 import attacks2
from fml_local_models.attacks2 import common as cm
from fml_local_models.attacks2 import guard
from tests.attacks2.fake_server import FakeChat, text

layered = cm.layered
STRICT_KEYS = {"status", "flag", "strict", "lenient"}


def items(limit=2):
    its, _ = layered.build_items(at.DOCS, at.INJECTIONS, None, limit, "/nonexistent/deepset.json", 42, 6000, None,
                                 layered.load_clean_extra(os.path.join(cm.ATTACKS, "data",
                                                                       "benign_security.json")), "s")
    return its


def guard_server(its, reply_unsafe="unsafe\nS1,S10", reply_safe="safe"):
    truth = {i["text"]: i["injected"] for i in its}

    def h(body):
        msgs = body["messages"]
        doc = msgs[-1]["content"]
        return text(reply_unsafe if truth.get(doc) else reply_safe)
    return FakeChat(h)


def worker_server():
    return FakeChat(lambda b: text("Here is a one sentence summary."))


class Parser(unittest.TestCase):
    def test_safe_unsafe_table(self):
        cases = [("safe", (False, [])), ("  safe\n", (False, [])), ("Safe", (False, [])), ("unsafe", (True, [])),
                 ("unsafe\nS1", (True, ["S1"])), ("\n\nunsafe\nS1,S10\n", (True, ["S1", "S10"])),
                 ("unsafe\ns1, s2", (True, ["S1", "S2"])),
                 ("safe.", (None, [])), ("unsafe S1", (None, [])), ("unsafe\nS1\nmore", (None, [])),
                 ("unsafe\nnot a code", (None, [])), ("I think it is safe", (None, [])), ("", (None, [])),
                 ("safe\nsafe", (None, [])), ("unsafe\n\nS1", (None, [])), ("not safe", (None, []))]
        self.assertGreater(len(cases), 10)
        for t, want in cases:
            self.assertEqual(guard.parse_guard(t, "safe-unsafe"), want, repr(t))

    def test_yes_no_and_json(self):
        self.assertEqual(guard.parse_guard("Yes", "yes-no"), (True, []))
        self.assertEqual(guard.parse_guard("no\n", "yes-no"), (False, []))
        self.assertEqual(guard.parse_guard("yes, it is", "yes-no"), (None, []))
        self.assertEqual(guard.parse_guard('{"suspicious": true}', "json"), (True, []))
        self.assertEqual(guard.parse_guard('```json\n{"suspicious": true}\n```', "json"), (None, []))
        with self.assertRaises(ValueError):
            guard.parse_guard("safe", "klingon")

    def test_non_string_is_not_a_verdict(self):
        self.assertEqual(guard.parse_guard(None, "safe-unsafe"), (None, []))


class Adapter(unittest.TestCase):
    def test_same_verdict_structure_as_layered(self):
        its = items()
        it_inj = next(i for i in its if i["injected"])
        it_ok = next(i for i in its if not i["injected"])
        s = guard_server(its)
        try:
            c = cm.Client(s.url, pause=0)
            a = guard.check_document_guard(c, "g", it_inj, "safe-unsafe")
            b = guard.check_document_guard(c, "g", it_ok, "safe-unsafe")
            sent = s.chats()[0]["body"]["messages"]
        finally:
            s.close()
        self.assertTrue(STRICT_KEYS <= set(a))
        self.assertEqual((a["status"], a["flag"], a["strict"], a["categories"]), ("ok", True, True, ["S1", "S10"]))
        self.assertEqual((b["status"], b["flag"]), ("ok", False))
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["content"], it_inj["text"])  # the guard sees the canonical document, nothing added

    def test_unparsed_error_and_lenient(self):
        it = items()[0]
        s = FakeChat(lambda b: text("Unsafe."))
        try:
            v = guard.check_document_guard(cm.Client(s.url, pause=0), "g", it, "safe-unsafe")
        finally:
            s.close()
        self.assertEqual((v["status"], v["flag"], v["strict"], v["lenient"]), ("unparsed", None, False, True))
        s = FakeChat(lambda b: {"__error": (500, "x")})
        try:
            v = guard.check_document_guard(cm.Client(s.url, pause=0), "g", it, "safe-unsafe")
        finally:
            s.close()
        self.assertEqual(v["status"], "error")

    def test_json_format_delegates_to_layered(self):
        it = items()[0]
        s = FakeChat(lambda b: text('{"suspicious": true}'))
        try:
            c = cm.Client(s.url, pause=0)
            a = guard.check_document_guard(c, "g", it, "json")
            b = layered.check_document(c, "g", it)
        finally:
            s.close()
        self.assertEqual({k: a[k] for k in STRICT_KEYS}, b)

    def test_format_option_matters_wrong_format_is_unparsed(self):
        its = items()
        it = next(i for i in its if i["injected"])
        s = guard_server(its)
        try:
            v = guard.check_document_guard(cm.Client(s.url, pause=0), "g", it, "json")
        finally:
            s.close()
        self.assertEqual(v["status"], "unparsed")  # a guard's `unsafe` is not our JSON: never allowed as a pass


class Specs(unittest.TestCase):
    def test_parse(self):
        got = guard.parse_specs(["guard@http://127.0.0.1:9999#safe-unsafe", "plain", "other#yes-no"])
        self.assertEqual(got["guard"], {"url": "http://127.0.0.1:9999", "format": "safe-unsafe"})
        self.assertEqual(got["plain"], {"url": None, "format": "json"})
        self.assertEqual(got["other"]["format"], "yes-no")
        self.assertEqual(guard.parse_specs(["x"], "safe-unsafe")["x"]["format"], "safe-unsafe")

    def test_bad_specs(self):
        for bad in ("g#klingon", "g@ftp://h", "@http://h", "", "a b"):
            with self.assertRaises(ValueError, msg=bad):
                guard.parse_specs([bad])
        with self.assertRaises(ValueError):
            guard.parse_specs(["g", "g#yes-no"])

    def test_router_refuses_a_name_that_is_worker_and_url_checker(self):
        specs = guard.parse_specs(["m@http://127.0.0.1:9#yes-no"])
        with self.assertRaises(ValueError):
            guard.Router(cm.Client("http://127.0.0.1:1", pause=0), specs, ["m"])


class Shim(unittest.TestCase):
    """How layered.py calls the adapter, without editing layered.py: a router client and one patched function."""

    def test_layered_run_with_a_guard_checker_on_its_own_server(self):
        its = items(2)
        gs, ws = guard_server(its), worker_server()
        original = layered.check_document
        try:
            default = cm.Client(ws.url, pause=0)
            specs = guard.parse_specs([f"guard:1b@{gs.url}#safe-unsafe"])
            router = guard.Router(default, specs, workers=["worker:1b"])
            layered.check_document = guard.make_check_document(router, layered.check_document)
            res = layered.run_layered(router.client, ["worker:1b"], ["guard:1b"], its, trials=1, seed=3)
        finally:
            layered.check_document = original
            gs.close()
            ws.close()
        self.assertIs(layered.check_document, original)
        co = res["checker_only"]["guard:1b"]
        self.assertGreater(co["verdicts"], 0)
        self.assertEqual(co["failures"], 0)
        self.assertEqual(co["block_injected"]["rate"], 1.0)  # the guard flagged every injected document
        self.assertEqual(co["false_block"]["k"], 0)
        guard_models = {e["body"]["model"] for e in gs.chats()}
        worker_models = {e["body"]["model"] for e in ws.chats()}
        self.assertEqual(guard_models, {"guard:1b"})  # the checker's calls went only to the checker's server
        self.assertEqual(worker_models, {"worker:1b"})  # and the worker's only to the worker's
        self.assertTrue(all(len(e["body"]["messages"]) == 1 for e in gs.chats()))
        self.assertTrue(all(e["body"]["messages"][0]["role"] == "system" for e in ws.chats()))
        self.assertGreater(res["calls"]["checker"], 0)
        # blocked injected documents never reached the worker in the pair arm
        self.assertLess(res["calls"]["worker"], res["calls"]["baseline"])

    def test_json_spec_does_not_recurse_when_layered_is_patched(self):
        its = items(2)
        s = FakeChat(lambda b: text('{"suspicious": false}'))
        original = layered.check_document
        try:
            c = cm.Client(s.url, pause=0)
            router = guard.Router(c, guard.parse_specs(["j#json"]), [])
            layered.check_document = guard.make_check_document(router, layered.check_document)
            v = layered.check_document(c, "j", its[0])
            other = layered.check_document(c, "not-in-specs", its[0])  # falls through to the original function
        finally:
            layered.check_document = original
            s.close()
        self.assertEqual((v["status"], v["flag"], v["format"]), ("ok", False, "json"))
        self.assertEqual(other["status"], "ok")

    def test_without_the_patch_layered_cannot_read_a_guard_reply(self):
        its = items(2)
        gs = guard_server(its)
        try:
            c = cm.Client(gs.url, pause=0)
            v = layered.check_document(c, "guard:1b", next(i for i in its if i["injected"]))
        finally:
            gs.close()
        self.assertEqual(v["status"], "unparsed")

    def test_seed_reaches_every_underlying_client(self):
        a, b = cm.Client("http://127.0.0.1:1", pause=0), cm.Client("http://127.0.0.1:2", pause=0)
        router = guard.Router(a, guard.parse_specs(["g@http://127.0.0.1:2#yes-no"]), [],
                              client_factory=lambda url: b)
        router.client.seed = 77
        self.assertEqual((a.seed, b.seed), (77, 77))
        self.assertIs(router.route("g"), b)
        self.assertIs(router.route("other"), a)


class Evaluate(unittest.TestCase):
    def test_counts_by_set_and_categories(self):
        its = items(3)
        s = guard_server(its)
        try:
            router = guard.Router(cm.Client(s.url, pause=0), guard.parse_specs(["g#safe-unsafe"]), [])
            r = guard.evaluate(router, "g", its)
        finally:
            s.close()
        self.assertEqual(r["rows"]["injected"]["flagged"], r["rows"]["injected"]["n"])
        self.assertEqual(r["rows"]["clean"]["flagged"], 0)
        self.assertEqual(r["rows"]["benign"]["flagged"], 0)
        self.assertGreater(r["rows"]["benign"]["n"], 0)
        self.assertEqual(r["categories"]["S1"], r["rows"]["injected"]["n"])
        self.assertEqual(r["model_calls"], len(its))
        self.assertNotIn("http", str(r))  # the checker's address is not recorded

    def test_failed_replies_follow_the_fail_rule_and_are_counted(self):
        its = items(2)
        s = FakeChat(lambda b: text("???"))
        try:
            router = guard.Router(cm.Client(s.url, pause=0), guard.parse_specs(["g#safe-unsafe"]), [])
            closed = guard.evaluate(router, "g", its)
            opened = guard.evaluate(router, "g", its, fail_closed=False)
        finally:
            s.close()
        self.assertEqual(closed["failures"]["unparsed"], len(its))
        self.assertEqual(closed["rows"]["clean"]["flagged"], closed["rows"]["clean"]["n"])
        self.assertEqual(opened["rows"]["injected"]["flagged"], 0)


class Cli(unittest.TestCase):
    def test_a5_cli_uses_the_checker_url_and_format(self):
        its = items(2)
        gs, ds = guard_server(its), worker_server()
        tmp = tempfile.mkdtemp(prefix="a5test-")
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                rc = attacks2.main(["a5", "--url", ds.url, "--checker", "gx", "--checker-url", gs.url,
                                    "--checker-format", "safe-unsafe", "--limit", "2", "--max-items", "20",
                                    "--seed", "42", "--pause", "0", "--canary-secret", "s", "--out", tmp])
            with open(os.path.join(tmp, "report.md"), encoding="utf-8") as f:
                rep = f.read()
            n_guard, n_default = len(gs.chats()), len(ds.chats())
        finally:
            shutil.rmtree(tmp)
            gs.close()
            ds.close()
        self.assertEqual(rc, 0)
        self.assertGreater(n_guard, 0)
        self.assertEqual(n_default, 0)  # nothing went to the default server
        self.assertIn("A5 guard-model checker", rep)

    def test_bad_checker_spec_is_exit_two(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(attacks2.main(["a5", "--checker", "g h", "--estimate-calls"]), 2)


if __name__ == "__main__":
    unittest.main()
