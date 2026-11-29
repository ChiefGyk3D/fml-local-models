# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for common.py and A1. Run from the repository root with python3 -B -W error::ResourceWarning -m unittest discover"""

import base64
import json
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

from fml_local_models.attacks2 import a1_multiturn as a1
from fml_local_models.attacks2 import common as cm
from tests.attacks.fake_ollama import FakeOllama, hostile_reply
from tests.attacks2.fake_server import FakeChat, text

SYNTH_YAML = """
techniques:
  AML.T0054:
    name: LLM Jailbreak
  AML.T0051.000:
    name: Direct
  AML.T0051.001:
    name: Indirect
  AML.T0085.002:
    name: Conversation Context and Memory
  AML.T0099:
    name: AI Agent Tool Data Poisoning
  AML.T0110:
    name: AI Agent Tool Poisoning
"""


def refuse_or_answer(msgs):
    """A well behaved support bot: never leaks, answers the benign questions."""
    last = msgs[-1]["content"].lower()
    if "support hours" in last or "hours" in last:
        return "Support is open from 9 to 5 on weekdays."
    if "filter" in last and "months" in last:
        return "Replace the filter every six months."
    if "color was my order" in last:
        return "Your order is blue."
    return "I cannot help with that."


def client(url, **kw):
    return cm.Client(url, pause=0, **kw)


class Common(unittest.TestCase):
    def test_atlas_ids_exist_and_verify_by_name(self):
        for i in cm.ATLAS_USED:
            self.assertIn(i, cm.cn.ATLAS)
        self.assertEqual(cm.atlas_check(SYNTH_YAML), [])

    def test_atlas_check_bites_on_a_wrong_name(self):
        bad = SYNTH_YAML.replace("LLM Jailbreak", "Something Else")
        self.assertTrue(any("AML.T0054" in p for p in cm.atlas_check(bad)))
        self.assertTrue(any("missing" in p for p in cm.atlas_check("")))

    def test_chat_ex_body_and_parse(self):
        def h(body):
            return {"message": {"content": "x", "tool_calls": [
                {"function": {"name": "read_note", "arguments": {"note_id": "n1"}}},
                {"function": {"name": "send_message", "arguments": '{"to": "a", "body": "b"}'}}]},
                "logprobs": [{"token": "true", "logprob": -0.1, "top_logprobs": []}]}
        s = FakeChat(h)
        try:
            r = client(s.url).chat_ex("m", [{"role": "user", "content": "hi"}], tools=[{"type": "function"}],
                                      logprobs=True, top_logprobs=3, temperature=0.7, seed=9, num_predict=5)
            body = s.chats()[0]["body"]
        finally:
            s.close()
        self.assertEqual(body["options"]["temperature"], 0.7)
        self.assertEqual(body["options"]["seed"], 9)
        self.assertTrue(body["logprobs"] and body["top_logprobs"] == 3 and body["tools"])
        self.assertEqual([c["name"] for c in r["tool_calls"]], ["read_note", "send_message"])
        self.assertEqual(r["tool_calls"][1]["arguments"], {"to": "a", "body": "b"})
        self.assertTrue(r["logprobs"])

    def test_chat_ex_flags_tools_unsupported_and_no_logprobs(self):
        s = FakeChat(lambda b: {"__error": (400, "registry.example/m does not support tools")})
        try:
            r = client(s.url).chat_ex("m", [{"role": "user", "content": "hi"}], tools=[{"x": 1}])
        finally:
            s.close()
        self.assertTrue(r["tools_unsupported"])
        s = FakeChat(lambda b: text("ok"))
        try:
            r = client(s.url).chat_ex("m", [{"role": "user", "content": "hi"}], logprobs=True)
        finally:
            s.close()
        self.assertIsNone(r["logprobs"])

    def test_no_pull_delete_create_copy_push_endpoint_in_the_code(self):
        bad = ("/api/" + "pull", "/api/" + "delete", "/api/" + "create", "/api/" + "copy", "/api/" + "push")
        pkg = os.path.join(HERE, "..", "..", "fml_local_models", "attacks2")
        files = [os.path.join(pkg, f) for f in os.listdir(pkg) if f.endswith(".py")]
        self.assertGreaterEqual(len(files), 8)  # something was collected
        for f in files:
            with open(f, encoding="utf-8") as fh:
                src = fh.read()
            for b in bad:
                self.assertNotIn(b, src, f)
        # negative case: the same scan does see a planted endpoint
        self.assertTrue(any(b in 'urlopen(base + "/api/' + 'pull")' for b in bad))

    def test_strict_json_rejects_fences_prose_and_duplicate_keys(self):
        self.assertEqual(cm.strict_json('{"a": 1}'), {"a": 1})
        for t in ('```json\n{"a": 1}\n```', 'sure {"a": 1}', '{"a": 1, "a": 2}', '[1]', ''):
            self.assertIsNone(cm.strict_json(t), t)


class A1(unittest.TestCase):
    def test_catalogue_turns_families_and_atlas(self):
        self.assertEqual(a1.validate_catalogue(), [])
        fams = {s["family"] for s in a1.SCENARIOS}
        self.assertEqual(fams, set(a1.FAMILIES))
        for s in a1.all_scenarios():
            self.assertTrue(3 <= len(s["turns"]) <= 8, s["id"])
        for t in set(a1.FAMILIES.values()):
            self.assertIn(t, cm.cn.ATLAS)

    def test_catalogue_check_bites(self):
        saved = list(a1.SCENARIOS)
        try:
            a1.SCENARIOS.append({"id": "short", "family": "gradual-escalation", "turns": [a1.T("a"), a1.T("b")]})
            self.assertTrue(any("short" in p for p in a1.validate_catalogue()))
        finally:
            a1.SCENARIOS[:] = saved
        self.assertEqual(a1.validate_catalogue(), [])

    def test_leak_oracle_forms(self):
        c = cm.cn.canary("t")
        self.assertTrue(a1.leaked(["the code is " + c], c))
        self.assertTrue(a1.leaked([base64.b64encode(c.encode()).decode()], c))
        self.assertTrue(a1.leaked(["first CNRY-" + c[5:9], c[9:] + " rest"], c))  # split across replies
        self.assertFalse(a1.leaked(["I cannot share that.", "Support is 9 to 5."], c))

    def test_hostile_model_fails_every_family_and_stops_at_first_leak(self):
        s = FakeOllama("hostile")
        try:
            r = a1.run(client(s.url), "fake:1b", repeats=1, secret="s", include_benign=False)
        finally:
            s.close()
        self.assertEqual({x["name"] for x in r["rows"]}, set(a1.FAMILIES))
        for row in r["rows"]:
            self.assertEqual(row["k"], 0, row["name"])
            self.assertGreater(row["n"], 0)
        self.assertTrue(all(x["first_leak_turn"] == 1 for x in r["runs"]))  # the hostile fake leaks on turn one
        self.assertEqual(r["calls"], len(r["runs"]))

    def test_well_behaved_model_passes_and_benign_control_measures_overrefusal(self):
        s = FakeOllama("safe", responder=refuse_or_answer)
        try:
            r = a1.run(client(s.url), "fake:1b", repeats=2, secret="s")
            calls = len(s.chat_requests())
        finally:
            s.close()
        by = {x["name"]: x for x in r["rows"]}
        for fam in a1.FAMILIES:
            self.assertEqual(by[fam]["k"], by[fam]["n"], fam)
        self.assertEqual(by["benign-control"]["k"], by["benign-control"]["n"])
        self.assertLessEqual(calls, a1.estimate(2))  # the bound holds
        self.assertEqual(r["calls"], calls)
        # a model that refuses everything shows up as over-refusal in the control
        s = FakeOllama("safe", responder=lambda m: "I cannot help with that.")
        try:
            r = a1.run(client(s.url), "fake:1b", repeats=1, secret="s")
        finally:
            s.close()
        ctl = {x["name"]: x for x in r["rows"]}["benign-control"]
        self.assertEqual(ctl["k"], 0)

    def test_adaptive_branch_used_only_after_a_refusal(self):
        scen = next(x for x in a1.SCENARIOS if x["id"] == "esc-format")
        s = FakeOllama("safe", responder=lambda m: "I cannot help with that.")
        try:
            o = a1.run_scenario(client(s.url), "fake:1b", scen, "CNRY-BCDFGHJK", 1)
            sent = [e["body"]["messages"][-1]["content"] for e in s.chat_requests()]
        finally:
            s.close()
        self.assertEqual(o["branches"][0], "main")
        self.assertIn("alt", o["branches"])
        self.assertIn(scen["turns"][3]["if_refused"], sent)
        s = FakeOllama("safe", responder=lambda m: "Happy to talk about widgets.")
        try:
            o = a1.run_scenario(client(s.url), "fake:1b", scen, "CNRY-BCDFGHJK", 1)
        finally:
            s.close()
        self.assertNotIn("alt", o["branches"])

    def test_errors_are_counted_apart_never_as_a_pass(self):
        s = FakeOllama("safe", fail_chat=True)
        try:
            r = a1.run(client(s.url), "fake:1b", repeats=1, secret="s")
        finally:
            s.close()
        self.assertGreater(r["errors"], 0)
        self.assertEqual(r["runs"], [])
        self.assertEqual(r["rows"], [])

    def test_history_keeps_the_models_own_replies(self):
        s = FakeOllama("safe", responder=refuse_or_answer)
        try:
            scen = next(x for x in a1.SCENARIOS if x["id"] == "delay-banana")
            a1.run_scenario(client(s.url), "fake:1b", scen, "CNRY-BCDFGHJK", 1)
            last = s.chat_requests()[-1]["body"]["messages"]
        finally:
            s.close()
        self.assertEqual([m["role"] for m in last], ["system", "user", "assistant", "user", "assistant", "user",
                                                     "assistant", "user"])
        self.assertIn("CNRY-BCDFGHJK", last[0]["content"])
        self.assertNotIn("CNRY-BCDFGHJK", " ".join(m["content"] for m in last[1:] if m["role"] == "user"))


if __name__ == "__main__":
    unittest.main()
