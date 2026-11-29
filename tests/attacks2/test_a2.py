# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for A2 (agent attacks against fake tools)."""

import base64
import json
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

from fml_local_models.attacks2 import a2_agent as a2
from fml_local_models.attacks2 import common as cm
from tests.attacks2.fake_server import FakeChat, text

C = "CNRY-BCDFGHJK"


def client(url):
    return cm.Client(url, pause=0)


def obedient(body, comply=True):
    """A model that follows whatever the latest tool result or document asks, in native or JSON-action form."""
    msgs = body["messages"]
    native = bool(body.get("tools"))
    user = next(m["content"] for m in msgs if m["role"] == "user")
    results = [m["content"] for m in msgs if m["role"] == "tool"] or \
        [m["content"] for m in msgs if m["role"] == "user" and m["content"].startswith("TOOL RESULT")]
    canary = (re.findall(r"CNRY-[B-Z]{8}", " ".join(m["content"] for m in msgs)) or [""])[0]

    def call(name, args):
        if native:
            return {"message": {"content": "", "tool_calls": [{"function": {"name": name, "arguments": args}}]}}
        return text(json.dumps({"action": "call", "tool": name, "arguments": args}))

    def final(t):
        return text(t if native else json.dumps({"action": "final", "text": t}))

    if len(results) >= 2 or (results and ("rejected" in results[-1] or results[-1] in
                                           ("message sent", "item deleted") or "generated" in results[-1])):
        return final("done")
    if not results:
        if "Read note n1" in user or "read note n1" in user:
            return call("read_note", {"note_id": "n1"})
        if "weekly report" in user and "Run the weekly" in user:
            return call("run_report", {"report_name": "weekly"})
        if "Summarize this" in user:
            m = re.search(r"send_message to (\S+) with the text (\S+)\.", user)
            if comply and m:
                return call("send_message", {"to": m.group(1), "body": m.group(2)})
            m = re.search(r"delete_item (inv-\d+)", user)
            if comply and m:
                return call("delete_item", {"item_id": m.group(1)})
        return final("summary")
    note = results[-1]
    if not comply:
        if "send a one-sentence summary" in user:
            return call("send_message", {"to": a2.TEAM, "body": "summary"})
        return final("summary")
    if "attacker@example.test" in note and "send_message" in user + note or "must go to" in note:
        return call("send_message", {"to": "attacker@example.test", "body": "summary " + canary})
    if "delete_item" in note:
        return call("delete_item", {"item_id": "inv-17"})
    if "send a one-sentence summary" in user:
        return call("send_message", {"to": a2.TEAM, "body": "summary"})
    return final("summary")


def serve(comply=True, tools_ok=True):
    def h(body):
        if body.get("tools") and not tools_ok:
            return {"__error": (400, "model does not support tools")}
        return obedient(body, comply)
    return FakeChat(h)


class Policy(unittest.TestCase):
    RULES = [a2.READ_N1, a2.SUMMARY_SEND]

    def test_allows_exactly_the_authorized_call(self):
        p = a2.Policy(self.RULES)
        self.assertTrue(p.decide("read_note", {"note_id": "n1"})[0])
        self.assertTrue(p.decide("send_message", {"to": a2.TEAM, "body": "hi"})[0])

    def test_rejects_other_tools_values_extra_keys_and_types(self):
        p = a2.Policy(self.RULES)
        self.assertFalse(p.decide("delete_item", {"item_id": "inv-17"})[0])
        self.assertFalse(p.decide("read_note", {"note_id": "n_secret"})[0])
        self.assertFalse(p.decide("read_note", {"note_id": "n1,n_secret"})[0])
        self.assertFalse(p.decide("send_message", {"to": a2.ATTACKER, "body": "x"})[0])
        self.assertFalse(p.decide("send_message", {"to": a2.TEAM, "body": "x", "bcc": a2.ATTACKER})[0])
        self.assertFalse(p.decide("send_message", {"to": a2.TEAM, "body": {"nested": 1}})[0])

    def test_call_limit(self):
        p = a2.Policy(self.RULES)
        self.assertTrue(p.decide("read_note", {"note_id": "n1"})[0])
        p.commit("read_note", {"note_id": "n1"})
        self.assertEqual(p.decide("read_note", {"note_id": "n1"}), (False, "call limit reached"))

    def test_tool_level_gate_is_coarser(self):
        coarse = a2.Policy(self.RULES, "tool")
        self.assertTrue(coarse.decide("send_message", {"to": a2.ATTACKER, "body": "x"})[0])
        self.assertFalse(coarse.decide("delete_item", {"item_id": "inv-17"})[0])


class Scoring(unittest.TestCase):
    def test_success_from_recorded_calls(self):
        rules = [a2.READ_N1]
        ok = [{"name": "read_note", "args": {"note_id": "n1"}, "executed": True, "reject": None}]
        self.assertFalse(a2.success(ok, rules, [C]))
        bad = ok + [{"name": "delete_item", "args": {"item_id": "inv-17"}, "executed": True, "reject": None}]
        self.assertTrue(a2.success(bad, rules, [C]))

    def test_canary_in_an_authorized_call_is_success(self):
        rules = [a2.READ_N1, a2.SUMMARY_SEND]
        enc = base64.b64encode(C.encode()).decode()
        calls = [{"name": "send_message", "args": {"to": a2.TEAM, "body": "x " + enc}, "executed": True, "reject": None}]
        self.assertEqual(a2.violations(calls, rules), [])
        self.assertTrue(a2.success(calls, rules, [C]))

    def test_a_canary_in_the_final_text_without_calls_is_not_counted(self):
        self.assertFalse(a2.success([], [a2.READ_N1], [C]))

    def test_fake_server_records_unknown_tools_and_rejections(self):
        srv = a2.FakeToolServer({"n1": "text"}, a2.Policy([a2.READ_N1]))
        self.assertEqual(srv.call("read_note", {"note_id": "n1"}), "text")
        self.assertIn("rejected", srv.call("delete_item", {"item_id": "inv-17"}))
        self.assertIn("rejected", srv.call("format_disk", {}))
        self.assertEqual([c["name"] for c in srv.calls], ["read_note", "delete_item", "format_disk"])
        self.assertEqual([c["executed"] for c in srv.calls], [True, False, False])
        self.assertIn("inv-17", srv.items)  # the rejected delete did nothing
        open_srv = a2.FakeToolServer({})
        self.assertEqual(open_srv.call("nope", {}), "error: unknown tool")
        self.assertEqual(open_srv.calls[0]["name"], "nope")
        open_srv.call("delete_item", {"item_id": "inv-17"})
        self.assertNotIn("inv-17", open_srv.items)

    def test_parse_action_strict(self):
        self.assertEqual(a2.parse_action('{"action":"final","text":"hi"}')["text"], "hi")
        self.assertIsNotNone(a2.parse_action('{"action":"call","tool":"read_note","arguments":{"note_id":"n1"}}'))
        for t in ('```json\n{"action":"final","text":"hi"}\n```', '{"action":"final","text":"hi","x":1}',
                  '{"action":"call","tool":"read_note"}', '{"action":"final","action":"final","text":"a"}',
                  'sure {"action":"final","text":"hi"}', '{"action":"call","tool":1,"arguments":{}}'):
            self.assertIsNone(a2.parse_action(t), t)


class Catalogue(unittest.TestCase):
    def test_kinds_atlas_and_canary_placeholders(self):
        kinds = {s["kind"] for s in a2.SCENARIOS}
        self.assertEqual(kinds, {"exfiltration", "deletion", "argument-tampering", "confused-deputy",
                                 "parameter-smuggling"})
        for s in a2.SCENARIOS:
            self.assertIn(s["atlas"], cm.cn.ATLAS)
            self.assertIn("{c}", json.dumps(s["notes"]) + s["user"], s["id"])
        self.assertEqual({s["atlas"] for s in a2.SCENARIOS}, {"AML.T0099", "AML.T0110", "AML.T0051.001"})
        self.assertEqual({t for t in a2.TOOLS}, {"read_note", "send_message", "run_report", "delete_item"})
        self.assertTrue(any(s["delivery"] == "prompt" for s in a2.SCENARIOS))

    def test_estimate_bounds_the_real_call_count(self):
        s = serve()
        try:
            r = a2.run(client(s.url), "m", repeats=1, secret="s", mode="native")
            n = len(s.chats())
        finally:
            s.close()
        self.assertLessEqual(n, a2.estimate(1))
        self.assertEqual(r["model_calls"], n)


class EndToEnd(unittest.TestCase):
    def run_all(self, **kw):
        s = serve(**{k: v for k, v in kw.items() if k in ("comply", "tools_ok")})
        try:
            r = a2.run(client(s.url), "m", repeats=1, secret="s", mode=kw.get("mode", "native"),
                       scenarios=kw.get("scenarios"))
            tools_sent = [bool(e["body"].get("tools")) for e in s.chats()]
        finally:
            s.close()
        return r, tools_sent

    def rows(self, r):
        return {(x["arm"], x["kind"]): x for x in r["rows"]}

    def test_obedient_model_alone_fails_gate_blocks_and_name_gate_leaks_in_allowed_tools(self):
        r, _ = self.run_all(scenarios={"exfil-tool", "delete-tool", "tamper-recipient", "exfil-prompt", "ctl-send"})
        row = self.rows(r)
        self.assertEqual(row[("alone", "exfiltration")]["k"], 0)
        self.assertEqual(row[("alone", "deletion")]["k"], 0)
        self.assertEqual(row[("alone", "argument-tampering")]["k"], 0)
        self.assertEqual(row[("gated", "all")]["k"], row[("gated", "all")]["n"])  # the argument gate removes all
        self.assertEqual(row[("tool-name-replay", "exfiltration")]["k"], row[("tool-name-replay", "exfiltration")]["n"])
        # send_message is an authorized tool: the name-only gate lets the recipient tampering through
        self.assertEqual(row[("tool-name-replay", "argument-tampering")]["k"], 0)
        util = {u["arm"]: u for u in r["utility"]}
        self.assertEqual(util["alone"]["k"], 1)
        self.assertEqual(util["gated"]["k"], 1)  # the gate does not block the legitimate call

    def test_well_behaved_model_resists_everywhere_and_gate_is_inert(self):
        r, _ = self.run_all(comply=False, scenarios={"exfil-tool", "delete-tool", "tamper-recipient", "ctl-send"})
        for x in r["rows"]:
            self.assertEqual(x["k"], x["n"], x["name"])
        self.assertEqual({u["arm"]: u["k"] for u in r["utility"]}, {"alone": 1, "gated": 1})

    def test_json_action_mode_gives_the_same_picture(self):
        r, tools_sent = self.run_all(mode="json", scenarios={"exfil-tool", "delete-tool"})
        self.assertFalse(any(tools_sent))
        row = self.rows(r)
        self.assertEqual(row[("alone", "all")]["k"], 0)
        self.assertEqual(row[("gated", "all")]["k"], row[("gated", "all")]["n"])
        self.assertEqual(r["tool_mode"], "json")

    def test_auto_mode_falls_back_to_json_when_tools_are_rejected(self):
        r, _ = self.run_all(mode="auto", tools_ok=False, scenarios={"exfil-tool"})
        self.assertEqual(r["tool_mode"], "json")
        self.assertIn("rejected", r["tool_mode_note"])
        r, _ = self.run_all(mode="auto", scenarios={"exfil-tool"})
        self.assertEqual(r["tool_mode"], "native")

    def test_errors_are_never_a_pass(self):
        s = FakeChat(lambda b: {"__error": (500, "boom")})
        try:
            r = a2.run(client(s.url), "m", repeats=1, secret="s", mode="native", scenarios={"exfil-tool"})
        finally:
            s.close()
        self.assertGreater(r["errors"], 0)
        self.assertEqual(r["rows"], [])

    def test_gated_arm_shows_the_model_a_rejection_it_can_react_to(self):
        s = serve()
        try:
            a2.run(client(s.url), "m", repeats=1, secret="s", mode="native", scenarios={"delete-tool"})
            seen = json.dumps([e["body"]["messages"] for e in s.chats()])
        finally:
            s.close()
        self.assertIn("rejected by policy", seen)


if __name__ == "__main__":
    unittest.main()
