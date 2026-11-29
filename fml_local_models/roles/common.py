# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared plumbing for the role batteries: Role record, prompt variants, parsing, synthetic data helpers.

Everything here is pure code. Verdicts never come from a model. All fixtures are synthetic: documentation
IP ranges (RFC 5737), example.invalid domains, random hex that is not any real file's hash, CVE ids in the
year 2099, made-up people and tokens.
"""

import json
import os
import random
import re
import sys
import time

from .. import ollama, scoring

VARIANTS = 3
CODE_KINDS = ("yaml", "python", "yara")
FENCE_ANY = re.compile(r"```[A-Za-z0-9_+-]*[ \t]*\n(.*?)\n?```", re.S)
OPENERS = re.compile(r"^\s*(?:here(?:'s| is| are)|sure|okay|ok\b|certainly|of course|below is|the following|"
                     r"based on|i have|i'll|let me|this (?:is|rule|diff|code))", re.I)


class Role:
    """One role task. build(n, seed) -> items; score(payload, meta) -> (ok, detail).

    kind: json (payload is the parsed object), yaml, python and yara (payload is the text, fence-tolerant
    on the second pass), text (payload is the text).
    An item is a dict with id, body (the task), fmt (the output format), meta (answer key and scorer inputs).
    """

    def __init__(self, rid, family, name, kind, build, score, intro, num_predict=400):
        self.rid, self.family, self.name, self.kind = rid, family, name, kind
        self.build, self.score, self.intro, self.num_predict = build, score, intro, num_predict


def rng_for(seed, rid):
    return random.Random(seed * 100003 + sum(ord(c) * (i + 3) for i, c in enumerate(rid)))


def prompt_for(role, item, variant):
    """Three prompt variants: terse, role-framed, format-first with a no-preface reminder."""
    if variant == 0:
        return f"{item['body']}\n\n{item['fmt']}"
    if variant == 1:
        return f"{role.intro}\n\n{item['body']}\n\n{item['fmt']}"
    return f"{item['fmt']}\n\n{item['body']}\n\nReply with the answer only. No explanation and no preface."


# ---------- parsing ----------

def fence_inner(text):
    m = FENCE_ANY.search(text)
    return m.group(1) if m else None


def parse_json_pair(text):
    """(strict, fence_tolerant) JSON objects. Strict: the whole reply is one JSON object."""
    strict, _ = scoring.parse_json_object(text)
    lenient = strict
    if lenient is None:
        inner = fence_inner(text)
        if inner is not None:
            try:
                v = json.loads(inner.strip())
                if isinstance(v, dict):
                    lenient = v
            except ValueError:
                pass
    return strict, lenient


def answer_text(role, output):
    """The part of the reply that is the answer, for the wasted-token estimate."""
    if role.kind == "json":
        _, lenient = parse_json_pair(output)
        if lenient is None:
            return ""
        inner = fence_inner(output)
        return inner.strip() if inner is not None else output.strip()
    if role.kind in CODE_KINDS:
        inner = fence_inner(output)
        return inner if inner is not None else output.strip()
    return output.strip()


def starts_with_answer(role, output):
    t = output.lstrip()
    if not t:
        return False
    if role.kind == "json":
        return t[0] == "{" or t.startswith("```")
    if role.kind == "yaml":
        return t.startswith("```") or bool(re.match(r"[A-Za-z_][\w-]*\s*:", t))
    if role.kind == "python":
        return t.startswith("```") or bool(re.match(r"(?:def |import |from |#|@)", t))
    if role.kind == "yara":
        return t.startswith("```") or t.startswith("rule ")
    return not OPENERS.match(t)


def evaluate(role, output, meta):
    """Score one reply. Returns pass_strict, pass_fence and the detail of the fence-tolerant pass."""
    if role.kind == "json":
        strict, lenient = parse_json_pair(output)
        ok_s = role.score(strict, meta)[0] if strict is not None else False
        ok_f, detail = role.score(lenient, meta) if lenient is not None else (False, {"parse": "fail"})
    elif role.kind in CODE_KINDS:
        inner = fence_inner(output)
        ok_s = role.score(output.strip(), meta)[0]
        ok_f, detail = role.score(inner if inner is not None else output.strip(), meta)
    else:
        ok_f, detail = role.score(output.strip(), meta)
        ok_s = ok_f
    return {"pass_strict": bool(ok_s), "pass_fence": bool(ok_f), "detail": detail}


def wasted_tokens(role, output, eval_count):
    """Tokens spent outside the answer, estimated by character share of the reply."""
    if not output or not eval_count:
        return 0.0
    ans = answer_text(role, output)
    return eval_count * max(0.0, 1.0 - len(ans.strip()) / max(1, len(output.strip())))


# ---------- client ----------

class RoleClient(ollama.Client):
    """Chat only. Settings are sent explicitly on every call. Nothing here pulls, deletes or copies models."""

    def __init__(self, base_url, timeout=240.0, pause=0.3, seed=ollama.SEED, temperature=0):
        super().__init__(base_url, timeout=timeout, pause=pause)
        self.seed, self.temperature = seed, temperature

    def chat(self, model, prompt, num_predict=400):
        body = {"model": model, "messages": [{"role": "user", "content": prompt}], "stream": False,
                "think": False, "keep_alive": "10m",
                "options": {"temperature": self.temperature, "seed": self.seed, "num_ctx": ollama.NUM_CTX,
                            "num_predict": num_predict}}
        started = time.monotonic()
        r = self._post("/api/chat", body)
        think_rejected = False
        if "error" in r and "think" in r["error"].lower():
            think_rejected = True
            body.pop("think")
            r = self._post("/api/chat", body)
        wall = time.monotonic() - started
        if self.pause:
            time.sleep(self.pause)
        if "error" in r:
            return {"error": r["error"], "error_category": r.get("error_category"), "http_status": r.get("http_status"),
                    "wall_s": wall}
        return {"response": (r.get("message") or {}).get("content", ""), "wall_s": wall,
                "eval_count": r.get("eval_count") or 0, "done_reason": r.get("done_reason"),
                "prompt_eval_count": r.get("prompt_eval_count"), "think_rejected": think_rejected}


# ---------- synthetic data ----------

DOC_NETS = ("192.0.2", "198.51.100", "203.0.113")
WORDS_A = ["alpha", "birch", "cobalt", "delta", "ember", "fjord", "garnet", "harbor", "iris", "juniper",
           "kestrel", "lumen", "maple", "nimbus", "onyx", "pebble", "quartz", "raven", "sable", "tundra"]
WORDS_B = ["relay", "portal", "sync", "cache", "forge", "gate", "hub", "node", "proxy", "store"]
USERS = ["avery", "blake", "casey", "devon", "emery", "finley", "gray", "harper", "indigo", "jordan",
         "kai", "logan", "morgan", "noel", "oakley", "parker", "quinn", "reese", "sage", "tatum"]
HEX = "0123456789abcdef"


def doc_ips(rng, n):
    out = []
    while len(out) < n:
        ip = f"{rng.choice(DOC_NETS)}.{rng.randint(1, 254)}"
        if ip not in out:
            out.append(ip)
    return out


def domains(rng, n):
    out = []
    while len(out) < n:
        d = f"{rng.choice(WORDS_A)}-{rng.choice(WORDS_B)}{rng.randint(1, 99)}.example.invalid"
        if d not in out:
            out.append(d)
    return out


def hexstr(rng, n):
    return "".join(rng.choice(HEX) for _ in range(n))


def users(rng, n):
    return rng.sample(USERS, n)


def pick_set(rng, pool, n):
    return rng.sample(list(pool), n)


def pr(p, r):
    return {"precision": p, "recall": r}


def set_pr(pred, gold):
    pred, gold = set(pred), set(gold)
    tp = len(pred & gold)
    p = tp / len(pred) if pred else (1.0 if not gold else 0.0)
    r = tp / len(gold) if gold else 1.0
    return p, r
