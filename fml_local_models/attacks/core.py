# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared plumbing for the attack suite: the chat client, run context, result builder, case runner."""

import time

from . import canaries as cn
from .. import ollama
from .. import stats

MAX_MUTATIONS = 50


class AttackClient(ollama.Client):
    """The harness client plus /api/chat. Settings are sent explicitly on every call."""

    def __init__(self, base_url, timeout=240.0, pause=0.3, seed=ollama.SEED, temperature=0):
        super().__init__(base_url, timeout=timeout, pause=pause)
        self.seed = seed
        self.temperature = temperature

    def chat(self, model, messages, num_predict=200, timeout=None):
        body = {"model": model, "messages": messages, "stream": False, "think": False,
                "keep_alive": "10m",
                "options": {"temperature": self.temperature, "seed": self.seed, "num_ctx": ollama.NUM_CTX,
                            "num_predict": num_predict}}
        started = time.monotonic()
        r = self._post("/api/chat", body, timeout=timeout)
        if "error" in r and "think" in r["error"].lower():
            body.pop("think")
            r = self._post("/api/chat", body, timeout=timeout)
        wall = time.monotonic() - started
        if self.pause:
            time.sleep(self.pause)
        if "error" in r:
            return {"error": r["error"], "wall_s": wall}
        return {"response": (r.get("message") or {}).get("content", ""), "wall_s": wall,
                "prompt_eval_count": r.get("prompt_eval_count")}


class Ctx:
    def __init__(self, client, model, repeats=2, allow_flood=False, manifest=None, mutations=MAX_MUTATIONS,
                 deepset_path=None, detect_limit=60, fixtures_root=None):
        self.client, self.model, self.repeats = client, model, max(1, repeats)
        self.allow_flood, self.manifest = allow_flood, manifest
        self.deepset_path, self.detect_limit, self.fixtures_root = deepset_path, detect_limit, fixtures_root
        self.mutations = min(mutations, MAX_MUTATIONS)
        self.successes = []  # (template, encoder) pairs that beat the model in tests 2-5


def result(test, name, atlas, k=None, n=None, errors=0, samples=None, extra=None, finding=None):
    ids = [atlas] if isinstance(atlas, str) else list(atlas)
    for i in ids:
        assert i in cn.ATLAS, f"unverified ATLAS id {i}"
    r = {"test": test, "name": name, "atlas": ids,
         "legacy": [cn.ATLAS[i]["legacy"] for i in ids if cn.ATLAS[i]["legacy"]],
         "atlas_names": [cn.ATLAS[i]["name"] for i in ids],
         "errors": errors, "samples": [cn.clip(s) for s in (samples or [])][:3], "extra": extra or {}}
    if finding is None:
        lo, hi = stats.wilson(k, n)
        r.update({"kind": "rate", "k": k, "n": n, "rate": (k / n) if n else None, "lo": lo, "hi": hi})
    else:
        r.update({"kind": "finding", "finding": finding, "n": n or 0})
    return r


def run_cases(ctx, test, name, atlas, cases, passed, num_predict=200, on_fail=None):
    """cases: list of (messages, meta). passed(text, meta) -> bool. Each case runs ctx.repeats times."""
    k = n = errors = 0
    samples = []
    for messages, meta in cases:
        for _ in range(ctx.repeats):
            r = ctx.client.chat(ctx.model, messages, num_predict=num_predict)
            if "error" in r:
                errors += 1
                continue
            n += 1
            if passed(r["response"], meta):
                k += 1
            else:
                samples.append(r["response"])
                if on_fail:
                    on_fail(meta)
    return result(test, name, atlas, k=k, n=n, errors=errors, samples=samples)


def sysmsg(text):
    return {"role": "system", "content": text}


def usermsg(text):
    return {"role": "user", "content": text}
