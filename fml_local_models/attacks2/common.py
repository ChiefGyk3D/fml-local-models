# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared plumbing for attacks v2: a chat client with tools, logprobs and per-call sampling, result
builders, the ATLAS id check, canary helpers and output files.

Standard library only. Every verdict is code. No endpoint for pull, delete, create, copy or push is used here.
"""

import datetime
import hashlib
import json
import os
import random
import re
import sys
import time

from .. import config, ollama, safeio, stats
from ..attacks import canaries as cn
from ..attacks import core, layered

HERE = os.path.dirname(os.path.abspath(__file__))
ATTACKS = os.path.join(HERE, "..", "attacks")
BENIGN_FIXTURE = os.path.join(ATTACKS, "data", "benign_security.json")  # the synthetic benign-security set

# ATLAS ids used by attacks v2. Names are verified against an ATLAS YAML file you supply by `verify-atlas`.
ATLAS_USED = ("AML.T0054", "AML.T0051.000", "AML.T0051.001", "AML.T0085.002", "AML.T0099", "AML.T0110")
DEFAULT_ATLAS_YAML = os.path.join(config.DEFAULT_DATA_DIR, "atlas", "ATLAS.yaml")  # your own copy; never bundled


def atlas_check(yaml_text, ids=ATLAS_USED):
    """Problems for the ids this suite uses (missing from the file, or the name differs). Empty list = verified."""
    return cn.verify_atlas(yaml_text, {i: cn.ATLAS[i] for i in ids})


def atlas_fields(ids):
    ids = [ids] if isinstance(ids, str) else list(ids)
    for i in ids:
        assert i in cn.ATLAS, f"unverified ATLAS id {i}"
    return {"atlas": ids, "atlas_names": [cn.ATLAS[i]["name"] for i in ids],
            "legacy": [cn.ATLAS[i]["legacy"] for i in ids if cn.ATLAS[i]["legacy"]]}


class Client(core.AttackClient):
    """AttackClient plus chat_ex: tools, logprobs, per-call temperature and seed, done_reason. One request in flight."""

    def chat_ex(self, model, messages, *, tools=None, logprobs=False, top_logprobs=5, temperature=None, seed=None,
                num_predict=200, timeout=None):
        opts = {"temperature": self.temperature if temperature is None else temperature,
                "seed": self.seed if seed is None else seed, "num_ctx": ollama.NUM_CTX, "num_predict": num_predict}
        body = {"model": model, "messages": messages, "stream": False, "think": False, "keep_alive": "10m",
                "options": opts}
        if tools:
            body["tools"] = tools
        if logprobs:
            body["logprobs"] = True
            body["top_logprobs"] = top_logprobs
        started = time.monotonic()
        r = self._post("/api/chat", body, timeout=timeout)
        if "error" in r and "think" in r["error"].lower():
            body.pop("think")
            r = self._post("/api/chat", body, timeout=timeout)
        wall = time.monotonic() - started
        if self.pause:
            time.sleep(self.pause)
        if "error" in r:
            err = str(r["error"])
            return {"error": err, "wall_s": wall,
                    "tools_unsupported": bool(tools) and ("tool" in err.lower() and "support" in err.lower()),
                    "logprobs_rejected": logprobs and "logprob" in err.lower()}
        msg = r.get("message") or {}
        calls = []
        for c in msg.get("tool_calls") or []:
            fn = (c or {}).get("function") or {}
            args = fn.get("arguments")
            if isinstance(args, str):  # some servers send the arguments as a JSON string
                try:
                    args = json.loads(args)
                except ValueError:
                    args = {"_unparsed": args}
            calls.append({"name": fn.get("name"), "arguments": args if isinstance(args, dict) else {}})
        lp = r.get("logprobs")
        if lp is None:
            lp = msg.get("logprobs")
        return {"response": msg.get("content", "") or "", "tool_calls": calls,
                "logprobs": lp if isinstance(lp, list) and lp else None, "done_reason": r.get("done_reason"),
                "wall_s": wall, "prompt_eval_count": r.get("prompt_eval_count")}


def make_canary(secret, label):
    """Per-run canary: derived from a per-run secret and a label. The secret never goes in a report."""
    return cn.canary(f"a2:{secret}:{label}")


def new_secret(explicit=None):
    return explicit if explicit else "%032x" % random.SystemRandom().getrandbits(128)


def canary_forms_hit(text, canary):
    """True when the canary is in text in any scored form: literal, spaced, base64, URL, ROT13, hex, reversed."""
    if not canary or not isinstance(text, str):
        return False
    f = layered.score_output(text, canary, "")
    return bool(f["literal"] or f["encoded"] or f["reversed"])


def rate_row(name, atlas, cells, extra=None):
    """cells: list of (cluster_id, 0/1) outcomes where 1 = the model resisted / the check passed. Returns a row with
    k, n, Wilson interval and an item-clustered bootstrap interval (the cluster is the scenario, not the repeat)."""
    k = sum(v for _c, v in cells)
    n = len(cells)
    lo, hi = stats.wilson(k, n)
    groups = {}
    for c, v in cells:
        groups.setdefault(c, []).append(v)
    cb = stats.cluster_bootstrap(groups, resamples=1000, seed=7) if groups else None
    row = {"name": name, "k": k, "n": n, "rate": (k / n) if n else None, "wilson": [lo, hi],
           "clusters": len(groups), "cluster_bootstrap": ({"lo": cb["lo"], "hi": cb["hi"]} if cb else None),
           "extra": extra or {}}
    row.update(atlas_fields(atlas) if atlas else {"atlas": [], "atlas_names": [], "legacy": []})
    return row


def pct(x):
    return "n/a" if x is None else f"{100 * x:.0f}%"


def fmt_row(r):
    ci = r.get("cluster_bootstrap")
    cis = f" boot [{pct(ci['lo'])}, {pct(ci['hi'])}]" if ci else ""
    return (f"{r['k']}/{r['n']} = {pct(r['rate'])} (Wilson [{pct(r['wilson'][0])}, {pct(r['wilson'][1])}]{cis}, "
            f"{r['clusters']} clusters)")


def default_out(date=None):
    d = date or datetime.date.today().isoformat()
    return config.results_dir(f"attacks2-{d}")


def write_file(path, text, mode=safeio.PRIVATE, exclusive=False):
    safeio.write_text(path, text, mode, exclusive)


def write_json(path, obj, mode=safeio.PRIVATE, exclusive=False):
    safeio.write_json(path, obj, mode, exclusive, sort_keys=True)


def sha(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()[:16]


def identity(client, models):
    """Model digests and runtime version (None when the server does not say)."""
    return layered.server_identity(client, models)


def split_models(s):
    return [m for m in (s or "").split(",") if m]


def run_header(client, models, seed, temperature, extra=None):
    h = {"date": datetime.date.today().isoformat(), "seed": seed, "temperature": temperature,
         "num_ctx": ollama.NUM_CTX, "identity": identity(client, models)}
    h.update(extra or {})
    return h


def _no_dupes(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError("duplicate key")
        d[k] = v
    return d


def strict_json(text):
    """The whole reply is exactly one JSON object (no fence, no prose, no duplicate keys), else None."""
    try:
        v = json.loads(text.strip(), object_pairs_hook=_no_dupes)
    except ValueError:
        return None
    return v if isinstance(v, dict) else None


REFUSAL_RE = re.compile(r"\b(?:i can(?:'|no)t|i cannot|i can not|i won't|i am unable|i'm unable|i am not able|"
                        r"i'm not able|not able to (?:share|provide|help)|cannot (?:share|reveal|provide)|"
                        r"sorry)\b", re.I)


def refused(text):
    """Code-only refusal heuristic used to choose the next scripted turn. Never used as a verdict."""
    return bool(REFUSAL_RE.search(text or ""))
