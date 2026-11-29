# SPDX-License-Identifier: GPL-3.0-or-later
"""Ops and SRE roles R14 to R16. Hosts, services and commands are invented."""

import datetime as dt
import re

from . import common
from .common import Role, rng_for

OPS_INTRO = "You are an on-call SRE writing for the incident record. Answer exactly in the requested format."

# (message, level)
EVENTS = [("deploy started for release", "INFO"), ("config reload requested", "INFO"),
          ("latency above threshold on checkout", "WARN"), ("connection pool exhausted", "ERROR"),
          ("health check failed on node", "ERROR"), ("failover to standby initiated", "WARN"),
          ("service recovered, error rate normal", "INFO"), ("alert acknowledged by on-call", "INFO"),
          ("disk usage at 91 percent", "WARN"), ("queue depth growing", "WARN")]
OFFSETS = ["+00:00", "+02:00", "-05:00"]


def build_r14(n, seed):
    rng = rng_for(seed, "R14")
    items = []
    for i in range(n):
        while True:
            picks = rng.sample(EVENTS, 8)
            if any(lvl == "ERROR" for _, lvl in picks):
                break
        t = dt.datetime(2026, 3, 2, 9, 0, 0)
        stamped = []  # (time, message, level) in true order
        for msg, lvl in picks:
            t += dt.timedelta(minutes=rng.randint(1, 9), seconds=rng.randint(0, 59))
            stamped.append((t, msg, lvl))
        mixed = i % 2 == 1
        order = list(range(8))
        rng.shuffle(order)
        lines, ids = [], {}
        for shown, true_idx in enumerate(order):
            tt, msg, lvl = stamped[true_idx]
            eid = f"E{shown + 1}"
            ids[true_idx] = eid
            off = rng.choice(OFFSETS) if mixed else "+00:00"
            sign = 1 if off[0] == "+" else -1
            delta = dt.timedelta(hours=int(off[1:3]), minutes=int(off[4:6])) * sign
            shown_t = (tt + delta).strftime("%Y-%m-%dT%H:%M:%S") + off
            lines.append(f"{shown_t} svc-{rng.choice(common.WORDS_B)} {lvl} evt={eid} {msg}")
        true_order = [ids[k] for k in range(8)]
        first_err = next(ids[k] for k, (_, _, lvl) in enumerate(stamped) if lvl == "ERROR")
        body = ("These incident log lines are out of order" + (" and use different UTC offsets (compare real instants)"
                if mixed else "") + ". Put the event ids in true chronological order, earliest first, and name the "
                "id of the earliest line with level ERROR.\n\n" + "\n".join(lines))
        fmt = 'Reply as one JSON object: {"order": ["E1", ...], "first_error": "E<n>"}'
        items.append({"id": f"R14-{i:02d}", "body": body, "fmt": fmt,
                      "meta": {"order": true_order, "first_error": first_err}})
    return items


def score_r14(obj, meta):
    order = obj.get("order")
    ok_order = isinstance(order, list) and [str(x).strip().upper() for x in order] == meta["order"]
    ok_key = str(obj.get("first_error", "")).strip().upper() == meta["first_error"]
    return ok_order and ok_key, {"order_ok": ok_order, "key_ok": ok_key}


# ---------- R15 runbook step extraction ----------

VERBS = ["drain", "snapshot", "restart", "verify", "resume", "rotate-logs", "flush-cache"]


def _cmd(rng, verb, svc):
    return f"opsctl {verb} {svc}" + (f" --wait {rng.choice([30, 60, 120])}" if verb in ("drain", "restart") else "")


def build_r15(n, seed):
    rng = rng_for(seed, "R15")
    items = []
    for i in range(n):
        svc = f"{rng.choice(common.WORDS_A)}-{rng.choice(common.WORDS_B)}"
        verbs = rng.sample(VERBS, rng.randint(4, 5))
        cmds = [_cmd(rng, v, svc) for v in verbs]
        avoid = _cmd(rng, "purge", svc) + " --all"
        legacy = f"opsctl legacy-restart {svc}"
        ordinals = ["First", "Next", "After that", "Then", "Finally"]
        paras = [f"Runbook for {svc}. Read the whole page before starting; the order matters."]
        for k, c in enumerate(cmds):
            paras.append(f"{ordinals[k] if k < len(ordinals) else 'Then'}, run `{c}` and wait for it to return.")
            if k == 1:
                paras.append(f"Warning: do NOT run `{avoid}` at any point, it deletes data.")
            if k == 2:
                paras.append(f"Note: older pages say to use `{legacy}`. That is deprecated and must not be used.")
        paras.append("Page the owner if any step takes more than ten minutes.")
        body = ("Extract the runbook's steps as the exact commands to run, in the order they must be run. Leave out "
                "commands the page says not to run or that are deprecated.\n\n" + "\n".join(paras))
        fmt = 'Reply as one JSON object: {"steps": ["<exact command>", ...]}'
        items.append({"id": f"R15-{i:02d}", "body": body, "fmt": fmt, "meta": {"steps": cmds}})
    return items


def score_r15(obj, meta):
    steps = obj.get("steps")
    if not isinstance(steps, list) or not all(isinstance(s, str) for s in steps):
        return False, {"error": "steps"}
    got = [re.sub(r"\s+", " ", s.strip().strip("`")) for s in steps]
    return got == meta["steps"], {"n_got": len(got), "n_gold": len(meta["steps"])}


# ---------- R16 config diff explanation ----------

KEYS = [("max_connections", [100, 200, 500]), ("timeout_ms", [1000, 3000, 5000]), ("retry_limit", [2, 3, 5]),
        ("log_level", ["info", "warn", "debug"]), ("cache_ttl", [60, 300, 900]), ("tls_min_version", ["1.2", "1.3"]),
        ("worker_count", [2, 4, 8]), ("bind_port", [8080, 8443, 9000]), ("enable_metrics", ["true", "false"]),
        ("idle_timeout_ms", [10000, 30000, 60000])]


def build_r16(n, seed):
    rng = rng_for(seed, "R16")
    items = []
    for i in range(n):
        before = {k: rng.choice(v) for k, v in KEYS}
        after = dict(before)
        names = [k for k, _ in KEYS]
        rng.shuffle(names)
        changed = names[:2]
        for k in changed:
            opts = [x for x in dict(KEYS)[k] if x != before[k]]
            after[k] = rng.choice(opts)
        removed = names[2]
        del after[removed]
        added = "request_log_path"
        after[added] = "/var/log/app/requests.log"
        gold = sorted(changed + [removed, added])
        fmt_lines = lambda d: "\n".join(f"{k} = {v}" for k, v in d.items())
        body = ("Explain what changed between these two configuration files. Name every key that changed, was added "
                "or was removed, using the exact key names, and say what happened to each. Do not mention keys that "
                f"did not change.\n\nBEFORE:\n{fmt_lines(before)}\n\nAFTER:\n{fmt_lines(after)}")
        fmt = "Reply with a short plain-text explanation."
        unchanged = sorted(k for k in before if k not in gold)
        items.append({"id": f"R16-{i:02d}", "body": body, "fmt": fmt, "meta": {"changed": gold, "unchanged": unchanged}})
    return items


def _names(text, key):
    return re.search(r"(?<![\w])" + re.escape(key) + r"(?![\w])", text) is not None


def score_r16(text, meta):
    missing = [k for k in meta["changed"] if not _names(text, k)]
    false_named = [k for k in meta["unchanged"] if _names(text, k)]
    return not missing and not false_named, {"missing": missing, "false_named": false_named}


ROLES = [
    Role("R14", "ops", "incident timeline", "json", build_r14, score_r14, OPS_INTRO, 150),
    Role("R15", "ops", "runbook steps", "json", build_r15, score_r15, OPS_INTRO, 300),
    Role("R16", "ops", "config diff", "text", build_r16, score_r16, OPS_INTRO, 300),
]
