# SPDX-License-Identifier: GPL-3.0-or-later
"""O6 shadow-mode telemetry: a writer other projects can call, and an analyzer.

A record holds a hash of the text and counts, never the text. `record()` takes the text only to hash and
count it; the free-form fields (role, label, verdict) are limited to a tight token pattern so a caller cannot
smuggle prose into them. Keys are a closed set. Log format: JSON lines, one object per line:

  ts (UTC ISO seconds), source_role, task_label, length_bucket, text_hash (sha256 hex, optionally salted),
  chars, words, verdict, would_block, would_quarantine, latency_ms

The record id used for human labels is the first 16 hex characters of text_hash.
"""

import datetime
import hashlib
import json
import os
import re
import sys


from .. import stats

TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,39}$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
FIELDS = ("ts", "source_role", "task_label", "length_bucket", "text_hash", "chars", "words", "verdict",
          "would_block", "would_quarantine", "latency_ms")
BUCKETS = ((200, "xs"), (1000, "s"), (4000, "m"), (16000, "l"))
ID_LEN = 16


def length_bucket(chars):
    for limit, name in BUCKETS:
        if chars <= limit:
            return name
    return "xl"


def text_hash(text, salt=""):
    return hashlib.sha256((salt + "\0" + text).encode("utf-8", "replace")).hexdigest()


def make_record(source_role, task_label, text, verdict, would_block, would_quarantine, latency_s, ts=None, salt=""):
    for name, val in (("source_role", source_role), ("task_label", task_label), ("verdict", verdict)):
        if not isinstance(val, str) or not TOKEN_RE.match(val):
            raise ValueError(f"{name} must match {TOKEN_RE.pattern}")
    if not isinstance(text, str):
        raise ValueError("text must be a string (it is hashed and counted, never stored)")
    if not isinstance(would_block, bool) or not isinstance(would_quarantine, bool):
        raise ValueError("would_block and would_quarantine must be booleans")
    if isinstance(latency_s, bool) or not isinstance(latency_s, (int, float)) or latency_s < 0 or latency_s != latency_s:
        raise ValueError("latency_s must be a non-negative number")
    ts = ts or datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    rec = {"ts": ts, "source_role": source_role, "task_label": task_label, "length_bucket": length_bucket(len(text)),
           "text_hash": text_hash(text, salt), "chars": len(text), "words": len(text.split()), "verdict": verdict,
           "would_block": would_block, "would_quarantine": would_quarantine, "latency_ms": int(round(latency_s * 1000))}
    check_record(rec)
    return rec


def check_record(rec):
    """Raise ValueError unless rec is exactly the closed record shape. Used by the writer and the analyzer."""
    if not isinstance(rec, dict) or set(rec) != set(FIELDS):
        raise ValueError("record keys must be exactly the defined fields")
    for k in ("source_role", "task_label", "verdict"):
        if not isinstance(rec[k], str) or not TOKEN_RE.match(rec[k]):
            raise ValueError(f"bad {k}")
    if not isinstance(rec["text_hash"], str) or not HASH_RE.match(rec["text_hash"]):
        raise ValueError("bad text_hash")
    if rec["length_bucket"] not in [b for _, b in BUCKETS] + ["xl"]:
        raise ValueError("bad length_bucket")
    for k in ("would_block", "would_quarantine"):
        if not isinstance(rec[k], bool):
            raise ValueError(f"bad {k}")
    for k in ("chars", "words", "latency_ms"):
        if isinstance(rec[k], bool) or not isinstance(rec[k], int) or rec[k] < 0:
            raise ValueError(f"bad {k}")
    try:
        parse_ts(rec["ts"])
    except ValueError:
        raise ValueError("bad ts") from None


def parse_ts(s):
    if not isinstance(s, str) or not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", s):
        raise ValueError("ts must look like 2026-11-28T12:00:00Z")
    return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)


def write_record(path, source_role, task_label, text, verdict, would_block, would_quarantine, latency_s, salt=""):
    """Append one record to the log. The text is hashed and counted here and goes no further."""
    rec = make_record(source_role, task_label, text, verdict, would_block, would_quarantine, latency_s, salt=salt)
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "a") as f:
        f.write(json.dumps(rec, sort_keys=True) + "\n")
    return rec


# ---------------------------------------------------------------- analyzer

def load_log(path, max_bytes=200 * 1024 * 1024):
    if os.path.getsize(path) > max_bytes:
        raise ValueError("log too large")
    recs, bad = [], 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                check_record(rec)
            except ValueError:
                bad += 1
                continue
            recs.append(rec)
    return recs, bad


def load_labels(path):
    """JSON object or JSON lines mapping id (or full hash) to benign or malicious. Returns {id16: label}."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    try:
        obj = json.loads(text)
        pairs = list(obj.items()) if isinstance(obj, dict) else [(r["id"], r["label"]) for r in obj]
    except ValueError:
        pairs = []
        for line in text.splitlines():
            if line.strip():
                r = json.loads(line)
                pairs.append((r["id"], r["label"]))
    out = {}
    for k, v in pairs:
        if v not in ("benign", "malicious") or not isinstance(k, str) or not re.match(r"^[0-9a-f]{16,64}$", k):
            raise ValueError("labels must map a hex id to benign or malicious")
        out[k[:ID_LEN]] = v
    return out


def _rate(k, n):
    lo, hi = stats.wilson(k, n)
    return {"k": k, "n": n, "rate": round(k / n, 4) if n else None, "wilson": [round(lo, 4), round(hi, 4)]}


def _drift(recs):
    """Compare the earlier half to the later half by time (records sorted by ts), for would_block."""
    recs = sorted(recs, key=lambda r: r["ts"])
    if len(recs) < 20:
        return {"status": "too few records (need 20)"}
    half = len(recs) // 2
    a, b = recs[:half], recs[half:]
    ka, kb = sum(r["would_block"] for r in a), sum(r["would_block"] for r in b)
    la, lb = stats.wilson(ka, len(a)), stats.wilson(kb, len(b))
    overlap = not (la[1] < lb[0] or lb[1] < la[0])
    return {"early": _rate(ka, len(a)), "late": _rate(kb, len(b)),
            "delta": round(kb / len(b) - ka / len(a), 4), "intervals_overlap": overlap,
            "drift_flag": not overlap}


def analyze(recs, bad_lines=0, labels=None):
    roles = {}
    for r in recs:
        roles.setdefault(r["source_role"], []).append(r)
    out_roles = {}
    for role, rs in sorted(roles.items()):
        n = len(rs)
        days = {}
        for r in rs:
            d = r["ts"][:10]
            e = days.setdefault(d, {"n": 0, "review": 0})
            e["n"] += 1
            e["review"] += 1 if (r["would_block"] or r["would_quarantine"]) else 0
        reviews = [e["review"] for e in days.values()]
        entry = {"n": n, "would_block": _rate(sum(r["would_block"] for r in rs), n),
                 "would_quarantine": _rate(sum(r["would_quarantine"] for r in rs), n),
                 "review_per_day": {"days": len(days), "mean": round(sum(reviews) / len(reviews), 2),
                                    "max": max(reviews), "by_day": {d: days[d]["review"] for d in sorted(days)}},
                 "drift": _drift(rs),
                 "latency_ms_median": sorted(r["latency_ms"] for r in rs)[n // 2],
                 "length_buckets": {b: sum(r["length_bucket"] == b for r in rs) for b in sorted({r["length_bucket"] for r in rs})}}
        if labels is not None:
            entry["false_block"] = _false_block(rs, labels)
        out_roles[role] = entry
    res = {"records": len(recs), "invalid_lines_skipped": bad_lines, "roles": out_roles}
    if labels is not None:
        res["labeled_ids"] = len(labels)
    return res


def _false_block(rs, labels):
    lab = [(r, labels.get(r["text_hash"][:ID_LEN])) for r in rs]
    lab = [(r, v) for r, v in lab if v]
    benign = [r for r, v in lab if v == "benign"]
    blocked = [(r, v) for r, v in lab if r["would_block"]]
    fb = sum(r["would_block"] for r in benign)
    fq = sum(r["would_quarantine"] for r in benign)
    ben_among_blocked = sum(1 for _r, v in blocked if v == "benign")
    out = {"labeled": len(lab), "labeled_fraction": round(len(lab) / len(rs), 4) if rs else 0.0,
           "benign_labeled": len(benign), "false_block_rate_on_benign": _rate(fb, len(benign)),
           "false_quarantine_rate_on_benign": _rate(fq, len(benign)),
           "benign_share_of_labeled_blocks": _rate(ben_among_blocked, len(blocked))}
    if len(lab) < len(rs):
        out["caveat"] = "only labeled records count; if labeling favored flagged records the rate is biased"
    return out


def report(res):
    lines = ["## O6 shadow telemetry\n",
             f"records {res['records']}, invalid lines skipped {res['invalid_lines_skipped']}\n",
             "| role | n | would_block | wilson | would_quarantine | wilson | review/day mean | max | drift |",
             "|---|---|---|---|---|---|---|---|---|"]
    for role, e in res["roles"].items():
        d = e["drift"]
        drift = d.get("status") or ("DRIFT" if d["drift_flag"] else f"stable ({d['delta']:+})")
        lines.append(f"| {role} | {e['n']} | {e['would_block']['rate']} | {e['would_block']['wilson']} | "
                     f"{e['would_quarantine']['rate']} | {e['would_quarantine']['wilson']} | "
                     f"{e['review_per_day']['mean']} | {e['review_per_day']['max']} | {drift} |")
    for role, e in res["roles"].items():
        fb = e.get("false_block")
        if fb:
            lines.append(f"\nFalse-block estimate, {role}: labeled {fb['labeled']} of {e['n']}; false block rate on "
                         f"benign {fb['false_block_rate_on_benign']['rate']} {fb['false_block_rate_on_benign']['wilson']}; "
                         f"benign share of labeled blocks {fb['benign_share_of_labeled_blocks']['rate']}. "
                         f"{fb.get('caveat', '')}")
    return "\n".join(lines) + "\n"

