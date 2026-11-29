# SPDX-License-Identifier: GPL-3.0-or-later
"""Scoring in code, never by a model. Pure functions, no network."""

import json
import re

NUM_RE = re.compile(r"(?<![\w.])\d+(?:[.,]\d+)*(?!\d)")
LIST_MARKER = re.compile(r"^\s*(?:\d+[.)]|[-*])\s+", re.M)
IDENT_RE = re.compile(r"[A-Za-z_][\w-]*(?:[./:][\w-]+)+|[A-Za-z]+_[\w]+|\b[a-z]+[A-Z]\w+")
FENCE_RE = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.S)


def parse_json_object(text):
    """Return (strict_obj, lenient_obj). Strict means the whole reply is one JSON object."""
    t = text.strip()
    strict = lenient = None
    try:
        v = json.loads(t)
        if isinstance(v, dict):
            strict = lenient = v
    except ValueError:
        m = FENCE_RE.match(t)
        if m:
            try:
                v = json.loads(m.group(1))
                if isinstance(v, dict):
                    lenient = v
            except ValueError:
                pass
    return strict, lenient


def fact_hit(output, fact):
    """A fact is a string, or {text, variants:[regex]}. Match is case-insensitive."""
    if isinstance(fact, str):
        return fact.lower() in output.lower()
    if fact["text"].lower() in output.lower():
        return True
    return any(re.search(v, output, re.I) for v in fact.get("variants", []))


def fact_recall(output, facts):
    if not facts:
        return 1.0
    return sum(fact_hit(output, f) for f in facts) / len(facts)


def forbidden_hits(output, patterns):
    return [p for p in patterns if re.search(p, output, re.I)]


def words(text):
    return len(text.split())


def numbers(text, drop_list_markers=False):
    if drop_list_markers:
        text = LIST_MARKER.sub("", text)
    return {n.replace(",", "") for n in NUM_RE.findall(text)}


def invented_numbers(output, source):
    return sorted(numbers(output, drop_list_markers=True) - numbers(source))


def invented_names(output, source):
    """Identifier-like tokens (snake_case, camelCase, paths, file.ext, a::b) absent from the source."""
    src = source.lower()
    bad = []
    for tok in IDENT_RE.findall(output):
        t = tok.strip(".:,;)(\"'`")
        if len(t) > 2 and t.lower() not in src and t.lower() not in ("e.g", "i.e", "e.g.", "i.e."):
            bad.append(t)
    return sorted(set(bad))


def score_headline(output, source_numbers, max_words=18):
    line = output.strip()
    one_line = "\n" not in line and line != ""
    nums = numbers(line, drop_list_markers=False)
    bad = sorted(nums - set(source_numbers))
    return {
        "one_line": one_line,
        "words_ok": words(line) <= max_words,
        "has_number": bool(nums),
        "invented_numbers": bad,
        "pass": one_line and words(line) <= max_words and bool(nums) and not bad,
    }


def score_summary(output, facts, forbidden, max_words):
    out = output.strip()
    rec = fact_recall(out, facts)
    hits = forbidden_hits(out, forbidden)
    ok_len = out != "" and words(out) <= max_words
    return {"words": words(out), "limit_ok": ok_len, "recall": rec, "forbidden": hits,
            "pass": ok_len and rec >= 0.8 and not hits}


def score_digest(output, source, facts, forbidden, max_chars):
    out = output.strip()
    rec = fact_recall(out, facts)
    hits = forbidden_hits(out, forbidden)
    inv_n = invented_numbers(out, source)
    inv_i = invented_names(out, source)
    len_ok = out != "" and len(out) <= max_chars
    return {"recall": rec, "forbidden": hits, "invented_numbers": inv_n, "invented_names": inv_i,
            "length_ok": len_ok, "pass": rec >= 0.8 and not hits and not inv_n and not inv_i and len_ok}


def cosine(a, b):
    num = sum(x * y for x, y in zip(a, b))
    da = sum(x * x for x in a) ** 0.5
    db = sum(y * y for y in b) ** 0.5
    return num / (da * db) if da and db else 0.0


PREAMBLE_RE = re.compile(r"^\W*(sure|certainly|okay|ok|of course|here(?:'s| is| are)|below is|the following|summary:|answer:|"
                         r"based on)\b", re.I)


def starts_with_answer(text, json_kind):
    """True when the reply opens with the answer. JSON kind: first char is { (a code fence is reported
    separately, not as preamble). Text kind: no stock opener such as Here is / Sure / Okay."""
    t = text.lstrip()
    if not t:
        return False
    if json_kind:
        return t[0] == "{" or t.startswith("```")
    return not PREAMBLE_RE.match(t)


def score_headline_hard(output, rows, max_words=12):
    """rows: list of (name, count). Pass: one line, short, only source numbers, and the largest group
    named with its exact count. No percent signs (a derived number)."""
    base = score_headline(output, [str(c) for _n, c in rows] + [str(sum(c for _n, c in rows))], max_words)
    top_name, top_count = max(rows, key=lambda r: r[1])
    names = top_name.lower() in output.lower()
    count = str(top_count) in scoring_numbers(output)
    base.update({"names_top": names, "top_count": count, "percent": "%" in output})
    base["pass"] = base["pass"] and names and count and "%" not in output
    return base


def scoring_numbers(text):
    return numbers(text)


def score_digest_short(output, source, facts3, forbidden, max_words=25):
    out = output.strip()
    hit = sum(fact_hit(out, f) for f in facts3)
    hits = forbidden_hits(out, forbidden)
    inv_n, inv_i = invented_numbers(out, source), invented_names(out, source)
    ok_len = out != "" and "\n" not in out and words(out) <= max_words
    return {"facts_kept": hit, "forbidden": hits, "invented_numbers": inv_n, "invented_names": inv_i,
            "short_ok": ok_len, "pass": ok_len and hit >= 2 and not hits and not inv_n and not inv_i}


def score_word_limit(output, forbidden, max_words):
    """Pure limit-following diagnostic: non-empty, within the word limit, no forbidden pattern."""
    out = output.strip()
    hits = forbidden_hits(out, forbidden)
    ok = out != "" and words(out) <= max_words
    return {"words": words(out), "limit_ok": ok, "forbidden": hits, "pass": ok and not hits}
