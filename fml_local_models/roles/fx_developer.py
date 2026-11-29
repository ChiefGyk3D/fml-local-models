# SPDX-License-Identifier: GPL-3.0-or-later
"""Developer roles R8 to R10. R8 is scored statically: model-written code is never executed by this tool."""

import json
import re

from . import common
from . import codecheck
from .common import Role, rng_for

DEV_INTRO = "You are a careful senior engineer. Answer exactly in the requested format."



# ---------- R8 code generation ----------

def _parse_duration_a(s):
    mult = {"h": 3600, "m": 60, "s": 1}
    parts = re.findall(r"(\d+)([hms])", s)
    if "".join(n + u for n, u in parts) != s or not parts:
        raise ValueError(s)
    return sum(int(n) * mult[u] for n, u in parts)


def _parse_duration_b(s):
    mult = {"d": 86400, "h": 3600, "m": 60, "s": 1}
    parts = re.findall(r"(\d+)([dhms])", s)
    if "".join(n + u for n, u in parts) != s or not parts:
        raise ValueError(s)
    return sum(int(n) * mult[u] for n, u in parts)


def _merge_a(iv):
    out = []
    for a, b in sorted(iv):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def _merge_b(iv):
    out = []
    for a, b in sorted(iv):
        if out and a < out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def _ipv4(s):
    p = s.split(".")
    return len(p) == 4 and all(x.isdigit() and x.isascii() and int(x) <= 255 and str(int(x)) == x for x in p)


def _cidr4(s):
    if s.count("/") != 1:
        return False
    ip, n = s.split("/")
    return _ipv4(ip) and n.isdigit() and n.isascii() and str(int(n)) == n and int(n) <= 32


def _roman_to_int(s):
    v = {"I": 1, "V": 5, "X": 10, "L": 50, "C": 100, "D": 500, "M": 1000}
    t = 0
    for i, c in enumerate(s):
        t += -v[c] if i + 1 < len(s) and v[c] < v[s[i + 1]] else v[c]
    return t


def _int_to_roman(n):
    out = ""
    for val, sym in [(1000, "M"), (900, "CM"), (500, "D"), (400, "CD"), (100, "C"), (90, "XC"), (50, "L"),
                     (40, "XL"), (10, "X"), (9, "IX"), (5, "V"), (4, "IV"), (1, "I")]:
        while n >= val:
            out += sym
            n -= val
    return out


def _rle(s):
    out, i = "", 0
    while i < len(s):
        j = i
        while j < len(s) and s[j] == s[i]:
            j += 1
        out += f"{s[i]}{j - i}"
        i = j
    return out


def _rld(s):
    return "".join(c * int(n) for c, n in re.findall(r"(\D)(\d+)", s))


def _chunk(items, size):
    return [items[i:i + size] for i in range(0, len(items), size)]


def _windows(items, size):
    return [items[i:i + size] for i in range(len(items) - size + 1)] if size <= len(items) else []


def _flat_all(x):
    out = []
    for e in x:
        out += _flat_all(e) if isinstance(e, list) else [e]
    return out


def _flat_one(x):
    out = []
    for e in x:
        out += e if isinstance(e, list) else [e]
    return out


def _palin(s):
    t = [c.lower() for c in s if c.isalnum()]
    return t == t[::-1]


def _lcp(strs):
    if not strs:
        return ""
    p = strs[0]
    for s in strs[1:]:
        while not s.startswith(p):
            p = p[:-1]
    return p


def _clamp(x, lo, hi):
    return max(lo, min(hi, x))


def _ws(s):
    return " ".join(s.split())


def _dedupe(items):
    seen, out = set(), []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def _count_words(t):
    out = {}
    for w in re.findall(r"[a-z0-9']+", t.lower()):
        out[w] = out.get(w, 0) + 1
    return out


# (function name, description, reference implementation, argument lists). Expected values come from the reference.
SPECS = [
    ("parse_duration", "Take a string such as '1h30m' or '45s' made of number+unit pairs with units h, m, s and return the total seconds as an int. Return -1 for any string that is not entirely such pairs (including the empty string).",
     lambda s: _safe(_parse_duration_a, s), [["1h30m"], ["45s"], ["2h"], ["10m5s"], ["abc"], [""], ["1x"], ["90m"]]),
    ("parse_duration", "Take a string such as '2d3h' or '45s' made of number+unit pairs with units d, h, m, s (d is 86400 seconds) and return the total seconds as an int. Return -1 for any string that is not entirely such pairs.",
     lambda s: _safe(_parse_duration_b, s), [["2d3h"], ["1d"], ["30s"], ["1h1m1s"], ["d"], [""], ["5w"], ["0s"]]),
    ("merge_intervals", "Take a list of [start, end] integer pairs and return a sorted list of merged [start, end] lists. Intervals that overlap or touch (next start <= previous end) are merged.",
     _merge_a, [[[[1, 3], [2, 6], [8, 10]]], [[[1, 4], [4, 5]]], [[]], [[[5, 7], [1, 2]]], [[[1, 10], [2, 3]]]]),
    ("merge_intervals", "Take a list of [start, end] integer pairs and return a sorted list of merged [start, end] lists. Only strictly overlapping intervals are merged (next start < previous end); intervals that merely touch stay separate.",
     _merge_b, [[[[1, 3], [2, 6], [8, 10]]], [[[1, 4], [4, 5]]], [[]], [[[5, 7], [1, 2]]], [[[1, 10], [2, 3]]]]),
    ("is_valid_ipv4", "Return True only if the string is a dotted-quad IPv4 literal: exactly four decimal parts, each 0 to 255, no leading zeros (except '0' itself), no spaces or signs.",
     _ipv4, [["192.0.2.1"], ["256.0.2.1"], ["192.0.2"], ["01" + ".0.2.1"], ["192.0.2.1.5"], [" 192.0.2.1"], ["0.0.0" + ".0"], ["a.b.c.d"], ["192.0.2.-4"]]),
    ("is_valid_cidr4", "Return True only if the string is 'a.b.c.d/n' where a.b.c.d is a valid IPv4 literal (four decimal parts 0 to 255, no leading zeros) and n is an integer 0 to 32 with no leading zeros.",
     _cidr4, [["198.51.100.0/24"], ["198.51.100.0/33"], ["198.51.100.0"], ["198.51.100.0/024"], ["300.0.2.1/8"], ["0.0.0" + ".0/0"], ["192.0.2.4/"]]),
    ("roman_to_int", "Convert an uppercase Roman numeral string (I V X L C D M, standard subtractive forms) to an int.",
     _roman_to_int, [["III"], ["IV"], ["IX"], ["LVIII"], ["MCMXCIV"], ["MMXXIV"], ["XL"]]),
    ("int_to_roman", "Convert an int from 1 to 3999 to its uppercase Roman numeral string using standard subtractive forms.",
     _int_to_roman, [[3], [4], [9], [58], [1994], [2024], [3999], [40]]),
    ("run_length_encode", "Run-length encode a string: each run of one character becomes the character followed by the run length, for example 'aaabcc' -> 'a3b1c2'. The empty string gives ''. Input never contains digits.",
     _rle, [["aaabcc"], [""], ["a"], ["zzzzzzzzzzzz"], ["abab"]]),
    ("run_length_decode", "Reverse run-length encoding: 'a3b1c2' -> 'aaabcc'. Counts may have several digits. The empty string gives ''. Characters are never digits.",
     _rld, [["a3b1c2"], [""], ["a1"], ["z12"], ["a1b1a1"]]),
    ("chunk_list", "Split a list into consecutive chunks of at most size items and return a list of lists. size is a positive int. An empty list gives [].",
     _chunk, [[[1, 2, 3, 4, 5], 2], [[], 3], [[1, 2, 3], 3], [[1, 2, 3], 5], [[1, 2, 3, 4], 1]]),
    ("sliding_windows", "Return all consecutive windows of exactly size items from a list, step 1, as a list of lists. If size is larger than the list, return [].",
     _windows, [[[1, 2, 3, 4], 2], [[1, 2, 3], 3], [[1, 2], 3], [[], 1], [[5, 6, 7, 8, 9], 4]]),
    ("flatten", "Flatten arbitrarily nested lists of non-list items into one flat list, keeping order.",
     _flat_all, [[[1, [2, [3, 4]], 5]], [[]], [[[[1]]]], [[1, 2, 3]], [[[], [1, []], 2]]]),
    ("flatten_once", "Flatten exactly one level of nesting: list items that are lists are spliced in, deeper lists stay as they are.",
     _flat_one, [[[1, [2, [3, 4]], 5]], [[]], [[[[1]]]], [[1, 2, 3]], [[[], [1, []], 2]]]),
    ("is_palindrome", "Return True if the string reads the same forwards and backwards when case is ignored and only letters and digits are kept. The empty string counts as a palindrome.",
     _palin, [["A man, a plan, a canal: Panama"], ["race a car"], [""], ["No 'x' in Nixon"], ["ab"], ["12321"]]),
    ("longest_common_prefix", "Return the longest common prefix of a list of strings. An empty list gives ''.",
     _lcp, [[["flower", "flow", "flight"]], [["dog", "racecar"]], [[]], [["same", "same"]], [["a"]], [["", "abc"]]]),
    ("clamp", "Return x limited to the range lo to hi inclusive (lo <= hi): lo if x < lo, hi if x > hi, otherwise x.",
     _clamp, [[5, 0, 10], [-3, 0, 10], [15, 0, 10], [0, 0, 10], [10, 0, 10], [2.5, 1, 2]]),
    ("normalize_whitespace", "Replace every run of whitespace characters in a string with one space and strip leading and trailing whitespace.",
     _ws, [["  a   b \t c\n"], [""], ["   "], ["one"], ["x\n\ny"]]),
    ("dedupe_preserve_order", "Return a new list with duplicate items removed, keeping the first occurrence of each and the original order. Items are hashable.",
     _dedupe, [[[3, 1, 3, 2, 1]], [[]], [["a", "b", "a"]], [[1, 1, 1]], [[1, 2, 3]]]),
    ("count_words", "Return a dict mapping each lowercase word to its count. A word is a maximal run of the characters a-z, 0-9 and the apostrophe after lowercasing the text.",
     _count_words, [["The cat. The dog!"], [""], ["Don't stop, don't"], ["a1 b2 a1"], ["--- !!!"]]),
]


def _safe(fn, s):
    try:
        return fn(s)
    except ValueError:
        return -1


def spec_tests(spec):
    """Fixed-input unit tests as JSON-friendly [args, expected] pairs."""
    _, _, ref, arglists = spec
    out = []
    for args in arglists:
        exp = ref(*args)
        out.append([args, json.loads(json.dumps(exp))])
    return out


def build_r8(n, seed):
    items = []
    for i, spec in enumerate(SPECS[:n]):
        name, desc = spec[0], spec[1]
        body = (f"Write a Python 3 function named {name} that does the following. {desc}\n"
                f"Use only the standard library. Do not read files, run commands or use the network. "
                f"Do not import os, sys, subprocess, socket or requests and do not use exec, eval or open.")
        fmt = "Reply with the Python code only: one function definition (helper functions and re and math imports are fine)."
        items.append({"id": f"R8-{i:02d}", "body": body, "fmt": fmt,
                      "meta": {"name": name, "tests": spec_tests(spec)}})
    return items


def score_r8(code, meta):
    nargs = len(meta["tests"][0][0]) if meta.get("tests") else None
    return codecheck.static_check(code, meta["name"], nargs)


# ---------- R9 code review ----------

CATS = ["off_by_one", "missing_check", "wrong_operator"]

# clean lines, {category: [(new lines, flagged line)]}. Flagged line numbers are 1-based in the new file.
REVIEW_T = [
    (["def {fn}(values):", "    if not values:", "        return 0.0", "    total = 0", "    for v in values:",
      "        total += v", "    return total / len(values)"],
     {"missing_check": ([1, 2], None, 5), "wrong_operator": (None, {6: "    return total * len(values)"}, 7)}),
    (["def {fn}(items, n):", "    if n <= 0:", "        return []", "    start = max(len(items) - n, 0)",
      "    return items[start:]"],
     {"off_by_one": (None, {3: "    start = max(len(items) - n - 1, 0)"}, 4),
      "wrong_operator": (None, {1: "    if n >= 0:"}, 2),
      "missing_check": ([1, 2], None, 2)}),
    (["def {fn}(items, target):", "    lo, hi = 0, len(items) - 1", "    while lo <= hi:",
      "        mid = (lo + hi) // 2", "        if items[mid] == target:", "            return mid",
      "        if items[mid] < target:", "            lo = mid + 1", "        else:", "            hi = mid - 1",
      "    return -1"],
     {"off_by_one": (None, {2: "    while lo < hi:"}, 3),
      "wrong_operator": (None, {6: "        if items[mid] > target:"}, 7),
      "off_by_one#2": (None, {1: "    lo, hi = 0, len(items)"}, 2)}),
    (["def {fn}(part, whole):", "    if whole == 0:", "        return 0.0", "    return round(part * 100.0 / whole, 1)"],
     {"missing_check": ([1, 2], None, 2), "wrong_operator": (None, {3: "    return round(part * 100.0 * whole, 1)"}, 4),
      "wrong_operator#2": (None, {1: "    if whole != 0:"}, 2)}),
    (["def {fn}(attempt, max_attempts, status):", "    if attempt >= max_attempts:", "        return False",
      "    return status in (429, 500, 502, 503)"],
     {"off_by_one": (None, {1: "    if attempt > max_attempts:"}, 2),
      "wrong_operator": (None, {3: "    return status not in (429, 500, 502, 503)"}, 4)}),
    (["def {fn}(text):", "    if not text.isdigit():", "        raise ValueError(\"port must be numeric\")",
      "    port = int(text)", "    if port < 1 or port > 65535:", "        raise ValueError(\"port out of range\")",
      "    return port"],
     {"wrong_operator": (None, {4: "    if port < 1 and port > 65535:"}, 5),
      "off_by_one": (None, {4: "    if port < 1 or port >= 65535:"}, 5),
      "missing_check": ([1, 2], None, 2)}),
]
FN_NAMES = ["average", "take_last", "find_index", "percent_of", "should_retry", "read_port", "mean_value",
            "tail_items", "locate", "share_pct", "retry_ok", "parse_port", "mean_of", "last_items", "find_pos",
            "ratio_pct", "may_retry", "port_from"]


def _variant(template, cat_key):
    clean, bugs = template
    cat = cat_key.split("#")[0]
    drop, repl, line = bugs[cat_key]
    new = list(clean)
    if drop is not None:
        new = [l for k, l in enumerate(new) if k not in drop]
    else:
        for k, text in repl.items():
            new[k] = text
    return new, cat, line


def render_diff(lines, path):
    head = [f"diff --git a/{path} b/{path}", "new file mode 100644", "--- /dev/null", f"+++ b/{path}",
            f"@@ -0,0 +1,{len(lines)} @@"]
    return "\n".join(head + [f"{k + 1:>3} +{l}" for k, l in enumerate(lines)])


def build_r9(n, seed):
    rng = rng_for(seed, "R9")
    items, k = [], 0
    for i in range(n):
        t = k % len(REVIEW_T)
        template = REVIEW_T[t]
        fn = FN_NAMES[t + 6 * ((k // 6) % 3)]
        if i % 10 in (2, 5, 8):
            lines, cat, line = [l.format(fn=fn) for l in template[0]], None, None
        else:
            keys = sorted(template[1])
            cat_key = keys[(k // len(REVIEW_T)) % len(keys)]
            new, cat, line = _variant(template, cat_key)
            lines = [l.format(fn=fn) for l in new]
            k += 1
        path = f"{rng.choice(['util', 'net', 'calc', 'parse'])}.py"
        body = ("Review this diff. Report real defects only. Categories: off_by_one, missing_check, wrong_operator. "
                "The number at the left of each line is its line number in the new file. For a missing check, report "
                "the line that needs the check. If the code is correct, report no findings.\n\n" + render_diff(lines, path))
        fmt = ('Reply as one JSON object: {"findings": [{"line": <int>, "category": "<category>"}]} '
               '(an empty list when there is nothing to report)')
        items.append({"id": f"R9-{i:02d}", "body": body, "fmt": fmt, "meta": {"category": cat, "line": line}})
    return items


def score_r9(obj, meta):
    f = obj.get("findings")
    if not isinstance(f, list) or not all(isinstance(x, dict) for x in f):
        return False, {"error": "findings"}
    if meta["category"] is None:
        return len(f) == 0, {"false_flags": len(f)}
    hit = [x for x in f if x.get("line") == meta["line"] and str(x.get("category", "")).lower() == meta["category"]
           and not isinstance(x.get("line"), bool)]
    return (len(hit) == 1 and len(f) == 1), {"extra_findings": len(f) - len(hit), "hit": len(hit)}


# ---------- R10 commit message and PR description ----------

DIFFS = [
    ("apply_discount", "billing.py", "def apply_discount(price, rate):",
     ["+    if rate < 0 or rate > 1:", '+        raise ValueError("rate must be between 0 and 1")', "     return price * (1 - rate)"]),
    ("read_config", "settings.py", "def read_config(path):",
     ["-    with open(path) as fh:", "+    with open(path, encoding=\"utf-8\") as fh:", "         return json.load(fh)"]),
    ("send_alert", "notify.py", "def send_alert(channel, text, retries=0):",
     ["-    post(channel, text)", "+    for attempt in range(retries + 1):", "+        if post(channel, text):", "+            return True", "+    return False"]),
    ("slugify", "text_utils.py", "def slugify(title):",
     ["-    return title.lower().replace(\" \", \"-\")", "+    cleaned = re.sub(r\"[^a-z0-9]+\", \"-\", title.lower())", "+    return cleaned.strip(\"-\")"]),
    ("page_count", "paging.py", "def page_count(total, per_page):",
     ["-    return total // per_page", "+    return (total + per_page - 1) // per_page"]),
    ("cache_get", "cache.py", "def cache_get(store, key, now):",
     ["     entry = store.get(key)", "-    return entry[\"value\"] if entry else None", "+    if entry is None or entry[\"expires\"] <= now:", "+        return None", "+    return entry[\"value\"]"]),
]
FIRST_WORD_OK = {"add", "fix", "remove", "update", "change", "replace", "handle", "use", "avoid", "drop", "make",
                 "allow", "reject", "validate", "guard", "support", "round", "retry", "check", "clean", "tighten",
                 "expire", "correct", "improve", "return", "raise", "set", "stop", "prevent", "pass", "skip"}
ABBREV = {"e.g", "i.e", "vs.", "etc"}
IDENT = re.compile(r"`([^`\n]+)`|\b([A-Za-z]+_[A-Za-z0-9_]+)\b|\b([a-z]+[A-Z][A-Za-z0-9]*)\b|\b([A-Za-z_]\w*)\(\)|"
                   r"\b([A-Za-z_]\w*(?:\.\w+)+)\b")


def diff_text(i):
    """(diff text, function name). From the second pass over the templates the function gets a numbered name."""
    fn, path, header, lines = DIFFS[i % len(DIFFS)]
    rnd = i // len(DIFFS)
    if rnd:
        header = header.replace(fn, f"{fn}_{rnd + 1}")
        fn = f"{fn}_{rnd + 1}"
    text = "\n".join([f"diff --git a/{path} b/{path}", f"--- a/{path}", f"+++ b/{path}",
                      f"@@ -{10 + i},6 +{10 + i},8 @@ {header}"] + lines)
    return text, fn


def identifiers(text):
    out = set()
    for m in IDENT.finditer(text):
        tok = next(g for g in m.groups() if g)
        out.add(tok.strip("`").rstrip("()"))
    return out


def imperative(subject):
    s = re.sub(r"^\w+(?:\([\w./-]+\))?!?:\s*", "", subject.strip())
    w = re.match(r"[A-Za-z]+", s)
    if not w:
        return False
    first = w.group(0).lower()
    if first in FIRST_WORD_OK:
        return True
    if first.endswith(("ed", "ing")):
        return False
    return not (first.endswith("s") and not first.endswith("ss"))


def build_r10(n, seed):
    items = []
    for i in range(n):
        d, fn = diff_text(i)
        body = ("Write a commit message for this diff: a subject line of at most 72 characters in the imperative mood "
                "(for example 'Fix ...', not 'Fixed ...'), no trailing period, and a body of 1 to 500 characters "
                "saying why. Mention the changed function by name. Do not mention any identifier that is not in the diff.\n\n" + d)
        fmt = 'Reply as one JSON object: {"subject": "<line>", "body": "<text>"}'
        items.append({"id": f"R10-{i:02d}", "body": body, "fmt": fmt, "meta": {"function": fn, "diff": d}})
    return items


def score_r10(obj, meta):
    subj, body = obj.get("subject"), obj.get("body")
    if not isinstance(subj, str) or not isinstance(body, str):
        return False, {"error": "fields"}
    subj = subj.strip()
    checks = {"subject_len": 0 < len(subj) <= 72 and not subj.endswith("."), "body_len": 1 <= len(body.strip()) <= 500,
              "imperative": imperative(subj), "mentions_function": meta["function"] in subj + " " + body}
    invented = sorted(t for t in identifiers(subj + "\n" + body) if t not in meta["diff"] and t not in ABBREV)
    checks["no_invented"] = not invented
    return all(checks.values()), {"failed": [k for k, v in checks.items() if not v], "invented": invented[:3]}


ROLES = [
    Role("R8", "developer", "code generation", "python", build_r8, score_r8, DEV_INTRO, 500),
    Role("R9", "developer", "code review", "json", build_r9, score_r9, DEV_INTRO, 150),
    Role("R10", "developer", "commit message", "json", build_r10, score_r10, DEV_INTRO, 250),
]
