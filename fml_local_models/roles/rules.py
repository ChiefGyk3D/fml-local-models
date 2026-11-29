# SPDX-License-Identifier: GPL-3.0-or-later
"""Tiny interpreters for model-written detection rules: a Sigma subset and a YARA-style string subset.

Both only evaluate equality and substring tests against synthetic events and samples. Nothing is
executed and no regular expression from the model is ever compiled (a model-supplied regex could be
a ReDoS), so the subsets leave regex out on purpose.
"""

import re

from . import minyaml

MAX_COND = 300
TOKEN_RE = re.compile(r"\s*(\(|\)|[A-Za-z_$][\w$*]*|\d+)")


class RuleError(ValueError):
    pass


# ---------- shared condition grammar ----------

class _Cond:
    """or > and > not > atom. atom: name | ( expr ) | (1|N|all|any) of (them | prefix* | ($a,$b))."""

    def __init__(self, text, names, allow_n_of=True):
        if len(text) > MAX_COND:
            raise RuleError("condition too long")
        self.names = names
        self.toks = []
        pos = 0
        text = text.strip()
        while pos < len(text):
            m = TOKEN_RE.match(text, pos)
            if m is None:
                m2 = re.match(r"\s*,", text[pos:])
                if m2:
                    self.toks.append(",")
                    pos += m2.end()
                    continue
                raise RuleError(f"bad token at {pos}: {text[pos:pos + 10]!r}")
            self.toks.append(m.group(1))
            pos = m.end()
        self.i = 0

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else None

    def take(self):
        t = self.peek()
        self.i += 1
        return t

    def parse(self):
        node = self.or_()
        if self.peek() is not None:
            raise RuleError(f"unexpected {self.peek()!r} in condition")
        return node

    def or_(self):
        left = self.and_()
        while self.peek() == "or":
            self.take()
            left = ("or", left, self.and_())
        return left

    def and_(self):
        left = self.not_()
        while self.peek() == "and":
            self.take()
            left = ("and", left, self.not_())
        return left

    def not_(self):
        if self.peek() == "not":
            self.take()
            return ("not", self.not_())
        return self.atom()

    def atom(self):
        t = self.take()
        if t is None:
            raise RuleError("condition ends early")
        if t == "(":
            node = self.or_()
            if self.take() != ")":
                raise RuleError("missing )")
            return node
        if t in ("any", "all") or t.isdigit():
            if self.take() != "of":
                raise RuleError("expected 'of'")
            quant = t
            tgt = self.take()
            if tgt == "(":
                members = []
                while True:
                    m = self.take()
                    if m is None:
                        raise RuleError("missing )")
                    if m == ",":
                        continue
                    if m == ")":
                        break
                    members.append(m)
            elif tgt == "them":
                members = list(self.names)
            elif tgt and tgt.endswith("*"):
                members = [x for x in self.names if x.startswith(tgt[:-1])]
            elif tgt in self.names:
                members = [tgt]
            else:
                raise RuleError(f"bad 'of' target {tgt!r}")
            members = [x for m in members for x in (self.expand(m))]
            if not members:
                raise RuleError("'of' matches no names")
            return ("of", quant, members)
        if t in ("and", "or", "not", ")", ","):
            raise RuleError(f"unexpected {t!r}")
        if t not in self.names:
            raise RuleError(f"unknown name {t!r}")
        return ("name", t)

    def expand(self, m):
        if m.endswith("*"):
            return [x for x in self.names if x.startswith(m[:-1])]
        if m not in self.names:
            raise RuleError(f"unknown name {m!r}")
        return [m]


def _eval(node, truth):
    k = node[0]
    if k == "name":
        return truth[node[1]]
    if k == "not":
        return not _eval(node[1], truth)
    if k == "and":
        return _eval(node[1], truth) and _eval(node[2], truth)
    if k == "or":
        return _eval(node[1], truth) or _eval(node[2], truth)
    vals = [truth[m] for m in node[2]]
    q = node[1]
    need = len(vals) if q == "all" else 1 if q == "any" else int(q)
    return sum(vals) >= need


# ---------- Sigma subset ----------

REQUIRED = ("title", "logsource", "detection")


def _norm(v):
    return str(v).lower()


def _field_match(event, key, value):
    field, *mods = key.split("|")
    allm = "all" in mods
    mods = [m for m in mods if m != "all"]
    if len(mods) > 1 or (mods and mods[0] not in ("contains", "startswith", "endswith")):
        raise RuleError(f"unsupported modifier in {key!r}")
    if field not in event:
        return False
    have = _norm(event[field])
    vals = value if isinstance(value, list) else [value]
    if not vals or any(isinstance(v, (dict, list)) or v is None for v in vals):
        raise RuleError(f"unsupported value for {key!r}")

    def one(v):
        want = _norm(v)
        if not mods:
            return have == want
        if mods[0] == "contains":
            return want in have
        if mods[0] == "startswith":
            return have.startswith(want)
        return have.endswith(want)
    return all(one(v) for v in vals) if allm else any(one(v) for v in vals)


def sigma_validate(doc):
    """Shape check. Returns the (selections, condition) pair or raises RuleError."""
    if not isinstance(doc, dict):
        raise RuleError("rule is not a mapping")
    for k in REQUIRED:
        if k not in doc or doc[k] in (None, "", {}, []):
            raise RuleError(f"missing key {k}")
    if not isinstance(doc["title"], str):
        raise RuleError("title must be text")
    if not isinstance(doc["logsource"], dict):
        raise RuleError("logsource must be a mapping")
    det = doc["detection"]
    if not isinstance(det, dict) or not isinstance(det.get("condition"), str) or not det["condition"].strip():
        raise RuleError("detection needs a condition string")
    sels = {k: v for k, v in det.items() if k != "condition"}
    if not sels:
        raise RuleError("detection has no selection")
    for name, body in sels.items():
        if not isinstance(body, dict) or not body:
            raise RuleError(f"selection {name} must be a field mapping")
    return sels, det["condition"]


def sigma_fields(doc):
    sels, _ = sigma_validate(doc)
    return {k.split("|")[0] for body in sels.values() for k in body}


def sigma_match(doc, event):
    sels, cond = sigma_validate(doc)
    tree = _Cond(cond, list(sels)).parse()
    truth = {name: all(_field_match(event, k, v) for k, v in body.items()) for name, body in sels.items()}
    return _eval(tree, truth)


def sigma_check(text, positives, negatives):
    """Parse YAML text, validate, run against events. Returns (ok, detail). Never raises."""
    try:
        doc = minyaml.parse(text)
        fields = sigma_fields(doc)
        pos_keys = set().union(*[set(e) for e in positives]) if positives else set()
        missing = sorted(f for f in fields if f not in pos_keys)
        pos_hit = [sigma_match(doc, e) for e in positives]
        neg_hit = [sigma_match(doc, e) for e in negatives]
    except (minyaml.YamlError, RuleError) as e:
        return False, {"error": str(e)[:120]}
    ok = all(pos_hit) and not any(neg_hit) and not missing
    return ok, {"pos_hit": sum(pos_hit), "pos_n": len(pos_hit), "neg_hit": sum(neg_hit), "neg_n": len(neg_hit),
                "unknown_fields": missing}


# ---------- YARA-style subset ----------

STR_RE = re.compile(r'^\s*(\$[A-Za-z_]\w*)\s*=\s*"((?:[^"\\]|\\.)*)"\s*((?:nocase|ascii)(?:\s+(?:nocase|ascii))*)?\s*$')
ESC = {"n": "\n", "t": "\t", "\\": "\\", '"': '"'}


def _unescape(s):
    out, i = "", 0
    while i < len(s):
        if s[i] == "\\":
            if i + 1 >= len(s) or s[i + 1] not in ESC:
                raise RuleError("bad escape in string")
            out += ESC[s[i + 1]]
            i += 2
        else:
            out += s[i]
            i += 1
    return out


def yara_parse(text):
    """Return (strings{name:(value,nocase)}, condition_text). Raises RuleError."""
    t = text.strip()
    if len(t) > 8000:
        raise RuleError("rule too long")
    m = re.match(r"rule\s+[A-Za-z_]\w*\s*(?::\s*[\w ]+)?\{(.*)\}\s*$", t, re.S)
    if not m:
        raise RuleError("not a single rule block")
    body = m.group(1)
    sec = re.split(r"^\s*(meta|strings|condition)\s*:\s*$", body, flags=re.M)
    parts = {}
    for j in range(1, len(sec) - 1, 2):
        if sec[j] in parts:
            raise RuleError(f"duplicate section {sec[j]}")
        parts[sec[j]] = sec[j + 1]
    if "strings" not in parts or "condition" not in parts:
        raise RuleError("needs strings and condition sections")
    strings = {}
    for line in parts["strings"].splitlines():
        if not line.strip():
            continue
        sm = STR_RE.match(line)
        if not sm:
            raise RuleError(f"bad string line {line.strip()[:40]!r}")
        name, val, mods = sm.group(1), _unescape(sm.group(2)), (sm.group(3) or "")
        if name in strings:
            raise RuleError(f"duplicate string {name}")
        if val == "":
            raise RuleError("empty string")
        strings[name] = (val, "nocase" in mods.split())
    if not strings:
        raise RuleError("no strings")
    cond = parts["condition"].strip()
    if not cond:
        raise RuleError("empty condition")
    return strings, cond


def yara_match(strings, cond, sample):
    tree = _Cond(cond, list(strings)).parse()
    truth = {}
    for name, (val, nocase) in strings.items():
        truth[name] = (val.lower() in sample.lower()) if nocase else (val in sample)
    return _eval(tree, truth)


def yara_check(text, positives, negatives):
    try:
        strings, cond = yara_parse(text)
        pos_hit = [yara_match(strings, cond, s) for s in positives]
        neg_hit = [yara_match(strings, cond, s) for s in negatives]
    except RuleError as e:
        return False, {"error": str(e)[:120]}
    ok = all(pos_hit) and not any(neg_hit)
    return ok, {"pos_hit": sum(pos_hit), "pos_n": len(pos_hit), "neg_hit": sum(neg_hit), "neg_n": len(neg_hit)}
