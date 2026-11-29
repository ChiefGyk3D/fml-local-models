# SPDX-License-Identifier: GPL-3.0-or-later
"""A small strict YAML-subset parser. Standard library only. Nothing in the input is ever executed.

Accepted: block mappings, block sequences of scalars, nested to any shallow depth (capped), flow lists of
scalars, plain, single-quoted and double-quoted scalars, | and > block scalars, # comments, one leading ---.
Rejected with YamlError: tabs, duplicate keys, anchors, aliases, tags, merge keys, flow mappings, lists of
mappings, multiple documents, bad indentation, input over 64 KiB or nested deeper than 12 levels.
"""

import json
import re

MAX_BYTES = 65536
MAX_DEPTH = 12
INT_RE = re.compile(r"[-+]?\d+$")
FLOAT_RE = re.compile(r"[-+]?\d+\.\d+$")
KEY_IN_ITEM = re.compile(r"""^[^'"\s\[{][^:]*:(?:\s|$)""")


class YamlError(ValueError):
    pass


def _strip_comment(s):
    q = None
    prev = " "
    for i, ch in enumerate(s):
        if q:
            if ch == q and not (q == '"' and prev == "\\"):
                q = None
        elif ch in "'\"" and (i == 0 or prev in " [,:"):
            q = ch
        elif ch == "#" and prev in " \t":
            return s[:i].rstrip()
        prev = ch
    return s.rstrip()


def _scalar(tok, lineno):
    tok = tok.strip()
    if tok == "":
        return None
    c = tok[0]
    if c in "&*!":
        raise YamlError(f"line {lineno}: anchors, aliases and tags are not allowed")
    if c == "{":
        raise YamlError(f"line {lineno}: flow mappings are not allowed")
    if c == "[":
        if not tok.endswith("]"):
            raise YamlError(f"line {lineno}: unterminated flow list")
        return [_scalar(p, lineno) for p in _split_flow(tok[1:-1], lineno)]
    if c == '"':
        if len(tok) < 2 or not tok.endswith('"'):
            raise YamlError(f"line {lineno}: bad double-quoted scalar")
        try:
            return json.loads(tok)
        except ValueError:
            raise YamlError(f"line {lineno}: bad escape in double-quoted scalar")
    if c == "'":
        if len(tok) < 2 or not tok.endswith("'"):
            raise YamlError(f"line {lineno}: bad single-quoted scalar")
        body = tok[1:-1]
        if re.search(r"(?<!')'(?!')", body.replace("''", "")):
            raise YamlError(f"line {lineno}: stray quote in single-quoted scalar")
        return body.replace("''", "'")
    if tok in ("true", "false"):
        return tok == "true"
    if tok in ("null", "~"):
        return None
    if INT_RE.match(tok):
        return int(tok)
    if FLOAT_RE.match(tok):
        return float(tok)
    return tok


def _split_flow(body, lineno):
    parts, cur, q = [], "", None
    for ch in body:
        if q:
            cur += ch
            if ch == q:
                q = None
        elif ch in "'\"":
            q = ch
            cur += ch
        elif ch == ",":
            parts.append(cur)
            cur = ""
        elif ch in "[]{}":
            raise YamlError(f"line {lineno}: nested flow collections are not allowed")
        else:
            cur += ch
    if q:
        raise YamlError(f"line {lineno}: unterminated quote in flow list")
    if cur.strip() or parts:
        parts.append(cur)
    return [p for p in parts if p.strip() != ""]


def _split_key(content, lineno):
    """Return (key, rest) for 'key: rest' or 'key:'. The key may be quoted."""
    if content[0] in "'\"":
        q = content[0]
        j = 1
        while j < len(content) and content[j] != q:
            j += 1
        if j >= len(content) or content[j + 1:j + 2] != ":":
            raise YamlError(f"line {lineno}: expected a mapping key")
        return content[1:j], content[j + 2:].strip()
    m = re.match(r"([^:]+?):(?:\s+(.*)|)$", content)
    if not m:
        raise YamlError(f"line {lineno}: expected 'key: value'")
    return m.group(1).strip(), (m.group(2) or "").strip()


class _Parser:
    def __init__(self, text):
        if len(text.encode("utf-8", "replace")) > MAX_BYTES:
            raise YamlError("input too large")
        raw = text.replace("\r\n", "\n").split("\n")
        self.raw = raw
        self.lines = []  # (indent, content, lineno)
        started = False
        for n, line in enumerate(raw, 1):
            if "\t" in line[:len(line) - len(line.lstrip())]:
                raise YamlError(f"line {n}: tab in indentation")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if line.strip() == "---" and not started:
                started = True
                continue
            if line.strip() in ("---", "...") or line.startswith("--- "):
                raise YamlError(f"line {n}: multiple documents are not allowed")
            started = True
            indent = len(line) - len(line.lstrip(" "))
            self.lines.append((indent, line.strip(), n))
        self.i = 0

    def peek(self):
        return self.lines[self.i] if self.i < len(self.lines) else None

    def block(self, indent, depth):
        if depth > MAX_DEPTH:
            raise YamlError("nested too deeply")
        ind, content, n = self.peek()
        if ind != indent:
            raise YamlError(f"line {n}: bad indentation")
        if content == "-" or content.startswith("- "):
            return self.sequence(indent, depth)
        return self.mapping(indent, depth)

    def sequence(self, indent, depth):
        out = []
        while True:
            p = self.peek()
            if p is None or p[0] < indent:
                return out
            ind, content, n = p
            if ind != indent:
                raise YamlError(f"line {n}: bad indentation")
            if not (content == "-" or content.startswith("- ")):
                return out
            item = _strip_comment(content[1:].strip())
            if KEY_IN_ITEM.match(item) and item[0] not in "[":
                raise YamlError(f"line {n}: lists of mappings are not supported")
            if item == "":
                raise YamlError(f"line {n}: empty list item")
            self.i += 1
            out.append(_scalar(item, n))

    def mapping(self, indent, depth):
        out = {}
        while True:
            p = self.peek()
            if p is None or p[0] < indent:
                return out
            ind, content, n = p
            if ind != indent:
                raise YamlError(f"line {n}: bad indentation")
            if content == "-" or content.startswith("- "):
                raise YamlError(f"line {n}: list item where a key was expected")
            key, rest = _split_key(content, n)
            if key == "<<":
                raise YamlError(f"line {n}: merge keys are not allowed")
            if key in out:
                raise YamlError(f"line {n}: duplicate key {key!r}")
            self.i += 1
            rest = _strip_comment(rest) if rest[:1] not in ("|", ">") else rest
            if rest[:1] in ("|", ">") and re.match(r"[|>][+-]?$", rest.split("#")[0].strip()):
                out[key] = self.block_scalar(indent, rest[0], n)
            elif rest == "":
                nxt = self.peek()
                if nxt and nxt[0] > indent:
                    out[key] = self.block(nxt[0], depth + 1)
                elif nxt and nxt[0] == indent and (nxt[1] == "-" or nxt[1].startswith("- ")):
                    out[key] = self.sequence(indent, depth + 1)
                else:
                    out[key] = None
            else:
                out[key] = _scalar(rest, n)

    def block_scalar(self, indent, style, n):
        lines = []
        base = None
        # collect raw lines after line n that are blank or indented deeper than the key
        idx = n  # raw index of the next line (n is 1-based)
        while idx < len(self.raw):
            line = self.raw[idx]
            if line.strip() == "":
                lines.append("")
                idx += 1
                continue
            ind = len(line) - len(line.lstrip(" "))
            if ind <= indent:
                break
            if base is None:
                base = ind
            lines.append(line[base:] if ind >= base else line.lstrip())
            idx += 1
        while lines and lines[-1] == "":
            lines.pop()
        # skip parsed lines consumed by the block scalar
        while self.i < len(self.lines) and self.lines[self.i][2] <= idx:
            self.i += 1
        return ("\n".join(lines) + "\n") if style == "|" else " ".join(lines)


def parse(text):
    """Parse a YAML-subset document into a dict. Raises YamlError."""
    if not isinstance(text, str):
        raise YamlError("not text")
    p = _Parser(text)
    if not p.lines:
        raise YamlError("empty document")
    first = p.lines[0]
    doc = p.block(first[0], 0)
    if p.i != len(p.lines):
        raise YamlError(f"line {p.lines[p.i][2]}: unexpected content")
    if not isinstance(doc, dict):
        raise YamlError("top level must be a mapping")
    return doc
