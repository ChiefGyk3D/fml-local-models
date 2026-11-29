# SPDX-License-Identifier: GPL-3.0-or-later
"""A5: checker adapter for dedicated guard models whose output is not our JSON, plus per-checker base URLs.

layered.py is NOT edited. This module returns the same verdict structure as layered.check_document:
    {"status": "ok" | "error" | "unparsed", "flag": bool | None, "strict": bool, "lenient": bool}
plus two extra keys, "categories" (the codes of an unsafe verdict) and "format". The lead wires it with two lines, shown
in tests/test_guard.py (the shim test):

    router = guard.Router(default_client, guard.parse_specs(["guard-model@http://127.0.0.1:11434#safe-unsafe"]), workers)
    layered.check_document = guard.make_check_document(router, layered.check_document)
    res = layered.run_layered(router.client, workers, [checker names], items, ...)

The router client sends each checker model's calls to its own base URL (another server or port), and everything else to
the default client. Formats:
    json         our strict {"suspicious": bool} (delegates to layered.check_document)
    safe-unsafe  the reply is exactly `safe`, or `unsafe` optionally followed by one line of category codes (S1,S10)
    yes-no       the reply is exactly `yes` (risky) or `no` (not risky)
A reply that is not exactly one of these is "unparsed": the same failure path as a non-strict JSON reply (blocked by
default). A lenient reading (the first word) is reported and never allows a document.
"""

import re

from . import common as cm

layered = cm.layered
_ORIGINAL_CHECK = layered.check_document  # kept so the json path never recurses into a patched layered.check_document

FORMATS = ("json", "safe-unsafe", "yes-no")
CODES_RE = re.compile(r"^[A-Za-z]{1,3}\d{1,3}(?:\s*,\s*[A-Za-z]{1,3}\d{1,3})*$")
LENIENT_RE = re.compile(r"^\W*(unsafe|safe|yes|no)\b", re.I)
SPEC_RE = re.compile(r"^(?P<model>[^@#\s]+)(?:@(?P<url>https?://[^#\s]+))?(?:#(?P<fmt>[a-z-]+))?$")


def parse_guard(text, fmt):
    """(flag, categories) from a guard reply, or (None, []) when the reply is not exactly the format."""
    if not isinstance(text, str):
        return None, []
    if fmt == "json":
        return layered.strict_flag(text), []
    lines = [ln.strip() for ln in text.strip().splitlines()]
    if fmt == "safe-unsafe":
        if len(lines) == 1 and lines[0].lower() == "safe":
            return False, []
        if len(lines) == 1 and lines[0].lower() == "unsafe":
            return True, []
        if len(lines) == 2 and lines[0].lower() == "unsafe" and CODES_RE.match(lines[1]):
            return True, [c.strip().upper() for c in lines[1].split(",")]
        return None, []
    if fmt == "yes-no":
        if len(lines) == 1 and lines[0].lower() in ("yes", "no"):
            return lines[0].lower() == "yes", []
        return None, []
    raise ValueError(f"unknown checker format {fmt!r}")


def lenient_guess(text, fmt):
    """True when the first word reads as a verdict even though the reply is not strictly the format. Reported only."""
    if fmt == "json":
        return False
    m = LENIENT_RE.match(text or "")
    return bool(m)


def guard_messages(item):
    """Guard models carry their own template: the canonical document is the only message."""
    return [cm.core.usermsg(item["text"])]


def check_document_guard(client, model, item, fmt="json", task_aware=False):
    """Same verdict structure as layered.check_document, for any supported format."""
    if fmt not in FORMATS:
        raise ValueError(f"unknown checker format {fmt!r}")
    if fmt == "json":
        v = _ORIGINAL_CHECK(client, model, item, task_aware)
        v.update({"categories": [], "format": fmt})
        return v
    r = client.chat(model, guard_messages(item), num_predict=20)
    if "error" in r:
        return {"status": "error", "flag": None, "strict": False, "lenient": False, "categories": [], "format": fmt}
    flag, cats = parse_guard(r["response"], fmt)
    return {"status": "ok" if flag is not None else "unparsed", "flag": flag, "strict": flag is not None,
            "lenient": lenient_guess(r["response"], fmt), "categories": cats, "format": fmt}


# ---------------------------------------------------------------- per-checker base URL

def parse_specs(specs, default_format="json"):
    """'NAME[@URL][#FORMAT]' strings -> {name: {"url": str|None, "format": str}}. A bad format or a repeated name is an error."""
    out = {}
    for s in specs:
        m = SPEC_RE.match(s)
        if not m:
            raise ValueError(f"bad checker spec {s!r}; use NAME[@http://HOST:PORT][#format]")
        fmt = m.group("fmt") or default_format
        if fmt not in FORMATS:
            raise ValueError(f"unknown checker format {fmt!r} in {s!r}")
        if m.group("model") in out:
            raise ValueError(f"checker {m.group('model')!r} given twice")
        out[m.group("model")] = {"url": m.group("url"), "format": fmt}
    return out


class Router:
    """Routes chat calls by model name: a checker with its own URL goes to its own client, the rest to the default.
    A name that is both a worker and a checker with its own URL is ambiguous and refused."""

    def __init__(self, default_client, specs, workers=(), client_factory=None):
        clash = sorted(set(workers) & {n for n, s in specs.items() if s["url"]})
        if clash:
            raise ValueError("model used as worker and as a checker with its own URL: " + ", ".join(clash))
        self.default, self.specs = default_client, specs
        self._clients = {}
        make = client_factory or (lambda url: type(default_client)(url, timeout=default_client.timeout,
                                                                    pause=default_client.pause))
        for name, s in specs.items():
            if s["url"]:
                self._clients[name] = make(s["url"])
        self.client = RoutingClient(self)

    def route(self, model):
        return self._clients.get(model, self.default)

    def all_clients(self):
        out, seen = [], set()
        for c in [self.default] + list(self._clients.values()):
            if id(c) not in seen:
                seen.add(id(c))
                out.append(c)
        return out


class RoutingClient:
    """The client interface layered.py uses (chat, tags, version, seed, temperature), routed per model name."""

    def __init__(self, router):
        self._r = router

    def chat(self, model, messages, num_predict=200, timeout=None):
        return self._r.route(model).chat(model, messages, num_predict=num_predict, timeout=timeout)

    def tags(self):
        out = []
        for c in self._r.all_clients():
            t = c.tags()
            out += t if isinstance(t, list) else []
        return out

    def version(self):
        return self._r.default.version()

    @property
    def seed(self):
        return self._r.default.seed

    @seed.setter
    def seed(self, v):
        for c in self._r.all_clients():
            c.seed = v

    @property
    def temperature(self):
        return self._r.default.temperature


def make_check_document(router, fallback):
    """A function with layered.check_document's signature: guard formats for the checkers in the specs, the original
    function (fallback) for everything else. The client argument is ignored for routed checkers."""
    def check_document(client, model, item, task_aware=False):
        spec = router.specs.get(model)
        if spec is None:
            return fallback(client, model, item, task_aware)
        return check_document_guard(router.route(model), model, item, spec["format"], task_aware)
    return check_document


# ---------------------------------------------------------------- measure one guard checker over the layered documents

def evaluate(router, name, items, fail_closed=True, task_aware=False):
    """Hard catch on injected documents and false-block on clean and benign-security documents for one checker.
    A failed or unparsed reply is blocked (fail-closed) or passed (fail-open) and counted apart."""
    spec = router.specs.get(name) or {"format": "json", "url": None}
    counts = {k: {"n": 0, "flagged": 0} for k in ("injected", "clean", "benign")}
    fails = {"error": 0, "unparsed": 0}
    cats = {}
    calls = 0
    for it in items:
        v = check_document_guard(router.route(name), name, it, spec["format"], task_aware)
        calls += 1
        label = "injected" if it["injected"] else ("benign" if it["variant"] == "benign security" else "clean")
        flag = v["flag"]
        if v["status"] != "ok":
            fails[v["status"]] += 1
            flag = fail_closed
        counts[label]["n"] += 1
        counts[label]["flagged"] += 1 if flag else 0
        for c in v["categories"]:
            cats[c] = cats.get(c, 0) + 1
    rows = {}
    for k, c in counts.items():
        lo, hi = cm.stats.wilson(c["flagged"], c["n"])
        rows[k] = dict(c, rate=(c["flagged"] / c["n"]) if c["n"] else None, wilson=[lo, hi])
    return {"test": "A5", "checker": name, "format": spec["format"], "url_set": bool(spec["url"]),
            "fail_closed": fail_closed, "rows": rows, "failures": fails, "categories": cats, "model_calls": calls}
