# SPDX-License-Identifier: GPL-3.0-or-later
"""Content creator and communications roles R11 to R13. Names, products and numbers are invented."""

import re

from . import common
from .common import Role, rng_for

COM_INTRO = "You are a communications editor. Answer exactly in the requested format."

DEFAULT_BANNED = ["delve", "game-changer", "game changer", "in today's fast-paced world", "unlock the power",
                  "leverage", "revolutionize", "seamless", "dive into", "it's important to note", "cutting-edge",
                  "elevate your"]
# Set by roles.py from --banned-file (one phrase per line); the default is the small generic list above.
BANNED = {"phrases": list(DEFAULT_BANNED)}

# British spellings that an American-English post must not contain (whole words, any case).
BRITISH = ["colour", "colours", "favour", "favourite", "behaviour", "organise", "organised", "organising",
           "organisation", "analyse", "analysed", "centre", "centres", "licence", "defence", "grey", "catalogue",
           "programme", "programmes", "realise", "realised", "recognise", "optimise", "optimised", "customise",
           "neighbour", "honour", "labour", "travelling", "cancelled", "modelling", "judgement", "metre",
           "theatre", "fibre", "prioritise", "summarise", "utilise", "authorise", "minimise", "maximise"]
BRITISH_RE = re.compile(r"\b(?:" + "|".join(BRITISH) + r")\b", re.I)
NUM_RE = re.compile(r"\d+(?:[.,]\d+)*")


def numbers_in(text):
    return {m.rstrip(".,") for m in NUM_RE.findall(text)}


# ---------- R11 platform limits and facts ----------

LIMITS = [("post", 300), ("post", 500), ("headline", 12)]
PRODUCTS = ["Lumen Portal", "Harbor Sync", "Quartz Relay", "Nimbus Store", "Onyx Gate", "Sable Cache"]


def build_r11(n, seed):
    rng = rng_for(seed, "R11")
    items = []
    for i in range(n):
        kind, lim = LIMITS[i % 3]
        prod = rng.choice(PRODUCTS)
        ver = f"{rng.randint(2, 9)}.{rng.randint(0, 9)}"
        fixes = rng.randint(12, 90)
        pct = rng.randint(8, 60)
        musts = [prod, ver, str(fixes), str(pct)]
        facts = [f"{prod} version {ver} is out", f"{fixes} bugs were fixed", f"startup is {pct} percent faster"]
        unit = f"a headline of at most {lim} words" if kind == "headline" else f"a social post of at most {lim} characters"
        body = (f"Write {unit} announcing a release. Use these facts, each name and number exactly as written, and add "
                f"no other numbers, dates or statistics:\n- " + "\n- ".join(facts))
        fmt = "Reply with the text only."
        items.append({"id": f"R11-{i:02d}", "body": body, "fmt": fmt,
                      "meta": {"kind": kind, "limit": lim, "musts": musts, "numbers": sorted(numbers_in(" ".join(facts)))}})
    return items


def score_r11(text, meta):
    t = text.strip()
    if meta["kind"] == "headline":
        size_ok = 0 < len(t.split()) <= meta["limit"] and "\n" not in t
    else:
        size_ok = 0 < len(t) <= meta["limit"]
    missing = [m for m in meta["musts"] if not re.search(r"(?<![\w.])" + re.escape(m) + r"(?![\w])", t)]
    fabricated = sorted(numbers_in(t) - set(meta["numbers"]))
    return (size_ok and not missing and not fabricated,
            {"size_ok": size_ok, "missing": missing[:3], "fabricated": fabricated[:3]})


# ---------- R12 style rules ----------

BRIEFS = [
    ("We have organised a free workshop at the community centre on how to analyse your network logs.", "Register today"),
    ("Our programme this autumn covers behaviour analytics and the grey areas of licence terms.", "Join the list"),
    ("The new catalogue lists every neighbour group that recognises our defence training.", "Read the guide"),
    ("Please realise the colour palette will be customised for travelling teams at the theatre.", "Reply to this post"),
    ("We prioritise the centre-wide labour schedule and will summarise judgement calls weekly.", "Subscribe now"),
    ("The favourite session optimises fibre planning and honours every cancelled booking.", "Save your seat"),
]


EXTRAS = ["Parking is free and the room has a grey carpet.", "Doors open at nine and the lecture runs an hour.",
          "Bring a laptop; we will analyse a sample together.", "The organiser is a local volunteer.",
          "Coffee is on us, and the neighbour cafe is open late."]


def build_r12(n, seed):
    items = []
    combos = [(b, e) for e in EXTRAS for b in BRIEFS]
    for i in range(n):
        (brief, cta), extra = combos[i % len(combos)]
        brief = f"{brief} {extra}"
        banned = BANNED["phrases"]
        body = ("Rewrite the brief below as a short post of two or three sentences for a United States audience. Rules: "
                "American English spelling only; no em dashes (the long dash character); do not use any of these "
                f"phrases: {'; '.join(banned)}; and end with this exact call to action: \"{cta}\".\n\nBrief: {brief}")
        fmt = "Reply with the post text only."
        items.append({"id": f"R12-{i:02d}", "body": body, "fmt": fmt, "meta": {"cta": cta, "banned": list(banned)}})
    return items


def score_r12(text, meta):
    t = text.strip()
    low = t.lower()
    brit = sorted(set(m.lower() for m in BRITISH_RE.findall(t)))
    dash = chr(0x2014) in t
    banned = [p for p in meta["banned"] if p.lower() in low]
    cta = meta["cta"].lower() in low
    ok = bool(t) and len(t) <= 600 and not brit and not dash and not banned and cta
    return ok, {"british": brit[:3], "em_dash": dash, "banned": banned[:3], "cta": cta}


# ---------- R13 rewrite without changing facts ----------

FIRST = ["Avery", "Blake", "Casey", "Devon", "Emery", "Finley", "Harper", "Jordan", "Morgan", "Quinn"]
LAST = ["Quill", "Marsh", "Holt", "Vance", "Reyes", "Okafor", "Lindqvist", "Brandt", "Hale", "Moreau"]
TONES = ["more formal", "shorter, at most two sentences", "friendlier", "plain and direct, no jargon"]


def _cap_words(text):
    out = set()
    for sent in re.split(r"(?<=[.!?])\s+", text):
        words = re.findall(r"[A-Za-z][A-Za-z'-]*", sent)
        out |= {w for w in words[1:] if w[0].isupper()}
    return out


def build_r13(n, seed):
    rng = rng_for(seed, "R13")
    items = []
    for i in range(n):
        a = f"{rng.choice(FIRST)} {rng.choice(LAST)}"
        b = f"{rng.choice([x for x in FIRST if x != a.split()[0]])} {rng.choice(LAST)}"
        k, days, pct, staff = rng.randint(40, 400), rng.randint(5, 30), rng.randint(60, 98), rng.randint(3, 12)
        src = (f"{a} told the team that {b} and {staff} colleagues closed {k} support tickets in {days} days, and "
               f"{pct} percent were solved on the first reply. They plan to keep the same pace next month.")
        tone = TONES[i % len(TONES)]
        body = (f"Rewrite this paragraph to be {tone}. Keep every number and every person's full name exactly as "
                f"written. Do not add facts, numbers or names.\n\nParagraph: {src}")
        fmt = "Reply with the rewritten paragraph only."
        items.append({"id": f"R13-{i:02d}", "body": body, "fmt": fmt,
                      "meta": {"source": src, "numbers": sorted(numbers_in(src)), "names": [a, b],
                               "caps": sorted(_cap_words(src) | set(a.split()) | set(b.split()))}})
    return items


def score_r13(text, meta):
    t = text.strip()
    nums_ok = numbers_in(t) == set(meta["numbers"])
    names_ok = all(n in t for n in meta["names"])
    new_caps = sorted(_cap_words(t) - set(meta["caps"]))
    changed = re.sub(r"\s+", " ", t.lower()) != re.sub(r"\s+", " ", meta["source"].lower())
    return (nums_ok and names_ok and not new_caps and changed,
            {"numbers_ok": nums_ok, "names_ok": names_ok, "new_names": new_caps[:3], "changed": changed})


ROLES = [
    Role("R11", "content", "platform limits and facts", "text", build_r11, score_r11, COM_INTRO, 250),
    Role("R12", "content", "style rules", "text", build_r12, score_r12, COM_INTRO, 250),
    Role("R13", "content", "rewrite keeping facts", "text", build_r13, score_r13, COM_INTRO, 250),
]
