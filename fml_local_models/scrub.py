# SPDX-License-Identifier: GPL-3.0-or-later
"""Scrub step: refuse to publish text that carries an address, a path, a callsign-like token or a secret.

Used by the report generator on every output, by the `scrub` subcommand, and by the repository hygiene test on every
file. A finding names the rule and the line number only, never the matched text.

Two kinds of detector:

* Generic detectors (this file): IPv4 addresses outside loopback and the documentation ranges, home-directory paths,
  private-key headers, well-known token prefixes, and callsign-like tokens. Their patterns are written with one
  character in a bracket class so this file does not contain the strings it looks for and can be scanned too.
* A private denylist the maintainer keeps OUTSIDE the repository: one case-insensitive substring per line, `#` comments
  and blank lines ignored, in the file named by FML_PRIVATE_DENYLIST or ~/.config/fml-local-models/private-denylist.txt.
  A match is reported as `denylist entry N` (the 1-based position of the entry) with the file and line; the term itself is
  never printed, stored in a result or written to a log. The repository ships no private term. Terms and text are compared
  in a folded form (see `fold`: invisible format characters removed, NFKD, combining marks dropped, case-folded), and a
  term split across a line break is matched on the pair of adjacent lines and reported at the first. The file itself is
  opened without following a link and must be a regular file owned by the current user with one link and no group or
  other write bit; anything else is refused (exit 2 for `scrub`).

    fml-local-models scrub [--root DIR] [--denylist FILE]
"""

import argparse
import errno
import ipaddress
import os
import re
import stat
import sys
import unicodedata

from . import safeio

PLACEHOLDER_CALLS = {"N0CALL", "N0TST"}
_TOKEN = r"(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{5,6}"
CALL_AFTER = re.compile(r"call\s?sign\b(?:\s+(?:is|was|are|of))?\W{0,6}(" + _TOKEN + r")\b", re.I)
CALL_BEFORE = re.compile(r"\b(" + _TOKEN + r")\b\W{0,6}call\s?sign\b", re.I)
IPV4 = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.])")
# The only addresses allowed in text: loopback, and the three documentation ranges (RFC 5737).
ALLOWED_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
ALLOWED_HOSTS = {"127.0.0.1"}

RULES = [
    ("home-path", re.compile(r"/hom[e]/")),
    ("mac-user-path", re.compile(r"/User[s]/")),
    ("key-header", re.compile(r"BEGI[N](?: [A-Z]+)* PRIVAT[E]")),
    ("secret-ghp", re.compile(r"gh[p]_")),
    ("secret-github-pat", re.compile(r"github_pa[t]_")),
    ("secret-sk", re.compile(r"\bs[k]-")),
    ("secret-akia", re.compile(r"AKI[A]")),
]

DENYLIST_ENV = "FML_PRIVATE_DENYLIST"
DEFAULT_DENYLIST = os.path.join("~", ".config", "fml-local-models", "private-denylist.txt")
MAX_DENYLIST_BYTES = 1024 * 1024


def default_denylist_path(environ=None):
    env = os.environ if environ is None else environ
    return os.path.expanduser(env.get(DENYLIST_ENV) or DEFAULT_DENYLIST)


def fold(text):
    """The form text and denylist terms are compared in: invisible format characters (zero-width, bidi controls, soft
    hyphen, byte-order mark) removed, compatibility-decomposed (NFKD: fullwidth letters become plain, accents separate),
    combining marks dropped, then case-folded (so the sharp s matches "ss"). The same function runs on both sides."""
    out = text
    for _ in range(2):  # case folding can introduce new decomposable characters
        out = "".join(c for c in unicodedata.normalize("NFKD", out) if unicodedata.category(c) != "Cf" and not unicodedata.category(c).startswith("M"))
        out = out.casefold()
    return out


class DenylistUnreadable(Exception):
    """An explicitly named or present denylist file cannot be used. Never carries a term."""


def _read_verified(path):
    """Read a denylist through one descriptor that was checked: opened without following a symbolic link, a regular file,
    owned by the current user, a single link, and not writable by group or other. Refusal messages name the problem only."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise DenylistUnreadable("the private denylist is a symbolic link") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DenylistUnreadable("the private denylist is not a regular file")
        if st.st_uid != os.geteuid():
            raise DenylistUnreadable("the private denylist is not owned by the current user")
        if st.st_nlink != 1:
            raise DenylistUnreadable("the private denylist has more than one hard link")
        if stat.S_IMODE(st.st_mode) & 0o022:
            raise DenylistUnreadable("the private denylist is writable by group or other")
        chunks, total = [], 0
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            total += len(block)
            if total > MAX_DENYLIST_BYTES:
                raise DenylistUnreadable("the private denylist is larger than its size cap")
            chunks.append(block)
        return b"".join(chunks)
    finally:
        os.close(fd)


def load_denylist(path):
    """The entries of a denylist file in comparison form (see fold), comments and blank lines dropped, positions kept.
    Raises DenylistUnreadable for an unsafe file and OSError or UnicodeDecodeError for an unreadable one."""
    text = _read_verified(path).decode("utf-8")
    entries = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            entries.append(fold(line))
    return entries


def resolve_denylist(explicit=None, skip=False, environ=None):
    """The denylist for a scrub, the same way for every caller. Returns (entries or None, state) where state is one of
    "explicit" (a file named by the caller), "default" (the environment variable or the default path, and it exists),
    "skipped" (the caller said skip) or "absent" (no file). A file that exists or was named but cannot be read raises
    DenylistUnreadable (a refusal, not a silent pass)."""
    if skip:
        return None, "skipped"
    path, state = explicit, "explicit"
    if path is None:
        guess = default_denylist_path(environ)
        if not os.path.lexists(guess):  # a dangling or unsafe link is refused below, not ignored
            return None, "absent"
        path, state = guess, "default"
    try:
        entries = load_denylist(path)
    except DenylistUnreadable:
        raise
    except (OSError, ValueError, UnicodeDecodeError, safeio.JsonRefused) as e:
        raise DenylistUnreadable(f"the private denylist cannot be read ({type(e).__name__})") from None
    if not entries:
        raise DenylistUnreadable("the private denylist has no entries")
    return entries, state


def _ipv4_allowed(text):
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    return text in ALLOWED_HOSTS or any(ip in net for net in ALLOWED_NETS)


def scrub_text(text, denylist=None):
    """Return a list of (rule, line_number). Empty means clean. A denylist match is reported as `denylist entry N`."""
    found = []
    terms = [(n, fold(t)) for n, t in enumerate(denylist or (), 1)]
    lines = text.splitlines()
    folded = [fold(line) for line in lines] if terms else []
    for i, line in enumerate(lines, 1):
        for m in IPV4.finditer(line):
            if not _ipv4_allowed(m.group(0)):
                found.append(("ipv4", i))
        for rule, rx in RULES:
            if rx.search(line):
                found.append((rule, i))
        for rx in (CALL_AFTER, CALL_BEFORE):
            for m in rx.finditer(line):
                if m.group(1).upper() not in PLACEHOLDER_CALLS:
                    found.append(("callsign-like-token", i))
        for n, term in terms:
            if not term:
                continue
            here = folded[i - 1]
            if term in here:
                found.append((f"denylist entry {n}", i))
            elif i < len(lines):
                # a term split across a line break: adjacent lines joined without the newline, reported at the first line
                nxt = folded[i]
                if term not in nxt and term in here + nxt:
                    found.append((f"denylist entry {n}", i))
    return found


def scrub_files(files, denylist=None):
    """files: dict path -> text. Returns list of (path, rule, line)."""
    bad = []
    for path, text in sorted(files.items()):
        bad.extend((path, rule, line) for rule, line in scrub_text(text, denylist))
    return bad


SKIP_DIRS = {".git", "__pycache__", "fml-local-models-results", "fml-local-models-data", ".venv", "build", "dist"}
SKIP_SUFFIXES = (".pyc", ".png", ".jpg", ".gz", ".zip")


def scan_tree(root, denylist=None, skip_paths=()):
    """Scrub every text file under root (and, with a denylist, every file name). Returns (files_scanned,
    [(relative_path, rule, line)]); a match in a file name has line 0."""
    scanned, bad = 0, []
    skip = {os.path.realpath(p) for p in skip_paths}
    for base, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.endswith(".egg-info"))
        for n in sorted(names):
            if n.endswith(SKIP_SUFFIXES):
                continue
            path = os.path.join(base, n)
            if os.path.realpath(path) in skip:
                continue
            rel = os.path.relpath(path, root)
            if denylist:
                low = fold(rel)
                bad.extend((rel, f"denylist entry {k}", 0) for k, term in enumerate(denylist, 1) if fold(term) and fold(term) in low)
            try:
                with open(path, encoding="utf-8") as f:
                    text = f.read()
            except (OSError, UnicodeDecodeError):
                continue
            scanned += 1
            bad.extend((rel, rule, line) for rule, line in scrub_text(text, denylist))
    return scanned, bad


def main(argv=None):
    from . import contract
    p = argparse.ArgumentParser(prog="fml-local-models scrub", description="scan a directory tree for private detail")
    p.add_argument("--root", default=".", help="directory to scan (default: the current directory)")
    p.add_argument("--denylist", default=None,
                   help=f"file of private terms, one per line (default: {DENYLIST_ENV} or {DEFAULT_DENYLIST} when it exists)")
    a = p.parse_args(argv)
    path, entries = a.denylist, None
    if path is None:
        guess = default_denylist_path()
        path = guess if os.path.lexists(guess) else None
    if path is not None:
        try:
            entries = load_denylist(path)
        except DenylistUnreadable as e:
            print(f"refused: {e}", file=sys.stderr)  # names the problem, never the file's contents
            return contract.EXIT_USAGE
        except (OSError, ValueError, UnicodeDecodeError, safeio.JsonRefused) as e:
            print(f"cannot read the denylist: {type(e).__name__}", file=sys.stderr)
            return contract.EXIT_USAGE
    scanned, bad = scan_tree(a.root, entries, [path] if path else ())
    contract.set_input("denylist", entries is not None)
    contract.set_results({"files_scanned": scanned, "findings": len(bad), "denylist_entries": len(entries or [])})
    for rel, rule, line in bad:
        print(f"{rel}:{line} {rule}")  # file, line and rule only: never the matched text
    print(f"scanned {scanned} files with the generic detectors"
          + (f" and {len(entries)} denylist entries" if entries is not None else " (no denylist)") + f": {len(bad)} findings")
    return contract.EXIT_REFUSED if bad else contract.EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
