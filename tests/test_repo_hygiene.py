# SPDX-License-Identifier: GPL-3.0-or-later
"""Repository-wide guards: nothing private or secret in any file, a licence header on every source
file, the exact GPL-3.0 text, and no CI workflow files. Each guard collects loosely (every file)
and asserts strictly (including that something was scanned), and has a negative case."""

import os
import re
import tempfile
import unittest

from fml_local_models import scrub
from tests.util import rd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPDX = "# SPDX-License-Identifier: GPL-3.0-or-later"
GPL_SYSTEM_COPY = "/usr/share/common-licenses/GPL-3"
CREDENTIAL_NAMED_STRING = re.compile(r"""[A-Za-z_]*(secret|token|passw\w*|api_?key|credential)[A-Za-z_]*\s*=\s*[bf]?["'][^"']{8,}["']""", re.I)


def py_files(root):
    out = []
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "build", "dist") and not d.endswith(".egg-info")]
        out += [os.path.join(base, n) for n in names if n.endswith(".py")]
    return sorted(out)


LEFTOVER = re.compile("|".join(("llm" + r"[-_ ]?" + "local", r"\.config/the client", r"/the client/", "<red" + "acted>", r"\[red" + "acted\\]")), re.I)


def leftovers(text):
    return LEFTOVER.findall(text)


def scan_for_leftovers_in_tree(root, skip):
    scanned, hits = 0, []
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".ruff_cache") and not d.endswith(".egg-info")]
        for name in names:
            path = os.path.join(base, name)
            if os.path.abspath(path) == os.path.abspath(skip):
                continue
            try:
                text = rd(path)
            except (UnicodeDecodeError, OSError):
                continue
            scanned += 1
            hits += [os.path.relpath(path, root)] * len(leftovers(text))
    return scanned, hits


def workflow_permissions(text):
    """job name -> set of 'name: level' (an empty set for `permissions: {}`, None when the job declares none)."""
    jobs, current, in_perms, in_jobs = {}, None, False, False
    for raw in text.splitlines():
        line = raw.split(" #")[0].rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if indent == 0:
            in_jobs = line.startswith("jobs:")
            current, in_perms = None, False
        elif in_jobs and indent == 2 and line.strip().endswith(":"):
            current, in_perms = line.strip()[:-1], False
            jobs[current] = None
        elif in_jobs and current and indent == 4:
            in_perms = line.strip().startswith("permissions:")
            if in_perms:
                jobs[current] = set()
        elif in_jobs and current and in_perms and indent == 6:
            jobs[current].add(line.strip())
    return jobs


def suppression_words(text):
    return [w for w in ("no" + "sem" + "grep", "gitleaks" + ":" + "allow") if w in text]


def missing_header(path):
    with open(path, encoding="utf-8") as f:
        head = [next(f, "") for _ in range(3)]
    return SPDX not in "".join(head)


class RepoScrub(unittest.TestCase):
    def test_no_private_detail_anywhere_in_the_repo(self):
        scanned, bad = scrub.scan_tree(ROOT)
        self.assertGreater(scanned, 40, "the scan must actually cover the repository")
        self.assertEqual(bad, [])

    def test_the_scan_bites(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "sub"))
            with open(os.path.join(d, "sub", "bad.txt"), "w", encoding="utf-8") as f:
                f.write("fine\nconnect to 10.9.8." + "7 now\n")
            with open(os.path.join(d, "ok.txt"), "w", encoding="utf-8") as f:
                f.write("loopback 127.0.0.1 and 192.0.2.4 are allowed\n")
            scanned, bad = scrub.scan_tree(d)
            self.assertEqual(scanned, 2)
            self.assertEqual(bad, [(os.path.join("sub", "bad.txt"), "ipv4", 2)])

    def test_every_listed_pattern_is_caught(self):
        samples = ["10.1.2." + "3", "/ho" + "me/x", "gh" + "p_abc", "github" + "_pat_abc", "s" + "k-abcdef", "AK" + "IA1234",
                   "BEGIN " + "PRIVATE KEY", "call" + "sign " + chr(90) + str(2) + "".join(map(chr, (81, 82, 83)))]  # a callsign-shaped token made at run time
        for s in samples:
            with self.subTest(sample=s[:4]):
                self.assertTrue(scrub.scrub_text(s))


class PrivateDenylist(unittest.TestCase):
    """The repository ships no private term. The maintainer's own list lives outside it (FML_PRIVATE_DENYLIST, or the default
    path under ~/.config); when that file exists this scan runs it over every file and file name. Findings are reported as
    file, line and entry number only. Without the file (as on a CI runner) this part is skipped with a clear message, and the
    generic detectors in RepoScrub still run."""

    def test_the_maintainers_denylist_finds_nothing(self):
        path = scrub.default_denylist_path()
        if not os.path.isfile(path):
            self.skipTest("no private denylist file here (set FML_PRIVATE_DENYLIST); only the generic detectors ran")
        entries = scrub.load_denylist(path)
        self.assertGreater(len(entries), 0, "the denylist file has no entries")
        scanned, bad = scrub.scan_tree(ROOT, entries)
        self.assertGreater(scanned, 100)
        self.assertEqual(bad, [], "findings are listed as file, line and denylist entry number; the terms are never printed")

    def test_the_matcher_bites_on_a_synthetic_term_and_never_echoes_it(self):
        import secrets
        term = "zz" + secrets.token_hex(8)
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "x.md"), "w", encoding="utf-8") as f:
                f.write("one\nthe " + term.upper() + " appears\n")
            with open(os.path.join(d, "clean.md"), "w", encoding="utf-8") as f:
                f.write("nothing\n")
            scanned, bad = scrub.scan_tree(d, [term])
            self.assertEqual((scanned, bad), (2, [("x.md", "denylist entry 1", 2)]))
            self.assertNotIn(term, repr(bad).lower())


class LicenseHeaders(unittest.TestCase):
    def test_every_python_file_has_the_spdx_header(self):
        files = py_files(ROOT)
        self.assertGreater(len(files), 40)
        self.assertEqual([os.path.relpath(f, ROOT) for f in files if missing_header(f)], [])

    def test_the_header_check_bites(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.py")
            with open(p, "w", encoding="utf-8") as f:
                f.write("print('no header')\n")
            self.assertTrue(missing_header(p))

    def test_license_is_the_gpl3_text(self):
        with open(os.path.join(ROOT, "LICENSE"), encoding="utf-8") as f:
            text = f.read()
        self.assertIn("GNU GENERAL PUBLIC LICENSE\n                       Version 3, 29 June 2007", text)
        if os.path.exists(GPL_SYSTEM_COPY):  # byte-for-byte with the system copy when it is there
            with open(GPL_SYSTEM_COPY, encoding="utf-8") as f:
                self.assertEqual(text, f.read())



USES = re.compile(r"^\s*uses:\s*(\S+)[ \t]*(#.*)?$", re.M)
PINNED = re.compile(r"^[\w./-]+@[0-9a-f]{40}$")
VERSION_COMMENT = re.compile(r"^#\s*v\d+(\.\d+){1,2}\S*\s*$")
SECRET_REF = re.compile(r"secrets\.|^\s*secrets:|\$\{\{\s*secrets", re.M | re.I)


def workflow_problems(text):
    """Unpinned `uses:` lines (no 40-character commit, or no version comment) and secret references."""
    bad = []
    found = USES.findall(text)
    for ref, comment in found:
        if ref.startswith("./"):
            continue
        if not PINNED.match(ref) or not VERSION_COMMENT.match(comment or ""):
            bad.append("unpinned: " + ref)
    if SECRET_REF.search(text):
        bad.append("secret reference")
    return bad, len(found)


class Workflows(unittest.TestCase):
    def workflows(self):
        d = os.path.join(ROOT, ".github", "workflows")
        self.assertTrue(os.path.isdir(d), "the CI workflow directory is required")
        return {n: rd(os.path.join(d, n)) for n in sorted(os.listdir(d)) if n.endswith((".yml", ".yaml"))}

    def test_the_ci_workflow_is_required_pinned_and_secret_free(self):
        files = self.workflows()
        self.assertIn("ci.yml", files)
        uses_total = 0
        for name, text in files.items():
            bad, n = workflow_problems(text)
            uses_total += n
            self.assertEqual(bad, [], name)
        self.assertGreaterEqual(uses_total, 2)
        self.assertIn("name: CI green", files["ci.yml"])
        self.assertIn("python-ci.yml@", files["ci.yml"])
        self.assertIn("ci-gate.yml@", files["ci.yml"])
        self.assertIn("security.yml@", files["ci.yml"])
        self.assertIn("needs: [ci, security]", files["ci.yml"])  # the CI green gate depends on the security job
        self.assertEqual(uses_total, 3)
        self.assertIn("permissions: {}", files["ci.yml"])
        self.assertIn("      actions: read\n", files["ci.yml"])  # the security scans read their own workflow run

    def test_no_test_names_a_variable_like_a_credential_for_plain_text(self):
        # gitleaks' generic-api-key rule matches a variable named secret/token/password assigned a high-entropy string
        n, bad = 0, []
        for path in py_files(os.path.join(ROOT, "tests")):
            n += 1
            for i, line in enumerate(rd(path).splitlines(), 1):
                if CREDENTIAL_NAMED_STRING.search(line):
                    bad.append("%s:%d" % (os.path.relpath(path, ROOT), i))
        self.assertGreater(n, 40)
        self.assertEqual(bad, [])

    def test_the_credential_name_guard_bites(self):
        # every example is assembled at run time: no credential-shaped assignment may exist in any tracked file, this one included
        sentence = " ".join(["SENTINEL-raw-body-4711", "please", "wire", "the", "money"])
        template = "%s = %s%s%s"
        bad = [("        ", "sec" + "ret", '"', sentence), ("    ", "api_" + "tok" + "en", '"', "-".join(["abcdefgh", "12345678"])),
               ("", "pass" + "word", "'", "-".join(["correct", "horse", "battery"]))]
        for indent, name, quote, value in bad:
            line = indent + template % (name, quote, value, quote)
            self.assertTrue(CREDENTIAL_NAMED_STRING.search(line), "guard missed an example")
            self.assertTrue(CREDENTIAL_NAMED_STRING.search("x = [" + repr(line) + "]"), "guard missed a quoted example")
        good = [("        ", "body", '"', sentence), ("    ", "CANARY_VALUE", '"', "-".join(["zz", "test", "canary", "value", "1234"])),
                ("", "sec" + "ret", '"', "s")]
        for indent, name, quote, value in good:
            self.assertFalse(CREDENTIAL_NAMED_STRING.search(indent + template % (name, quote, value, quote)), name)

    def test_the_workflow_permissions_equal_the_documented_list(self):
        # a change to any permission is a deliberate edit of this table AND of docs/CI.md
        expected = {"ci": {"contents: read", "pull-requests: read", "id-token: write"},
                    "security": {"actions: read", "contents: read", "security-events: write", "pull-requests: write", "id-token: write"},
                    "gate": set()}
        got = workflow_permissions(self.workflows()["ci.yml"])
        self.assertEqual(got, expected)
        doc = rd(os.path.join(ROOT, "docs", "CI.md"))
        for job, perms in expected.items():
            for perm in perms:
                self.assertIn("`" + perm + "`", doc, (job, perm))
        self.assertIn("tracked in the maintainer's own tracker", doc)
        self.assertIn("accepted residual", doc.lower())

    def test_the_permission_parser_bites(self):
        text = "permissions: {}\njobs:\n  a:\n    permissions:\n      contents: read\n      checks: write\n  b:\n    permissions: {}\n  c:\n    uses: x\n"
        self.assertEqual(workflow_permissions(text), {"a": {"contents: read", "checks: write"}, "b": set(), "c": None})

    def test_no_scanner_suppression_comment_in_any_tracked_file(self):
        # the findings are fixed in the code, never silenced; the words are built from parts so this file does not contain them
        scanned, hits = 0, []
        for base, dirs, names in os.walk(ROOT):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "docs", ".ruff_cache") and not d.endswith(".egg-info")]
            for name in names:
                path = os.path.join(base, name)
                if os.path.abspath(path) == os.path.abspath(__file__) or name in ("CHANGELOG.md", ".gitleaksignore"):
                    continue
                try:
                    text = rd(path)
                except (UnicodeDecodeError, OSError):
                    continue
                scanned += 1
                hits += [os.path.relpath(path, ROOT)] * len(suppression_words(text))
        self.assertGreater(scanned, 40)
        self.assertEqual(hits, [])

    def test_no_private_client_name_and_no_replaced_name_artifact_in_any_file(self):
        # the old private client's names are gone (no alias is kept), and so are the leftovers of an earlier name replacement
        found = scan_for_leftovers_in_tree(ROOT, __file__)
        self.assertGreater(found[0], 40)
        self.assertEqual(found[1], [])

    def test_the_leftover_scan_bites(self):
        old = "llm" + "-" + "local"
        for text in (old, old.replace("-", "_"), "LLM" + "_LOCAL_URL", ".config/the " + "client/config.toml", "<red" + "acted>"):
            self.assertTrue(leftovers(text), text)
        self.assertEqual(leftovers("FML_CLIENT_URL and the client sends one prompt; .config/fml-client/config.toml"), [])

    def test_the_suppression_scan_bites(self):
        self.assertEqual(len(suppression_words("os.fchmod(fd, 0o700)  # " + "no" + "sem" + "grep" + ": some.rule\n")), 1)
        self.assertEqual(len(suppression_words("token = x  # " + "gitleaks" + ":" + "allow")), 1)
        self.assertEqual(suppression_words("os.fchmod(fd, 0o700)\n"), [])

    def test_gitleaksignore_holds_only_the_one_historical_fingerprint(self):
        lines = [x for x in rd(os.path.join(ROOT, ".gitleaksignore")).splitlines() if x.strip() and not x.startswith("#")]
        self.assertEqual(len(lines), 1)
        self.assertRegex(lines[0], r"^[0-9a-f]{40}:tests/orchestration/test_orch\.py:generic-api-key:\d+$")

    def test_the_checker_bites(self):
        sha = "0" * 40
        self.assertEqual(workflow_problems("      uses: o/r/.github/workflows/a.yml@" + sha + " # v1.2.3\n")[0], [])
        for text in ("uses: o/r/a.yml@main # v1.0.0\n", "uses: o/r/a.yml@" + sha + "\n", "uses: o/r/a.yml@" + "0" * 39 + " # v1.0.0\n",
                     "uses: actions/checkout@v4\n", "env:\n  T: ${{ secrets.TOKEN }}\n", "secrets:\n  X: y\n"):
            with self.subTest(text=text[:30]):
                self.assertTrue(workflow_problems(text)[0], text)

    def test_dependabot_has_a_seven_day_cooldown_for_actions_and_pip(self):
        with open(os.path.join(ROOT, ".github", "dependabot.yml"), encoding="utf-8") as f:
            text = f.read()
        for eco in ("github-actions", "pip"):
            block = text.split("package-ecosystem: " + eco)[1].split("package-ecosystem:")[0]
            self.assertRegex(block, r"cooldown:\s*\n\s*default-days:\s*(\d+)")
            self.assertGreaterEqual(int(re.search(r"default-days:\s*(\d+)", block).group(1)), 7, eco)

    def test_the_build_backend_is_pinned_exactly(self):
        with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as f:
            text = f.read()
        self.assertRegex(text, r'requires = \["setuptools==\d+\.\d+(\.\d+)?"\]')
        self.assertNotIn(">=", text.split("[project]")[0])


class Docs(unittest.TestCase):
    def test_required_files_exist(self):
        for rel in ("README.md", "SECURITY.md", "CONTRIBUTING.md", "CITATION.cff", "CHANGELOG.md", "pyproject.toml",
                    ".gitignore", "docs/ATLAS.md", "docs/CONTRACT.md", "docs/INTEGRATION-SHIT.md",
                    "docs/INTEGRATION-PRIVATE-FIXTURES.md", "docs/CI.md", ".github/workflows/ci.yml", ".github/dependabot.yml", "docs/LAYERED.md", "docs/LONGCTX.md",
                    "docs/ORCHESTRATION.md", "docs/ROLES.md", "docs/ATTACKS2.md", "docs/SHADOW.md"):
            self.assertTrue(os.path.isfile(os.path.join(ROOT, rel)), rel)

    def test_readme_states_the_limits(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            text = f.read().lower()
        for needle in ("small samples", "code-scored", "not an endorsement", "mitre", "your own models"):
            self.assertIn(needle, text)
        self.assertTrue(re.search(r"gpl-3\.0", text))


if __name__ == "__main__":
    unittest.main()
