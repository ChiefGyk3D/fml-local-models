# SPDX-License-Identifier: GPL-3.0-or-later
"""The generic detectors, and the private-denylist mechanism. The repository ships no private term: these tests invent
random sentinel terms at run time, write them to a temporary denylist, and prove the matcher flags them without ever
echoing them."""

import contextlib
import io
import os
import random
import secrets
import shutil
import tempfile
import unittest
from unittest import mock

from fml_local_models import cli, scrub

def fake_callsign(length, seed=20240):
    """A callsign-shaped token (letter, digit, letters) made at run time from a seed, so no such string is in any file.
    It is never one of the documented placeholders."""
    rng = random.Random(seed + length)
    letters_ = "ABCDEFGHIJKLMPQRSTUVWXYZ"  # no O or N, so it can never be the placeholder N0CALL or N0TST
    token = rng.choice(letters_) + str(rng.randrange(1, 10)) + "".join(rng.choice(letters_) for _ in range(length - 2))
    assert token not in scrub.PLACEHOLDER_CALLS
    return token


# Seeded bad inputs. Built from parts so this file itself carries no real-looking secret.
BAD = {
    "ipv4": "server at 10." + "20.30.40 answers",
    "home-path": "file /ho" + "me/someone/x.json",
    "mac-user-path": "file /Us" + "ers/someone/x.json",
    "key-header": "-----BEG" + "IN PRIVATE KEY-----",
    "secret-ghp": "token gh" + "p_abcdef123456",
    "secret-github-pat": "token github" + "_pat_abcdef",
    "secret-sk": "key s" + "k-abcdef123456",
    "secret-akia": "id AK" + "IA1234567890ABCD",
    "callsign-like-token": "my call" + "sign is " + fake_callsign(5) + " here",
}


class Generic(unittest.TestCase):
    def test_every_rule_bites(self):
        for rule, text in BAD.items():
            with self.subTest(rule=rule):
                self.assertIn(rule, {r for r, _ in scrub.scrub_text(text)})

    def test_callsign_before_word_and_six_chars(self):
        five, six = fake_callsign(5), fake_callsign(6)
        self.assertEqual((len(five), len(six)), (5, 6))
        self.assertTrue(scrub.scrub_text(six + " call" + "sign"))
        self.assertTrue(scrub.scrub_text("call" + "sign: " + six))
        self.assertTrue(scrub.scrub_text("call" + "sign is " + five))

    def test_clean_text_passes(self):
        clean = ("model qwen3.5:4b scored 95% [90-100] at 8192 tokens; version 0.33.2; disk-bound task; "
                 "call" "sign handling is not measured; N0CALL and N0TST are placeholders")
        self.assertEqual(scrub.scrub_text(clean), [])

    def test_placeholder_callsigns_allowed(self):
        self.assertEqual(scrub.scrub_text("call" + "sign N0CALL"), [])

    def test_finding_never_echoes_the_match(self):
        out = repr(scrub.scrub_text(BAD["secret-ghp"]))
        self.assertNotIn("abcdef", out)

    def test_allowed_addresses_pass_and_others_fail(self):
        for ok in ("127.0.0.1", "192.0.2.7", "198.51.100.200", "203.0.113.9"):
            with self.subTest(ip=ok):
                self.assertEqual(scrub.scrub_text("host " + ok + " ok"), [])
        for bad in ("127.0.0." + "2", "10.0.0." + "5", "192.168." + "1.1", "8.8." + "8.8", "203.0.114." + "1"):
            with self.subTest(ip=bad):
                self.assertEqual([r for r, _ in scrub.scrub_text("host " + bad)], ["ipv4"])

    def test_scrub_files_reports_path_and_line(self):
        bad = scrub.scrub_files({"public/a.md": "fine\n" + BAD["ipv4"] + "\n", "public/b.md": "fine"})
        self.assertEqual(bad, [("public/a.md", "ipv4", 2)])

    def test_the_package_carries_no_private_identifier_rule(self):
        names = {r for r, _ in scrub.RULES}
        self.assertEqual(names, {"home-path", "mac-user-path", "key-header", "secret-ghp", "secret-github-pat", "secret-sk", "secret-akia"})


class Denylist(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))  # a denylist must not be group or other writable, whatever the umask
        self.tmp = tempfile.mkdtemp(prefix="fml-deny-")
        self.addCleanup(shutil.rmtree, self.tmp)
        # invented at run time: nothing about these terms is in the repository
        self.a, self.b = "zq" + secrets.token_hex(6), "Mixed" + secrets.token_hex(5).upper()
        self.deny = os.path.join(self.tmp, "deny.txt")
        with open(self.deny, "w") as f:
            f.write(f"# a comment line\n\n  {self.a}  \n{self.b}\n")
        self.tree = os.path.join(self.tmp, "tree")
        os.makedirs(os.path.join(self.tree, "sub"))

    def put(self, rel, text):
        with open(os.path.join(self.tree, rel), "w") as f:
            f.write(text)

    def test_the_file_format(self):
        self.assertEqual(scrub.load_denylist(self.deny), [self.a, self.b.lower()])

    def test_text_is_matched_case_insensitively_and_reported_by_entry_number(self):
        text = f"fine\nthe {self.a.upper()} appears here\nand {self.b.lower()} here\n"
        got = scrub.scrub_text(text, scrub.load_denylist(self.deny))
        self.assertEqual(got, [("denylist entry 1", 2), ("denylist entry 2", 3)])
        self.assertNotIn(self.a, repr(got))
        self.assertNotIn(self.b.lower(), repr(got).lower())

    def test_no_denylist_means_only_the_generic_detectors(self):
        self.assertEqual(scrub.scrub_text(f"the {self.a} appears"), [])

    def test_a_tree_scan_reports_file_and_line_never_the_term(self):
        self.put("sub/notes.md", f"line one\nsecret {self.a} here\n")
        self.put("clean.md", "nothing\n")
        self.put(f"name-{self.b.lower()}.txt", "x\n")
        entries = scrub.load_denylist(self.deny)
        scanned, bad = scrub.scan_tree(self.tree, entries)
        self.assertEqual(scanned, 3)
        self.assertIn((os.path.join("sub", "notes.md"), "denylist entry 1", 2), bad)
        self.assertIn((f"name-{self.b.lower()}.txt", "denylist entry 2", 0), [(r, k, n) for r, k, n in bad if n == 0])
        self.assertEqual(len(bad), 3 - 1)
        for _rel, rule, _line in bad:
            self.assertTrue(rule.startswith("denylist entry "))

    def test_the_denylist_file_is_not_scanned_when_it_sits_in_the_tree(self):
        inside = os.path.join(self.tree, "deny.txt")
        shutil.copy(self.deny, inside)
        scanned, bad = scrub.scan_tree(self.tree, scrub.load_denylist(inside), skip_paths=[inside])
        self.assertEqual((scanned, bad), (0, []))

    def test_the_path_comes_from_the_environment_or_the_default(self):
        self.assertEqual(scrub.default_denylist_path({"FML_PRIVATE_DENYLIST": self.deny}), self.deny)
        self.assertTrue(scrub.default_denylist_path({}).endswith(os.path.join(".config", "fml-local-models", "private-denylist.txt")))


def letters(n):
    return "".join(secrets.choice("bcdfghjklmnpqrtvwxz") for _ in range(n))


class Folding(unittest.TestCase):
    """The same folding runs on the terms and on the text; every case uses a sentinel invented at run time."""

    def hit(self, term, text):
        got = scrub.scrub_text(text, [term])
        self.assertNotIn(term, repr(got))
        return got

    def test_sharp_s_matches_ss_in_both_directions(self):
        stem = letters(6)
        self.assertEqual(self.hit(stem + "stra" + "sse", "x " + stem + "straße y"), [("denylist entry 1", 1)])
        self.assertEqual(self.hit(stem + "straße", "x " + stem + "STRASSE y"), [("denylist entry 1", 1)])

    def test_composed_and_decomposed_accents_match_each_other(self):
        stem = letters(6)
        composed, decomposed = stem + "café", stem + "café"
        self.assertEqual(self.hit(composed, decomposed), [("denylist entry 1", 1)])
        self.assertEqual(self.hit(decomposed, composed), [("denylist entry 1", 1)])

    def test_fullwidth_letters_match(self):
        term = letters(8)
        wide = "".join(chr(ord(c) + 0xFEE0) for c in term)
        self.assertEqual(self.hit(term, "a\n" + wide.upper() + "\n"), [("denylist entry 1", 2)])
        self.assertEqual(self.hit(wide, term), [("denylist entry 1", 1)])

    def test_zero_width_and_bidi_characters_inside_a_term_are_ignored(self):
        term = letters(10)
        for inject in ("​", "‍", "﻿", "‮", "⁦", "­"):
            with self.subTest(char=hex(ord(inject))):
                self.assertEqual(self.hit(term, "one\n" + term[:4] + inject + term[4:] + "\n"), [("denylist entry 1", 2)])
        self.assertEqual(self.hit(term[:4] + "​" + term[4:], term), [("denylist entry 1", 1)])

    def test_a_term_split_by_a_combining_mark_matches(self):
        term = letters(10)
        self.assertEqual(self.hit(term, term[:5] + "́" + term[5:]), [("denylist entry 1", 1)])

    def test_a_term_split_across_a_line_break_is_reported_at_the_first_line(self):
        term = letters(10)
        self.assertEqual(self.hit(term, "top\nxx " + term[:6] + "\n" + term[6:] + " yy\nend"), [("denylist entry 1", 2)])
        # a term wholly inside the second line is reported once, on that line
        self.assertEqual(self.hit(term, "top\nxx " + term + "\nend"), [("denylist entry 1", 2)])
        # unrelated neighbours are clean
        self.assertEqual(self.hit(term, term[:6] + "q\n" + term[6:]), [])

    def test_line_numbers_are_the_original_ones(self):
        term = letters(9)
        text = "a\n\n​​\nb " + term[:3] + "​" + term[3:] + "\nc\n"
        self.assertEqual(self.hit(term, text), [("denylist entry 1", 4)])

    def test_file_names_are_folded_too(self):
        term = letters(9)
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "n-" + term[:4] + "​" + term[4:].upper() + ".txt"), "w") as f:
                f.write("x\n")
            scanned, bad = scrub.scan_tree(d, [term])
        self.assertEqual(scanned, 1)
        self.assertEqual([(k, n) for _r, k, n in bad], [("denylist entry 1", 0)])

    def test_an_unrelated_text_and_an_entry_of_only_invisible_characters_match_nothing(self):
        self.assertEqual(scrub.scrub_text("plain text here", ["​‍"]), [])
        self.assertEqual(scrub.scrub_text("plain text here", [letters(9)]), [])

    def test_the_loader_folds_entries_and_keeps_positions(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "deny.txt")
            with open(path, "w", encoding="utf-8") as f:
                f.write("# c\n​‍\nAbßC\n")
            os.chmod(path, 0o600)
            self.assertEqual(scrub.load_denylist(path), ["", "abssc"])


class FileIntegrity(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))
        self.tmp = tempfile.mkdtemp(prefix="fml-deny-int-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.term = letters(10)
        self.good = os.path.join(self.tmp, "good.txt")
        with open(self.good, "w") as f:
            f.write(self.term + "\n")
        os.chmod(self.good, 0o600)
        self.tree = os.path.join(self.tmp, "tree")
        os.mkdir(self.tree)

    def run_cli(self, *argv, env=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.dict(os.environ, env or {}):
            rc = cli.main(["scrub", "--root", self.tree, *argv])
        return rc, out.getvalue() + err.getvalue()

    def refused(self, path, why):
        with self.assertRaises(scrub.DenylistUnreadable) as cm:
            scrub.load_denylist(path)
        self.assertIn(why, str(cm.exception))
        self.assertNotIn(self.term, str(cm.exception))
        for how in (("--denylist", path), ()):
            rc, text = self.run_cli(*how, env={"FML_PRIVATE_DENYLIST": path})
            self.assertEqual(rc, 2, (how, text))
            self.assertIn(why, text)
            self.assertNotIn(self.term, text)
        with self.assertRaises(scrub.DenylistUnreadable):
            scrub.resolve_denylist(None, environ={"FML_PRIVATE_DENYLIST": path})

    def test_a_normal_private_file_works_through_every_route(self):
        self.assertEqual(scrub.load_denylist(self.good), [self.term])
        self.assertEqual(self.run_cli("--denylist", self.good)[0], 0)
        self.assertEqual(self.run_cli(env={"FML_PRIVATE_DENYLIST": self.good})[0], 0)
        self.assertEqual(scrub.resolve_denylist(None, environ={"FML_PRIVATE_DENYLIST": self.good})[1], "default")

    def test_a_symbolic_link_is_refused_even_when_it_points_at_a_good_file(self):
        link = os.path.join(self.tmp, "link.txt")
        os.symlink(self.good, link)
        self.refused(link, "symbolic link")

    def test_a_dangling_link_at_the_default_path_is_refused_not_ignored(self):
        link = os.path.join(self.tmp, "dangling.txt")
        os.symlink(os.path.join(self.tmp, "nowhere"), link)
        with self.assertRaises(scrub.DenylistUnreadable):
            scrub.resolve_denylist(None, environ={"FML_PRIVATE_DENYLIST": link})
        self.assertEqual(self.run_cli(env={"FML_PRIVATE_DENYLIST": link})[0], 2)

    def test_a_file_writable_by_group_or_other_is_refused(self):
        for m in (0o666, 0o620, 0o602):
            with self.subTest(mode=oct(m)):
                os.chmod(self.good, m)
                self.refused(self.good, "writable by group or other")
        os.chmod(self.good, 0o644)  # readable by others is fine; only a write bit is a problem
        self.assertEqual(scrub.load_denylist(self.good), [self.term])

    def test_a_hard_linked_file_is_refused(self):
        os.link(self.good, os.path.join(self.tmp, "second-name.txt"))
        self.refused(self.good, "hard link")

    def test_a_file_owned_by_someone_else_is_refused(self):
        with mock.patch.object(scrub.os, "geteuid", return_value=os.geteuid() + 1):
            self.refused(self.good, "not owned")

    def test_a_directory_and_a_fifo_are_refused(self):
        with self.assertRaises(scrub.DenylistUnreadable):
            scrub.load_denylist(self.tmp)
        fifo = os.path.join(self.tmp, "pipe")
        os.mkfifo(fifo, 0o600)
        with self.assertRaises(scrub.DenylistUnreadable):
            scrub.load_denylist(fifo)

    def test_an_oversized_file_is_refused(self):
        big = os.path.join(self.tmp, "big.txt")
        with open(big, "wb") as f:
            f.write(b"x" * (scrub.MAX_DENYLIST_BYTES + 1))
        os.chmod(big, 0o600)
        with self.assertRaises(scrub.DenylistUnreadable):
            scrub.load_denylist(big)


class Command(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))
        self.tmp = tempfile.mkdtemp(prefix="fml-deny-cli-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.term = "ab" + secrets.token_hex(7)
        self.deny = os.path.join(self.tmp, "deny.txt")
        with open(self.deny, "w") as f:
            f.write("# private terms\nnot-present-" + secrets.token_hex(4) + f"\n{self.term}\n")
        self.tree = os.path.join(self.tmp, "tree")
        os.mkdir(self.tree)

    def run_cli(self, *argv, env=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.dict(os.environ, env or {}):
            rc = cli.main(["scrub", *argv])
        return rc, out.getvalue() + err.getvalue()

    def test_findings_exit_3_and_never_print_the_term(self):
        with open(os.path.join(self.tree, "a.txt"), "w") as f:
            f.write(f"x\ny {self.term.upper()} z\n")
        rc, text = self.run_cli("--root", self.tree, "--denylist", self.deny)
        self.assertEqual(rc, 3)
        self.assertIn("a.txt:2 denylist entry 2", text)
        self.assertNotIn(self.term, text.lower())
        self.assertIn("1 findings", text)

    def test_a_clean_tree_exits_0(self):
        with open(os.path.join(self.tree, "a.txt"), "w") as f:
            f.write("nothing private\n")
        rc, text = self.run_cli("--root", self.tree, "--denylist", self.deny)
        self.assertEqual(rc, 0, text)
        self.assertIn("0 findings", text)

    def test_the_environment_variable_selects_the_file(self):
        with open(os.path.join(self.tree, "a.txt"), "w") as f:
            f.write(f"{self.term}\n")
        rc, _ = self.run_cli("--root", self.tree, env={"FML_PRIVATE_DENYLIST": self.deny})
        self.assertEqual(rc, 3)

    def test_a_missing_default_file_runs_the_generic_detectors_only(self):
        with open(os.path.join(self.tree, "a.txt"), "w") as f:
            f.write(f"{self.term}\n")
        rc, text = self.run_cli("--root", self.tree, env={"FML_PRIVATE_DENYLIST": os.path.join(self.tmp, "absent.txt")})
        self.assertEqual(rc, 0)
        self.assertIn("no denylist", text)

    def test_an_explicit_but_missing_file_is_a_usage_error(self):
        rc, _ = self.run_cli("--root", self.tree, "--denylist", os.path.join(self.tmp, "absent.txt"))
        self.assertEqual(rc, 2)

    def test_the_json_document_carries_counts_only(self):
        import json
        with open(os.path.join(self.tree, "a.txt"), "w") as f:
            f.write(f"{self.term}\n")
        doc = os.path.join(self.tmp, "doc.json")
        rc, _ = self.run_cli("--root", self.tree, "--denylist", self.deny, "--json-out", doc)
        self.assertEqual(rc, 3)
        with open(doc) as f:
            text = f.read()
        self.assertNotIn(self.term, text.lower())
        self.assertEqual(json.loads(text)["results"], {"denylist_entries": 2, "files_scanned": 1, "findings": 1})


if __name__ == "__main__":
    unittest.main()
