# SPDX-License-Identifier: GPL-3.0-or-later
"""The report generator's scrub uses the private denylist the same way `scrub` does. A public export is refused without one
unless --no-denylist is given (loudly, and recorded in the JSON); an unreadable denylist is a refusal; a private term in a
public table is caught and never echoed. The terms here are invented at run time."""

import contextlib
import io
import json
import os
import secrets
import shutil
import stat
import tempfile
import unittest
from unittest import mock

from fml_local_models import cli
from fml_local_models.report import report
from tests.report import fixtures


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fml-repdeny-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.root = os.path.join(self.tmp, "r")
        self.out = os.path.join(self.tmp, "o")
        self.term = "zq" + secrets.token_hex(7)
        self.deny = os.path.join(self.tmp, "deny.txt")
        self.old_umask = os.umask(0o077)  # the denylist file must not be group or other writable
        self.addCleanup(os.umask, self.old_umask)
        with open(self.deny, "w") as f:
            f.write("# invented for this test\n" + self.term + "\n")
        self.absent = os.path.join(self.tmp, "no-such-denylist.txt")

    def run_report(self, *extra, env_path=None, entry=cli.main, prefix=("report",)):
        out, err = io.StringIO(), io.StringIO()
        env = {"FML_PRIVATE_DENYLIST": env_path or self.absent}
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.dict(os.environ, env):
            rc = entry([*prefix, "--root", self.root, "--out", self.out, "--date", "2026-11-28", *extra])
        return rc, out.getvalue(), err.getvalue()

    def nothing_written(self):
        return not os.path.exists(self.out)


class Refusals(Base):
    def test_a_public_export_without_a_denylist_is_refused_and_writes_nothing(self):
        fixtures.build_root(self.root)
        rc, out, err = self.run_report("--export-public")
        self.assertEqual(rc, 3)
        self.assertIn("--export-public needs the private denylist", err)
        self.assertTrue(self.nothing_written())

    def test_an_unreadable_explicit_denylist_is_a_refusal(self):
        fixtures.build_root(self.root)
        for extra in (["--denylist", self.absent], ["--denylist", self.absent, "--export-public"]):
            rc, out, err = self.run_report(*extra)
            self.assertEqual(rc, 3, err)
            self.assertIn("cannot be read", err)
            self.assertTrue(self.nothing_written())

    def test_an_empty_denylist_file_is_a_refusal_not_a_pass(self):
        fixtures.build_root(self.root)
        with open(self.deny, "w") as f:
            f.write("# only a comment\n")
        rc, _o, err = self.run_report("--denylist", self.deny)
        self.assertEqual(rc, 3)
        self.assertTrue(self.nothing_written())


class Matching(Base):
    def test_a_term_in_a_public_table_is_caught_and_never_echoed(self):
        fixtures.build_root(self.root, extra_model=self.term + ":1b")
        for extra in (["--export-public"], []):
            rc, out, err = self.run_report(*extra, env_path=self.deny)
            self.assertEqual(rc, 3, err)
            self.assertRegex(err, r"SCRUB FAIL .*denylist entry 1")
            self.assertNotIn(self.term, (out + err).lower())
            self.assertTrue(self.nothing_written())

    def test_the_explicit_flag_works_like_the_environment_variable(self):
        fixtures.build_root(self.root, extra_model=self.term + ":1b")
        rc, out, err = self.run_report("--denylist", self.deny)
        self.assertEqual(rc, 3)
        self.assertNotIn(self.term, (out + err).lower())

    def test_a_clean_export_with_a_denylist_succeeds_and_records_it(self):
        fixtures.build_root(self.root)
        doc = os.path.join(self.tmp, "doc.json")
        rc, out, err = self.run_report("--export-public", "--json-out", doc, env_path=self.deny)
        self.assertEqual(rc, 0, err)
        self.assertIn("private denylist: used", out)
        with open(doc) as f:
            res = json.load(f)["results"]
        self.assertEqual((res["private_denylist"], res["denylist_entries"], res["export_public"]), ("used", 1, True))
        public = os.path.join(self.out, "public", "tables.md")
        self.assertEqual(stat.S_IMODE(os.stat(public).st_mode), 0o644)


class SkipFlag(Base):
    def test_no_denylist_is_visible_in_the_output_and_the_json(self):
        fixtures.build_root(self.root)
        doc = os.path.join(self.tmp, "doc.json")
        rc, out, err = self.run_report("--export-public", "--no-denylist", "--json-out", doc)
        self.assertEqual(rc, 0, err)
        self.assertIn("WARNING: --no-denylist", out)
        self.assertIn("WARNING: --no-denylist", err)
        self.assertIn("SKIPPED", out)
        with open(doc) as f:
            res = json.load(f)
        self.assertEqual(res["results"]["private_denylist"], "SKIPPED (--no-denylist)")
        self.assertFalse(res["inputs_present"]["denylist"])

    def test_the_flag_skips_the_term_check_only_and_the_generic_detectors_still_run(self):
        fixtures.build_root(self.root, extra_model="s" + "k-bad:1b")  # a token-prefix lookalike in a model name
        rc, out, err = self.run_report("--no-denylist", env_path=self.deny)
        self.assertEqual(rc, 3)
        self.assertIn("secret-sk", err)

    def test_without_the_export_flag_a_missing_denylist_is_only_noted(self):
        fixtures.build_root(self.root)
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        self.assertIn("private denylist: absent", out)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.out, "public", "tables.md")).st_mode), 0o600)

    def test_the_module_entry_point_behaves_the_same(self):
        fixtures.build_root(self.root)
        rc, out, err = self.run_report("--export-public", entry=report.main, prefix=())
        self.assertEqual(rc, 3)


if __name__ == "__main__":
    unittest.main()
