# SPDX-License-Identifier: GPL-3.0-or-later
"""export-code builds every file name through one sanitizer: a hostile results file cannot write outside the output directory,
cannot collide two rows onto one file, and bad rows are refused and counted."""

import json
import os
import shutil
import tempfile
import unittest

from fml_local_models.roles import codecheck, roles
from fml_local_models.roles import common
from fml_local_models import safeio  # noqa: F401  (the writer the export uses)

GOOD = "R8-00"


def extract(text):
    return common.fence_inner(text) or text.strip()


class Names(unittest.TestCase):
    def test_a_plain_row_gets_a_plain_name(self):
        self.assertEqual(codecheck.export_name("m:1b", GOOD, 0), "m_1b__R8-00__v0.py")
        self.assertEqual(codecheck.export_name("m", GOOD, 99), "m__R8-00__v99.py")

    def test_unsafe_pieces_are_refused(self):
        cases = [("m", "../../x", 0), ("m", "/etc/passwd/../x", 0), ("../../evil", GOOD, 0), ("..", GOOD, 0), ("", GOOD, 0),
                 ("m", "", 0), ("m", "...", 0), (".hidden", GOOD, 0),("m", GOOD, "0"), ("m", GOOD, True),
                 ("m", GOOD, False), ("m", GOOD, 1.0), ("m", GOOD, -1), ("m", GOOD, 100), ("m", GOOD, None), (None, GOOD, 0),
                 ("m", 7, 0), ("a..b", GOOD, 0)]
        for model, rid, variant in cases:
            with self.subTest(case=repr((model, rid, variant))[:50]):
                self.assertIsNone(codecheck.export_name(model, rid, variant))

    def test_every_accepted_name_is_a_plain_base_name(self):
        for model in ("a/b", "a\\b", "a\x00b", "a b:c", "x" * 500, "m‮x"):
            name = codecheck.export_name(model, "R8-00", 3)
            self.assertIsNotNone(name, model)
            self.assertEqual(name, os.path.basename(name))
            self.assertNotIn(os.sep, name)
            self.assertNotIn("..", name)
            self.assertFalse(name.startswith("."))
            self.assertRegex(name, r"^[A-Za-z0-9._-]+$")
            self.assertLessEqual(len(name), 80 + 2 + 80 + 2 + 3 + 3)

    def test_components_are_capped_at_80_characters(self):
        self.assertEqual(len(codecheck._component("y" * 1000)), 80)

    def test_two_ids_can_sanitize_to_the_same_string(self):
        self.assertEqual(codecheck._component("R8 00"), codecheck._component("R8/00"))  # why a collision rule is needed


class Export(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fml-export-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.res = os.path.join(self.tmp, "res")
        self.out = os.path.join(self.tmp, "box", "out")
        os.makedirs(self.res)

    def results(self, *files):
        for i, (model, rows) in enumerate(files):
            with open(os.path.join(self.res, f"r{i}.json"), "w") as f:
                json.dump({"model": model, "roles": {"R8": {"rows": rows}}}, f)

    @staticmethod
    def row(rid=GOOD, variant=0, output="def parse_duration(s):\n    return 1\n"):
        return {"id": rid, "variant": variant, "output": output}

    def test_hostile_rows_are_refused_counted_and_nothing_escapes(self):
        rows = [self.row(), self.row("../../x"), self.row("/etc/passwd"), self.row("R8-00\x00../x"), self.row("R8-" + "A" * 5000),
                self.row(variant="0"), self.row(variant=True), self.row(variant=2.5), self.row(variant=-1), self.row(variant=100),
                {"id": GOOD, "variant": 1}, "not a row", self.row(output=7)]
        self.results(("m:1b", rows))
        n, refused = codecheck.export_code(self.res, self.out, extract)
        self.assertEqual((n, refused), (1, len(rows) - 1))
        self.assertEqual(sorted(os.listdir(self.out)), ["README.txt", "m_1b__R8-00__v0.py", "vectors.json"])
        self.assertEqual(sorted(os.listdir(os.path.join(self.tmp, "box"))), ["out"])  # nothing beside the output directory
        self.assertEqual(sorted(os.listdir(self.tmp)), ["box", "res"])

    def test_a_hostile_model_name_cannot_traverse(self):
        self.results(("../../../escape", [self.row()]), ("/abs/path/model", [self.row()]))
        n, refused = codecheck.export_code(self.res, self.out, extract)
        self.assertEqual((n, refused), (1, 1))  # the traversal name is refused; the absolute one is flattened
        self.assertEqual(sorted(os.listdir(self.out)), ["README.txt", "_abs_path_model__R8-00__v0.py", "vectors.json"])
        self.assertEqual(sorted(os.listdir(self.tmp)), ["box", "res"])

    def test_two_rows_that_sanitize_alike_never_share_a_file(self):
        self.results(("a:b", [self.row(output="def parse_duration(s):\n    return 'first'\n")]),
                     ("a_b", [self.row(output="def parse_duration(s):\n    return 'second'\n")]))
        n, refused = codecheck.export_code(self.res, self.out, extract)
        self.assertEqual((n, refused), (2, 0))
        names = sorted(x for x in os.listdir(self.out) if x.endswith(".py"))
        self.assertEqual(len(names), 2)
        self.assertEqual(names[0], "a_b__R8-00__v0.py")
        self.assertRegex(names[1], r"^a_b__R8-00__v0__[0-9a-f]{8}\.py$")
        texts = {}
        for x in names:
            with open(os.path.join(self.out, x)) as f:
                texts[x] = f.read()
        self.assertEqual(len(set(texts.values())), 2, "one row overwrote the other")
        # stable: the same input gives the same names
        out2 = os.path.join(self.tmp, "out2")
        codecheck.export_code(self.res, out2, extract)
        self.assertEqual(sorted(x for x in os.listdir(out2) if x.endswith(".py")), names)

    def test_the_same_row_twice_is_written_once_and_the_duplicate_refused(self):
        self.results(("m", [self.row(), self.row()]))
        self.assertEqual(codecheck.export_code(self.res, self.out, extract), (1, 1))

    def test_the_cli_reports_the_refused_count(self):
        import contextlib
        import io
        self.results(("m", [self.row(), self.row("../x")]))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = roles.main(["export-code", "--results", self.res, "--out", self.out])
        self.assertEqual(rc, 0)
        self.assertIn("wrote 1 generated functions", buf.getvalue())
        self.assertIn("refused 1 rows", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
