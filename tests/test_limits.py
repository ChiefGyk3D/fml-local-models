# SPDX-License-Identifier: GPL-3.0-or-later
"""M4: context sizes and generated prompt sizes are bounded before anything large is built."""

import unittest
from unittest import mock

from fml_local_models import cli, limits
from fml_local_models.longctx import longctx
from fml_local_models.sweep import sweep


class Bounds(unittest.TestCase):
    def test_defaults(self):
        self.assertEqual(limits.MAX_CONTEXT_TOKENS, 1_048_576)
        self.assertEqual(limits.check_context(1_048_576), 1_048_576)
        with self.assertRaises(SystemExit) as cm:
            limits.check_context(1_048_577)
        self.assertIn("refusing", str(cm.exception))
        with self.assertRaises(ValueError):
            limits.check_prompt_chars(limits.MAX_PROMPT_BYTES + 1)
        self.assertEqual(limits.clamp_chars_per_token(0), 0.5)
        self.assertEqual(limits.clamp_chars_per_token(10 ** 9), 16.0)

    def test_sizes_above_the_bound_are_refused_by_both_suites_before_any_work(self):
        for parse in (longctx.parse_sizes, sweep.parse_sizes):
            with self.assertRaises(SystemExit) as cm:
                parse("8192,1000000000000")
            self.assertIn("refusing", str(cm.exception))
            self.assertEqual(parse("8192,16384"), [8192, 16384])

    def test_the_builders_refuse_before_allocating(self):
        with mock.patch.object(sweep, "make_filler", side_effect=AssertionError("filler built")) as mf:
            with self.assertRaises(SystemExit):
                sweep.build_needle(10 ** 12, 4.0)
            self.assertEqual(mf.call_count, 0)
        with mock.patch.object(longctx, "make_filler", side_effect=AssertionError("filler built")) as mf:
            with self.assertRaises(SystemExit):
                longctx.build_call(longctx.CELLS[0], 10 ** 12, 4.0, 0, 0, 42)
            with self.assertRaises(ValueError):  # a huge measured chars-per-token is clamped, then the byte bound applies
                longctx.build_call(dict(longctx.CELLS[0], fraction=20.0), 1_048_576, 4.0, 0, 0, 42)
            self.assertEqual(mf.call_count, 0)

    def test_the_command_line_refuses_a_huge_size_with_exit_3_and_no_server(self):
        for argv in (["longctx", "--models", "a", "--sizes", "1000000000000", "--estimate-calls"],
                     ["longctx", "--models", "a", "--sizes", "1000000000000", "--deadline-minutes", "1", "--url", "http://127.0.0.1:9"],
                     ["sweep", "run", "--label", "x", "--sizes", "1000000000000", "--deadline-minutes", "1", "--url", "http://127.0.0.1:9"]):
            with self.subTest(cmd=argv[0]):
                self.assertEqual(cli.main(argv), 3)


if __name__ == "__main__":
    unittest.main()
