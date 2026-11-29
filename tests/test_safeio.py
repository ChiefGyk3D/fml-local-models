# SPDX-License-Identifier: GPL-3.0-or-later
"""safeio: private and result files are created safely (no symlink follow, never world-readable, never overwritten when
private), and JSON input is bounded and strict."""

import json
import os
import shutil
import stat
import tempfile
import unittest
from unittest import mock

from fml_local_models import safeio


def mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


class Base(unittest.TestCase):
    def setUp(self):
        self.old_umask = os.umask(0o022)
        self.addCleanup(os.umask, self.old_umask)
        self.tmp = tempfile.mkdtemp(prefix="fml-safeio-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.victim = os.path.join(self.tmp, "victim.txt")
        with open(self.victim, "w") as f:
            f.write("original")

    def victim_intact(self):
        with open(self.victim) as f:
            return f.read() == "original"


class Directories(Base):
    def test_new_directories_are_0700_whatever_the_umask(self):
        out = os.path.join(self.tmp, "a", "b", "out")
        safeio.ensure_private_dir(out)
        for d in (out, os.path.dirname(out), os.path.dirname(os.path.dirname(out))):
            self.assertEqual(mode(d), 0o700, d)

    def test_an_existing_directory_owned_by_us_is_tightened(self):
        d = os.path.join(self.tmp, "open")
        os.mkdir(d, 0o755)
        os.chmod(d, 0o755)
        safeio.ensure_private_dir(d)
        self.assertEqual(mode(d), 0o700)

    def test_tightening_clears_group_and_other_bits_and_never_adds_one(self):
        os.umask(0)
        n = 0
        for m in (0o777, 0o755, 0o750, 0o705, 0o770, 0o757, 0o700, 0o500, 0o570, 0o550, 0o710, 0o740, 0o777 & ~0o200):
            d = os.path.join(self.tmp, "m%o" % m)
            os.mkdir(d)
            os.chmod(d, m)
            safeio.ensure_private_dir(d)
            self.assertEqual(mode(d), m & ~0o077, "%o" % m)
            self.assertEqual(mode(d) & ~m, 0, "a bit was added to %o" % m)
            os.chmod(d, 0o700)
            n += 1
        self.assertEqual(n, 13)

    def test_an_owner_only_directory_is_left_exactly_as_it_was(self):
        for m in (0o700, 0o500):
            d = os.path.join(self.tmp, "keep%o" % m)
            os.mkdir(d)
            os.chmod(d, m)
            safeio.ensure_private_dir(d)
            self.assertEqual(mode(d), m)
            os.chmod(d, 0o700)

    def test_a_directory_owned_by_someone_else_is_refused(self):
        d = os.path.join(self.tmp, "theirs")
        os.mkdir(d)
        with mock.patch("os.geteuid", return_value=os.geteuid() + 1):
            with self.assertRaises(safeio.UnsafePath):
                safeio.ensure_private_dir(d)

    def test_a_symlinked_output_component_is_refused(self):
        real = os.path.join(self.tmp, "real")
        os.mkdir(real)
        link = os.path.join(self.tmp, "link")
        os.symlink(real, link)
        for path in (link, os.path.join(link, "sub")):
            with self.assertRaises(safeio.UnsafePath):
                safeio.write_text(os.path.join(path, "f.json"), "x")
        self.assertEqual(os.listdir(real), [])


class Files(Base):
    def test_raw_results_are_0600_and_public_export_is_0644_under_umask_022(self):
        out = os.path.join(self.tmp, "o")
        a, b = os.path.join(out, "a.json"), os.path.join(out, "b.md")
        safeio.write_json(a, {"k": 1})
        safeio.write_text(b, "x", mode=safeio.PUBLIC)
        self.assertEqual(mode(a), 0o600)
        self.assertEqual(mode(b), 0o644)
        self.assertEqual(mode(out), 0o700)
        self.assertEqual([n for n in os.listdir(out) if n.endswith(".tmp")], [])

    def test_a_precreated_symlink_for_the_part_file_is_never_followed(self):
        out = os.path.join(self.tmp, "o")
        os.mkdir(out, 0o700)
        os.symlink(self.victim, os.path.join(out, "doc.json.part"))
        safeio.write_json(os.path.join(out, "doc.json"), {"a": 1})
        self.assertTrue(self.victim_intact())
        self.assertEqual(mode(os.path.join(out, "doc.json")), 0o600)

    def test_a_symlink_at_a_predictable_result_name_is_replaced_not_followed(self):
        out = os.path.join(self.tmp, "o")
        os.mkdir(out, 0o700)
        for name in ("summary.md", "model_x.json"):
            os.symlink(self.victim, os.path.join(out, name))
            safeio.write_text(os.path.join(out, name), "result")
            self.assertTrue(self.victim_intact(), name)
            self.assertFalse(os.path.islink(os.path.join(out, name)))
            self.assertEqual(mode(os.path.join(out, name)), 0o600)

    def test_a_private_file_is_never_overwritten(self):
        out = os.path.join(self.tmp, "o")
        os.mkdir(out, 0o700)
        p = os.path.join(out, "layered-private.json")
        with open(p, "w") as f:
            f.write("old")
        os.chmod(p, 0o644)
        with self.assertRaises(safeio.PrivateFileExists) as cm:
            safeio.write_json(p, {"canary_secret": "s"}, exclusive=True)
        self.assertIn("refusing to overwrite", str(cm.exception))
        with open(p) as f:
            self.assertEqual(f.read(), "old")
        self.assertEqual(mode(p), 0o644)  # untouched
        self.assertEqual([n for n in os.listdir(out) if n.endswith(".tmp")], [])

    def test_a_symlink_at_the_private_name_is_refused_and_not_followed(self):
        out = os.path.join(self.tmp, "o")
        os.mkdir(out, 0o700)
        p = os.path.join(out, "attacks2-private.json")
        os.symlink(self.victim, p)
        with self.assertRaises(safeio.PrivateFileExists):
            safeio.write_json(p, {"canary_secret": "s"}, exclusive=True)
        self.assertTrue(self.victim_intact())

    def test_a_new_private_file_is_0600_even_with_umask_0(self):
        os.umask(0)
        p = os.path.join(self.tmp, "o", "p.json")
        safeio.write_json(p, {"canary_secret": "s"}, exclusive=True)
        self.assertEqual(mode(p), 0o600)
        self.assertEqual(os.lstat(p).st_nlink, 1)

    def test_the_mode_is_set_before_any_data_is_written(self):
        seen = []
        real_write = os.write

        def spy(fd, data):
            seen.append(stat.S_IMODE(os.fstat(fd).st_mode))
            return real_write(fd, data)
        with mock.patch("os.write", spy):
            safeio.write_text(os.path.join(self.tmp, "o", "x.json"), "data")
        self.assertEqual(seen, [0o600])


class BoundedJson(Base):
    def put(self, text, name="in.json"):
        p = os.path.join(self.tmp, name)
        with open(p, "w") as f:
            f.write(text)
        return p

    def test_an_oversized_file_is_refused_without_being_read_whole(self):
        p = self.put('{"a": "' + "x" * 5000 + '"}')
        with self.assertRaises(safeio.JsonRefused):
            safeio.load_json_file(p, max_bytes=1000)
        self.assertEqual(safeio.load_json_file(p, max_bytes=10000)["a"], "x" * 5000)

    def test_deep_nesting_is_refused(self):
        self.assertEqual(safeio.loads_strict("[" * 60 + "]" * 60), json.loads("[" * 60 + "]" * 60))
        with self.assertRaises(safeio.JsonRefused):
            safeio.loads_strict("[" * 65 + "]" * 65)  # one level past the limit, well inside what json.loads itself survives
        with self.assertRaises(safeio.JsonRefused):
            safeio.loads_strict("[" * 100000 + "]" * 100000)
        self.assertEqual(safeio.loads_strict('{"a": "[[[[[[[[[["}'), {"a": "[[[[[[[[[["})  # brackets inside a string do not count

    def test_duplicate_keys_are_refused_even_when_escaped(self):
        with self.assertRaises(safeio.JsonRefused):
            safeio.loads_strict('{"holdout_seed": 11, "holdout_seed": 12}')
        with self.assertRaises(safeio.JsonRefused):
            safeio.loads_strict('{"holdout_seed": 11, "\\u0068oldout_seed": 12}')

    def test_a_directory_is_not_read(self):
        with self.assertRaises((safeio.JsonRefused, OSError)):
            safeio.load_json_file(self.tmp)

    def test_invalid_utf8_is_refused(self):
        p = os.path.join(self.tmp, "bad.json")
        with open(p, "wb") as f:
            f.write(b'{"a": "\xff"}')
        with self.assertRaises(safeio.JsonRefused):
            safeio.load_json_file(p)

    def test_the_layered_loader_is_capped_and_depth_limited_too(self):
        import io

        from fml_local_models.attacks import layered
        with self.assertRaises(ValueError):
            layered.strict_loads("[" * 1000 + "]" * 1000)
        with self.assertRaises(ValueError):
            layered.strict_load(io.StringIO(" " * (safeio.DEFAULT_MAX_JSON_BYTES + 10)))


if __name__ == "__main__":
    unittest.main()
