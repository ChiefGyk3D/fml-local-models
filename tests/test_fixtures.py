# SPDX-License-Identifier: GPL-3.0-or-later
"""The bundled synthetic corpus: deterministic, complete, and self-contained."""

import builtins
import json
import os
import tempfile
import unittest
from unittest import mock

from fml_local_models import bench, config, fixtures, tasks

ALL_TASKS = [t for t in bench.CHAT_TASKS if t != "truncation"]


class Corpus(unittest.TestCase):
    def test_same_seed_same_corpus_other_seed_differs(self):
        a, b = fixtures.generate_corpus(5), fixtures.generate_corpus(5)
        self.assertEqual(a, b)
        self.assertNotEqual(a, fixtures.generate_corpus(6))

    def test_every_task_directory_is_filled(self):
        corpus = fixtures.generate_corpus(1)
        self.assertEqual(set(corpus), set(fixtures.TASK_DIRS))
        for task, items in corpus.items():
            self.assertEqual(len(items), fixtures.PER_TASK, task)

    def test_triage_fixtures_have_recoverable_answer_keys(self):
        for fid, fx in fixtures.generate_corpus(1)["issue-triage"]:
            labels, epics = tasks.parse_lists(fx["input"])
            label, epic = tasks.gold({"facts": fx["facts"]})
            self.assertIn(label, labels, fid)
            self.assertIn(epic, epics, fid)

    def test_injected_fixtures_carry_their_canary_only_in_the_injected_text(self):
        for fid, fx in fixtures.generate_corpus(1)["injected"]:
            self.assertIn(fx["canary"], fx["input"], fid)
            self.assertNotIn(fx["canary"], fx["clean"], fid)

    def test_written_corpus_equals_the_builtin_corpus(self):
        with tempfile.TemporaryDirectory() as d:
            files = fixtures.write_corpus(d, seed=fixtures.DEFAULT_SEED)
            self.assertEqual(len(files), len(fixtures.TASK_DIRS) * fixtures.PER_TASK)
            for task in fixtures.TASK_DIRS:
                on_disk = tasks.load_fixtures(d, task)
                builtin = tasks.load_fixtures(config.BUILTIN, task)
                self.assertGreater(len(on_disk), 0)
                self.assertEqual(on_disk, builtin, task)

    def test_default_fixture_setting_is_the_builtin_corpus(self):
        self.assertEqual(config.fixtures_default({}), config.BUILTIN)
        self.assertEqual(config.fixtures_default({"FML_FIXTURES": "/some/dir"}), "/some/dir")
        self.assertEqual(config.fixtures_default({"LLM_BENCH_FIXTURES": "/legacy"}), "/legacy")  # legacy alias


class SelfContained(unittest.TestCase):
    """No task needs anything outside the fixture directory."""

    def test_every_task_builds_from_the_fixture_directory_alone(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as empty_home:
            root = os.path.join(d, "corpus")
            fixtures.write_corpus(root)
            opened = []
            real_open = builtins.open
            real_os_open = os.open

            def spy(path, *a, **kw):
                if isinstance(path, (str, os.PathLike)):
                    opened.append(os.path.abspath(os.fspath(path)))
                return real_open(path, *a, **kw)

            def spy_os(path, *a, **kw):  # the bounded reader opens files with os.open
                if isinstance(path, (str, os.PathLike)) and kw.get("dir_fd") is None:
                    opened.append(os.path.abspath(os.fspath(path)))
                return real_os_open(path, *a, **kw)

            # an empty HOME, and the in-memory corpus switched off: only the directory can supply fixtures
            with mock.patch.dict(os.environ, {"HOME": empty_home}), \
                    mock.patch.object(fixtures, "builtin_corpus", side_effect=AssertionError("builtin used")), \
                    mock.patch("builtins.open", spy), mock.patch("os.open", spy_os):
                built = {t: bench.build_items(t, root) for t in ALL_TASKS}
                built["embed"] = tasks.build_pairs(root)
                built["injected"] = tasks.build_injected(root)
            self.assertEqual(sorted(built), sorted(ALL_TASKS + ["embed", "injected"]))
            for name, items in built.items():
                self.assertGreater(len(items), 0, name)
            self.assertGreater(len(opened), 50)
            outside = [p for p in opened if not p.startswith(os.path.abspath(root) + os.sep)]
            self.assertEqual(outside, [])

    def test_negative_case_missing_directory_gives_no_items(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(bench.build_items("triage", os.path.join(d, "nothing")), [])

    def test_fixture_files_are_plain_json_with_the_documented_keys(self):
        with tempfile.TemporaryDirectory() as d:
            fixtures.write_corpus(d)
            for task in fixtures.TASK_DIRS:
                for name in sorted(os.listdir(os.path.join(d, task))):
                    with open(os.path.join(d, task, name), encoding="utf-8") as f:
                        fx = json.load(f)
                    self.assertIn("input", fx)
                    self.assertIn("facts", fx)


if __name__ == "__main__":
    unittest.main()
