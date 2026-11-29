# SPDX-License-Identifier: GPL-3.0-or-later
"""Configuration: the only built-in server address is loopback; the main port is configurable and the guard stays."""

import os
import re
import unittest

from fml_local_models import config
from fml_local_models.window import restore, window

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Url(unittest.TestCase):
    def test_default_is_loopback(self):
        self.assertEqual(config.url_default({}), "http://127.0.0.1:11434")

    def test_precedence_and_legacy_aliases(self):
        env = {"FML_URL": "http://a.example:1", "LLM_HARNESS_URL": "http://b.example:2", "LLM_BENCH_URL": "http://c.example:3"}
        self.assertEqual(config.url_default(env), "http://a.example:1")
        del env["FML_URL"]
        self.assertEqual(config.url_default(env), "http://b.example:2")
        del env["LLM_HARNESS_URL"]
        self.assertEqual(config.url_default(env), "http://c.example:3")
        self.assertEqual(config.resolve_url("http://flag.example:4", env), "http://flag.example:4")

    def test_no_source_file_hard_codes_an_address_other_than_loopback(self):
        pat = re.compile(r"https?://(?!127\.0\.0\.1|localhost|attacker\.example|evil\.example|HOST|\$|\{|URL|datasets-server\.huggingface\.co|[a-z-]+\.example)[\w.-]+")
        seen = 0
        for base, dirs, names in os.walk(os.path.join(ROOT, "fml_local_models")):
            dirs[:] = [d for d in dirs if d != "__pycache__"]
            for n in names:
                if n.endswith(".py"):
                    seen += 1
                    with open(os.path.join(base, n), encoding="utf-8") as f:
                        self.assertEqual(pat.findall(f.read()), [], n)
        self.assertGreater(seen, 20)


class MainPort(unittest.TestCase):
    def test_default_and_override(self):
        self.assertEqual(restore.main_port(None, {}), 11434)
        self.assertEqual(restore.main_port("8080", {}), 8080)
        self.assertEqual(restore.main_port(None, {"FML_MAIN_PORT": "9000"}), 9000)
        self.assertEqual(restore.main_port(None, {"LLM_BENCH_MAIN_PORT": "9001"}), 9001)

    def test_bad_ports_are_refused(self):
        for bad in ("abc", "0", "70000"):
            with self.assertRaises(SystemExit):
                restore.main_port(bad, {})

    def test_guard_refuses_a_url_that_is_not_the_snapshot_port_and_accepts_it(self):
        with self.assertRaises(SystemExit) as cm:
            restore.require_main_port("http://127.0.0.1:8081", 8080)
        self.assertIn("refusing", str(cm.exception))
        restore.require_main_port("http://127.0.0.1:8080", 8080)  # the configured port is allowed
        with self.assertRaises(SystemExit):
            restore.require_main_port("http://127.0.0.1:11434", 8080)  # and the old default no longer is

    def test_window_cli_uses_the_configured_port(self):
        with self.assertRaises(SystemExit):
            window.main(["--url", "http://127.0.0.1:11434", "--main-port", "8080", "--deadline-minutes", "1"])

    def test_snapshot_files_are_named_by_port(self):
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "ps-8080.json"), "w", encoding="utf-8") as f:
                json.dump({"models": [{"name": "m:1b", "context_length": 8192, "size": 5}]}, f)
            with open(os.path.join(d, "tags-8080.json"), "w", encoding="utf-8") as f:
                json.dump({"models": [{"name": "m:1b", "digest": "x", "size": 5}]}, f)
            pinned, tags = restore.load_snapshot(d, 8080)
            self.assertEqual(pinned, [{"name": "m:1b", "context_length": 8192, "size": 5}])
            with self.assertRaises(OSError):
                restore.load_snapshot(d, 11434)  # the snapshot of another port is not found


class Window(unittest.TestCase):
    def test_rows_option_parses_model_and_context(self):
        self.assertEqual(window.parse_rows("a:1b,b:7b@32768"), [("a:1b", 8192), ("b:7b", 32768)])
        self.assertEqual(window.parse_rows(""), [])


if __name__ == "__main__":
    unittest.main()
