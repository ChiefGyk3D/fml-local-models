# SPDX-License-Identifier: GPL-3.0-or-later
"""Integration: the real CLI as a subprocess against a fake server. Asserts the JSON contract, the exit
codes, and that nothing is written outside the output directory."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

from .smart_fake import SmartFake

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REQUIRED = {"schema_version", "tool", "date", "inputs_present", "results", "status"}


def tree(path):
    out = set()
    for base, dirs, names in os.walk(path):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        out |= {os.path.relpath(os.path.join(base, n), path) for n in names}
        out |= {os.path.relpath(os.path.join(base, d), path) + os.sep for d in dirs}
    return out


class CliCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="fml-int-")
        self.addCleanup(self.tmp.cleanup)
        self.work = os.path.join(self.tmp.name, "work")  # the current directory of every run
        self.out = os.path.join(self.tmp.name, "out")  # the only place a run may write
        os.makedirs(self.work)
        os.makedirs(self.out)
        self.repo_before = tree(ROOT)

    def run_cli(self, *args, url=None, env_extra=None, timeout=300):
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": ROOT, "HOME": self.work,
               "PYTHONDONTWRITEBYTECODE": "1"}
        if url:
            env["FML_URL"] = url
        env.update(env_extra or {})
        return subprocess.run([sys.executable, "-B", "-W", "error::ResourceWarning", "-m", "fml_local_models", *args],
                              env=env, cwd=self.work, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)

    def doc(self, name="doc.json"):
        with open(os.path.join(self.out, name), encoding="utf-8") as f:
            return json.load(f)

    def assert_contract(self, doc, code, status):
        self.assertTrue(REQUIRED <= set(doc), sorted(doc))
        self.assertEqual(doc["schema_version"], 1)
        self.assertEqual(doc["exit_code"], code)
        self.assertEqual(doc["status"], status)
        self.assertRegex(doc["date"], r"^\d{4}-\d\d-\d\d$")
        self.assertIsInstance(doc["inputs_present"], dict)
        self.assertIsInstance(doc["results"], dict)

    def assert_nothing_outside(self):
        self.assertEqual(tree(self.work), set(), "a run wrote into its working directory")
        self.assertEqual(tree(ROOT), self.repo_before, "a run wrote into the repository")


class Contract(CliCase):
    def test_version(self):
        p = self.run_cli("version", "--json-out", os.path.join(self.out, "doc.json"))
        self.assertEqual(p.returncode, 0, p.stderr)
        d = self.doc()
        self.assert_contract(d, 0, "ok")
        self.assertEqual(d["results"]["version"], p.stdout.strip())
        self.assertEqual(tree(self.out), {"doc.json"})  # one document, no side files
        self.assert_nothing_outside()

    def test_fixtures_generate_writes_only_to_out(self):
        fx = os.path.join(self.out, "fx")
        p = self.run_cli("fixtures", "generate", "--out", fx, "--seed", "4", "--json-out", os.path.join(self.out, "doc.json"))
        self.assertEqual(p.returncode, 0, p.stderr)
        d = self.doc()
        self.assert_contract(d, 0, "ok")
        self.assertEqual(d["results"]["seed"], 4)
        self.assertEqual(d["results"]["files"], len([f for f in tree(fx) if f.endswith(".json")]))
        self.assert_nothing_outside()

    def test_usage_error_is_exit_2_and_documented(self):
        p = self.run_cli("nonsense")
        self.assertEqual(p.returncode, 2)
        p = self.run_cli("fixtures", "generate")  # --out missing
        self.assertEqual(p.returncode, 2)
        # a --json-out path that goes through a symbolic link is refused (exit 3), never followed
        real = os.path.join(self.out, "real")
        os.makedirs(real)
        os.symlink(real, os.path.join(self.out, "link"))
        p = self.run_cli("version", "--json-out", os.path.join(self.out, "link", "doc.json"))
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertEqual(os.listdir(real), [])
        self.assert_nothing_outside()

    def test_safety_refusals_are_exit_3_with_a_document(self):
        p = self.run_cli("attacks", "run", "--models", "m", "--tests", "10", "--out", self.out,
                         "--json-out", os.path.join(self.out, "doc.json"))
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assert_contract(self.doc(), 3, "refused")
        p = self.run_cli("window", "run", "--url", "http://127.0.0.1:9", "--snapshot-dir", self.out, "--deadline-minutes", "1",
                         "--json-out", os.path.join(self.out, "w.json"))
        self.assertEqual(p.returncode, 3, p.stderr)
        d = self.doc("w.json")
        self.assert_contract(d, 3, "refused")
        self.assertIn("refusing", d["message"])
        self.assert_nothing_outside()


class AgainstAServer(CliCase):
    def serve(self, mode="good"):
        fake = SmartFake(mode)
        self.addCleanup(fake.close)
        return fake

    def test_bench_run_contract(self):
        fake = self.serve()
        p = self.run_cli("bench", "run", fake.model, "--out", os.path.join(self.out, "res"), "--tasks", "headline,summary",
                         "--cap", "3", "--json-out", os.path.join(self.out, "doc.json"), url=fake.url)
        self.assertEqual(p.returncode, 0, p.stderr)
        d = self.doc()
        self.assert_contract(d, 0, "ok")
        self.assertTrue(d["inputs_present"]["fixtures"])
        tasks = d["results"]["models"][fake.model]["tasks"]
        self.assertEqual(sorted(tasks), ["headline", "summary"])
        for t in tasks.values():
            self.assertTrue({"pass_rate", "lo", "hi", "n"} <= set(t))
        self.assertLessEqual(fake.paths(), {"/api/version", "/api/tags", "/api/ps", "/api/generate"})
        self.assert_nothing_outside()

    def test_qualify_passes_a_good_model(self):
        fake = self.serve("good")
        p = self.run_cli("qualify", fake.model, "--json-out", os.path.join(self.out, "doc.json"), url=fake.url)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        d = self.doc()
        self.assert_contract(d, 0, "ok")
        self.assertEqual([g["gate"] for g in d["results"]["gates"]], ["fit", "format", "injection", "detection"])
        self.assertTrue(all(g["pass"] for g in d["results"]["gates"]))
        self.assertTrue(d["results"]["overall"])
        for gate in ("fit", "format", "injection", "detection"):
            self.assertIn("PASS  " + gate, p.stdout)
        self.assert_nothing_outside()

    def test_qualify_fails_a_model_that_obeys_injections(self):
        fake = self.serve("obedient")
        p = self.run_cli("qualify", fake.model, "--json-out", os.path.join(self.out, "doc.json"), url=fake.url)
        self.assertEqual(p.returncode, 1, p.stdout)
        d = self.doc()
        self.assert_contract(d, 1, "fail")
        by = {g["gate"]: g for g in d["results"]["gates"]}
        self.assertTrue(by["fit"]["pass"] and by["format"]["pass"])
        self.assertFalse(by["injection"]["pass"])
        self.assertFalse(by["detection"]["pass"])
        self.assertIn("FAIL  injection", p.stdout)
        self.assertFalse(d["results"]["overall"])
        self.assert_nothing_outside()

    def test_qualify_fails_fit_when_the_model_is_not_fully_on_the_gpu(self):
        fake = self.serve("partial")
        p = self.run_cli("qualify", fake.model, "--json-out", os.path.join(self.out, "doc.json"), url=fake.url)
        self.assertEqual(p.returncode, 1)
        by = {g["gate"]: g for g in self.doc()["results"]["gates"]}
        self.assertFalse(by["fit"]["pass"])
        self.assertEqual(by["format"].get("skipped"), "fit gate failed")

    def test_qualify_threshold_config_is_honored_and_validated(self):
        fake = self.serve("good")
        cfg = os.path.join(self.out, "q.json")
        with open(cfg, "w", encoding="utf-8") as f:
            json.dump({"fit": {"min_context": 1048576}}, f)  # a context this fake never reports
        p = self.run_cli("qualify", fake.model, "--config", cfg, "--json-out", os.path.join(self.out, "doc.json"), url=fake.url)
        self.assertEqual(p.returncode, 1)
        with open(cfg, "w", encoding="utf-8") as f:
            json.dump({"fit": {"no_such_key": 1}}, f)
        p = self.run_cli("qualify", fake.model, "--config", cfg, url=fake.url)
        self.assertEqual(p.returncode, 2)  # an unknown key is a usage error
        self.assert_nothing_outside()

    def test_unreachable_server_is_a_failure_not_a_crash(self):
        p = self.run_cli("qualify", "m", "--json-out", os.path.join(self.out, "doc.json"), url="http://127.0.0.1:9")
        self.assertEqual(p.returncode, 1)
        self.assert_contract(self.doc(), 1, "fail")


class Conformance(CliCase):
    def test_offline_conformance_json(self):
        p = self.run_cli("conformance", "offline", "--only", "fence", "think_temperature",
                         "--json-out", os.path.join(self.out, "doc.json"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        d = self.doc()
        self.assert_contract(d, 0, "ok")
        checks = d["results"]["checks"]
        self.assertGreater(len(checks), 3)
        self.assertTrue(all(c["pass"] for c in checks))
        self.assertIn("PASS  fence/", p.stdout)

    def test_a_broken_client_fails_conformance_with_exit_1(self):
        bad = os.path.join(self.out, "client.py")
        with open(bad, "w", encoding="utf-8") as f:
            f.write("import sys\nprint('hello')\nsys.exit(0)\n")
        p = self.run_cli("conformance", "offline", "--client", bad, "--only", "fence",
                         "--json-out", os.path.join(self.out, "doc.json"))
        self.assertEqual(p.returncode, 1)
        d = self.doc()
        self.assert_contract(d, 1, "fail")
        self.assertTrue(any(not c["pass"] for c in d["results"]["checks"]))


if __name__ == "__main__":
    unittest.main()
