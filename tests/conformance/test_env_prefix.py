# SPDX-License-Identifier: GPL-3.0-or-later
"""The environment-variable prefix of the client contract is configurable (--env-prefix, default FML_CLIENT_) for people who
have their own client. A copy of the reference client reading ACME_ variables passes the suite with --env-prefix ACME_ and fails
with the default; a bad prefix is a usage error; the prefix is restored afterwards."""

import contextlib
import io
import os
import shutil
import tempfile
import unittest

from fml_local_models.conformance import conformance as C


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = C.main(argv)
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue() + err.getvalue()


class EnvPrefix(unittest.TestCase):
    def setUp(self):
        self.addCleanup(setattr, C, "ENV_PREFIX", C.ENV_PREFIX)
        self.tmp = tempfile.mkdtemp(prefix="fml-prefix-")
        self.addCleanup(shutil.rmtree, self.tmp)
        with open(C.DEFAULT_CLIENT, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("FML_CLIENT_URL", text)
        self.client = os.path.join(self.tmp, "acme_client.py")
        with open(self.client, "w", encoding="utf-8") as f:
            f.write(text.replace("FML_CLIENT_", "ACME_"))

    def test_a_client_using_its_own_prefix_passes_with_the_option(self):
        rc, text = run(["offline", "--client", self.client, "--env-prefix", "ACME_", "--only", "busy", "timeouts", "fence"])
        self.assertEqual(rc, 0, text)
        self.assertRegex(text, r"\d+ passed, 0 failed")
        self.assertGreater(int(text.rsplit("passed", 1)[0].split()[-1]), 5)

    def test_the_same_client_fails_under_the_default_prefix(self):
        rc, text = run(["offline", "--client", self.client, "--only", "timeouts", "busy"])
        self.assertEqual(rc, 1, text)
        self.assertIn("FAIL", text)

    def test_the_reference_client_still_passes_with_the_default(self):
        rc, text = run(["offline", "--only", "fence"])
        self.assertEqual(rc, 0, text)

    def test_a_bad_prefix_is_a_usage_error(self):
        for bad in ("acme_", "1ACME_", "AC ME_", "", "A" * 41, "ACME-"):
            with self.subTest(prefix=bad):
                rc, text = run(["offline", "--env-prefix", bad, "--only", "fence"])
                self.assertEqual(rc, 2, text)

    def test_the_prefix_names_come_from_one_helper(self):
        C.ENV_PREFIX = "ZED_"
        self.assertEqual(C.ev("URL"), "ZED_URL")
        with C.Sandbox() as sb:
            e = sb.env(None)
        self.assertIn("ZED_URL", e)
        self.assertIn("ZED_CONFIG", e)
        self.assertNotIn("FML_CLIENT_URL", e)


if __name__ == "__main__":
    unittest.main()
