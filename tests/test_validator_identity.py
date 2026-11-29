# SPDX-License-Identifier: GPL-3.0-or-later
"""The conformance reference client carries a standalone copy of the URL validator. It must give the same verdict, and the
same canonical text, as netio.validate_url over a table of URLs (every case from the review included)."""

import importlib.util
import os
import unittest

from fml_local_models import netio

CLIENT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fml_local_models", "conformance",
                      "reference_client.py")
spec = importlib.util.spec_from_file_location("reference_client_under_test", CLIENT)
ref = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ref)

URLS = [
    "http://127.0.0.1:11434", "http://127.0.0.1:11434/", "http://127.0.0.1", "https://example.invalid", "https://EXAMPLE.invalid:8443/",
    "http://LocalHost:8080", "http://[::1]:11434", "http://[2001:db8::1]:11434/", "http://localhost:11434/proxy/ollama",
    "", " http://127.0.0.1", "http://127.0.0.1 ", "ftp://127.0.0.1", "file:///etc/passwd", "127.0.0.1:11434", "http://",
    "http:///x", "http://user:pw@127.0.0.1:11434", "http://user@127.0.0.1", "http://:pw@127.0.0.1", "http://127.0.0.1:11434#frag",
    "http://127.0.0.1:11434?x=1", "http://127.0.0.1:11434/;x", "http://127.0.0.1:99999", "http://127.0.0.1:0", "http://127.0.0.1:abc",
    "http://exa mple.invalid", "http://bad_host.invalid", "http://a..b", "http://-bad.invalid", "http://127.0.0.1\x00", "http://127.0.0.1/a b",
    "http://127.0.0.1/%70ull", "http://127.0.0.1//x", "http://[::1", "http://[zz]:1", "javascript:alert(1)", "http://127.0.0.1:11434/a/../b",
    None, 5,
]

# Dot segments, plain and encoded: every one is refused by both copies.
DOT_SEGMENTS = [
    "http://127.0.0.1:11434/p/../api/version", "http://127.0.0.1:11434/./api/tags", "http://127.0.0.1:11434/..", "http://127.0.0.1:11434/p/..",
    "http://127.0.0.1:11434/.", "http://127.0.0.1:11434/p/.", "http://127.0.0.1:11434/p/./q", "http://127.0.0.1:11434/../p",
    "http://127.0.0.1:11434/%2e%2e/api/tags", "http://127.0.0.1:11434/%2E%2E/x", "http://127.0.0.1:11434/p/%2e%2e", "http://127.0.0.1:11434/%2e/x",
    "http://127.0.0.1:11434/p/..%2fq", "http://127.0.0.1:11434/p/%2e%2e%2fq", "http://127.0.0.1:11434/p//q", "http://127.0.0.1:11434/p/../",
    "http://127.0.0.1:11434/....//x",
]
URLS += DOT_SEGMENTS

# The trailing-slash rule: exactly one trailing "/" is dropped (the canonical form never has one, so "http://x/a" and
# "http://x/a/" are the same URL and the result is unambiguous); any other empty path segment is refused.
SLASH_RULE = {
    "http://x/a/": "http://x/a", "http://x/": "http://x", "http://x/a/b/": "http://x/a/b",
    "http://x//": None, "http://x/a//": None, "http://x/a///": None, "http://x///": None, "http://x/a//b": None, "http://x//a": None,
}
URLS += list(SLASH_RULE)


def verdict(module, url):
    try:
        return ("ok", module.validate_url(url))
    except Exception as e:  # noqa: BLE001 - the verdict is the class name, which both implementations define alike
        return ("refused", type(e).__name__)


class Identity(unittest.TestCase):
    def test_the_table_is_large_enough(self):
        self.assertGreaterEqual(len(URLS), 40)

    def test_both_validators_give_the_same_verdict_and_canonical_text(self):
        accepted = 0
        for url in URLS:
            with self.subTest(url=repr(url)):
                a, b = verdict(netio, url), verdict(ref, url)
                self.assertEqual(a, b)
                accepted += a[0] == "ok"
        self.assertGreater(accepted, 5)
        self.assertLess(accepted, len(URLS))

    def test_dot_segments_are_refused_by_both_copies_and_by_the_transport_check(self):
        self.assertGreaterEqual(len(DOT_SEGMENTS), 6)
        for url in DOT_SEGMENTS:
            with self.subTest(url=url):
                self.assertEqual(verdict(netio, url)[0], "refused")
                self.assertEqual(verdict(ref, url)[0], "refused")
        for url in ("http://x.invalid/p/../api/version", "http://x.invalid/./api/tags", "http://x.invalid/%2e%2e/api/tags",
                    "http://x.invalid/p/api/version/.."):
            with self.assertRaises(netio.InvalidUrl):
                netio.check_transport(url)
        self.assertEqual(netio.check_transport("http://x.invalid/p/api/version"), "http://x.invalid/p/api/version")  # dots inside a name are fine

    def test_empty_path_segments_follow_the_documented_rule_in_both_copies(self):
        for url, want in SLASH_RULE.items():
            for module in (netio, ref):
                with self.subTest(url=url, module=module.__name__):
                    got = verdict(module, url)
                    if want is None:
                        self.assertEqual(got[0], "refused")
                    else:
                        self.assertEqual(got, ("ok", want))
            self.assertEqual(verdict(netio, url), verdict(ref, url))
        # the canonical form has no trailing slash, so a request URL carrying one is not canonical and is refused
        with self.assertRaises(netio.InvalidUrl):
            netio.check_transport("http://x.invalid/api/tags/")

    def test_the_review_cases_are_refused_by_the_client_too(self):
        for url in ("http://user:pw@127.0.0.1:11434", "http://127.0.0.1:11434#f", "http://127.0.0.1:11434?x=1", "file:///x"):
            self.assertEqual(verdict(ref, url)[0], "refused", url)

    def test_the_comparison_bites_when_the_copy_drifts(self):
        class Drifted:
            @staticmethod
            def validate_url(url):
                return url  # a copy that accepts everything
        self.assertNotEqual(verdict(netio, "http://user:pw@127.0.0.1"), verdict(Drifted, "http://user:pw@127.0.0.1"))


if __name__ == "__main__":
    unittest.main()
