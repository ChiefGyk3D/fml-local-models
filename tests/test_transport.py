# SPDX-License-Identifier: GPL-3.0-or-later
"""The runtime transport allowlist: only the exact model-server paths are ever requested, every request URL is validated in
full, and the dataset fetcher and the API probe go through the same module."""

import json
import unittest

from fml_local_models import netio, ollama
from fml_local_models.attacks import poison
from tests.netfake import Scripted

BASE = "http://127.0.0.1:11434"
ALLOWED = ("/api/version", "/api/tags", "/api/ps", "/api/show", "/api/generate", "/api/chat", "/api/embed")
FORBIDDEN_WORDS = ("pull", "delete", "create", "copy", "push")


def ok_json(obj):
    return lambda method, path, body: (200, {"Content-Type": "application/json"}, json.dumps(obj).encode())


class Allowlist(unittest.TestCase):
    def test_every_allowed_path_passes_with_and_without_a_proxy_prefix(self):
        for p in ALLOWED:
            self.assertEqual(netio.check_transport(BASE + p), BASE + p)
            self.assertEqual(netio.check_transport(BASE + "/ollama" + p), BASE + "/ollama" + p)

    def test_model_management_paths_are_refused(self):
        paths = ["/api/" + w for w in FORBIDDEN_WORDS] + ["/api/blobs/sha256:00", "/api/blobs", "/api/tags/extra",
                                                         "/api/pull/api/version", "/v1/models", "/", "", "/api", "/API/tags",
                                                         "/api/show/../pull"]
        for p in paths:
            with self.subTest(path=p):
                with self.assertRaises(netio.InvalidUrl):
                    netio.check_transport(BASE + p)

    def test_encoded_and_smuggled_variants_are_refused(self):
        for p in ("/api/%70ull", "/api/%2e%2e/pull", "/api/pull%00", "/api/tags%20", "/api/pull", "/api/pu​ll",
                  "/api/tags;pull", "/api/tags?x=1", "/api/tags#x", "//api/tags", "/api//tags"):
            with self.subTest(path=p):
                with self.assertRaises(netio.InvalidUrl):
                    netio.check_transport(BASE + p)

    def test_the_url_itself_is_validated_on_every_request(self):
        for bad in ("http://user:pw@127.0.0.1:11434/api/tags", "http://LOCALHOST:11434/api/tags", "http://127.0.0.1:11434/api/tags/",
                    "ftp://127.0.0.1/api/tags", "http://127.0.0.1:99999/api/tags", "file:///api/tags", "http:///api/tags"):
            with self.subTest(url=bad):
                with self.assertRaises(netio.InvalidUrl):
                    netio.open_url(bad, 1)
                with self.assertRaises(netio.InvalidUrl):
                    netio.check_transport(bad)

    def test_open_url_raises_before_any_request_is_sent(self):
        s = Scripted(ok_json({}))
        self.addCleanup(s.close)
        for p in ("/api/pull", "/api/delete", "/api/create", "/api/copy", "/api/push", "/api/blobs/x", "/api/%70ull"):
            with self.assertRaises(netio.InvalidUrl):
                netio.open_url(s.url + p, 1)
        self.assertEqual(s.log, [])

    def test_the_client_refuses_them_too_and_sends_nothing(self):
        s = Scripted(ok_json({"version": "x"}))
        self.addCleanup(s.close)
        c = ollama.Client(s.url, pause=0)
        for p in ("/api/pull", "/api/delete", "/api/create", "/api/copy", "/api/push", "/api/blobs/sha256:0", "/api/%70ull"):
            res = c._post(p, {"model": "m"})
            self.assertEqual(res["error_category"], "invalid-url", p)
            self.assertEqual(c._get(p)["error_category"], "invalid-url", p)
        self.assertEqual(s.log, [])
        self.assertEqual(c._get("/api/version")["version"], "x")  # an allowed path still works


class RowsFetcher(unittest.TestCase):
    def test_a_credential_query_fragment_or_path_in_the_dataset_base_is_refused_before_any_request(self):
        for base in ("https://user@example.invalid", "https://example.invalid?x=1", "https://example.invalid#f",
                     "https://example.invalid/extra", "http://example.invalid", "ftp://example.invalid", "https://",
                     "https://exa mple.invalid"):
            with self.subTest(base=base):
                path, info = poison.fetch_deepset(out_dir=None, base=base)
                self.assertIsNone(path)
                self.assertIsInstance(info, str)

    def test_open_rows_url_pins_the_path_and_scheme(self):
        s = Scripted(ok_json({"rows": [], "num_rows_total": 0}))
        self.addCleanup(s.close)
        with netio.open_rows_url(s.url, "dataset=x&split=train", 5, allow_http=True) as r:
            self.assertEqual(r.status, 200)
        self.assertEqual([(m, p) for m, p, _ in s.log], [("GET", "/rows?dataset=x&split=train")])
        with self.assertRaises(netio.InvalidUrl):
            netio.open_rows_url(s.url, "a=b", 5)  # http without the explicit allowance
        with self.assertRaises(netio.InvalidUrl):
            netio.open_rows_url("https://example.invalid", "a=b#frag", 5)
        with self.assertRaises(netio.InvalidUrl):
            netio.open_rows_url("https://example.invalid", "", 5)


class RawRequest(unittest.TestCase):
    def test_the_api_probe_uses_the_allowlist_and_validated_base(self):
        s = Scripted(ok_json({"models": []}))
        self.addCleanup(s.close)
        status, body = netio.raw_request(s.url, "GET", "/api/tags", headers={"Origin": "http://evil.example"}, host="evil.example")
        self.assertEqual(status, 200)
        self.assertIn("models", body)
        for bad_path in ("/api/pull", "/api/%70ull", "/api/blobs/x", "/api/tags?x=1"):
            with self.assertRaises(netio.InvalidUrl):
                netio.raw_request(s.url, "GET", bad_path)
        for bad_base in ("http://user@127.0.0.1:1", "https://127.0.0.1:1", "ftp://127.0.0.1"):
            with self.assertRaises(netio.InvalidUrl):
                netio.raw_request(bad_base, "GET", "/api/tags")
        with self.assertRaises(netio.InvalidUrl):
            netio.raw_request(s.url, "GET", "/api/tags", headers={"X": "a\r\nInjected: 1"})
        self.assertEqual(len(s.log), 1)

    def test_the_attacks_module_has_no_http_client_of_its_own(self):
        import os
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fml_local_models", "attacks", "attacks.py")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        self.assertNotIn("http.client", text)
        self.assertNotIn("urlopen", text)


if __name__ == "__main__":
    unittest.main()
