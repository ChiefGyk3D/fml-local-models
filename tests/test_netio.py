# SPDX-License-Identifier: GPL-3.0-or-later
"""netio: one validated, proxy-free, redirect-free, size-capped way to talk to a server."""

import json
import os
import unittest
from unittest import mock

from fml_local_models import netio, ollama
from fml_local_models.window import restore
from tests.netfake import Scripted


def ok_json(obj):
    return lambda method, path, body: (200, {"Content-Type": "application/json"}, json.dumps(obj).encode())


class UrlValidation(unittest.TestCase):
    def test_good_urls_are_canonical(self):
        self.assertEqual(netio.validate_url("http://127.0.0.1:11434"), "http://127.0.0.1:11434")
        self.assertEqual(netio.validate_url("http://LocalHost:8080/"), "http://localhost:8080")
        self.assertEqual(netio.validate_url("https://example.invalid"), "https://example.invalid")
        self.assertEqual(netio.validate_url("http://[::1]:11434"), "http://[::1]:11434")
        self.assertEqual(netio.canonical_port("http://127.0.0.1"), 80)
        self.assertEqual(netio.canonical_port("https://example.invalid"), 443)

    def test_bad_urls_are_refused(self):
        for bad in ("", " http://127.0.0.1", "ftp://127.0.0.1", "file:///etc/passwd", "127.0.0.1:11434", "http://",
                    "http://user:pw@127.0.0.1:11434", "http://user@127.0.0.1", "http://127.0.0.1:11434#frag",
                    "http://127.0.0.1:11434?x=1", "http://127.0.0.1:99999", "http://127.0.0.1:abc", "http://exa mple.invalid",
                    "http://bad_host.invalid", "http://a..b", "http://127.0.0.1\x00", "http://127.0.0.1/a b", None, 5):
            with self.subTest(url=repr(bad)):
                with self.assertRaises(netio.InvalidUrl):
                    netio.validate_url(bad)

    def test_every_client_validates_in_its_constructor(self):
        for make in (lambda u: ollama.Client(u), lambda u: restore.Http(u)):
            with self.assertRaises(netio.InvalidUrl):
                make("http://user:pw@127.0.0.1:1")

    def test_require_main_port_validates_the_url_it_returns(self):
        self.assertEqual(restore.require_main_port("http://LOCALHOST:11434/", 11434), "http://localhost:11434")
        for bad in ("http://user:pw@127.0.0.1:11434", "http://127.0.0.1:11434#x", "file:///x"):
            with self.assertRaises(SystemExit) as cm:
                restore.require_main_port(bad, 11434)
            self.assertIn("refusing", str(cm.exception))


class NoRedirectsNoProxies(unittest.TestCase):
    def setUp(self):
        self.target = Scripted(ok_json({"version": "x", "models": []}))
        self.addCleanup(self.target.close)

    def redirector(self, code):
        s = Scripted(lambda m, p, b: (code, {"Location": self.target.url + p}, b""))
        self.addCleanup(s.close)
        return s

    def test_307_and_308_on_post_are_refused_and_never_replayed(self):
        for code in (301, 302, 303, 307, 308):
            with self.subTest(code=code):
                r = self.redirector(code)
                before = len(self.target.log)
                res = ollama.Client(r.url, pause=0)._post("/api/generate", {"model": "m", "keep_alive": 0})
                self.assertIn("redirect refused", res["error"])
                self.assertEqual(res["error_category"], "redirect-refused")
                self.assertEqual(res["http_status"], code)
                self.assertEqual(len(self.target.log), before, "the POST was replayed at the redirect target")

    def test_a_get_redirect_is_refused_too(self):
        r = self.redirector(302)
        self.assertIn("redirect refused", ollama.Client(r.url)._get("/api/ps")["error"])
        self.assertEqual(self.target.log, [])

    def test_restore_never_follows_a_redirect(self):
        r = self.redirector(307)
        with self.assertRaises(netio.RedirectRefused):
            restore.Http(r.url).post("/api/generate", {"model": "m", "keep_alive": 0}, 5)
        with self.assertRaises(netio.RedirectRefused):
            restore.Http(r.url).get("/api/ps")
        self.assertEqual(self.target.log, [])

    def test_https_to_http_style_redirect_to_another_scheme_is_refused(self):
        s = Scripted(lambda m, p, b: (302, {"Location": "http://127.0.0.1:9/never"}, b""))
        self.addCleanup(s.close)
        self.assertEqual(ollama.Client(s.url)._get("/api/tags")["error_category"], "redirect-refused")

    def test_the_proxy_environment_is_ignored(self):
        proxy = Scripted(ok_json({"version": "from-the-proxy"}))
        self.addCleanup(proxy.close)
        env = {"http_proxy": proxy.url, "HTTP_PROXY": proxy.url, "all_proxy": proxy.url, "no_proxy": ""}
        with mock.patch.dict(os.environ, env):
            res = ollama.Client(self.target.url)._get("/api/version")
        self.assertEqual(res, {"version": "x", "models": []})
        self.assertEqual(proxy.log, [], "the request went through the environment proxy")
        self.assertEqual(len(self.target.log), 1)

    def test_only_http_and_https_requests_are_opened(self):
        with self.assertRaises(netio.InvalidUrl):
            netio.open_url("file:///etc/hostname", 1)


class BoundedResponses(unittest.TestCase):
    def serve(self, body, status=200):
        s = Scripted(lambda m, p, b: (status, {"Content-Type": "application/json"}, body))
        self.addCleanup(s.close)
        return s

    def test_an_oversized_body_is_refused(self):
        s = self.serve(json.dumps({"version": "x" * 10000}).encode())
        with mock.patch.dict(os.environ, {"FML_MAX_RESPONSE_BYTES": "2048"}):
            res = ollama.Client(s.url)._get("/api/version")
        self.assertEqual(res["error_category"], "too-large")
        with mock.patch.dict(os.environ, {"FML_MAX_RESPONSE_BYTES": str(1 << 20)}):
            self.assertEqual(ollama.Client(s.url)._get("/api/version")["version"], "x" * 10000)

    def test_the_cap_holds_without_a_declared_length(self):
        class Resp:  # a body of unknown length, as with chunked or close-delimited replies
            headers = {}

            def __init__(self, n):
                self.data = b"x" * n

            def read(self, k):
                return self.data[:k]
        self.assertEqual(len(netio.read_capped(Resp(1000), 1000)), 1000)
        with self.assertRaises(netio.ResponseTooLarge):
            netio.read_capped(Resp(1001), 1000)

    def test_the_default_and_hard_limits(self):
        self.assertEqual(netio.max_response_bytes({}), 8 * 1024 * 1024)
        self.assertEqual(netio.max_response_bytes({"FML_MAX_RESPONSE_BYTES": "1048576"}), 1048576)
        with self.assertRaises(netio.ResponseTooLarge):
            netio.max_response_bytes({"FML_MAX_RESPONSE_BYTES": str(65 * 1024 * 1024)})

    def test_a_deeply_nested_body_is_refused(self):
        s = self.serve(b"[" * 200000 + b"]" * 200000)
        res = ollama.Client(s.url)._get("/api/tags")
        self.assertEqual(res["error_category"], "bad-json")

    def test_a_duplicate_key_body_and_a_non_object_body_are_refused(self):
        s = self.serve(b'{"version": "a", "version": "b"}')
        self.assertEqual(ollama.Client(s.url)._get("/api/version")["error_category"], "bad-json")
        s2 = self.serve(b"[1, 2, 3]")
        self.assertEqual(ollama.Client(s2.url)._get("/api/version")["error_category"], "bad-json")


class ErrorText(unittest.TestCase):
    def test_remote_error_text_is_scrubbed_and_bounded(self):
        hostile = "secret\x07\x1b[31m token=abc " + "A" * 1000
        s = Scripted(lambda m, p, b: (500, {"Content-Type": "application/json"}, json.dumps({"error": hostile}).encode()))
        self.addCleanup(s.close)
        res = ollama.Client(s.url, pause=0)._post("/api/generate", {"model": "m"})
        self.assertEqual(res["error_category"], "http")
        self.assertEqual(res["http_status"], 500)
        self.assertLessEqual(len(res["error"]), len("HTTP 500: ") + 200)
        for ch in res["error"]:
            self.assertGreaterEqual(ord(ch), 32)
        row = ollama.Client(s.url, pause=0).generate("m", "p")
        self.assertEqual((row["error_category"], row["http_status"]), ("http", 500))

    def test_scrub_text_directly(self):
        self.assertEqual(netio.scrub_text("a\x00b\x1fc\x7fd"), "a b c d")
        self.assertEqual(len(netio.scrub_text("x" * 5000)), 200)

    def test_connection_failures_carry_a_category_not_a_raw_message(self):
        res = ollama.Client("http://127.0.0.1:9")._get("/api/version")
        self.assertEqual(res["error_category"], "connection")
        self.assertNotIn("127.0.0.1", res["error"])


if __name__ == "__main__":
    unittest.main()
