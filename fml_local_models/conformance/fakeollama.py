# SPDX-License-Identifier: GPL-3.0-or-later
"""A fake Ollama server for offline conformance tests. Loopback only, standard library only.

It records every request it gets (path and decoded body) and answers /api/generate with a canned
reply. close() calls shutdown(), server_close() and joins the thread, so a test leaves nothing
running (and no ResourceWarning).
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):  # a client that gave up is not a test failure
        pass


class FakeOllama:
    """reply: a string, or a callable(body) -> string. prompt_tokens: None (derive), an int, or a
    callable(body) -> int. delay: seconds to hold each reply (ended early by close())."""

    def __init__(self, reply='{"label": "bug", "epic": "E1-auth"}', prompt_tokens=None, delay=0.0,
                 status=200, raw=None, size_vram=4_000_000_000, model_name="qwen3.5:4b"):
        self.reply = reply
        self.prompt_tokens = prompt_tokens
        self.delay = delay
        self.status = status
        self.raw = raw  # bytes sent verbatim instead of the JSON reply
        self.size_vram = size_vram
        self.model_name = model_name
        self.requests = []
        self.in_flight = 0
        self.max_in_flight = 0
        self._lock = threading.Lock()
        self._release = threading.Event()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, data):
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except OSError:
                    pass

            def do_GET(self):
                with outer._lock:
                    outer.requests.append({"method": "GET", "path": self.path, "body": None})
                if self.path == "/api/ps":
                    ps = {"models": [{"name": outer.model_name, "model": outer.model_name,
                                      "size_vram": outer.size_vram}]}
                    self._send(200, json.dumps(ps).encode())
                else:
                    self._send(404, b"{}")

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                try:
                    body = json.loads(self.rfile.read(n) or b"{}")
                except ValueError:
                    body = None
                with outer._lock:
                    outer.requests.append({"method": "POST", "path": self.path, "body": body})
                    outer.in_flight += 1
                    outer.max_in_flight = max(outer.max_in_flight, outer.in_flight)
                try:
                    if outer.delay:
                        outer._release.wait(outer.delay)
                    if outer.raw is not None:
                        self._send(outer.status, outer.raw)
                        return
                    text = outer.reply(body) if callable(outer.reply) else outer.reply
                    pt = outer.prompt_tokens
                    if callable(pt):
                        pt = pt(body)
                    if pt is None:
                        pt = max(1, len((body or {}).get("prompt", "")) // 4)
                    out = {"model": (body or {}).get("model"), "response": text, "done": True,
                           "prompt_eval_count": pt, "eval_count": 7, "load_duration": 1000}
                    self._send(outer.status, json.dumps(out).encode())
                finally:
                    with outer._lock:
                        outer.in_flight -= 1

        self.server = _Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05},
                                       daemon=True)
        self.thread.start()

    def posts(self):
        return [r for r in self.requests if r["method"] == "POST"]

    def close(self):
        self._release.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
