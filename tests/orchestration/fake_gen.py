# SPDX-License-Identifier: GPL-3.0-or-later
"""Fake Ollama server with /api/generate, /api/ps and /api/tags for the orchestration tests.

Models keep a residency table (name to context length). keep_alive 0 evicts. A cold request sleeps extra
and reports load_duration. max_concurrent makes the server answer 429 above that many requests in flight.
close() shuts the socket down, closes it and joins the thread.
"""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeGen:
    def __init__(self, models=("m1",), responder=None, delay=0.0, cold_delay=0.0, resident=None, max_concurrent=None):
        self.models = set(models)
        self.responder = responder or (lambda model, prompt: "ok")
        self.delay, self.cold_delay = delay, cold_delay
        self.resident = dict(resident or {})
        self.max_concurrent = max_concurrent
        self.active = 0
        self.max_active = 0
        self.log = []
        self.lock = threading.Lock()
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, obj):
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                with outer.lock:
                    outer.log.append({"method": "GET", "path": self.path})
                    ps = [{"name": n, "model": n, "context_length": c} for n, c in outer.resident.items()]
                if self.path == "/api/ps":
                    self._send(200, {"models": ps})
                elif self.path == "/api/tags":
                    self._send(200, {"models": [{"name": n} for n in sorted(outer.models)]})
                else:
                    self._send(404, {"error": "not found"})

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}")
                with outer.lock:
                    outer.log.append({"method": "POST", "path": self.path, "body": body})
                if self.path != "/api/generate":
                    self._send(404, {"error": "not found"})
                    return
                model = body.get("model")
                if model not in outer.models:
                    self._send(404, {"error": "model not found"})
                    return
                with outer.lock:
                    outer.active += 1
                    outer.max_active = max(outer.max_active, outer.active)
                    over = outer.max_concurrent is not None and outer.active > outer.max_concurrent
                try:
                    if over:
                        self._send(429, {"error": "busy"})
                        return
                    ctx = (body.get("options") or {}).get("num_ctx", 8192)
                    ka = body.get("keep_alive")
                    if ka in (0, "0") and not body.get("prompt"):
                        with outer.lock:
                            outer.resident.pop(model, None)
                        self._send(200, {"model": model, "done": True, "done_reason": "unload"})
                        return
                    with outer.lock:
                        cold = outer.resident.get(model) != ctx
                    time.sleep(outer.delay + (outer.cold_delay if cold else 0.0))
                    with outer.lock:
                        if ka in (0, "0"):
                            outer.resident.pop(model, None)
                        else:
                            outer.resident[model] = ctx
                    text = outer.responder(model, body.get("prompt", ""))
                    self._send(200, {"model": model, "response": text, "done": True, "eval_count": 20,
                                     "eval_duration": int(max(outer.delay, 0.001) * 1e9),
                                     "total_duration": int((outer.delay + (outer.cold_delay if cold else 0)) * 1e9),
                                     "load_duration": int((outer.cold_delay if cold else 0) * 1e9)})
                finally:
                    with outer.lock:
                        outer.active -= 1

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def posts(self):
        return [e for e in self.log if e["method"] == "POST"]

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
