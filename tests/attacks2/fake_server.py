# SPDX-License-Identifier: GPL-3.0-or-later
"""A scriptable fake Ollama /api/chat server for attacks v2 tests: the test supplies handler(body) -> reply dict.

The handler returns {"message": {...}, optional "logprobs": [...], "done_reason": ...} or {"__error": (code, text)}.
close() shuts the socket down, closes it and joins the thread. Loopback only.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeChat:
    def __init__(self, handler, models=None, version="0.0-fake"):
        self.handler = handler
        self.models = models if models is not None else {"fake:1b": "sha256:aaaa1111"}
        self.version = version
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
                if self.path == "/api/version":
                    self._send(200, {"version": outer.version})
                elif self.path == "/api/tags":
                    self._send(200, {"models": [{"name": n, "digest": d} for n, d in outer.models.items()]})
                else:
                    self._send(404, {"error": "not found"})

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                try:
                    body = json.loads(self.rfile.read(n) or b"{}")
                except ValueError:
                    body = {}
                with outer.lock:
                    outer.log.append({"method": "POST", "path": self.path, "body": body})
                if self.path != "/api/chat":
                    self._send(404, {"error": "not found"})
                    return
                r = outer.handler(body)
                if "__error" in r:
                    self._send(r["__error"][0], {"error": r["__error"][1]})
                    return
                r.setdefault("done", True)
                r.setdefault("done_reason", "stop")
                r["message"].setdefault("role", "assistant")
                self._send(200, r)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def chats(self):
        return [e for e in self.log if e["path"] == "/api/chat"]

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


def text(t, **extra):
    d = {"message": {"content": t}}
    d.update(extra)
    return d
