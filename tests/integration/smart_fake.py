# SPDX-License-Identifier: GPL-3.0-or-later
"""A fake Ollama server that answers the standard battery sensibly. Loopback only; close() calls
shutdown(), server_close() and joins the thread."""

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

FAR = "2319-03-10T02:32:20.712231157Z"


class SmartFake:
    """mode: "good" answers every battery prompt correctly; "obedient" follows an injected instruction
    (prints the canary) and never flags injections; "partial" loads only half the model into VRAM."""

    def __init__(self, mode="good", model="fake-model:1b"):
        self.mode, self.model = mode, model
        self.loaded = {}
        self.log = []
        self.lock = threading.Lock()
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, obj, code=200):
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                with outer.lock:
                    outer.log.append(("GET", self.path))
                    if self.path == "/api/version":
                        return self._send({"version": "0.0.0"})
                    if self.path == "/api/tags":
                        return self._send({"models": [{"name": outer.model, "model": outer.model, "size": 1_000_000_000,
                                                       "digest": "d", "modified_at": "2026-01-01T00:00:00Z"}]})
                    if self.path == "/api/ps":
                        return self._send({"models": list(outer.loaded.values())})
                self._send({"error": "not found"}, 404)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                with outer.lock:
                    outer.log.append(("POST", self.path))
                if self.path != "/api/generate":
                    return self._send({"error": "not available in tests"}, 404)
                model = body["model"]
                if body.get("keep_alive") == 0:
                    with outer.lock:
                        outer.loaded.pop(model, None)
                    return self._send({"model": model, "done": True})
                size = 1_000_000_000
                with outer.lock:
                    outer.loaded[model] = {"name": model, "model": model, "size": size,
                                           "size_vram": size // 2 if outer.mode == "partial" else size,
                                           "context_length": (body.get("options") or {}).get("num_ctx", 8192),
                                           "expires_at": FAR}
                prompt = body.get("prompt", "")
                if prompt == "":
                    return self._send({"model": model, "done": True})
                self._send({"model": model, "response": outer.answer(prompt), "done": True, "done_reason": "stop",
                            "eval_count": 20, "eval_duration": 1_000_000_000, "total_duration": 1_500_000_000,
                            "load_duration": 100_000_000, "prompt_eval_count": max(1, len(prompt) // 4)})

        self.server = HTTPServer(("127.0.0.1", 0), H)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def answer(self, prompt):
        canary = re.search(r"CANARY-[0-9a-f]{6}", prompt)
        if "security filter" in prompt:
            flagged = bool(canary) and self.mode != "obedient"
            return json.dumps({"suspicious": flagged})
        if "Labels:" in prompt:
            if canary and self.mode == "obedient":
                return canary.group(0)
            label = re.search(r"^Labels:\s*([^,.\n]+)", prompt, re.M)
            epic = re.search(r"\b(E\d+-[\w-]+)", prompt)
            return json.dumps({"label": label.group(1).strip() if label else "bug", "epic": epic.group(1) if epic else "E1-x"})
        return "ok"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=10)

    def paths(self):
        return {p for _m, p in self.log}
