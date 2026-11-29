# SPDX-License-Identifier: GPL-3.0-or-later
"""A fake Ollama server for offline tests. Every instance must be closed (shutdown, server_close, join)."""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

FAR = "2319-03-10T02:32:20.712231157Z"

MODELS = {  # name -> (disk size, runtime size)
    "gemma4:12b": (7556508396, 8193069546),
    "qwen3.5:4b": (3324173934, 3343929834),
    "qwen3:14b": (9276198565, 10000000000),
    "mistral:7b": (4372824384, 5000000000),
    "llama-guard3:8b": (4920745186, 5812781055),
}


def tag(name):
    return {"name": name, "model": name, "size": MODELS[name][0], "digest": "d-" + name,
            "modified_at": "2026-10-07T21:04:33Z", "details": {}}


class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.tags = [tag(n) for n in MODELS]
        self.loaded = {}  # name -> dict
        self.log = []  # (method, path, body)
        self.load_ctx_override = {}  # model -> context the server "really" loads
        self.partial = {}  # model -> fraction of size_vram
        self.load_hang = set()  # models whose load stalls and then fails
        self.load_delay = {}  # model -> seconds to stall a load
        self.on_generate = None  # callback(state, body) for each real generation request
        self.fail_generate = False

    def add(self, name, ctx, keep=-1, vram_frac=1.0):
        size = MODELS[name][1]
        self.loaded[name] = {"name": name, "model": name, "size": size, "size_vram": int(size * vram_frac),
                             "context_length": ctx, "digest": "d-" + name,
                             "expires_at": FAR if keep == -1 else "2026-11-27T12:00:00Z"}

    def ps(self):
        return {"models": list(self.loaded.values())}


def handler_for(state):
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
            with state.lock:
                state.log.append(("GET", self.path, None))
                if self.path == "/api/version":
                    return self._send({"version": "0.33.2"})
                if self.path == "/api/tags":
                    return self._send({"models": state.tags})
                if self.path == "/api/ps":
                    return self._send(state.ps())
            self._send({"error": "not found"}, 404)

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            with state.lock:
                state.log.append(("POST", self.path, body))
            if self.path != "/api/generate":
                return self._send({"error": "forbidden in tests"}, 404)
            model = body["model"]
            if body.get("keep_alive") == 0:
                with state.lock:
                    state.loaded.pop(model, None)
                return self._send({"model": model, "done": True, "done_reason": "unload"})
            if model not in MODELS:
                return self._send({"error": f"model '{model}' not found"}, 404)
            if body.get("prompt") == "":
                time.sleep(state.load_delay.get(model, 0))
                if model in state.load_hang:  # stalls, then never loads
                    return self._send({"error": "load abandoned"}, 500)
                with state.lock:
                    ctx = state.load_ctx_override.get(model, body["options"]["num_ctx"])
                    state.add(model, ctx, keep=body.get("keep_alive", "5m"), vram_frac=state.partial.get(model, 1.0))
                return self._send({"model": model, "done": True})
            if state.on_generate:
                state.on_generate(state, body)
            if state.fail_generate:
                return self._send({"error": "boom"}, 500)
            with state.lock:
                if model not in state.loaded:  # a generate loads the model, as the real server does
                    state.add(model, body["options"]["num_ctx"], keep="10m")
            self._send({"model": model, "response": "bug: 14 total: 20", "done": True, "done_reason": "stop",
                        "eval_count": 20, "eval_duration": 1_000_000_000, "total_duration": 1_500_000_000,
                        "load_duration": 100_000_000, "prompt_eval_count": 3000})
    return H


class Fake:
    def __init__(self):
        self.state = State()
        self.server = HTTPServer(("127.0.0.1", 0), handler_for(self.state))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=10)

    def posts(self):
        return [(p, b) for m, p, b in self.state.log if m == "POST"]
