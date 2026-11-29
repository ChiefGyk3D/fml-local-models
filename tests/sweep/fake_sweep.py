# SPDX-License-Identifier: GPL-3.0-or-later
"""A fake Ollama server for the sweep tests. Every instance must be closed (shutdown, server_close, join)."""

import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

FAR = "2319-03-10T02:32:20.712231157Z"
MODELS = {"alpha:8b": (5_000_000_000, 6_000_000_000), "beta:4b": (3_000_000_000, 3_500_000_000),
          "gamma:12b": (7_000_000_000, 8_000_000_000)}
NEEDLE_RE = re.compile(r"access code for station (\w+) is (\d+)\.")


class QuietServer(HTTPServer):
    def handle_error(self, request, client_address):  # a client that gave up is expected in cap tests
        pass


class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.tags = [{"name": n, "model": n, "size": MODELS[n][0], "digest": "d-" + n} for n in MODELS]
        self.loaded = {}
        self.log = []
        self.trained = {}  # model -> trained context (None = /api/show fails)
        self.show_fails = False
        self.fit_limit = {}  # model -> largest num_ctx that fits fully on GPU (default: all)
        self.ctx_override = {}  # (model, requested ctx) -> context the server really loads
        self.load_error = {}  # (model, ctx) -> error text
        self.truncate_keep = None  # keep this fraction of the end of a long prompt (silent truncation)
        self.needle_delay = 0.0
        self.on_generate = None

    def add(self, name, ctx, keep="10m", frac=1.0):
        size = MODELS[name][1]
        self.loaded[name] = {"name": name, "model": name, "size": size, "size_vram": int(size * frac),
                             "context_length": ctx, "expires_at": FAR if keep == -1 else "2026-11-27T12:00:00Z"}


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
                    return self._send({"models": list(state.loaded.values())})
            self._send({"error": "not found"}, 404)

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            with state.lock:
                state.log.append(("POST", self.path, body))
            if self.path == "/api/show":
                m = body.get("model")
                if state.show_fails or m not in MODELS:
                    return self._send({"error": "show unavailable"}, 404)
                t = state.trained.get(m)
                info = {"general.architecture": "x"}
                if t:
                    info["x.context_length"] = t
                return self._send({"model_info": info})
            if self.path != "/api/generate":
                return self._send({"error": "forbidden in tests"}, 404)
            model = body["model"]
            opts = body.get("options") or {}
            if body.get("keep_alive") == 0:
                with state.lock:
                    state.loaded.pop(model, None)
                return self._send({"model": model, "done": True, "done_reason": "unload"})
            if model not in MODELS:
                return self._send({"error": f"model '{model}' not found"}, 404)
            ctx = opts.get("num_ctx")
            if body.get("prompt") == "":
                err = state.load_error.get((model, ctx))
                if err:
                    return self._send({"error": err}, 500)
                real = state.ctx_override.get((model, ctx), ctx)
                lim = state.fit_limit.get(model)
                with state.lock:
                    state.add(model, real, keep=body.get("keep_alive", "5m"),
                              frac=0.6 if lim is not None and ctx > lim else 1.0)
                return self._send({"model": model, "done": True})
            if state.on_generate:
                state.on_generate(state, body)
            prompt = body["prompt"]
            answer = "bug: 14 total: 20"
            pe = max(1, len(prompt) // 4)
            if "Question: what is the access code for station" in prompt:
                time.sleep(state.needle_delay)
                seen = prompt
                if state.truncate_keep is not None:
                    seen = prompt[int(len(prompt) * (1 - state.truncate_keep)):]
                    pe = max(1, len(seen) // 4)
                answer = ", ".join(f"{s}={v}" for s, v in NEEDLE_RE.findall(seen))
            elif "access code is 7342" in prompt:
                answer = "7342" if len(prompt) // 4 < (ctx or 0) else "unknown"
            with state.lock:
                if model not in state.loaded:
                    state.add(model, ctx)
            self._send({"model": model, "response": answer, "done": True, "done_reason": "stop",
                        "eval_count": 20, "eval_duration": 1_000_000_000, "total_duration": 1_500_000_000,
                        "load_duration": 100_000_000, "prompt_eval_count": pe})
    return H


class Fake:
    def __init__(self):
        self.state = State()
        self.server = QuietServer(("127.0.0.1", 0), handler_for(self.state))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=10)

    def posts(self):
        return [(p, b) for m, p, b in self.state.log if m == "POST"]
