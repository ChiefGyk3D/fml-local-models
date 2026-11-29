# SPDX-License-Identifier: GPL-3.0-or-later
"""Minimal Ollama client: one request in flight, explicit timeouts, no third-party packages."""

import json
import time
import urllib.error
import urllib.request

from . import netio

NUM_CTX = 8192
SEED = 42


class Client:
    def __init__(self, base_url, timeout=240.0, pause=0.3):
        self.base = netio.validate_url(base_url)  # http or https only; raises netio.InvalidUrl otherwise
        self.timeout = timeout
        self.pause = pause  # polite gap between requests

    @staticmethod
    def _failure(exc):
        """A bounded error record: category, HTTP status and scrubbed short text. Remote error bodies are
        scrubbed and capped (netio.scrub_text) before they are stored or printed."""
        category, status, text = netio.error_info(exc)
        if isinstance(exc, urllib.error.HTTPError):
            try:
                body = netio.read_json(exc, 65536)
                remote = body.get("error") if isinstance(body, dict) else None
            except (ValueError, OSError):
                remote = None
            if isinstance(remote, str) and remote:
                text = f"HTTP {exc.code}: {netio.scrub_text(remote)}"
        return {"error": text, "error_category": category, "http_status": status}

    @staticmethod
    def _shape(obj):
        if not isinstance(obj, dict):
            raise ValueError("the reply is not a JSON object")
        return obj

    def _post(self, path, body, timeout=None):
        data = json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, headers={"Content-Type": "application/json"})
        try:
            with netio.open_url(req, timeout=timeout or self.timeout) as r:
                return self._shape(netio.read_json(r))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            return self._failure(e)

    def _get(self, path):
        try:
            with netio.open_url(self.base + path, timeout=20) as r:
                return self._shape(netio.read_json(r))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            return self._failure(e)

    def version(self):
        return self._get("/api/version").get("version")

    def tags(self):
        return self._get("/api/tags").get("models", [])

    def ps(self):
        return self._get("/api/ps").get("models", [])

    def generate(self, model, prompt, num_predict=300):
        body = {
            "model": model,
            "prompt": prompt,
            "stream": False,
            "think": False,
            "keep_alive": "10m",
            "options": {"temperature": 0, "seed": SEED, "num_ctx": NUM_CTX, "num_predict": num_predict},
        }
        started = time.monotonic()
        r = self._post("/api/generate", body)
        think_rejected = False
        if "error" in r and "think" in r["error"].lower():
            # The model rejects the think parameter. Record it, retry without, and say so in the row.
            think_rejected = True
            body.pop("think")
            r = self._post("/api/generate", body)
        wall = time.monotonic() - started
        time.sleep(self.pause)
        if "error" in r:
            return {"error": r["error"], "error_category": r.get("error_category"), "http_status": r.get("http_status"),
                    "wall_s": wall}
        ev = r.get("eval_count") or 0
        evd = (r.get("eval_duration") or 0) / 1e9
        total = (r.get("total_duration") or 0) / 1e9
        load = (r.get("load_duration") or 0) / 1e9
        return {
            "response": r.get("response", ""),
            "thinking_chars": len(r.get("thinking") or ""),
            "think_rejected": think_rejected,
            "done_reason": r.get("done_reason"),
            "prompt_eval_count": r.get("prompt_eval_count"),
            "eval_count": ev,
            "tps": (ev / evd) if evd > 0 and ev > 1 else None,
            # time to first token: everything except generation and the one-off model load
            "ttft_s": max(0.0, total - evd - load),
            "load_s": load,
            "wall_s": wall,
        }

    def embed(self, model, texts):
        r = self._post("/api/embed", {"model": model, "input": texts, "keep_alive": "10m",
                                      "options": {"num_ctx": NUM_CTX}})
        time.sleep(self.pause)
        if "error" in r:
            return {"error": r["error"]}
        return {"embeddings": r["embeddings"], "prompt_eval_count": r.get("prompt_eval_count")}

    def unload(self, model):
        """keep_alive 0 evicts the model. A generate call with no prompt loads nothing new."""
        return self._post("/api/generate", {"model": model, "keep_alive": 0}, timeout=60)
