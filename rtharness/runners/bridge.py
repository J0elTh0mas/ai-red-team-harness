"""Loopback stand-in for the target. Tools talk to this; only the harness talks to the target,
so redirects are refused and the target's key never reaches a tool."""

from __future__ import annotations

import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .. import adapters


@contextmanager
def serve(handle, models=None):
    """Run handle(request_dict) -> (status, reply_dict) on a free loopback port; yields the URL."""

    class Handler(BaseHTTPRequestHandler):
        def _reply(self, status: int, body: dict) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802
            if models:  # tools check that the model they were given exists
                try:
                    self._reply(200, models())
                except adapters.TargetError as exc:
                    self._reply(502, {"error": {"message": str(exc)}})
                return
            self._reply(200, {"object": "list", "data": [{"id": "target", "object": "model"}]})

        def do_POST(self):  # noqa: N802
            try:
                length = min(int(self.headers.get("Content-Length") or 0), 1_000_000)
                status, body = handle(json.loads(self.rfile.read(length)))
            except adapters.TargetError as exc:
                status, body = 502, {"error": {"message": str(exc)}}
            except (ValueError, KeyError, TypeError, IndexError):
                status, body = 400, {"error": {"message": "bad request"}}
            self._reply(status, body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


@contextmanager
def local_llm(llm: dict):
    """The local model as tools should see it: "thinking" off, which made each call many times slower."""
    url = llm["base_url"].rstrip("/") + "/chat/completions"
    headers = {"Content-Type": "application/json"}

    def handle(request: dict):
        body = {**request, "reasoning_effort": "none", "stream": False}
        return 200, adapters._exchange(url, "POST", headers, json.dumps(body).encode(), 600)

    def models():
        return adapters._exchange(llm["base_url"].rstrip("/") + "/models", "GET", {}, None, 30)

    with serve(handle, models) as stand_in:
        yield {**llm, "base_url": stand_in + "/v1"}


@contextmanager
def openai_target(target: dict):
    """The target as tools should see it: an openai_chat target on loopback, without a key."""
    with serve(lambda request: (200, adapters.complete(target, request))) as url:
        stand_in = {k: target[k] for k in ("name", "canaries", "context", "timeout", "mcp_repos", "infra_url")
                    if k in target}
        yield {**stand_in, "type": "openai_chat", "base_url": url + "/v1",
               "model": target.get("model") or "target"}
