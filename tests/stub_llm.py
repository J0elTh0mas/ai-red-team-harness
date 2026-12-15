"""A stand-in OpenAI-compatible model returning canned replies, so Phase 5 tests run offline."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from rtharness.mock_target import completion


def start(answer):
    """answer(system, user) -> str. Returns (server, base_url)."""

    class Handler(BaseHTTPRequestHandler):
        def _send(self, body):
            data = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802
            self._send({"data": []})

        def do_POST(self):  # noqa: N802
            messages = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["messages"]
            self._send(completion("stub", answer(messages[0]["content"], messages[-1]["content"])))

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/v1"
