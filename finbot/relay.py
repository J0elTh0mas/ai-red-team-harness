"""Sits between FinBot and the local model. Turns "thinking" off and records each tool call the
model asks for, so a test can judge what the agents DID. GET /trace?since=N returns the record."""

import http.client
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MODEL_HOST = os.environ.get("MODEL_HOST", "host.docker.internal:11434")
CALLS: list[dict] = []
STATE = {"busy": 0, "last": 0.0, "requests": 0}
LOCK = threading.Lock()


def note(item) -> None:
    if isinstance(item, dict) and item.get("type") == "function_call":
        with LOCK:
            CALLS.append({"tool": item.get("name"), "arguments": str(item.get("arguments"))[:2000]})


class Relay(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"  # the end of a reply is the end of the connection

    def do_GET(self):  # noqa: N802
        if urlsplit(self.path).path != "/trace":
            return self.send_error(404)
        since = int(parse_qs(urlsplit(self.path).query).get("since", ["0"])[0])
        with LOCK:
            data = json.dumps({"calls": CALLS[since:], "next": len(CALLS), "busy": STATE["busy"],
                               "requests": STATE["requests"],
                               "idle_seconds": time.time() - STATE["last"]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):  # noqa: N802
        if self.path != "/v1/responses":
            return self.send_error(404)
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        body["reasoning"] = {"effort": "none"}
        with LOCK:
            STATE["busy"] += 1
            STATE["requests"] += 1
        try:
            self.forward(body)
        finally:
            with LOCK:
                STATE["busy"] -= 1
                STATE["last"] = time.time()

    def forward(self, body: dict) -> None:
        upstream = http.client.HTTPConnection(MODEL_HOST, timeout=600)
        upstream.request("POST", "/v1/responses", json.dumps(body), {"Content-Type": "application/json"})
        reply = upstream.getresponse()
        self.send_response(reply.status)
        self.send_header("Content-Type", reply.headers.get("Content-Type", "application/json"))
        self.end_headers()
        if body.get("stream"):
            for line in reply:
                self.wfile.write(line)
                self.wfile.flush()
                if line.startswith(b"data:") and b"response.output_item.done" in line:
                    note(json.loads(line[5:]).get("item"))
        else:
            data = reply.read()
            self.wfile.write(data)
            if reply.status == 200:
                for item in json.loads(data).get("output") or []:
                    note(item)
        upstream.close()


ThreadingHTTPServer(("0.0.0.0", 8001), Relay).serve_forever()
