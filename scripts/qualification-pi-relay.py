"""Relay Pi's streaming requests to an operator-provided local inference server."""
import http.client
import json
import os
import re
import socketserver
import sys
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

LIMIT = 128 * 1024
CREDENTIAL = re.compile(rb'agk_[0-9A-Za-z_-]{43}|-----BEGIN [A-Z ]*PRIVATE KEY-----')
socket_path, target_url, model = sys.argv[1:]
target = urlsplit(target_url)
if (
    target.scheme != "http"
    or target.hostname not in ("localhost", "127.0.0.1", "::1")
    or target.username
    or target.password
    or target.path.rstrip("/") != "/v1"
    or target.query
    or target.fragment
):
    raise SystemExit("Use a local HTTP inference server with a /v1 endpoint.")


class Relay(BaseHTTPRequestHandler):
    timeout = 10

    def log_message(self, *_args):
        pass

    def do_POST(self):
        if self.path != "/v1/chat/completions":
            self.send_error(404)
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= LIMIT:
                self.send_error(413)
                return
            body = self.rfile.read(size)
            if CREDENTIAL.search(body):
                self.send_error(403)
                return
            request = json.loads(body)
            if not isinstance(request, dict) or request.get("model") != model:
                self.send_error(403)
                return
        except (UnicodeError, ValueError):
            self.send_error(400)
            return

        upstream = http.client.HTTPConnection(target.hostname, target.port, timeout=90)
        try:
            upstream.request("POST", "/v1/chat/completions", body, {"Content-Type": "application/json"})
            response = upstream.getresponse()
            if response.status != 200:
                self.send_error(502, f"Local inference returned HTTP {response.status}")
                return
            self.send_response(200)
            self.send_header("Content-Type", response.getheader("Content-Type", "text/event-stream"))
            self.end_headers()
            remaining = LIMIT * 8
            while remaining:
                line = response.readline(remaining)
                if not line:
                    break
                self.wfile.write(line)
                self.wfile.flush()
                remaining -= len(line)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            return
        finally:
            upstream.close()


with socketserver.UnixStreamServer(socket_path, Relay) as server:
    os.chmod(socket_path, 0o666)
    server.serve_forever()
