#!/usr/bin/env python3
"""Reject new mutations while an operator-controlled freeze file exists."""
import argparse
import json
import os
import socketserver
from http.server import BaseHTTPRequestHandler
from pathlib import Path


class Review(BaseHTTPRequestHandler):
    # Policy payloads never belong in HTTP access logs.
    def log_message(self, *args):
        pass

    def do_POST(self):
        self.connection.settimeout(2)
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if self.path != "/v1/review" or not 0 < size <= 32768:
                raise ValueError
            event = json.loads(self.rfile.read(size))
            if event["version"] != 1 or event["stage"] != "request":
                raise ValueError
            if event["method"] not in {"GET", "POST", "PATCH", "PUT", "DELETE"}:
                raise ValueError
            try:
                self.server.freeze_file.stat()
                frozen = True
            except FileNotFoundError:
                frozen = False
        except (KeyError, OSError, TypeError, ValueError):
            self.send_error(400)
            return
        verdict = "deny" if frozen and event["method"] != "GET" else "allow"
        reply = {"version": 1, "decision": verdict}
        if self.server.release:
            reply["release"] = self.server.release
        body = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--freeze-file", type=Path, required=True)
    parser.add_argument("--release", help="deployed plugin release identifier")
    args = parser.parse_args()
    os.umask(0o117)
    with socketserver.UnixStreamServer(str(args.socket), Review) as server:
        server.release = args.release
        server.freeze_file = args.freeze_file
        try:
            server.serve_forever()
        finally:
            args.socket.unlink(missing_ok=True)
