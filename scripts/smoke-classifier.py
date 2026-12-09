"""Test-only loopback service. Exercises the protocol, not model accuracy."""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer

FIXTURES = {
    "rust-repo": '{"risks":[],"uncertain":false}',
    "review-veto": '{"risks":["confidential"],"uncertain":false}',
    "review-error": '{"unexpected":true}',
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if (
                self.path != "/v1/chat/completions"
                or not 0 < size <= 8192
                or "Authorization" in self.headers
                or "Cookie" in self.headers
            ):
                raise ValueError("unexpected request")
            request = json.loads(self.rfile.read(size))
            proposed = json.loads(request["messages"][1]["content"])
            route = proposed["route"]
            if request["model"] != "smoke-fixture" or proposed != {
                "route": route,
                "method": "GET",
                "destination": "https://api.github.com/repos/rust-lang/rust",
                "body": None,
            }:
                raise ValueError("unexpected model input")
            content = FIXTURES[route]
        except (ValueError, KeyError, IndexError, TypeError):
            print("unexpected review", flush=True)
            self.send_error(400)
            return
        print(f"review {route}", flush=True)
        response = json.dumps({"choices": [{
            "finish_reason": "stop",
            "message": {"role": "assistant", "content": content},
        }]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 9123), Handler).serve_forever()
