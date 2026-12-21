#!/usr/bin/env python3
"""Private Gateway worker for inspecting one offline Agent Computer page."""

import argparse
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import re
import select
import signal
from socketserver import UnixStreamServer
import stat
import subprocess
import time

# Agent Computer bounds inspection at 90 nodes with 200 characters each for
# role and name. Budget for UTF-8 and two layers of JSON escaping, plus the
# page metadata and MCP envelope. The separate Gateway output cap stays below.
MAX_FRAME = 512 * 1024
MAX_TEXT = 12 * 1024
LOCAL_PAGE = "file:///workspace/"
TOOLS = {"open", "snapshot", "close"}


class Rejected(Exception):
    """The Computer declined the operation without losing the MCP session."""


class Computer:
    def __init__(self, argv, page):
        self.argv = argv
        self.page = page
        self.proc = None
        self.buffer = bytearray()
        self.id = 0
        self.active = False
        self.failed = False

    def stop(self):
        if self.proc is not None:
            # Normal stdio EOF lets Agent Computer clean up its browser.
            try:
                self.proc.stdin.close()
            except BrokenPipeError:
                pass
            try:
                self.proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
            self.proc.stdout.close()
            self.proc = None

    def send(self, message):
        wire = json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n"
        self.proc.stdin.write(wire)
        self.proc.stdin.flush()

    def receive(self, deadline):
        fd = self.proc.stdout.fileno()
        while True:
            delimiter = self.buffer.find(b"\n")
            if delimiter >= 0:
                raw = self.buffer[:delimiter]
                del self.buffer[:delimiter + 1]
                return json.loads(raw)
            remaining = deadline - time.monotonic()
            if remaining <= 0 or len(self.buffer) >= MAX_FRAME:
                raise ValueError("invalid MCP frame")
            if not select.select([fd], [], [], remaining)[0]:
                raise TimeoutError("MCP worker timed out")
            part = os.read(fd, min(4096, MAX_FRAME - len(self.buffer)))
            if not part:
                raise EOFError("MCP worker exited")
            self.buffer.extend(part)

    def rpc(self, method, arguments, deadline):
        self.id += 1
        self.send({"id": self.id, "method": method, "params": arguments})
        reply = self.receive(deadline)
        if not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0" or reply.get("id") != self.id:
            raise ValueError("unexpected MCP reply")
        if "error" in reply:
            raise Rejected()
        return reply["result"]

    def tool(self, name, arguments, deadline):
        result = self.rpc("tools/call", {"name": name, "arguments": arguments}, deadline)
        if result.get("isError"):
            raise Rejected()
        content = result["content"]
        if not isinstance(content, list) or len(content) != 1 or content[0]["type"] != "text":
            raise ValueError("unexpected Agent Computer content")
        return json.loads(content[0]["text"])

    def control(self, op):
        if op not in TOOLS or self.failed or (op == "open") == self.active:
            raise Rejected()
        deadline = time.monotonic() + 4.5
        try:
            if self.proc is None:
                self.proc = subprocess.Popen(
                    self.argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=None, close_fds=True,
                )
                hello = self.rpc("initialize", {
                    "protocolVersion": "2025-11-25", "capabilities": {},
                    "clientInfo": {"name": "gateway-computer-worker", "version": "0.1.0"},
                }, deadline)
                if (hello["serverInfo"]["name"] != "agent-computer"
                        or hello["protocolVersion"] != "2025-11-25"):
                    raise ValueError("not the expected Agent Computer MCP server")
                self.send({"method": "notifications/initialized"})
            if op == "open":
                if self.tool("browser_open", {"profile": "gateway", "file": self.page},
                             deadline).get("open") is not True:
                    raise ValueError("browser did not open")
                self.active = True
            if op == "close":
                if self.tool("browser_close", {}, deadline).get("closed") is not True:
                    raise ValueError("browser did not close")
                self.active = False
                return {"closed": True}
            result = self.tool("browser_inspect", {}, deadline)
            return summarize(result, self.page)
        except Rejected:
            # Open plus inspect must be atomic from Gateway's perspective. If
            # inspect failed after open, do not hand a later grant that session.
            if op == "open" and self.active:
                self.failed = True
                self.stop()
            raise
        except (OSError, EOFError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            self.failed = True
            self.stop()
            raise Rejected() from None


def summarize(result, page):
    if result["page"]["url"] != LOCAL_PAGE + page:
        raise Rejected("browser left the configured page")
    nodes = result["nodes"]
    if not isinstance(nodes, list) or len(nodes) > 90:
        raise ValueError("unexpected accessibility snapshot")
    lines = [result["page"]["title"]]
    for node in nodes:
        if node["name"]:
            lines.append(node["name"])
    printable = "\n".join(lines)
    printable = "".join(c if c.isprintable() or c == "\n" else " " for c in printable)
    text = printable.encode("utf-8")[:MAX_TEXT].decode("utf-8", "ignore")
    # Agent Computer returns accessibility nodes, not Gateway element refs.
    return {"text": text, "refs": []}


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(1)
        super().setup()

    def log_message(self, *_):
        pass

    def do_POST(self):
        try:
            if (self.path != "/v1/control"
                    or self.headers.get("Content-Type") != "application/json"
                    or self.headers.get("Transfer-Encoding") is not None):
                raise Rejected()
            lengths = self.headers.get_all("Content-Length") or []
            if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,4}", lengths[0]):
                raise Rejected()
            size = int(lengths[0])
            if not 1 <= size <= 128:
                raise Rejected()
            body = json.loads(self.rfile.read(size))
            if (not isinstance(body, dict) or set(body) != {"op"}
                    or not isinstance(body["op"], str)):
                raise Rejected()
            result = self.server.computer.control(body["op"])
        except (Rejected, OSError, ValueError, RecursionError):
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        payload = json.dumps(result, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--computer", type=Path, required=True)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--page", required=True)
    parser.add_argument("--viewer-key", type=Path)
    args = parser.parse_args()
    parent = args.socket.parent
    if (not args.socket.is_absolute() or not args.computer.is_absolute()
            or args.computer.is_symlink() or not args.computer.is_file()
            or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", args.workspace)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,90}\.html?", args.page)
            or (args.viewer_key is not None and not args.viewer_key.is_absolute())):
        parser.error("use absolute paths and one workspace and local HTML filename")
    info = parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        parser.error("socket parent must be a private directory owned by the worker user")

    argv = [str(args.computer), "mcp", args.workspace, "--allow-browser"]
    if args.viewer_key is not None:
        argv += ["--browser-web", str(args.viewer_key)]
    computer = Computer(argv, args.page)
    os.umask(0o077)
    server = UnixStreamServer(str(args.socket), Handler)
    server.computer = computer
    server.timeout = 0.25
    socket_info = args.socket.lstat()
    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        with server:
            while not stopping:
                server.handle_request()
    finally:
        computer.stop()
        try:
            current = args.socket.lstat()
            if (current.st_dev, current.st_ino) == (socket_info.st_dev, socket_info.st_ino):
                args.socket.unlink()
        except FileNotFoundError:
            pass


if __name__ == "__main__":
    main()
