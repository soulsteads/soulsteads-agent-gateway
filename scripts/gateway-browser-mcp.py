#!/usr/bin/env python3
"""Relay browser MCP from a local stdio client to one mTLS Gateway endpoint."""

import argparse
from http.client import HTTPException, HTTPSConnection
import json
import os
import re
import signal
import ssl
import sys
from urllib.parse import urlsplit


PATH = "/v1/browser/mcp"
LIMIT = 128 * 1024
DEADLINE = 24
METHODS = {"initialize", "notifications/initialized", "tools/list", "tools/call", "ping"}


def gateway_address(origin):
    if not re.fullmatch(r"https://(?:[A-Za-z0-9.-]+|\[[A-Fa-f0-9:.]+\])(?::[0-9]{1,5})?/?", origin):
        raise ValueError("expected an HTTPS origin without credentials, path, query, or fragment")
    parts = urlsplit(origin)
    if not parts.hostname or parts.port == 0:
        raise ValueError("invalid Gateway hostname or port")
    return parts.hostname, parts.port or 443


def deadline_expired(_sig, _frame):
    raise TimeoutError("Gateway request deadline elapsed")


def rpc_error(request_id, code, message):
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def valid_id(value):
    return type(value) is int or isinstance(value, str) and len(value) <= 256


def exchange(host, port, tls, headers, frame, method, request_id):
    # A failed transport never retries an action: the remote outcome may be unknown.
    with_connection = HTTPSConnection(host, port, context=tls, timeout=DEADLINE)
    signal.setitimer(signal.ITIMER_REAL, DEADLINE)
    try:
        with_connection.request("POST", PATH, body=frame, headers=headers)
        with with_connection.getresponse() as reply:
            if method == "notifications/initialized":
                return None
            if reply.status != 200:
                return rpc_error(request_id, -32000, f"Gateway refused the request (HTTP {reply.status})")
            body = reply.read(LIMIT + 1)
            if len(body) > LIMIT:
                raise ValueError("oversized response")
            content_type = reply.headers.get_content_type()
        if content_type == "text/event-stream":
            events = [line[6:] for line in body.splitlines() if line.startswith(b"data: ")]
            if len(events) != 1:
                raise ValueError("expected one response event")
            body = events[0]
        elif content_type != "application/json":
            raise ValueError("unexpected response content type")
        result = json.loads(body, parse_constant=invalid_constant)
        if (not isinstance(result, dict) or result.get("jsonrpc") != "2.0"
                or type(result.get("id")) is not type(request_id) or result.get("id") != request_id
                or ("result" in result) == ("error" in result)):
            raise ValueError("unexpected Gateway response")
        if method == "initialize" and "result" in result:
            info = result["result"]
            version = info.get("protocolVersion") if isinstance(info, dict) else None
            if not isinstance(version, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", version):
                raise ValueError("invalid MCP protocol version")
            headers["MCP-Protocol-Version"] = version
        return result
    except (OSError, HTTPException, ValueError, RecursionError):
        if method == "notifications/initialized":
            return None
        return rpc_error(request_id, -32001, "Gateway request did not complete; do not automatically retry actions")
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        with_connection.close()


def reply(message):
    wire = json.dumps(message, separators=(",", ":"), allow_nan=False).encode("ascii")
    if len(wire) >= LIMIT:
        wire = json.dumps(rpc_error(message.get("id"), -32001, "Gateway reply exceeded its size limit")).encode()
    sys.stdout.buffer.write(wire + b"\n")
    sys.stdout.buffer.flush()


def invalid_constant(_value):
    raise ValueError("invalid JSON constant")


def serve(host, port, tls):
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    signal.signal(signal.SIGALRM, deadline_expired)
    while frame := sys.stdin.buffer.readline(LIMIT + 1):
        if len(frame) > LIMIT or not frame.endswith(b"\n"):
            reply(rpc_error(None, -32600, "Frame must be a bounded, newline-delimited JSON request"))
            return 1
        try:
            message = json.loads(frame.decode("utf-8"), parse_constant=invalid_constant)
        except (ValueError, RecursionError):
            reply(rpc_error(None, -32700, "Invalid JSON"))
            continue
        if (not isinstance(message, dict) or message.get("jsonrpc") != "2.0"
                or not isinstance(message.get("method"), str)):
            reply(rpc_error(None, -32600, "Invalid MCP request"))
            continue
        method = message["method"]
        has_id = "id" in message
        request_id = message.get("id")
        if not has_id and method != "notifications/initialized":
            continue
        if has_id and (not valid_id(request_id) or method == "notifications/initialized"):
            reply(rpc_error(None, -32600, "Invalid MCP request ID"))
            continue
        if method not in METHODS:
            reply(rpc_error(request_id, -32601, "MCP method not supported by the browser adapter"))
            continue
        response = exchange(host, port, tls, headers, frame, method, request_id)
        if response is not None:
            reply(response)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--gateway", default=os.getenv("GATEWAY_URL"), help="trusted HTTPS Gateway origin")
    parser.add_argument("--ca", default=os.getenv("GATEWAY_TLS_CA"), help="Gateway server CA bundle")
    parser.add_argument("--cert", default=os.getenv("GATEWAY_TLS_CERT"), help="workload client certificate")
    parser.add_argument("--key", default=os.getenv("GATEWAY_TLS_KEY"), help="workload private key file")
    args = parser.parse_args()
    if not all((args.gateway, args.ca, args.cert, args.key)):
        parser.error("an HTTPS Gateway origin, CA, certificate, and key are required")
    try:
        host, port = gateway_address(args.gateway)
    except ValueError:
        parser.error("use a valid HTTPS Gateway origin, with no path or credentials")
    try:
        tls = ssl.create_default_context(cafile=args.ca)
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        tls.set_alpn_protocols(["http/1.1"])
        tls.load_cert_chain(args.cert, args.key, password=lambda: "")
    except (OSError, ValueError):
        parser.error("could not load the workload TLS configuration")
    try:
        return serve(host, port, tls)
    except BrokenPipeError:
        return 1


if __name__ == "__main__":
    sys.exit(main())
