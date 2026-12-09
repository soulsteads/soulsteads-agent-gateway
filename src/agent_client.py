#!/usr/bin/env python3
"""Generated Soulsteads client. Only the gateway enforces authority."""

import argparse
import json
import os
import re
import ssl
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

OPERATIONS = json.loads("{}")  # generated snapshot
KEY = re.compile(r"agk_[A-Za-z0-9_-]{43}\Z")
APPROVAL = re.compile(r"[A-Za-z0-9_-]{22}\Z")
MAX_REQUEST = 256 * 1024
MAX_RESPONSE = 2 * 1024 * 1024


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def gateway_origin(value, isolated_http):
    if not all(33 <= ord(c) <= 126 for c in value) or any(c in value for c in "\\?#%@"):
        raise ValueError
    parts = urlsplit(value)
    if (not parts.hostname or parts.path not in ("", "/") or parts.port == 0
            or not re.fullmatch(r"(?:[A-Za-z0-9.-]+|\[[A-Fa-f0-9:.]+\])(?::[0-9]+)?", parts.netloc)):
        raise ValueError
    if parts.scheme != "https" and not (
        parts.scheme == "http" and (parts.hostname in ("127.0.0.1", "::1") or isolated_http)
    ):
        raise ValueError
    return f"{parts.scheme}://{parts.netloc}"


def fail(message):
    print(message, file=sys.stderr)
    return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("operation", nargs="?", choices=sorted(OPERATIONS) or None)
    parser.add_argument("--list", action="store_true", help="list the issued operation snapshot")
    parser.add_argument("--gateway", default=os.getenv("GATEWAY_URL", "http://127.0.0.1:8080"))
    parser.add_argument("--ca", default=os.getenv("GATEWAY_TLS_CA"), help="gateway trust bundle")
    parser.add_argument("--cert", default=os.getenv("GATEWAY_TLS_CERT"), help="workload certificate chain")
    parser.add_argument("--key", default=os.getenv("GATEWAY_TLS_KEY"), help="workload private key file")
    parser.add_argument("--isolated-http", action="store_true", help="explicitly allow HTTP on a trusted isolated network")
    parser.add_argument("--json-stdin", action="store_true", help="send a bounded JSON request body read from stdin")
    parser.add_argument("--approval", help="single-use gateway approval ID for this exact request")
    parser.add_argument("--operation-id", help="stable 16–64 character ID for this logical mutation; reuse it when checking a retry")
    args = parser.parse_args()
    if args.list:
        print(json.dumps(OPERATIONS, sort_keys=True))
        return 0
    if args.operation not in OPERATIONS:
        return fail("No such operation in this client.")
    rule = OPERATIONS[args.operation]
    if args.json_stdin and rule["method"] == "GET":
        return fail("GET operations do not accept a body.")
    if args.approval and (not rule["approval_required"] or not APPROVAL.fullmatch(args.approval)):
        return fail("Invalid approval for this operation.")
    key = os.getenv("GATEWAY_WORKLOAD_KEY", "")
    if not KEY.fullmatch(key):
        return fail("Set GATEWAY_WORKLOAD_KEY to a valid workload key.")
    try:
        origin = gateway_origin(args.gateway, args.isolated_http)
    except ValueError:
        return fail("Use a trusted gateway origin: HTTPS, loopback HTTP, or explicitly isolated HTTP.")
    if bool(args.cert) != bool(args.key) or (
        (args.ca or args.cert) and not origin.startswith("https://")
    ):
        return fail("TLS settings require HTTPS and a complete workload certificate and key pair.")
    headers = {"Authorization": f"Bearer {key}", "Accept": "application/json"}
    if args.operation_id:
        if rule["method"] == "GET" or not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", args.operation_id):
            return fail("Invalid mutation operation ID.")
        headers["Gateway-Operation-ID"] = args.operation_id
    data = None
    if args.json_stdin:
        data = sys.stdin.buffer.read(MAX_REQUEST + 1)
        if len(data) > MAX_REQUEST:
            return fail("Request exceeds the client size limit.")
        headers["Content-Type"] = "application/json"
    if args.approval:
        headers["Gateway-Approval"] = args.approval
    req = Request(f"{origin}/v1/proxy/{args.operation}", data, headers, method=rule["method"])
    try:
        handlers = [ProxyHandler({}), NoRedirects()]
        if origin.startswith("https://"):
            context = ssl.create_default_context(cafile=args.ca)
            if args.cert:
                context.load_cert_chain(args.cert, args.key)
            handlers.append(HTTPSHandler(context=context))
        with build_opener(*handlers).open(req, timeout=30) as response:
            result = response.read(MAX_RESPONSE + 1)
            if len(result) > MAX_RESPONSE:
                return fail("Response exceeds the client size limit.")
            sys.stdout.buffer.write(result)
            return 0
    except HTTPError as error:
        with error:
            if error.code == 428 and rule["approval_required"]:
                try:
                    receipt = json.loads(error.read(512))
                    approval = receipt.get("approval_id") if isinstance(receipt, dict) else None
                    if isinstance(approval, str) and APPROVAL.fullmatch(approval):
                        print(json.dumps({"approval_id": approval}))
                        return 2
                except (ValueError, RecursionError):
                    pass
            return fail(f"Gateway returned HTTP {error.code}.")
    except (URLError, OSError, ValueError):
        return fail("Gateway request could not be completed; check the upstream outcome before retrying a mutation.")


if __name__ == "__main__":
    raise SystemExit(main())
