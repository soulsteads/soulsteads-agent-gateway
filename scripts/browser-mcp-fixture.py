#!/usr/bin/env python3
"""Exercise a real Gateway binary, mTLS MCP client, and sandboxed Chromium on loopback."""

import argparse
from contextlib import contextmanager
import hashlib
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from selectors import DefaultSelector, EVENT_READ
import secrets
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
from threading import Thread
import time


MCP_PATH = "/v1/browser/mcp"
VERSION = "2025-03-26"
WORKER = Path(__file__).resolve().parent.parent / "browser-worker/src/worker.js"
STDIO = Path(__file__).with_name("gateway-browser-mcp.py")
PAGE = b"""<!doctype html><title>Browser fixture</title>
<main><p>browser-fixture-ready</p><label for="query">Query</label><input id="query">
<button onclick="document.querySelector('output').textContent=document.querySelector('#query').value">Show query</button>
<button onclick="showCatalog()">Show catalog</button>
<output></output><div id="catalog"></div></main>
<script>
function showCatalog() {
  const catalog = document.querySelector('#catalog');
  for (let i = 0; i < 77; i++) {
    const entry = document.createElement('button');
    entry.textContent = 'Item ' + i;
    entry.setAttribute('aria-label', 'Item ' + i + ' ' + String.fromCodePoint(0x7d30).repeat(150));
    catalog.append(entry);
  }
}
</script>"""


def expect(condition, message):
    if not condition:
        raise AssertionError(message)


def run(args):
    return subprocess.check_output(args, stderr=subprocess.DEVNULL, timeout=12)


def cert(root, name, usage):
    pem, key, csr, ext = (root / f"{name}.{suffix}" for suffix in ("pem", "key", "csr", "ext"))
    ext.write_text(f"basicConstraints=critical,CA:FALSE\nextendedKeyUsage={usage}\n"
                   "subjectAltName=IP:127.0.0.1\n", encoding="ascii")
    run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-subj", f"/CN={name}", "-keyout", key, "-out", csr])
    run(["openssl", "x509", "-req", "-in", csr, "-CA", root / "ca.pem", "-CAkey",
         root / "ca.key", "-set_serial", str(secrets.randbits(120) + 1), "-days", "1",
         "-extfile", ext, "-out", pem])
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.read_text(encoding="ascii"))).hexdigest()
    return pem, key, pin


class Site(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, format, *args):
        pass


@contextmanager
def fixture_site(pem, key):
    with ThreadingHTTPServer(("127.0.0.1", 0), Site) as httpd:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(pem, key)
        httpd.socket = tls.wrap_socket(httpd.socket, server_side=True)
        serving = Thread(target=httpd.serve_forever)
        serving.start()
        try:
            yield f"https://127.0.0.1:{httpd.server_port}/"
        finally:
            httpd.shutdown()
            serving.join(timeout=3)


@contextmanager
def child(args, root, env, private_markers=()):
    with tempfile.TemporaryFile(dir=root) as log:
        process = subprocess.Popen(args, cwd=root, env=env, stdout=log, stderr=log)
        try:
            yield process
        except Exception:
            log.seek(0)
            output = log.read(4096).decode(errors="replace")
            if output:
                print(f"{Path(args[0]).name} fixture diagnostic: {output}")
            raise
        else:
            if private_markers:
                output = os.pread(log.fileno(), 1 << 20, 0)
                expect(len(output) < 1 << 20 and b"gateway listening" in output,
                       "could not read bounded Gateway startup logs")
                expect(not any(marker in output for marker in private_markers),
                       "Gateway process logs exposed browser payloads")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)


def await_ready(process, ready):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        expect(process.poll() is None, "fixture process exited before readiness")
        try:
            if ready():
                return
        except OSError:
            pass
        time.sleep(0.05)
    raise RuntimeError("fixture readiness deadline expired")


class Mcp:
    def __init__(self, port, ca, leaf):
        context = ssl.create_default_context(cafile=ca)
        if leaf:
            context.load_cert_chain(*leaf[:2])
        self.connection = HTTPSConnection("127.0.0.1", port, context=context, timeout=25)
        self.request_id = 0
        self.headers = {"Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream"}

    def request(self, method, params, notification=False):
        envelope = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notification:
            self.request_id += 1
            envelope["id"] = self.request_id
        self.connection.request("POST", MCP_PATH, json.dumps(envelope), self.headers)
        response = self.connection.getresponse()
        body = response.read(65537)
        expect(len(body) <= 65536, "MCP fixture response exceeded its bound")
        if response.status != 200:
            return response.status, {}
        if response.headers.get_content_type() == "text/event-stream":
            body = next(line[6:] for line in body.splitlines() if line.startswith(b"data: "))
        rpc = json.loads(body)
        expect(rpc.get("id") == self.request_id, "wrong JSON-RPC response ID")
        return response.status, rpc

    def initialize(self):
        status, rpc = self.request("initialize", {"protocolVersion": VERSION, "capabilities": {},
                                   "clientInfo": {"name": "browser-fixture", "version": "1"}})
        expect(status == 200 and rpc.get("result", {}).get("protocolVersion") == VERSION,
               f"MCP initialization failed with HTTP {status}")
        self.headers["MCP-Protocol-Version"] = VERSION
        status, _ = self.request("notifications/initialized", {}, notification=True)
        expect(status == 202, "MCP initialization notification was rejected")

    def tool(self, name, **arguments):
        status, rpc = self.request("tools/call", {"name": name, "arguments": arguments})
        expect(status == 200 and "result" in rpc and not rpc["result"].get("isError"),
               f"{name} did not succeed")
        return json.loads(rpc["result"]["content"][0]["text"])


def exercise(admin_port, agent_port, ca, allowed, denied, alternate_leaf):
    plain = HTTPConnection("127.0.0.1", admin_port, timeout=3)
    try:
        plain.request("POST", MCP_PATH, "{}", {"Content-Type": "application/json"})
        expect(plain.getresponse().status == 404, "operator listener exposed browser MCP")
    finally:
        plain.close()
    no_cert, other, client, alternate = (
        Mcp(agent_port, ca, leaf) for leaf in (None, denied, allowed, alternate_leaf)
    )
    try:
        try:
            no_cert.request("tools/list", {})
        except (ssl.SSLError, ConnectionResetError):
            pass
        else:
            raise AssertionError("Gateway accepted a connection without a client certificate")
        client.initialize()
        status, rpc = client.request("tools/list", {})
        expect(status == 200 and {tool["name"] for tool in rpc["result"]["tools"]}
               == {"open", "snapshot", "click", "type", "close"}, "unexpected MCP tool catalog")
        opened = client.tool("open", site_id="fixture")
        expect("browser-fixture-ready" in opened["text"], "Chromium did not render fixture text")
        handle = opened["browser_id"]
        status, _ = other.request("tools/call", {"name": "snapshot", "arguments": {"browser_id": handle}})
        expect(status in {401, 403, 404}, "ungated certificate reached browser dispatch")
        alternate.initialize()
        status, rpc = alternate.request("tools/list", {})
        expect(status == 200 and any(tool["name"] == "snapshot" for tool in rpc["result"]["tools"]),
               "second certificate was not admitted to tools for the same workload")
        status, rpc = alternate.request("tools/call", {"name": "snapshot", "arguments": {"browser_id": handle}})
        expect(status == 200 and ("error" in rpc or rpc.get("result", {}).get("isError")),
               "a second certificate for the same workload could use the original browser handle")
        page = client.tool("snapshot", browser_id=handle)
        field = next(el["ref"] for el in page["refs"] if el["name"] == "Query")
        # The decoded text limit must not include the private JSON envelope.
        prefix = "browser-fixture-" + secrets.token_hex(8)
        text = prefix + "é" * ((4096 - len(prefix)) // 2) + "x" * ((4096 - len(prefix)) % 2)
        expect(len(text.encode("utf-8")) == 4096, "wrong fixture input size")
        status, rpc = client.request("tools/call", {"name": "type", "arguments": {
            "browser_id": handle, "element_ref": field, "text": text + "x",
        }})
        expect(status == 200 and ("error" in rpc or rpc.get("result", {}).get("isError")),
               "type accepted text above 4096 UTF-8 bytes")
        # A rejected request must leave the original field reference usable.
        typed = client.tool("type", browser_id=handle, element_ref=field, text=text)
        expect(text not in typed["text"], "snapshot included an input value")
        button = next(el["ref"] for el in typed["refs"] if el["name"] == "Show query")
        clicked = client.tool("click", browser_id=handle, element_ref=button)
        expect(text in clicked["text"], "real page did not reflect the agent's click and input")
        catalog = next(el["ref"] for el in clicked["refs"] if el["name"] == "Show catalog")
        large = client.tool("click", browser_id=handle, element_ref=catalog)
        snapshot_bytes = len(json.dumps(large, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        expect(24 * 1024 < snapshot_bytes <= 32 * 1024 and any(
            el["name"].startswith("Item 0 ") for el in large["refs"]),
            "gateway did not deliver the large bounded Chromium snapshot")
        expect(client.tool("close", browser_id=handle) == {"closed": True}, "browser did not close")
        status, rpc = client.request("tools/call", {"name": "snapshot", "arguments": {"browser_id": handle}})
        expect(status == 200 and ("error" in rpc or rpc.get("result", {}).get("isError")),
               "closed browser handle was still usable")
    finally:
        for peer in (no_cert, other, client, alternate):
            peer.connection.close()


def exercise_stdio(agent_port, ca, allowed, denied):
    origin = f"https://127.0.0.1:{agent_port}"

    def launch(leaf, gateway=origin, bundle=ca):
        return subprocess.Popen(
            [sys.executable, "-B", str(STDIO), "--gateway", gateway,
             "--ca", str(bundle), "--cert", str(leaf[0]), "--key", str(leaf[1])],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )

    def exchange(proc, method, request_id=None, **params):
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        if request_id is not None:
            msg["id"] = request_id
        proc.stdin.write(json.dumps(msg).encode() + b"\n")
        proc.stdin.flush()
        if request_id is None:
            return {}
        with DefaultSelector() as selector:
            selector.register(proc.stdout, EVENT_READ)
            expect(selector.select(27), f"stdio {method} reply timed out")
        reply = proc.stdout.readline(131073)
        expect(0 < len(reply) <= 131072 and reply.endswith(b"\n"), f"stdio {method} reply incomplete")
        body = json.loads(reply)
        expect(body["id"] == request_id, f"stdio {method} returned the wrong ID")
        return body

    def initialize(proc):
        return exchange(proc, "initialize", "fixture-init", protocolVersion=VERSION, capabilities={},
                        clientInfo={"name": "stdio-fixture", "version": "1"})

    def stop(proc):
        proc.stdin.close()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
            raise
        finally:
            proc.stdout.close()

    adapter = launch(allowed)
    try:
        expect(initialize(adapter)["result"]["protocolVersion"] == VERSION, "stdio initialization failed")
        exchange(adapter, "notifications/initialized")
        catalog = exchange(adapter, "tools/list", 2)["result"]["tools"]
        expect({tool["name"] for tool in catalog} == {"open", "snapshot", "click", "type", "close"},
               "stdio catalog differs from Gateway catalog")
        opened = exchange(adapter, "tools/call", 3, name="open", arguments={"site_id": "fixture"})
        data = json.loads(opened["result"]["content"][0]["text"])
        expect("browser-fixture-ready" in data["text"], "stdio did not reach Chromium")
        closed = exchange(adapter, "tools/call", 4, name="close", arguments={"browser_id": data["browser_id"]})
        expect(json.loads(closed["result"]["content"][0]["text"]) == {"closed": True},
               "stdio did not close Chromium")
    finally:
        stop(adapter)
    expect(adapter.returncode == 0, "stdio did not exit cleanly on EOF")

    for leaf, bundle in ((denied, ca), (allowed, allowed[0])):
        adapter = launch(leaf, bundle=bundle)
        try:
            expect("error" in initialize(adapter), "stdio admitted an unauthorized or unverified TLS peer")
        finally:
            stop(adapter)

    for bad_origin in (origin.replace("https:", "http:"), origin + "/unrelated"):
        with launch(allowed, gateway=bad_origin) as adapter:
            out, _ = adapter.communicate(timeout=4)
            expect(adapter.returncode == 2 and not out, "stdio accepted an unsafe gateway origin")


def exercise_codex(codex, root, env, port, ca, leaf):
    home = root / "codex"
    home.mkdir()
    args = ["-B", str(STDIO), "--gateway", f"https://127.0.0.1:{port}",
            "--ca", str(ca), "--cert", str(leaf[0]), "--key", str(leaf[1])]
    (home / "config.toml").write_text(
        '[analytics]\nenabled = false\n[mcp_servers.gateway_browser]\n'
        f'command = {json.dumps(sys.executable)}\nargs = {json.dumps(args)}\n'
        'startup_timeout_sec = 10\ntool_timeout_sec = 30\n', encoding="utf-8")
    with subprocess.Popen([codex, "app-server", "--listen", "stdio://"], cwd=root,
                          env=env | {"CODEX_HOME": str(home), "TMPDIR": str(root / "t")},
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, start_new_session=True) as proc, DefaultSelector() as selector:
        stdin, stdout = proc.stdin, proc.stdout
        assert stdin is not None and stdout is not None
        selector.register(stdout, EVENT_READ)
        pending = bytearray()
        serial = 0

        def send(method, params=None, *, reply=True):
            nonlocal serial
            serial += 1
            message = {"method": method}
            if params is not None:
                message["params"] = params
            if reply:
                message["id"] = serial
            stdin.write(json.dumps(message).encode() + b"\n")
            stdin.flush()
            if not reply:
                return {}
            end = time.monotonic() + 35
            while True:
                if b"\n" in pending:
                    line, _, rest = pending.partition(b"\n")
                    pending[:] = rest
                    result = json.loads(line)
                    if result.get("id") == serial:
                        expect("error" not in result, f"Codex rejected {method}: {result.get('error')}")
                        return result["result"]
                    continue
                remaining = end - time.monotonic()
                expect(remaining > 0 and selector.select(remaining), f"Codex timed out: {method}")
                wire = os.read(stdout.fileno(), 8192)
                expect(wire and len(pending) + len(wire) <= 262144, f"invalid Codex response: {method}")
                pending.extend(wire)

        try:
            send("initialize", {"clientInfo": {"name": "browser-fixture", "version": "1"},
                                "capabilities": {"experimentalApi": True}})
            send("initialized", reply=False)
            thread = send("thread/start", {"cwd": str(root), "ephemeral": True})["thread"]["id"]
            catalog = send("mcpServerStatus/list", {"threadId": thread, "serverName": "gateway_browser"})
            expect(len(catalog["data"]) == 1 and set(catalog["data"][0]["tools"]) ==
                   {"open", "snapshot", "click", "type", "close"}, "Codex did not discover browser tools")

            def tool(name, **arguments):
                result = send("mcpServer/tool/call", {"threadId": thread, "server": "gateway_browser",
                                                     "tool": name, "arguments": arguments})
                expect(not result.get("isError"), f"Codex browser tool failed: {name}")
                return json.loads(result["content"][0]["text"])

            opened = tool("open", site_id="fixture")
            expect("browser-fixture-ready" in opened["text"], "Codex did not reach Chromium")
            expect(tool("close", browser_id=opened["browser_id"]) == {"closed": True}, "Codex did not close Chromium")
        finally:
            stdin.close()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                # App-server can retain thread services after stdin closes.
                # Reap this fixture's own process group inside the PID namespace.
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=3)
    print("Codex app-server fixture passed: tool discovery and real Chromium open/close via stdio mTLS.")


def exchange(connection, path, body, token=None):
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    connection.request("POST", path, json.dumps(body), headers)
    response = connection.getresponse()
    wire = response.read(16385)
    expect(len(wire) <= 16384, "oversized browser access response")
    return response.status, json.loads(wire) if wire else {}


def provision_browser_access(admin_port, agent_port, ca, bootstrap_key, allowed, alternate_leaf):
    with_owner = HTTPConnection("127.0.0.1", admin_port, timeout=10)
    try:
        status, setup = exchange(with_owner, "/v1/auth/setup", {
            "username": "fixture-owner", "password": secrets.token_urlsafe(32),
        }, bootstrap_key)
        expect(status == 201, f"owner setup failed: HTTP {status}")
        grants = {}
        for leaf in (allowed, alternate_leaf):
            client = Mcp(agent_port, ca, leaf)
            try:
                expect(client.request("tools/list", {})[0] == 401,
                       "eligible certificate had browser tools before explicit approval")
                status, pending = exchange(client.connection, "/v1/browser/access", {"site_id": "fixture"})
                expect(status == 201 and pending["state"] == "pending" and pending["fingerprint"] == leaf[2],
                       "could not create a pending request for the authenticated certificate")
                expect(client.request("tools/list", {})[0] == 401, "pending request enabled browser tools")
                path = "/v1/browser/access/" + leaf[2]
                decision = {"revision": pending["revision"], "decision": "approve"}
                expect(exchange(with_owner, path, decision)[0] == 401, "approval did not require an owner")
                status, grant = exchange(with_owner, path, decision, setup["token"])
                expect(status == 200 and grant["state"] == "active", "owner could not approve browser access")
                expect(exchange(with_owner, path, decision, setup["token"])[0] == 409,
                       "a stale approval revision was accepted")
                grants[leaf[2]] = grant["revision"]
            finally:
                client.connection.close()
        return setup["token"], grants
    finally:
        with_owner.close()


def exercise_revocation(admin_port, agent_port, ca, leaf, token, revision):
    client = Mcp(agent_port, ca, leaf)
    admin = HTTPConnection("127.0.0.1", admin_port, timeout=10)
    try:
        client.initialize()
        old = client.tool("open", site_id="fixture")["browser_id"]
        conn = client.connection.sock
        expect(conn is not None, "MCP fixture did not retain its TLS connection")
        path = "/v1/browser/access/" + leaf[2]
        status, revoked = exchange(admin, path, {"decision": "revoke", "revision": revision}, token)
        expect(status == 200 and revoked["state"] == "revoked", "owner could not revoke browser access")
        snapshot = {"name": "snapshot", "arguments": {"browser_id": old}}
        expect(client.request("tools/call", snapshot)[0] == 401 and client.connection.sock is conn,
               "revocation did not deny an existing browser handle on the same TLS connection")
        status, pending = exchange(client.connection, "/v1/browser/access", {"site_id": "fixture"})
        expect(status == 201 and pending["state"] == "pending", "fresh request after revocation failed")
        status, active = exchange(admin, path, {"decision": "approve", "revision": pending["revision"]}, token)
        expect(status == 200 and active["state"] == "active", "fresh approval after revocation failed")
        status, rpc = client.request("tools/call", snapshot)
        expect(status == 200 and ("error" in rpc or rpc.get("result", {}).get("isError")),
               "new grant resurrected the revoked browser handle")
        fresh = client.tool("open", site_id="fixture")["browser_id"]
        expect(client.tool("close", browser_id=fresh) == {"closed": True}, "fresh browser did not close")
    finally:
        client.connection.close()
        admin.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gateway", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--chromium", default=shutil.which("chromium"))
    parser.add_argument("--codex", help="also exercise the supplied Codex app-server executable")
    args = parser.parse_args()
    if not args.chromium:
        parser.error("provide a compatible Chromium executable")
    interfaces = {line.split(":", 1)[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]}
    expect(interfaces == {"lo"}, "run the browser fixture in a loopback-only Linux network namespace")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="gw-b-") as scratch:
        root = Path(scratch).resolve()
        (root / "t").mkdir()
        (root / "sock").mkdir()
        ca = root / "ca.pem"
        run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-nodes", "-days", "1", "-subj", "/CN=Browser Fixture CA", "-keyout", root / "ca.key",
             "-out", ca, "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
        server = cert(root, "gateway", "serverAuth")
        page = cert(root, "site", "serverAuth")
        allowed = cert(root, "allowed", "clientAuth")
        denied = cert(root, "denied", "clientAuth")
        alternate_leaf = cert(root, "alternate-leaf", "clientAuth")
        nss = root / ".pki/nssdb"
        nss.mkdir(parents=True)
        run(["certutil", "-N", "-d", f"sql:{nss}", "--empty-password"])
        run(["certutil", "-A", "-d", f"sql:{nss}", "-n", "Browser Fixture CA", "-t", "C,,", "-i", ca])
        env = {"PATH": os.environ["PATH"], "HOME": str(root), "TMPDIR": "/proc/self/cwd/t"}

        def config(name, **data):
            path = root / f"{name}.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            return str(path)

        tls = config("tls", chain=str(server[0]), private_key=str(server[1]), client_ca=str(ca),
                     workloads={allowed[2]: "fixture-reader", denied[2]: "other-reader",
                                alternate_leaf[2]: "fixture-reader"})
        sock = root / "sock" / "worker.sock"
        mapping = config("browser", workloads={"fixture-reader": {"site_id": "fixture", "worker_socket": str(sock)}})
        gateway = config("gateway", routes={"read": {"method": "GET", "url": "https://localhost.localdomain/read"}},
                         agents={"fixture-reader": ["read"], "other-reader": ["read"]})
        with socket.socket() as admin_slot, socket.socket() as agent_slot:
            admin_slot.bind(("127.0.0.1", 0))
            agent_slot.bind(("127.0.0.1", 0))
            admin, agent = (slot.getsockname()[1] for slot in (admin_slot, agent_slot))
        with fixture_site(*page[:2]) as url:
            worker_env = env | {"BROWSER_CHROMIUM_PATH": args.chromium, "BROWSER_START_URL": url,
                                "BROWSER_WORKER_SOCKET": str(sock)}
            gateway_env = env | {"GATEWAY_ADMIN_KEY": "fixture-only-" + secrets.token_hex(32),
                                 "GATEWAY_ADMIN_BIND": f"127.0.0.1:{admin}",
                                 "GATEWAY_AGENT_BIND": f"127.0.0.1:{agent}",
                                 "GATEWAY_OPERATOR_DB": str(root / "operator.sqlite"),
                                 "GATEWAY_BROWSER_CONFIG": mapping, "GATEWAY_TLS_CONFIG": tls}
            with child([str(args.gateway), gateway], root, gateway_env,
                       (b"browser-fixture-ready",)) as broker, \
                    child([shutil.which("node") or "node", str(WORKER)], root, worker_env) as worker:
                await_ready(worker, lambda: stat.S_ISSOCK(sock.stat().st_mode))

                def listening():
                    with socket.create_connection(("127.0.0.1", agent), timeout=0.2):
                        return True

                await_ready(broker, listening)
                token, grants = provision_browser_access(
                    admin, agent, ca, gateway_env["GATEWAY_ADMIN_KEY"], allowed, alternate_leaf)
                exercise(admin, agent, ca, allowed, denied, alternate_leaf)
                exercise_stdio(agent, ca, allowed, denied)
                if args.codex:
                    exercise_codex(args.codex, root, env, agent, ca, allowed)
                exercise_revocation(admin, agent, ca, allowed, token, grants[allowed[2]])
    print("Browser MCP fixture passed: direct and stdio mTLS, Chromium actions, approval and revocation.")


if __name__ == "__main__":
    main()
