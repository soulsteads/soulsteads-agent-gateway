"""Synthetic CLI and Unix-socket tests. No vault account is used."""

import http.client
import importlib.machinery
import importlib.util
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ENTRYPOINT = Path(__file__).with_name("bitwarden")
LOADER = importlib.machinery.SourceFileLoader("vault_plugin", str(ENTRYPOINT))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
PLUGIN = importlib.util.module_from_spec(SPEC)
LOADER.exec_module(PLUGIN)

ORG = "00000000-0000-0000-0000-000000000001"
COLLECTION = "00000000-0000-0000-0000-000000000002"
ITEM = "00000000-0000-0000-0000-000000000003"
CONFIG = {
    "server": "https://vault.example.test",
    "records": {"fixture": {
        "host": "api.example.test", "routes": ["read"], "organization_id": ORG,
        "collection_id": COLLECTION, "item_id": ITEM, "field": "login.password", "include_username": True,
    }},
}
REQUEST = {"version": 1, "host": "api.example.test", "route": "read", "record": "fixture"}

FAKE_CLI = r"""
import json
import os
from pathlib import Path
import sys
import time

base = Path(__file__).parent
fixture = json.loads((base / "fixture.json").read_text())
assert os.environ["BW_NOINTERACTION"] == "true"
assert "--session" not in sys.argv
assert os.environ["BW_SESSION"] == fixture["session"]
with (base / "calls").open("a") as calls:
    calls.write(sys.argv[1] + "\n")
match sys.argv[1:]:
    case ["status"]:
        print(json.dumps(fixture["status"]))
    case ["sync"]:
        if fixture.get("slow_sync"):
            time.sleep(5)
        if fixture.get("oversize_sync"):
            print("x" * (300 * 1024))
        if fixture.get("fail_sync"):
            sys.exit(1)
    case ["get", "item", item_id]:
        assert item_id == fixture["item"]["id"]
        print(json.dumps(fixture["item"]))
    case _:
        sys.exit(2)
"""


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=5)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(self.path))


class VaultTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        self.session = self.path / "session"
        self.session.write_text("synthetic-session\n")
        self.session.chmod(0o600)
        self.cli = self.path / "bw"
        self.cli.write_text(f"#!{sys.executable}\n{FAKE_CLI}")
        self.cli.chmod(0o700)
        self.fixture = {
            "session": "synthetic-session",
            "status": {"serverUrl": CONFIG["server"], "status": "unlocked"},
            "item": {
                "id": ITEM, "organizationId": ORG, "collectionIds": [COLLECTION],
                "login": {"username": "fixture-user", "password": "initial-secret"},
                "fields": [{"name": "gateway_expires_at", "value": str(int(time.time()) + 300)}],
            },
        }
        self.write_fixture()
        self.vault = PLUGIN.Vault(CONFIG, str(self.cli), self.session)

    def write_fixture(self):
        (self.path / "fixture.json").write_text(json.dumps(self.fixture))

    def calls(self):
        return (self.path / "calls").read_text().splitlines()

    def test_checks_binding_before_starting_cli(self):
        for key, value in [("route", "write"), ("host", "wrong.example.test"), ("record", "other")]:
            with self.assertRaises(PermissionError):
                self.vault.resolve(REQUEST | {key: value})
        with self.assertRaises(ValueError):
            self.vault.resolve(REQUEST | {"version": True})
        self.assertFalse((self.path / "calls").exists())

    def test_failed_sync_blocks_stale_value_and_rotation_is_observed(self):
        first = self.vault.resolve(REQUEST)
        self.assertEqual(first["value"], "initial-secret")
        self.assertEqual(first["username"], "fixture-user")
        self.fixture["item"]["login"]["password"] = "rotated-secret"
        self.fixture["session"] = "rotated-session"
        self.write_fixture()
        replacement = self.path / "replacement"
        replacement.write_text("rotated-session\n")
        replacement.chmod(0o600)
        replacement.replace(self.session)
        self.assertEqual(self.vault.resolve(REQUEST)["value"], "rotated-secret")
        self.fixture["fail_sync"] = True
        self.write_fixture()
        with self.assertRaises(ValueError):
            self.vault.resolve(REQUEST)
        self.assertEqual(self.calls(), ["status", "sync", "get", "status", "sync", "get", "status", "sync"])

    def test_rejects_unprotected_session_and_wrong_vault(self):
        self.session.chmod(0o644)
        with self.assertRaises(ValueError):
            self.vault.resolve(REQUEST)
        linked = self.path / "linked"
        linked.symlink_to(self.session)
        with self.assertRaises(OSError):
            PLUGIN.load_session(linked)
        self.session.chmod(0o600)
        self.fixture["status"]["serverUrl"] = "https://other-vault.example.test"
        self.write_fixture()
        with self.assertRaises(ValueError):
            self.vault.resolve(REQUEST)
        self.assertEqual(self.calls(), ["status"])

    def test_rejects_missing_collection_expiry_and_ambiguous_fields(self):
        item = self.fixture["item"]
        item["collectionIds"] = []
        self.write_fixture()
        with self.assertRaises(PermissionError):
            self.vault.resolve(REQUEST)
        item["collectionIds"] = [COLLECTION]
        item["fields"][0]["value"] = "1"
        self.write_fixture()
        with self.assertRaises(PermissionError):
            self.vault.resolve(REQUEST)
        item["fields"].append(item["fields"][0])
        self.write_fixture()
        with self.assertRaises(ValueError):
            self.vault.resolve(REQUEST)

    def test_bounds_cli_deadline_and_output(self):
        self.fixture["oversize_sync"] = True
        self.write_fixture()
        with self.assertRaises(ValueError):
            self.vault.resolve(REQUEST)
        self.fixture["oversize_sync"] = False
        self.fixture["slow_sync"] = True
        self.write_fixture()
        env = dict(os.environ, BW_SESSION="synthetic-session", BW_NOINTERACTION="true")
        with self.assertRaises(TimeoutError):
            self.vault.command(["sync"], env, time.monotonic() + 0.5)
        self.assertEqual(self.calls(), ["status", "sync", "sync"])

    def test_unix_socket_valid_request_and_duplicate_key_denial(self):
        config = self.path / "plugin.json"
        config.write_text(json.dumps(CONFIG))
        endpoint = self.path / "gateway.sock"
        server = subprocess.Popen([sys.executable, str(ENTRYPOINT), "--socket", str(endpoint),
                                   "--config", str(config), "--session-file", str(self.session),
                                   "--bw", str(self.cli)], stderr=subprocess.DEVNULL)
        self.addCleanup(self.stop_server, server)
        deadline = time.monotonic() + 3
        while server.poll() is None and time.monotonic() < deadline:
            if endpoint.exists() and endpoint.stat().st_mode & 0o777 == 0o660:
                break
            time.sleep(0.01)
        self.assertTrue(endpoint.is_socket())
        self.assertEqual(endpoint.stat().st_mode & 0o777, 0o660)
        connection = UnixConnection(endpoint)
        self.addCleanup(connection.close)
        headers = {"Content-Type": "application/json"}
        connection.request("POST", "/v1/credentials/resolve", json.dumps(REQUEST), headers)
        response = connection.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(response.getheader("Cache-Control"), "no-store")
        self.assertEqual(json.loads(response.read())["value"], "initial-secret")
        connection.request("POST", "/v1/credentials/resolve", '{"record":"fixture","record":"other"}', headers)
        response = connection.getresponse()
        self.assertEqual(response.status, 503)
        self.assertEqual(response.read(), b"")
        self.assertEqual(self.calls(), ["status", "sync", "get"])

    @staticmethod
    def stop_server(server):
        if server.poll() is None:
            server.send_signal(signal.SIGTERM)
        try:
            server.wait(timeout=3)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
