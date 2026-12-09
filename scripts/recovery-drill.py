#!/usr/bin/env python3
"""Exercise encrypted restore, operation reconciliation, and receipt replay denial."""

import argparse
from contextlib import contextmanager
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


RECOVERY = Path(__file__).with_name("recovery.py")
LOCAL_HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))
SETUP_KEY = "fixture-only-" + secrets.token_hex(32)
PASSWORD = "fixture-only-" + secrets.token_hex(20)
CREDENTIALS = {"username": "drill-owner", "password": PASSWORD}
CONFIG = {
    "routes": {
        "read": {"method": "GET", "url": "https://localhost.localdomain/read"},
        "write": {
            "method": "POST",
            "url": "https://localhost.localdomain/operation",
            "approval": "off",
        }
    },
    "agents": {"drill-workload": ["read", "write"]},
}


def ephemeral_address():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return f"127.0.0.1:{listener.getsockname()[1]}"


class Gateway:
    def __init__(self, admin, workload):
        self.admin = admin
        self.workload = workload

    def request(self, path, token=None, data=None, operation=None, expected=200, workload=False):
        origin = self.workload if workload else self.admin
        headers = {}
        if token:
            headers["Authorization"] = "Bearer " + token
        if operation:
            headers["Gateway-Operation-Id"] = operation
        content = None
        if data is not None:
            headers["Content-Type"] = "application/json"
            content = json.dumps(data).encode()
        req = urllib.request.Request(f"http://{origin}{path}", content, headers)
        try:
            with LOCAL_HTTP.open(req, timeout=18) as reply:
                status, response_headers, content = reply.status, reply.headers, reply.read()
        except urllib.error.HTTPError as error:
            status, response_headers, content = error.code, error.headers, error.read()
        if status != expected:
            raise AssertionError(f"{path} returned {status}, expected {expected}")
        if content and response_headers.get_content_type() == "application/json":
            return json.loads(content)
        return None

    def setup(self):
        return self.request("/v1/auth/setup", SETUP_KEY, CREDENTIALS, expected=201)["token"]

    def login(self):
        return self.request("/v1/auth/login", data=CREDENTIALS)["token"]

    def workload_key(self, owner):
        return self.request("/v1/keys", owner, {
            "agent": "drill-workload", "routes": ["read", "write"], "ttl_seconds": 300,
        }, expected=201)["key"]

    def mutate(self, key, operation, expected):
        return self.request("/v1/proxy/write", key, {"fixture": True},
                            operation=operation, expected=expected, workload=True)

    def reconcile(self, owner, operation, evidence):
        self.request(f"/v1/operations/drill-workload/{operation}/resolution", owner,
                     {"applied": False, "evidence": evidence}, expected=204)


@contextmanager
def launch(binary, config, database):
    admin, workload = ephemeral_address(), ephemeral_address()
    env = os.environ | {
        "GATEWAY_ADMIN_KEY": SETUP_KEY,
        "GATEWAY_ADMIN_BIND": admin,
        "GATEWAY_AGENT_BIND": workload,
        "GATEWAY_OPERATOR_DB": str(database),
        "GATEWAY_PRODUCTION": "0",
    }
    for option in (
        "GATEWAY_TLS_CONFIG", "GATEWAY_ADMIN_SOCKET", "GATEWAY_OPERATOR_SSO_CONFIG",
        "GATEWAY_OPERATOR_SSO_KEY", "GATEWAY_OPERATOR_SSO_KEY_FILE",
    ):
        env.pop(option, None)
    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen([binary, config], env=env, stdout=log, stderr=log)
        gateway = Gateway(admin, workload)
        try:
            for _ in range(60):
                if process.poll() is not None:
                    log.seek(0)
                    raise RuntimeError(log.read().decode())
                try:
                    gateway.request("/v1/auth/status")
                    break
                except urllib.error.URLError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("drill gateway did not start")
            yield gateway
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)


def gpg_key(home):
    home.mkdir(mode=0o700)
    env = os.environ | {"GNUPGHOME": str(home)}
    gpg = ["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", ""]
    label = "Isolated Gateway Backup Fixture"
    subprocess.run(gpg + ["--quick-generate-key", label, "ed25519", "sign", "0"],
                   env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    keys = subprocess.check_output(gpg + ["--with-colons", "--list-keys", label], env=env, text=True)
    fingerprint = next(line.split(":")[9] for line in keys.splitlines() if line.startswith("fpr:"))
    subprocess.run(gpg + ["--quick-add-key", fingerprint, "cv25519", "encr", "0"],
                   env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return fingerprint, env


def evidence(imported):
    return {
        "imported": imported,
        "evidence": "fixture/coverage",
        "access_review": {
            "policy": "fixture/policies",
            "users": "fixture/users",
            "workloads": "fixture/workload-certificates",
            "autofill": "fixture/autofill-permissions",
            "vendor_grants": "fixture/vendor-grants",
        },
    }


def drill(binary, work):
    addresses = socket.getaddrinfo("localhost.localdomain.", 443, family=socket.AF_INET)
    if not addresses or any(not ipaddress.ip_address(record[4][0]).is_loopback for record in addresses):
        raise RuntimeError("localhost.localdomain must resolve exclusively to loopback for this drill")
    config = work / "gateway.json"
    config.write_text(json.dumps(CONFIG))
    current, other, restored = (work / f"{name}.sqlite" for name in ("current", "other", "restored"))
    sealed = work / "scope-a.gpg"
    signer, env = gpg_key(work / "keyring")
    auth = ["--scope", "scope-a", "--signer", signer]

    def reject(*args):
        failed = subprocess.run([RECOVERY, *args], env=env, capture_output=True)
        if failed.returncode == 0:
            raise AssertionError("unsafe recovery input was accepted")

    before = "before-snapshot-0001"
    after = "after-snapshot-00002"
    external = "provider-record-0003"
    fresh = "after-recovery-00004"
    with launch(binary, config, current) as gateway:
        owner = gateway.setup()
        key = gateway.workload_key(owner)
        # The gateway rejects the fixture's local DNS result before networking
        # to a provider and records the failed dispatch as uncertain.
        gateway.mutate(key, before, 502)
        gateway.reconcile(owner, before, "fixture/before")
        subprocess.run([RECOVERY, "snapshot", current, sealed, *auth, "--recipient", signer],
                       env=env, check=True)
        if sealed.read_bytes().startswith(b"SQLite format 3\x00"):
            raise AssertionError("backup output was plaintext")

        gateway.mutate(key, after, 502)
        with launch(binary, config, other) as isolated:
            isolated.setup()
            isolated.request("/v1/console/inventory", owner, expected=401)
            isolated.mutate(key, after, 401)

        reject("restore", sealed, work / "active.sqlite", *auth, "--preserved-database", current)

    reject("restore", sealed, work / "wrong-group.sqlite", "--scope", "scope-b", "--signer", signer)
    reject("restore", sealed, work / "wrong-db.sqlite", *auth, "--preserved-database", other)
    tampered = work / "tampered.gpg"
    data = bytearray(sealed.read_bytes())
    data[len(data) // 2] ^= 1
    tampered.write_bytes(data)
    reject("restore", tampered, work / "tampered.sqlite", *auth)
    subprocess.run([RECOVERY, "restore", sealed, restored, *auth, "--preserved-database", current],
                   env=env, check=True)

    with launch(binary, config, restored) as gateway:
        owner = gateway.login()
        key = gateway.workload_key(owner)
        path = "/v1/operations/recovery"
        status = gateway.request(path, owner)
        if status != {"held": True, "imported": 1, "unresolved": 1}:
            raise AssertionError(f"unexpected restored state: {status}")
        gateway.request("/v1/proxy/read", key, expected=503, workload=True)
        gateway.request("/v1/client.py", key, expected=503, workload=True)
        gateway.mutate(key, after, 503)
        gateway.mutate(key, fresh, 503)
        gateway.request(path + "/release", owner, evidence(1), expected=409)
        gateway.reconcile(owner, after, "fixture/after")
        gateway.request(path + "/import", owner, {
            "agent": "drill-workload", "id": external, "route": "write",
            "applied": True, "evidence": "fixture/provider-record",
        }, expected=201)
        gateway.request(path + "/release", owner, evidence(1), expected=409)
        gateway.request(path + "/release", owner, {"imported": 2, "evidence": "fixture/coverage"}, expected=422)
        gateway.request(path + "/release", owner, evidence(2), expected=204)
        gateway.request("/v1/proxy/read", key, expected=502, workload=True)
        replay = gateway.mutate(key, after, 409)
        if replay["state"] != "confirmed_no_effect":
            raise AssertionError("post-snapshot mutation receipt was lost")
        gateway.mutate(key, external, 409)
        gateway.mutate(key, fresh, 502)
    print("Passed encrypted snapshot, scope isolation, tamper rejection, uncertain receipt reconciliation, held dispatch, and replay denial after release.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gateway", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="gateway-recovery-drill-") as work:
        drill(args.gateway.resolve(strict=True), Path(work))
