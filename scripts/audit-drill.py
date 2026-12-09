#!/usr/bin/env python3
"""Exercise audit replication, lost acknowledgement, collision and retention on a disposable gateway."""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "audit-export.py"
spec = importlib.util.spec_from_file_location("audit_export", SCRIPT)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

ADMIN = "disposable-audit-drill-bootstrap-key"
PASSWORD = "disposable-audit-drill-owner-password"
STREAM = "disposable-audit-drill"


def invoke(*args, ok=True, data=None):
    result = subprocess.run([sys.executable, *map(str, args)], input=data,
                            capture_output=True, timeout=30)
    assert (result.returncode == 0) == ok, (result.stdout, result.stderr)
    return json.loads(result.stdout) if result.stdout else None


def drill(binary, area):
    database = area / "operators.sqlite"
    archive = area / "archive.sqlite"
    admin_socket = area / "admin.sock"
    password = area / "password"
    password.touch(mode=0o600)
    password.write_text(PASSWORD)
    config = area / "gateway.json"
    config.write_text('{"routes":{"read":{"method":"GET","url":"https://example.com/status"}},"agents":{"worker":["read"]}}')
    env = {**os.environ, "GATEWAY_ADMIN_KEY": ADMIN,
           "GATEWAY_ADMIN_BIND": "127.0.0.1:0", "GATEWAY_AGENT_BIND": "127.0.0.1:0",
           "GATEWAY_OPERATOR_DB": str(database), "GATEWAY_ADMIN_SOCKET": str(admin_socket),
           "GATEWAY_PRODUCTION": "0"}
    for key in list(env):
        if key.startswith(("GATEWAY_TLS_", "GATEWAY_OPERATOR_SSO_")) or key == "GATEWAY_SANDBOX":
            env.pop(key)
    gateway = subprocess.Popen([str(binary), str(config)], env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    send = [SCRIPT, "export", "--stream", STREAM, "--database", database, "--admin-socket",
            admin_socket, "--owner", "owner", "--password-file", password, "--retention-days", "1"]
    receive = [SCRIPT, "receive", "--stream", STREAM, "--archive", archive]
    try:
        stop = time.monotonic() + 10
        while not admin_socket.exists() and gateway.poll() is None and time.monotonic() < stop:
            time.sleep(0.05)
        assert admin_socket.is_socket()
        client = audit.Gateway(str(admin_socket))
        client.token = ADMIN
        client.request("POST", "/v1/auth/setup", {"username": "owner", "password": PASSWORD})
        client.token = None

        with audit.connect(database, "rw") as db:
            db.execute("UPDATE audit_events SET timestamp=unixepoch()-172800")
        original = [dict(row) for row in db.execute(f"SELECT {audit.COLUMNS} FROM audit_events ORDER BY id")]
        db.close()
        assert original
        first = original[0]
        # Receiver commits, then the sender loses the acknowledgement before writing a checkpoint.
        replay = {"stream": STREAM, "after": 0, "anchor": audit.ZERO, "rows": [first]}
        invoke(*receive, data=audit.canonical(replay))
        conflict = {**replay, "rows": [{**first, "resource": "tampered"}]}
        invoke(*receive, ok=False, data=audit.canonical(conflict))

        invoke(*send, "--test-receiver", area / "missing-directory" / "archive.sqlite", ok=False)
        with audit.connect(database, "ro") as db:
            assert db.execute("SELECT COUNT(*) FROM audit_export_checkpoint").fetchone()[0] == 0
            assert db.execute("SELECT COUNT(*) FROM audit_events WHERE id=?", (first["id"],)).fetchone()[0] == 1
        db.close()

        result = invoke(*send, "--test-receiver", archive)
        high = result["last_acknowledged"]
        assert high > first["id"] and high == result["snapshot_high"]
        with audit.connect(database, "ro") as db:
            assert db.execute("SELECT COUNT(*) FROM audit_events WHERE id=?", (first["id"],)).fetchone()[0] == 0
            assert db.execute("SELECT COUNT(*) FROM audit_events WHERE id=?", (high,)).fetchone()[0] == 1
            assert db.execute("SELECT MAX(id) FROM audit_events").fetchone()[0] > high
        db.close()
        verify = [SCRIPT, "verify-restore", "--stream", STREAM, "--test-receiver", archive]
        assert invoke(*verify, "--database", database)["verified_checkpoint"] == high
        before = area / "before.sqlite"
        with audit.connect(database, "ro") as db:
            with audit.connect(before, "rwc") as backup:
                db.backup(backup)
        backup.close()
        db.close()
        next_result = invoke(*send, "--test-receiver", archive)
        invoke(*verify, "--database", before, ok=False)
        assert next_result["last_acknowledged"] > high

        # Restore an older fabricated event and show that overlapping IDs fail closed.
        wrong_anchor = "1" * 64
        invoke(*receive, ok=False, data=audit.canonical(
            {"stream": STREAM, "after": high, "anchor": wrong_anchor, "rows": []}
        ))
        with audit.connect(archive, "ro") as db:
            rows = db.execute("SELECT id,event FROM archive WHERE stream=? ORDER BY id", (STREAM,)).fetchall()
            assert [row["id"] for row in rows] == list(range(1, next_result["last_acknowledged"] + 1))
            assert json.loads(rows[0]["event"]) == first
        db.close()

        certificate = area / "fixture.crt"
        subprocess.run(["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=disposable.test", "-out", str(certificate), "-keyout", str(area / "fixture.key")],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=10)
        monitor = area / "monitor.json"
        monitor.write_text(json.dumps({
            "database": str(database), "thresholds": {"disk_bytes": 10**18, "lag_rows": 0},
            "credential_expiry": {"fixture": int(time.time()) - 1},
            "certificate_files": {"fixture": str(certificate)},
            "unix_dependencies": {"gateway": str(admin_socket), "missing": str(area / "absent.sock")},
        }))
        result = invoke(HERE / "audit-health.py", monitor, ok=False)
        assert {alert["kind"] for alert in result["alerts"]} == {
            "disk_low", "export_lag", "dependency_failed", "credential_expiry", "certificate_expiry",
        }
    finally:
        gateway.terminate()
        try:
            gateway.wait(timeout=5)
        except subprocess.TimeoutExpired:
            gateway.kill()
            gateway.wait()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="gateway-audit-drill-") as temporary:
        drill(Path(sys.argv[1] if len(sys.argv) > 1 else "target/debug/soulsteads-agent-gateway").resolve(),
              Path(temporary))
    print("audit replication, retry, retention and alert drill passed")
