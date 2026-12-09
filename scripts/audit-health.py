#!/usr/bin/env python3
"""Report audit export, storage, dependency, credential and certificate health."""

import argparse
import http.client
import json
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit


def probe(url):
    target = urlsplit(url)
    if (target.scheme != "https" or not target.hostname or target.username is not None
            or target.password is not None or target.query or target.fragment):
        raise ValueError
    with_connection = http.client.HTTPSConnection(target.hostname, target.port or 443, timeout=5)
    try:
        with_connection.request("GET", target.path or "/")
        return 200 <= with_connection.getresponse().status < 300
    finally:
        with_connection.close()


def inspect(config):
    now = int(time.time())
    alerts = []
    metrics = {}
    thresholds = config.get("thresholds", {})

    def alert(kind, name):
        alerts.append({"kind": kind, "name": name})

    def expiry(kind, name, when):
        if type(when) is not int or when <= 0:
            raise ValueError
        remaining = when - now
        metrics[f"{kind}_{name}_seconds"] = remaining
        if remaining <= thresholds.get("expiry_seconds", 604800):
            alert(kind + "_expiry", name)

    path = Path(config["database"]).absolute()
    try:
        metrics["disk_free_bytes"] = shutil.disk_usage(path.parent).free
        if metrics["disk_free_bytes"] < thresholds.get("disk_bytes", 1073741824):
            alert("disk_low", "journal")
        with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=3) as db:
            db.execute("BEGIN")
            checkpoint = db.execute("SELECT last,acked_at FROM audit_export_checkpoint WHERE singleton=1").fetchone()
            if checkpoint is None:
                alert("checkpoint_missing", "archive")
            else:
                last, acked_at = checkpoint
                high = db.execute("SELECT COALESCE(MAX(id),0) FROM audit_events").fetchone()[0]
                oldest = db.execute("SELECT timestamp FROM audit_events WHERE id>? ORDER BY id LIMIT 1", (last,)).fetchone()
                metrics.update(unexported_rows=max(0, high - last),
                               unexported_seconds=max(0, now - oldest[0]) if oldest else 0,
                               last_ack_seconds=max(0, now - acked_at))
                if high < last:
                    alert("journal_behind_checkpoint", "archive")
                if (metrics["unexported_rows"] > thresholds.get("lag_rows", 1000)
                        or metrics["unexported_seconds"] > thresholds.get("lag_seconds", 900)):
                    alert("export_lag", "archive")
                if metrics["last_ack_seconds"] > thresholds.get("ack_seconds", 1800):
                    alert("ack_stale", "archive")
    except (OSError, sqlite3.Error):
        alert("dependency_failed", "audit_database_or_checkpoint")

    for name, path in config.get("disk_paths", {}).items():
        try:
            free = shutil.disk_usage(path).free
            metrics[f"disk_{name}_free_bytes"] = free
            if free < thresholds.get("disk_bytes", 1073741824):
                alert("disk_low", name)
        except OSError:
            alert("dependency_failed", name)

    for name, path in config.get("unix_dependencies", {}).items():
        try:
            with socket.socket(socket.AF_UNIX) as conn:
                conn.settimeout(3)
                conn.connect(path)
        except OSError:
            alert("dependency_failed", name)

    for name, url in config.get("https_dependencies", {}).items():
        try:
            if not probe(url):
                alert("dependency_failed", name)
        except (OSError, ValueError, http.client.HTTPException):
            alert("dependency_failed", name)

    for name, when in config.get("credential_expiry", {}).items():
        expiry("credential", name, when)

    for name, path in config.get("certificate_files", {}).items():
        try:
            result = subprocess.run(["/usr/bin/openssl", "x509", "-in", path, "-noout", "-enddate"],
                                    check=True, capture_output=True, timeout=4)
            output = result.stdout.decode("ascii").strip()
            if not output.startswith("notAfter="):
                raise ValueError
            expiry("certificate", name, ssl.cert_time_to_seconds(output.removeprefix("notAfter=")))
        except (OSError, ValueError, subprocess.SubprocessError):
            alert("dependency_failed", name)

    return {"alerts": alerts, "metrics": metrics}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    args = parser.parse_args()
    try:
        with args.config.open("rb") as file:
            result = inspect(json.loads(file.read(65536)))
    except (OSError, TypeError, KeyError, ValueError):
        result = {"alerts": [{"kind": "configuration_failed", "name": "monitor"}], "metrics": {}}
    print(json.dumps(result, sort_keys=True))
    return 2 if result["alerts"] else 0


if __name__ == "__main__":
    sys.exit(main())
