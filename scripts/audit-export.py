#!/usr/bin/env python3
"""Replicate the gateway audit cursor to an independent append-only receiver."""

import argparse
import hashlib
import http.client
import json
import os
import re
import selectors
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

FIELDS = ("id", "timestamp", "actor", "action", "resource", "status", "request_id", "version")
COLUMNS = ",".join(FIELDS)
MAX_BATCH = 100
MAX_FRAME = 2 * 1024 * 1024
MAX_ACK = 2048
STREAM = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")
DIGEST = re.compile(r"[a-f0-9]{64}")
ZERO = "0" * 64


class Failure(Exception):
    pass


def canonical(data):
    return json.dumps(data, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()


def sha(data):
    return hashlib.sha256(canonical(data)).hexdigest()


def require(condition, message):
    if not condition:
        raise Failure(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def decode(data):
    return json.loads(data, object_pairs_hook=unique)


def private_secret(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as file:
        meta = os.fstat(file.fileno())
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid()
                and not meta.st_mode & 0o077, "private operator password file required")
        content = file.read(4097)
    require(0 < len(content) <= 4096, "invalid operator password file")
    return content.decode().removesuffix("\n")


def connect(path, mode):
    db = sqlite3.connect(Path(path).absolute().as_uri() + "?mode=" + mode, uri=True, timeout=5)
    db.row_factory = sqlite3.Row
    if mode != "ro":
        db.execute("PRAGMA synchronous=FULL")
    return db


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=8)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class Gateway:
    def __init__(self, path):
        require(Path(path).is_absolute(), "admin socket must be absolute")
        self.path = path
        self.token = None

    def request(self, method, path, data=None):
        conn = UnixConnection(self.path)
        headers = {}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        if data is not None:
            headers["Content-Type"] = "application/json"
        try:
            conn.request(method, path, None if data is None else canonical(data), headers)
            response = conn.getresponse()
            require(response.status in (200, 201, 204), "gateway request failed")
            body = response.read(MAX_FRAME + 1)
            require(len(body) <= MAX_FRAME, "gateway response too large")
            return decode(body) if body else None
        finally:
            conn.close()

    def login(self, username, path):
        result = self.request("POST", "/v1/auth/login",
                              {"username": username, "password": private_secret(path)})
        self.token = result["token"]
        require(isinstance(self.token, str) and 20 <= len(self.token) <= 512, "invalid owner session")

    def logout(self):
        if self.token:
            try:
                self.request("DELETE", "/v1/auth/session")
            except (Failure, OSError, http.client.HTTPException):
                pass
            self.token = None

    def page(self, last):
        page = self.request("GET", f"/v1/audit?after={last}&limit={MAX_BATCH}")
        require(isinstance(page["events"], list) and len(page["events"]) <= MAX_BATCH,
                "invalid audit page")
        rows = page["events"]
        if page["next_after"] is not None:
            require(bool(rows) and page["next_after"] == rows[-1]["id"], "invalid audit cursor")
        return rows


def value_row(row, expected):
    require(isinstance(row, dict) and set(row) == set(FIELDS) and type(row["id"]) is int
            and row["id"] == expected and type(row["timestamp"]) is int and row["timestamp"] >= 0
            and type(row["status"]) is int and 0 <= row["status"] <= 65535, "invalid or missing audit row")
    for key in ("actor", "action", "resource", "request_id", "version"):
        value = row[key]
        require((key == "version" and value is None)
                or (isinstance(value, str) and len(value) <= 4096), "invalid audit field")


def receive(args):
    require(STREAM.fullmatch(args.stream), "invalid stream name")
    raw = sys.stdin.buffer.read(MAX_FRAME + 1)
    require(len(raw) <= MAX_FRAME, "batch exceeds receiver limit")
    batch = decode(raw)
    require(set(batch) == {"stream", "after", "anchor", "rows"} and batch["stream"] == args.stream,
            "invalid audit stream")
    base, anchor, rows = batch["after"], batch["anchor"], batch["rows"]
    require(type(base) is int and 0 <= base < 2**63 - MAX_BATCH
            and isinstance(anchor, str) and DIGEST.fullmatch(anchor)
            and isinstance(rows, list) and len(rows) <= MAX_BATCH, "invalid audit batch")
    for ident, row in enumerate(rows, base + 1):
        value_row(row, ident)
    end = base + len(rows)
    os.umask(0o077)
    with connect(args.archive, "rwc") as db:
        db.execute("""CREATE TABLE IF NOT EXISTS archive (
            stream TEXT NOT NULL, id INTEGER NOT NULL, digest TEXT NOT NULL, event BLOB NOT NULL,
            PRIMARY KEY(stream,id)
        )""")
        db.execute("BEGIN IMMEDIATE")
        if base:
            previous = db.execute("SELECT digest FROM archive WHERE stream=? AND id=?",
                                  (args.stream, base)).fetchone()
            require(previous is not None and previous["digest"] == anchor, "archive anchor mismatch")
        else:
            require(anchor == ZERO, "invalid initial anchor")
        high = db.execute("SELECT COALESCE(MAX(id),0) FROM archive WHERE stream=?",
                          (args.stream,)).fetchone()[0]
        require(base <= high, "archive has an unfilled gap")
        for row in rows:
            ident = row["id"]
            event = canonical(row)
            digest = sha(row)
            if ident <= high:
                existing = db.execute("SELECT digest,event FROM archive WHERE stream=? AND id=?",
                                      (args.stream, ident)).fetchone()
                require(existing is not None and existing["digest"] == digest
                        and existing["event"] == event, "archive overlap mismatch")
            else:
                db.execute("INSERT INTO archive VALUES(?,?,?,?)",
                           (args.stream, ident, digest, event))
        if not rows:
            require(high == base, "archive ahead of sender; verify restore")
    ack = {"stream": args.stream, "after": base, "last": end, "batch": sha(batch),
           "anchor": sha(rows[-1]) if rows else anchor}
    sys.stdout.buffer.write(canonical(ack) + b"\n")


def send_batch(args, base, anchor, rows):
    batch = {"stream": args.stream, "after": base, "anchor": anchor, "rows": rows}
    body = canonical(batch)
    require(len(body) <= MAX_FRAME, "batch exceeds sender limit")
    command = [sys.executable, str(Path(__file__).resolve()), "receive", "--stream", args.stream,
               "--archive", args.test_receiver] if args.test_receiver else [
        "/usr/bin/ssh", "-F", "/dev/null", "-T", "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", f"UserKnownHostsFile={args.known_hosts}", "-o", "IdentitiesOnly=yes",
        "-o", "ConnectTimeout=5", "-p", str(args.ssh_port), "-i", args.identity_file, "--", args.receiver,
    ]
    deadline = time.monotonic() + 20
    with tempfile.TemporaryFile() as payload:
        payload.write(body)
        payload.seek(0)
        with subprocess.Popen(command, stdin=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
            try:
                output = bytearray()
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    while True:
                        remaining = deadline - time.monotonic()
                        require(remaining > 0 and selector.select(remaining), "archive acknowledgement timed out")
                        chunk = os.read(process.stdout.fileno(), MAX_ACK + 1)
                        if not chunk:
                            break
                        output.extend(chunk)
                        require(len(output) <= MAX_ACK, "archive acknowledgement exceeds limit")
                require(process.wait(timeout=max(0, deadline - time.monotonic())) == 0,
                        "archive receiver unavailable or rejected batch")
            except BaseException:
                process.kill()
                raise
    expected = {"stream": args.stream, "after": base, "last": base + len(rows),
                "batch": sha(batch), "anchor": sha(rows[-1]) if rows else anchor}
    require(decode(output) == expected, "archive acknowledgement mismatch")
    return expected["last"], expected["anchor"]


def checkpoint(db, stream):
    row = db.execute("SELECT stream,last,anchor,acked_at FROM audit_export_checkpoint WHERE singleton=1").fetchone()
    if row is None:
        return 0, ZERO, 0
    require(row["stream"] == stream, "audit checkpoint bound to another stream")
    return row["last"], row["anchor"], row["acked_at"]


def commit_ack(db, args, base, anchor, last, next_anchor, rows):
    with db:
        db.execute("BEGIN IMMEDIATE")
        require(checkpoint(db, args.stream)[:2] == (base, anchor), "local checkpoint moved")
        if base:
            witness = db.execute(f"SELECT {COLUMNS} FROM audit_events WHERE id=?", (base,)).fetchone()
            require(witness is not None and sha(dict(witness)) == anchor, "local audit anchor mismatch")
        actual = db.execute(f"SELECT {COLUMNS} FROM audit_events WHERE id>? AND id<=? ORDER BY id", (base, last))
        require([dict(row) for row in actual] == rows, "gateway export and local journal disagree")
        db.execute("""INSERT INTO audit_export_checkpoint VALUES(1,?,?,?,unixepoch())
            ON CONFLICT(singleton) DO UPDATE SET last=excluded.last,anchor=excluded.anchor,acked_at=excluded.acked_at""",
                   (args.stream, last, next_anchor))
        if args.retention_days is not None and not rows:
            # Keep the latest acknowledged row as an overlap witness, and never
            # delete the current maximum row which SQLite uses to allocate IDs.
            db.execute("""DELETE FROM audit_events WHERE id IN (
                SELECT id FROM audit_events WHERE id<? AND id<(SELECT MAX(id) FROM audit_events)
                AND timestamp<unixepoch()-? ORDER BY id LIMIT 1000
            )""", (last, args.retention_days * 86400))


def validate_destination(args):
    require(STREAM.fullmatch(args.stream), "invalid stream name")
    require(1 <= args.ssh_port <= 65535, "invalid SSH port")
    require(args.test_receiver is not None or
            (args.receiver and args.known_hosts and args.identity_file
             and re.fullmatch(r"[a-zA-Z0-9_.-]+@[a-zA-Z0-9.-]+", args.receiver)), "invalid receiver configuration")
    if args.test_receiver:
        require(Path(args.test_receiver).resolve() != Path(args.database).resolve(), "receiver must be independent")


def verify_restore(args):
    validate_destination(args)
    db = connect(args.database, "ro")
    try:
        db.execute("BEGIN")
        base, anchor, _ = checkpoint(db, args.stream)
        if base:
            witness = db.execute(f"SELECT {COLUMNS} FROM audit_events WHERE id=?", (base,)).fetchone()
            require(witness is not None and sha(dict(witness)) == anchor, "local audit anchor mismatch")
        high, count = db.execute("SELECT COALESCE(MAX(id),0),COUNT(*) FROM audit_events WHERE id>?", (base,)).fetchone()
        require(not count or high - base == count, "local journal gap after checkpoint")
        send_batch(args, base, anchor, [])
        print(json.dumps({"stream": args.stream, "verified_checkpoint": base, "unexported_rows": count}))
    finally:
        db.close()


def export(args):
    validate_destination(args)
    require(args.retention_days is None or 1 <= args.retention_days <= 36500, "invalid retention period")
    require(1 <= args.batches <= 100, "invalid batch count")
    db = connect(args.database, "rw")
    gateway = Gateway(args.admin_socket)
    try:
        db.execute("""CREATE TABLE IF NOT EXISTS audit_export_checkpoint (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), stream TEXT NOT NULL,
            last INTEGER NOT NULL, anchor TEXT NOT NULL, acked_at INTEGER NOT NULL
        )""")
        base, anchor, _ = checkpoint(db, args.stream)
        if base:
            witness = db.execute(f"SELECT {COLUMNS} FROM audit_events WHERE id=?", (base,)).fetchone()
            require(witness is not None and sha(dict(witness)) == anchor, "local audit anchor mismatch")
        gateway.login(args.owner, args.password_file)
        high = db.execute("SELECT COALESCE(MAX(id),0) FROM audit_events").fetchone()[0]
        require(high >= base, "local journal is behind checkpoint")
        for _ in range(args.batches):
            rows = [row for row in gateway.page(base) if row["id"] <= high]
            for ident, row in enumerate(rows, base + 1):
                value_row(row, ident)
            require(rows or base == high, "gateway cursor skipped local journal events")
            last, next_anchor = send_batch(args, base, anchor, rows)
            commit_ack(db, args, base, anchor, last, next_anchor, rows)
            base, anchor = last, next_anchor
            if base == high and rows:
                # Also verifies the remote high-water mark when replay is complete.
                last, next_anchor = send_batch(args, base, anchor, [])
                commit_ack(db, args, base, anchor, last, next_anchor, [])
            if base == high:
                break
        print(json.dumps({"stream": args.stream, "last_acknowledged": base, "snapshot_high": high}))
    finally:
        gateway.logout()
        db.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    receiver = modes.add_parser("receive")
    receiver.add_argument("--stream", required=True)
    receiver.add_argument("--archive", required=True)
    sender = modes.add_parser("export")
    verifier = modes.add_parser("verify-restore")
    for client in (sender, verifier):
        client.add_argument("--stream", required=True)
        client.add_argument("--database", required=True)
        client.add_argument("--receiver")
        client.add_argument("--known-hosts")
        client.add_argument("--identity-file")
        client.add_argument("--ssh-port", type=int, default=22)
        client.add_argument("--test-receiver", help="disposable local archive for qualification only")
    sender.add_argument("--admin-socket", required=True)
    sender.add_argument("--owner", required=True)
    sender.add_argument("--password-file", required=True)
    sender.add_argument("--retention-days", type=int)
    sender.add_argument("--batches", type=int, default=10)
    args = parser.parse_args()
    try:
        {"receive": receive, "export": export, "verify-restore": verify_restore}[args.mode](args)
    except Failure as exc:
        print(f"audit {args.mode}: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error, subprocess.SubprocessError,
            http.client.HTTPException, RecursionError):
        print(f"audit {args.mode}: system or protocol failure", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
