#!/usr/bin/env python3
"""Sign and encrypt a managed gateway database, or restore it under a recovery hold."""

import argparse
import contextlib
import fcntl
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time


def fingerprint(text):
    if not re.fullmatch(r"[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}", text):
        raise argparse.ArgumentTypeError("provide a complete OpenPGP key fingerprint")
    return text.upper()


def trust_group(text):
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", text):
        raise argparse.ArgumentTypeError("provide a lowercase trust group name")
    return text


def readonly(path):
    return sqlite3.connect(path.resolve(strict=True).as_uri() + "?mode=ro", uri=True)


def identity(database):
    result = database.execute(
        "SELECT database_id FROM recovery_identity WHERE singleton=1"
    ).fetchone()
    if not result or not re.fullmatch(r"[A-Za-z0-9_-]{22}", result[0]):
        raise ValueError("gateway database has no valid recovery identity")
    return result[0]


def checked(database):
    if database.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
        raise ValueError("gateway database integrity check failed")
    if database.execute("PRAGMA foreign_key_check").fetchone():
        raise ValueError("gateway database has an inconsistent relationship")


def publish(staged, destination):
    # Stage on the destination filesystem. A hard link publishes atomically and
    # refuses to replace a live database or previous snapshot.
    with staged.open("rb") as stream:
        os.fsync(stream.fileno())
    os.link(staged, destination)
    fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def snapshot(args, stage):
    payload = stage / "snapshot.sqlite"
    with contextlib.closing(readonly(args.database)) as source:
        with contextlib.closing(sqlite3.connect(payload)) as copy:
            source.backup(copy)
            identifier = identity(copy)
            checked(copy)
            with copy:
                copy.execute("""
                    CREATE TABLE IF NOT EXISTS signed_snapshot (
                        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                        scope TEXT NOT NULL, database_id TEXT NOT NULL, captured_at INTEGER NOT NULL
                    )
                """)
                prior = copy.execute("SELECT scope FROM signed_snapshot WHERE singleton=1").fetchone()
                if prior is not None and prior[0] != args.scope:
                    raise ValueError("snapshot belongs to another trust group")
                copy.execute(
                    "INSERT OR REPLACE INTO signed_snapshot VALUES(1,?,?,?)",
                    (args.scope, identifier, int(time.time())),
                )
    encrypted = stage / "snapshot.gpg"
    subprocess.run(
        ["gpg", "--batch", "--trust-model", "always", "--local-user", args.signer,
         "--recipient", args.recipient, "--output", encrypted, "--encrypt", "--sign", payload],
        check=True,
    )
    publish(encrypted, args.output)
    print(f"Encrypted and signed snapshot created for {args.scope}")


def decrypt(args, payload):
    result = subprocess.run(
        ["gpg", "--batch", "--status-fd", "1", "--output", payload, "--decrypt", args.snapshot],
        check=False, stdout=subprocess.PIPE, text=True,
    )
    signatures = [
        line.split() for line in result.stdout.splitlines() if line.startswith("[GNUPG:] VALIDSIG ")
    ]
    acceptable = (
        result.returncode == 0 and len(signatures) == 1
        and args.signer in (signatures[0][2], signatures[0][-1])
    )
    if not acceptable:
        raise ValueError("snapshot signature does not match the trusted fingerprint")


@contextlib.contextmanager
def stopped_database(path):
    if sys.platform != "darwin":
        with path.open("rb") as file:
            fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        return
    database = path.lstat()
    if not stat.S_ISREG(database.st_mode) or database.st_nlink != 1:
        raise ValueError("preserved database must be a regular file without aliases")
    lock_path = path.with_name(path.name + ".lock")
    descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or info.st_mode & 0o077):
            raise ValueError("operator lock must be an owner-private regular file")
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(descriptor)


def merge_spending(restored, newer):
    if not newer.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='spend_usage'").fetchone():
        return
    restored.execute("""
        CREATE TABLE IF NOT EXISTS spend_usage (
            day INTEGER NOT NULL, account TEXT NOT NULL, currency TEXT NOT NULL,
            spent INTEGER NOT NULL CHECK(spent>0), PRIMARY KEY(day,account)
        )
    """)
    for row in newer.execute("SELECT day,account,currency,spent FROM spend_usage"):
        current = restored.execute(
            "SELECT currency FROM spend_usage WHERE day=? AND account=?", row[:2]
        ).fetchone()
        if current and current[0] != row[2]:
            raise ValueError("currency mismatch between database histories")
        restored.execute("""
            INSERT INTO spend_usage(day,account,currency,spent) VALUES(?,?,?,?)
            ON CONFLICT(day,account) DO UPDATE SET spent=max(spent,excluded.spent)
        """, row)


def merge_newer(restored, newer_path, database_id):
    with stopped_database(newer_path):
        with contextlib.closing(readonly(newer_path)) as newer:
            checked(newer)
            if identity(newer) != database_id:
                raise ValueError("preserved database belongs to a different gateway")
            for entry in newer.execute(
                "SELECT agent,id,route,binding,status,request_id,created,updated FROM operations"
            ):
                old = restored.execute(
                    "SELECT route,binding FROM operations WHERE agent=? AND id=?", entry[:2]
                ).fetchone()
                if old:
                    if old != entry[2:4]:
                        raise ValueError("operation identity collision between database histories")
                    continue
                restored.execute("""
                    INSERT INTO operations(agent,id,route,binding,status,request_id,created,updated,state)
                    VALUES(?,?,?,?,?,?,?,?,'uncertain')
                """, entry)
                restored.execute("INSERT INTO recovery_imports(agent,id) VALUES(?,?)", entry[:2])
            merge_spending(restored, newer)
            for usage in newer.execute("SELECT day,account,operation,used FROM operation_usage"):
                restored.execute("""
                    INSERT INTO operation_usage(day,account,operation,used) VALUES(?,?,?,?)
                    ON CONFLICT(day,account,operation) DO UPDATE SET used=max(used,excluded.used)
                """, usage)
            for suspension in newer.execute("SELECT kind,identity FROM suspended_identities"):
                restored.execute("INSERT OR IGNORE INTO suspended_identities VALUES(?,?)", suspension)
            # Preserve committed audit IDs from the authoritative journal. A
            # conflicting row indicates divergent history and needs manual review.
            columns = ("id", "timestamp", "actor", "action", "resource", "status", "request_id", "version")
            names = ",".join(columns)
            for row in newer.execute(f"SELECT {names} FROM audit_events"):
                old = restored.execute(f"SELECT {names} FROM audit_events WHERE id=?", (row[0],)).fetchone()
                if old is not None and old != row:
                    raise ValueError("audit event ID collision between database histories")
                if old is None:
                    restored.execute(f"INSERT INTO audit_events({names}) VALUES(?,?,?,?,?,?,?,?)", row)


def restore(args, stage):
    payload = stage / "restored.sqlite"
    decrypt(args, payload)
    with contextlib.closing(sqlite3.connect(payload)) as db:
        db.execute("PRAGMA foreign_keys=ON")
        checked(db)
        metadata = db.execute(
            "SELECT scope,database_id,captured_at FROM signed_snapshot WHERE singleton=1"
        ).fetchone()
        if metadata is None or metadata[0] != args.scope or metadata[1] != identity(db):
            raise ValueError("signed snapshot belongs to a different trust group")
        with db:
            db.execute("DELETE FROM recovery_imports")
            db.execute("UPDATE operations SET state='uncertain' WHERE state='dispatching'")
            if args.preserved_database:
                merge_newer(db, args.preserved_database, metadata[1])
            db.execute("INSERT OR IGNORE INTO recovery_hold VALUES(1)")
            db.execute(
                "INSERT OR REPLACE INTO recovery_origin VALUES(1,?,?,?,?)",
                (metadata[0], metadata[2], int(time.time()), bool(args.preserved_database)),
            )
        checked(db)
        imported = db.execute("SELECT COUNT(*) FROM recovery_imports").fetchone()[0]
    payload.chmod(0o600)
    publish(payload, args.output)
    print(f"Restored {args.scope} under a recovery hold with {imported} imported mutation IDs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    backup = commands.add_parser("snapshot", help="sign and encrypt a consistent SQLite snapshot")
    backup.add_argument("database", type=Path)
    backup.add_argument("output", type=Path)
    backup.add_argument("--recipient", required=True, type=fingerprint)
    backup.set_defaults(work=snapshot)
    recovery = commands.add_parser("restore", help="restore to a new file with mutations held")
    recovery.add_argument("snapshot", type=Path)
    recovery.add_argument("output", type=Path)
    recovery.add_argument("--preserved-database", type=Path,
                          help="authoritative newer database from the same stopped gateway")
    recovery.set_defaults(work=restore)
    for command in (backup, recovery):
        command.add_argument("--scope", required=True, type=trust_group)
        command.add_argument("--signer", required=True, type=fingerprint)
    args = parser.parse_args()
    os.umask(0o077)
    if args.output.exists() or args.output.is_symlink():
        parser.error("output already exists")
    try:
        with tempfile.TemporaryDirectory(dir=args.output.parent, prefix=".gateway-recovery-") as path:
            args.work(args, Path(path))
    except (OSError, ValueError, sqlite3.Error, subprocess.CalledProcessError) as error:
        print(f"Gateway recovery failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
