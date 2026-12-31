"""Regression tests for opening a recovery source database."""

import contextlib
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import recovery


class RecoverySourceTests(unittest.TestCase):
    def test_recovery_preserves_highest_daily_spend(self):
        with contextlib.closing(sqlite3.connect(":memory:")) as old, contextlib.closing(sqlite3.connect(":memory:")) as new:
            recovery.merge_spending(old, new)
            new.execute("CREATE TABLE spend_usage(day,account,currency,spent)")
            new.execute("INSERT INTO spend_usage VALUES(7,'fixture','USD',300)")
            recovery.merge_spending(old, new)
            new.execute("UPDATE spend_usage SET spent=200")
            recovery.merge_spending(old, new)
            self.assertEqual(old.execute("SELECT spent FROM spend_usage").fetchone(), (300,))
            new.execute("UPDATE spend_usage SET currency='EUR'")
            with self.assertRaises(ValueError):
                recovery.merge_spending(old, new)

    def test_source_uses_an_explicit_read_only_uri(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "gateway #1?.sqlite"
            with contextlib.closing(sqlite3.connect(path)) as source, source:
                source.execute("CREATE TABLE fixture (name TEXT)")
                source.execute("INSERT INTO fixture VALUES ('original')")

            # Some SQLite builds parse URIs by default and would hide a missing flag.
            with patch.object(sqlite3, "connect", wraps=sqlite3.connect) as connect:
                source = recovery.readonly(path)
            with contextlib.closing(source):
                connect.assert_called_once_with(path.resolve().as_uri() + "?mode=ro", uri=True)
                self.assertEqual(
                    source.execute("SELECT name FROM fixture").fetchall(), [("original",)]
                )
                with self.assertRaises(sqlite3.OperationalError) as caught:
                    source.execute("INSERT INTO fixture VALUES ('unexpected')")
                self.assertEqual(caught.exception.sqlite_errorcode, sqlite3.SQLITE_READONLY)
