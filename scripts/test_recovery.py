"""Regression tests for opening a recovery source database."""

import contextlib
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import recovery


class RecoverySourceTests(unittest.TestCase):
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
