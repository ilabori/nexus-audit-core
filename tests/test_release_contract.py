import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stderr
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from nexus_audit_core.audit_store import AuditStore
from nexus_audit_core.cli import initialize, main


class ReleaseContract(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = AuditStore(self.root / "events.sqlite3", self.root / "anchor.json")
        initialize(self.store)

    def test_post_replace_fsync_failure_reports_unknown(self):
        original = os.fsync

        def fail_directory(fd):
            import stat
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError("injected directory fsync failure")
            return original(fd)

        before = self.store.verify()
        stderr = StringIO()
        with patch("sys.stdin", StringIO("event")), redirect_stderr(stderr):
            with patch("os.fsync", side_effect=fail_directory):
                result = main(["append", str(self.root)])
        self.assertEqual(self.store.verify()["events"], 1)
        self.assertEqual(result, 3)
        receipt = json.loads(stderr.getvalue())
        self.assertIsNone(receipt["ok"])
        self.assertEqual(receipt["outcome"], "unknown")
        self.assertEqual(receipt["before"], before)
        self.assertEqual(receipt["expected"], self.store.verify())

    def test_library_unknown_result_has_receipt(self):
        before = self.store.verify()
        with patch.object(self.store, "save", side_effect=OSError("injected")):
            with self.assertRaises(OSError) as exc:
                self.store.append("event")
        self.assertEqual(type(exc.exception).__name__, "AppendOutcomeUnknown")
        self.assertEqual(exc.exception.before, before)
        self.assertEqual(exc.exception.expected["events"], 1)
        with self.assertRaises(ValueError):
            self.store.verify()

    def test_wal_rejected_without_writing(self):
        self.store.append("event")
        with closing(sqlite3.connect(self.store.db)) as c:
            self.assertEqual(c.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
        before = self.store.anchor.read_bytes()
        with self.assertRaises(ValueError):
            self.store.verify()
        with self.assertRaises(ValueError):
            self.store.append("blocked")
        self.assertEqual(self.store.anchor.read_bytes(), before)
        with closing(sqlite3.connect(self.store.db)) as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)

    def test_real_sequence_rejected(self):
        self.store.append("event")
        with closing(sqlite3.connect(self.store.db)) as c, c:
            c.execute("ALTER TABLE events RENAME TO previous")
            c.execute("CREATE TABLE events(seq REAL,payload TEXT,prev TEXT,digest TEXT)")
            c.execute("INSERT INTO events SELECT * FROM previous")
            c.execute("DROP TABLE previous")
        with self.assertRaises(ValueError):
            self.store.verify()

    def test_extra_columns_rejected(self):
        with closing(sqlite3.connect(self.store.db)) as c, c:
            c.execute("ALTER TABLE events ADD COLUMN unexpected TEXT")
        with self.assertRaises(ValueError):
            self.store.verify()

    def test_unknown_schema_version_rejected(self):
        with closing(sqlite3.connect(self.store.db)) as c, c:
            c.execute("PRAGMA user_version=99")
        with self.assertRaises(ValueError):
            self.store.verify()

    def test_precommit_rejection_not_unknown(self):
        with patch("sys.stdin", StringIO("event")), redirect_stderr(StringIO()) as stderr:
            with patch.object(AuditStore, "check", side_effect=ValueError("injected")):
                result = main(["append", str(self.root)])
        self.assertEqual(result, 1)
        self.assertEqual(json.loads(stderr.getvalue())["outcome"], "rejected")
        self.assertEqual(self.store.verify()["events"], 0)

    def test_commit_exception_is_unknown(self):
        original_open = self.store.open

        class CommitFault:
            def __init__(self, c):
                self.c = c
            def __getattr__(self, name):
                return getattr(self.c, name)
            def commit(self):
                self.c.commit()
                raise sqlite3.OperationalError("injected post-commit failure")

        with patch.object(self.store, "open", side_effect=lambda mode: CommitFault(original_open(mode))):
            with self.assertRaises(OSError) as exc:
                self.store.append("event")
        self.assertEqual(exc.exception.phase, "commit")
        self.assertEqual(exc.exception.expected["events"], 1)
        with self.assertRaises(ValueError):
            self.store.verify()

    def test_rowidless_primary_key_rejected(self):
        with closing(sqlite3.connect(self.store.db)) as c, c:
            c.execute("DROP TABLE events")
            c.execute("CREATE TABLE events(seq INTEGER PRIMARY KEY,payload TEXT NOT NULL,prev TEXT NOT NULL,digest TEXT NOT NULL) WITHOUT ROWID")
        with self.assertRaises(ValueError):
            self.store.verify()
