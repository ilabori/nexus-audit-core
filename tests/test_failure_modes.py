import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from nexus_audit_core.audit_store import AuditStore, ZERO
from nexus_audit_core.cli import initialize

class FailureModes(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.store = AuditStore(root / "events.sqlite3", root / "anchor.json")
        initialize(self.store)

    def test_commit_anchor_failure_fails_closed(self):
        self.store.append("first")
        with patch.object(self.store, "save", side_effect=OSError("injected anchor failure")):
            with self.assertRaises(OSError):
                self.store.append("second")
        with closing(sqlite3.connect(self.store.db)) as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)
        with self.assertRaises(ValueError):
            self.store.verify()
        with self.assertRaises(ValueError):
            self.store.append("must not be written")
        with closing(sqlite3.connect(self.store.db)) as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)

    def test_blob_payload_rejected(self):
        self.store.append("first")
        with closing(sqlite3.connect(self.store.db)) as c, c:
            c.execute("UPDATE events SET payload=?", (sqlite3.Binary(b"first"),))
        with self.assertRaises(ValueError):
            self.store.verify()

    def test_init_failure_preserves_partial_ledger(self):
        root = self.store.db.parent / "partial"
        root.mkdir()
        partial = AuditStore(root / "events.sqlite3", root / "anchor.json")
        with patch.object(partial, "save", side_effect=OSError("injected anchor failure")):
            with self.assertRaises(OSError):
                initialize(partial)
        self.assertTrue(partial.db.exists())
        self.assertFalse(partial.anchor.exists())
        with self.assertRaises(ValueError):
            initialize(partial)
        with self.assertRaises(FileNotFoundError):
            partial.verify()

    def test_empty_and_unicode_events(self):
        self.store.append("")
        self.store.append("Журнал 🧪\n测试")
        self.assertEqual(self.store.verify()["events"], 2)

    def test_initial_empty_state(self):
        self.assertEqual(self.store.verify(), {"events": 0, "head": ZERO, "valid": True})

    def test_suppressed_insert_does_not_advance_anchor(self):
        before = self.store.verify()
        with closing(sqlite3.connect(self.store.db)) as c, c:
            c.execute("CREATE TRIGGER suppress BEFORE INSERT ON events BEGIN SELECT RAISE(IGNORE); END")
        with self.assertRaises(ValueError):
            self.store.append("suppressed")
        self.assertEqual(self.store.verify(), before)

    def test_mutated_insert_rolls_back(self):
        before = self.store.verify()
        with closing(sqlite3.connect(self.store.db)) as c, c:
            c.execute("CREATE TRIGGER mutate AFTER INSERT ON events BEGIN UPDATE events SET payload='changed' WHERE seq=NEW.seq; END")
        with self.assertRaises(ValueError):
            self.store.append("original")
        self.assertEqual(self.store.verify(), before)
