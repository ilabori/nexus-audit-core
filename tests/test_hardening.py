import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from nexus_audit_core.audit_store import AuditStore, ZERO

class HardeningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "events.sqlite3"
        self.anchor = self.root / "anchor.json"
        with closing(sqlite3.connect(self.db)) as c, c:
            c.execute("CREATE TABLE events(seq INTEGER PRIMARY KEY,payload TEXT,prev TEXT,digest TEXT)")
        self.store = AuditStore(self.db, self.anchor)

    def test_bootstrap_requires_exact_types(self):
        with self.assertRaises(ValueError):
            self.store.bootstrap({"events": False, "head": ZERO, "valid": 1})
        self.assertFalse(self.anchor.exists())

    def test_anchor_requires_exact_types(self):
        self.store.bootstrap({"events": 0, "head": ZERO, "valid": True})
        self.anchor.write_text(json.dumps({"events": False, "head": ZERO, "valid": 1}))
        with self.assertRaises(ValueError):
            self.store.verify()

    def test_duplicate_anchor_keys_rejected(self):
        self.store.bootstrap({"events": 0, "head": ZERO, "valid": True})
        self.anchor.write_text('{"events":9,"events":0,"head":"' + ZERO + '","valid":true}')
        with self.assertRaises(ValueError):
            self.store.verify()

    def test_anchor_symlink_rejected(self):
        self.store.bootstrap({"events": 0, "head": ZERO, "valid": True})
        other = self.root / "other.json"
        self.anchor.rename(other)
        self.anchor.symlink_to(other)
        with self.assertRaises(ValueError):
            self.store.verify()

    def test_database_symlink_rejected(self):
        self.store.bootstrap({"events": 0, "head": ZERO, "valid": True})
        other = self.root / "other.sqlite3"
        self.db.rename(other)
        self.db.symlink_to(other)
        with self.assertRaises(ValueError):
            self.store.verify()

    def test_non_text_payload_rejected(self):
        self.store.bootstrap({"events": 0, "head": ZERO, "valid": True})
        with self.assertRaises(ValueError):
            self.store.append(123)
        self.assertEqual(self.store.verify()["events"], 0)

if __name__ == "__main__":
    unittest.main()
