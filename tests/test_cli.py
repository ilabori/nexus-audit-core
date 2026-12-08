from concurrent.futures import ThreadPoolExecutor
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

class CLITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.ledger = self.root / "ledger"
        self.ledger.mkdir(mode=0o700)

    def cli(self, *args, input=None):
        return subprocess.run([sys.executable, "-m", "nexus_audit_core",
                               *args, str(self.ledger)], input=input, text=True,
                              capture_output=True, timeout=10,
                              env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})

    def test_roundtrip(self):
        self.assertEqual(self.cli("init").returncode, 0)
        self.assertEqual(self.cli("append", input="example event").returncode, 0)
        result = self.cli("verify")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["events"], 1)

    def test_no_reset(self):
        self.assertEqual(self.cli("init").returncode, 0)
        self.assertEqual(self.cli("append", input="one").returncode, 0)
        self.assertNotEqual(self.cli("init").returncode, 0)
        self.assertEqual(json.loads(self.cli("verify").stdout)["events"], 1)

    def test_partial_init_refused(self):
        (self.ledger / "anchor.json").write_text("existing")
        self.assertNotEqual(self.cli("init").returncode, 0)
        self.assertFalse((self.ledger / "events.sqlite3").exists())

    def test_tampering_blocks_append(self):
        self.assertEqual(self.cli("init").returncode, 0)
        self.assertEqual(self.cli("append", input="one").returncode, 0)
        with closing(sqlite3.connect(self.ledger / "events.sqlite3")) as c, c:
            c.execute("UPDATE events SET payload='changed'")
        self.assertNotEqual(self.cli("verify").returncode, 0)
        self.assertNotEqual(self.cli("append", input="two").returncode, 0)

    def test_missing_database_does_not_create(self):
        self.assertNotEqual(self.cli("verify").returncode, 0)
        self.assertFalse((self.ledger / "events.sqlite3").exists())

    def test_init_rejects_symlink_root(self):
        original = self.ledger
        self.ledger = self.root / "alias"
        self.ledger.symlink_to(original, target_is_directory=True)
        self.assertNotEqual(self.cli("init").returncode, 0)
        self.assertFalse((original / "events.sqlite3").exists())

    @unittest.skipUnless(os.name == "posix", "POSIX permissions required")
    def test_insecure_directory_rejected(self):
        self.ledger.chmod(0o755)
        self.assertNotEqual(self.cli("init").returncode, 0)
        self.assertFalse((self.ledger / "events.sqlite3").exists())

    def test_concurrent_initialization(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: self.cli("init"), range(2)))
        self.assertEqual(sorted(r.returncode for r in results), [0, 1])
        self.assertEqual(json.loads(self.cli("verify").stdout)["events"], 0)

    def test_concurrent_append(self):
        self.assertEqual(self.cli("init").returncode, 0)
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda i: self.cli("append", input=f"event-{i}"), range(12)))
        self.assertTrue(all(r.returncode == 0 for r in results))
        self.assertEqual(json.loads(self.cli("verify").stdout)["events"], 12)
