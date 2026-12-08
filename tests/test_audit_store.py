import unittest,sqlite3,tempfile,json,hashlib
from pathlib import Path
from contextlib import closing
from nexus_audit_core.audit_store import AuditStore,ZERO
class TestStore(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();root=Path(self.tmp.name)
  self.db=root/'events.sqlite3';self.a=root/'anchor.json'
  with closing(sqlite3.connect(self.db)) as c, c:c.execute('CREATE TABLE events(seq INTEGER PRIMARY KEY,payload TEXT,prev TEXT,digest TEXT)')
  self.s=AuditStore(self.db,self.a)
  self.s.bootstrap({'events':0,'head':ZERO,'valid':True});self.s.append('one');self.s.append('two')
 def tearDown(self):self.tmp.cleanup()
 def test_normal(self):self.assertEqual(self.s.verify()['events'],2)
 def test_missing(self):
  self.db.unlink()
  with self.assertRaises(sqlite3.OperationalError):self.s.verify()
  self.assertFalse(self.db.exists())
 def test_truncate(self):
  with closing(sqlite3.connect(self.db)) as c, c:c.execute('DELETE FROM events WHERE seq=2')
  with self.assertRaisesRegex(ValueError,'ANCHOR'):self.s.verify()
 def test_rewrite(self):
  h=hashlib.sha256((ZERO+'forged').encode()).hexdigest()
  with closing(sqlite3.connect(self.db)) as c, c:
   c.execute('DELETE FROM events');c.execute('INSERT INTO events VALUES(1,?,?,?)',('forged',ZERO,h))
  with self.assertRaisesRegex(ValueError,'ANCHOR'):self.s.verify()
  with self.assertRaises(ValueError):self.s.append('blocked')
 def test_missing_anchor(self):
  self.a.unlink()
  with self.assertRaises(FileNotFoundError):self.s.verify()
 def test_extra_unanchored(self):
  prev=self.s.verify()['head'];h=hashlib.sha256((prev+'unanchored').encode()).hexdigest()
  with closing(sqlite3.connect(self.db)) as c, c:c.execute('INSERT INTO events(payload,prev,digest) VALUES(?,?,?)',('unanchored',prev,h))
  with self.assertRaisesRegex(ValueError,'ANCHOR'):self.s.verify()
 def test_bootstrap_refuses_reset(self):
  with self.assertRaisesRegex(ValueError,'ALREADY'):self.s.bootstrap(self.s.verify())
if __name__=='__main__':unittest.main()
