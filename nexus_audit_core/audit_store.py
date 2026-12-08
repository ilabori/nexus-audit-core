"""Anchored audit chain. Missing ledger or anchor is a hard failure.
Local anchor protects against ledger-only tampering, not compromise of the Unix user.
A crash between database commit and anchor write deliberately requires reconciliation.
"""
from contextlib import contextmanager, closing
from .platform_primitives import exclusive_lock, durable_replace
import hashlib, json, os, re, sqlite3, tempfile
from pathlib import Path
ZERO='0'*64

def validate_state(state):
    if (type(state) is not dict or set(state) != {"events", "head", "valid"}
        or type(state["events"]) is not int or state["events"] < 0
        or type(state["head"]) is not str
        or not re.fullmatch(r"[0-9a-f]{64}", state["head"])
        or state["valid"] is not True):
        raise ValueError("AUDIT_ANCHOR_SCHEMA")
    return state

def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("AUDIT_ANCHOR_DUPLICATE_KEY")
        result[key] = value
    return result

def require_regular(path):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError("UNSAFE_AUDIT_PATH")
class AuditStore:
    def __init__(self,db,anchor):
        self.db=Path(db);self.anchor=Path(anchor)
    @contextmanager
    def locked(self):
        with exclusive_lock(self.anchor.parent/'audit-store.lock'):
            yield
    def open(self,mode):
        require_regular(self.db)
        return sqlite3.connect(self.db.resolve().as_uri()+'?mode='+mode,uri=True,timeout=15)
    def scan(self,c):
        prev=ZERO;count=0
        for seq,p,pv,h in c.execute('SELECT seq,payload,prev,digest FROM events ORDER BY seq'):
            if type(p) is not str or seq!=count+1 or pv!=prev or h!=hashlib.sha256((prev+p).encode()).hexdigest():
                raise ValueError('AUDIT_CHAIN_MISMATCH')
            count+=1;prev=h
        return {'events':count,'head':prev,'valid':True}
    def check(self,c):
        state=self.scan(c)
        require_regular(self.anchor)
        anchor=validate_state(json.loads(self.anchor.read_text(encoding='utf-8'), object_pairs_hook=unique_keys))
        if state!=anchor:raise ValueError('AUDIT_ANCHOR_MISMATCH')
        return state
    def save(self,state):
        require_regular(self.anchor)
        validate_state(state)
        fd,p=tempfile.mkstemp(dir=self.anchor.parent)
        try:
            with os.fdopen(fd,'w') as f:
                json.dump(state,f,sort_keys=True);f.write('\n');f.flush();os.fsync(f.fileno())
            durable_replace(p,self.anchor)
        finally:
            if os.path.exists(p):os.unlink(p)
    def bootstrap(self,expected):
        with self.locked(),closing(self.open('ro')) as c:
            require_regular(self.anchor)
            validate_state(expected)
            if self.anchor.exists():raise ValueError('ANCHOR_ALREADY_EXISTS')
            state=self.scan(c)
            if state!=expected:raise ValueError('BOOTSTRAP_BASELINE_MISMATCH')
            self.save(state)
            return state
    def verify(self):
        with self.locked(),closing(self.open('ro')) as c:return self.check(c)
    def append(self,payload):
        if type(payload) is not str:
            raise ValueError('AUDIT_PAYLOAD_TYPE')
        with self.locked(),closing(self.open('rw')) as c:
            c.execute('PRAGMA synchronous=FULL')
            c.execute('BEGIN IMMEDIATE')
            old=self.check(c);digest=hashlib.sha256((old['head']+payload).encode()).hexdigest()
            c.execute('INSERT INTO events(payload,prev,digest) VALUES(?,?,?)',(payload,old['head'],digest))
            expected = {'events': old['events'] + 1, 'head': digest, 'valid': True}
            # Verify the actual transaction result, not just the intended insert.
            # Closing the connection rolls back an uncommitted failed check.
            if self.scan(c) != expected:
                raise ValueError('AUDIT_APPEND_RESULT_MISMATCH')
            c.commit()
            self.save(expected)
    def rows(self):
        with self.locked(),closing(self.open('ro')) as c:
            self.check(c)
            return c.execute('SELECT seq,payload,prev,digest FROM events ORDER BY seq').fetchall()
