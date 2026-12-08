"""Local audit-ledger commands. The ledger directory must be privately owned."""
import argparse
import json
import os
import sqlite3
import stat
import sys
from contextlib import closing
from pathlib import Path

from .audit_store import AppendOutcomeUnknown, AuditStore, ZERO


def store_for(root):
    root = Path(root).absolute()
    if root.is_symlink() or not root.is_dir():
        raise ValueError("LEDGER_DIRECTORY_REQUIRED")
    info = root.stat()
    if os.name == "posix" and (
        info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077
    ):
        raise ValueError("LEDGER_DIRECTORY_MUST_BE_PRIVATE")
    return AuditStore(root / "events.sqlite3", root / "anchor.json")


def initialize(store):
    # Reserve the database exclusively. Never overwrite an existing or
    # partially initialized ledger. Preserve incomplete state for review.
    with store.locked():
        if os.path.lexists(store.db) or os.path.lexists(store.anchor):
            raise ValueError("LEDGER_ALREADY_EXISTS_OR_INCOMPLETE")
        fd = os.open(store.db, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        with closing(store.open("rw")) as conn:
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute(
                "CREATE TABLE events(seq INTEGER PRIMARY KEY,"
                "payload TEXT NOT NULL,prev TEXT NOT NULL,digest TEXT NOT NULL)"
            )
            conn.execute('PRAGMA user_version=1')
            conn.commit()
            state = store.scan(conn)
            if state != {"events": 0, "head": ZERO, "valid": True}:
                raise ValueError("INITIAL_STATE_MISMATCH")
            store.save(state)
            return state


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("init", "append", "verify"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args(argv)
    try:
        store = store_for(args.directory)
        if args.command == "init":
            result = initialize(store)
        elif args.command == "append":
            # Use stdin, not command-line arguments, for event data.
            store.append(sys.stdin.read())
            result = {"ok": True}
        else:
            result = store.verify()
    except AppendOutcomeUnknown as exc:
        print(json.dumps({"ok": None, "outcome": "unknown", "phase": exc.phase,
                          "before": exc.before, "expected": exc.expected},
                         sort_keys=True), file=sys.stderr)
        return 3
    except (OSError, ValueError, sqlite3.Error) as exc:
        error = {"ok": False, "error_type": type(exc).__name__}
        if args.command == "append":
            error["outcome"] = "rejected"
        print(json.dumps(error), file=sys.stderr)
        return 1
    # A transport/output failure is not evidence that an append was rejected.
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0
