# Nexus Audit Core

A compact Python component for tamper-evident local event logging, extracted
from Nexus Universal v4 staging. Intended for developers of software and
agent workflows that need a verifiable sequence of recorded events.

**Status:** 0.1.0 RC4, alpha candidate undergoing independent release review.
Licensed under Apache-2.0. Not a certified security product.

## Quick start (Linux, Python 3.10+)
From the source directory (no runtime dependencies):
```sh
mkdir -m 700 ledger
python -m nexus_audit_core init ledger
printf '%s' '{"action":"example","result":"ok"}' | python -m nexus_audit_core append ledger
python -m nexus_audit_core verify ledger
```
The append command records stdin as decoded text. It does not interpret JSON.
Verification returns the event count, SHA-256 chain head and validity.
After packaging, the equivalent executable is `nexus-audit`.

## Append outcomes and retries
- Exit 0 and `{"ok": true}`: the operation completed.
- Exit 1 and `"outcome": "rejected"`: the append was rejected before commit was attempted.
- Exit 3 and `"outcome": "unknown"`: commit was attempted but completion was not confirmed.
  The receipt contains `before`, `expected` (event count and chain head) and the phase.
  Library callers receive `AppendOutcomeUnknown` with the same fields.
- Any interrupted process, lost receipt, or transport failure is also potentially unknown.

Never automatically retry an unknown append. Stop all writers; preserve the
database and anchor; verify the ledger. A valid state exactly equal to
`expected` means the intended chain state is present: do not append again.
A valid state exactly equal to `before` permits a retry only if no intervening
writer, rollback, restore or loss of durability could have occurred and the
original operation has ended. Otherwise investigate manually; a mismatch is
not permission to reset the anchor. Verification observes current state,
not proof of physical persistence. Identical payloads can be legitimate
distinct events; there is no exactly-once or automatic deduplication guarantee.

## Design
SQLite stores the ordered event chain. Each digest covers the previous digest
and current text payload. A separately stored local anchor records the
expected count and chain head. Verification checks the entire chain and
anchor; append is refused when verification fails. The actual transaction
result is checked before committing and advancing the anchor. Advisory file
locking serializes cooperating processes.

New CLI databases use schema version 1. Compatible version 0 databases with
the original four-column rowid table remain readable and writable. Unsupported
schemas and journal modes are rejected; only SQLite DELETE journal mode is
supported on local trusted storage.

## Tests and builds
```sh
python -m unittest discover -s tests -v
python -m pip install --force-reinstall --no-cache-dir --only-binary=:all: --require-hashes --no-deps -r requirements-build.txt
python -m pip wheel --no-deps --no-build-isolation --no-index --wheel-dir dist .
```
The RC3 CI matrix passed on Linux with Python 3.10–3.14 (29 tests per version).
RC4 requires a new successful matrix run and independent acceptance.
CI is configured to save wheel, source distribution and SHA-256 checksums for inspection.
Pinned build inputs improve repeatability; byte-identical builds across
machines and all transitive runner inputs are not guaranteed.

## Limitations
See SECURITY.md. No network service, automatic updates, MCP integration,
or external signing is included. Only Linux is supported for this alpha.
