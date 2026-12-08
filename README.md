# Nexus Audit Core

A compact Python component for tamper-evident local event logging, extracted
from Nexus Universal v4 staging. Intended for developers of software and
agent workflows that need a verifiable sequence of recorded events.

**Status:** alpha release candidate, private review. Apache-2.0 is the selected release license. This candidate is prepared for
release; publication is gated on engineering acceptance. Not a certified security product.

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

## Design
SQLite stores the ordered event chain. Each digest covers the previous digest
and current text payload. A separately stored local anchor records the
expected count and chain head. Verification checks the entire chain and
anchor; append is refused when verification fails. The actual transaction
result is checked before committing and advancing the anchor. Advisory file locking
serializes cooperating processes. Anchor replacement is durable on the
tested Linux filesystem under normal filesystem guarantees.

## Tests
```sh
python -m unittest discover -s tests -v
```

## Limitations
See SECURITY.md. No network service, automatic updates, MCP integration,
or external signing is included. Only Python 3.12 on Linux has been tested
locally so far. The CI matrix has not yet run. The security model is also included in the installed package.
