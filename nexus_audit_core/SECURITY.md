# Security model

Nexus Audit Core detects inconsistent or modified history relative to an
unchanged trusted anchor. SHA-256 is not a signature or authentication
mechanism. An adversary who can modify both the ledger and anchor can forge
a consistent history. The default CLI puts them in the same private directory;
separate protection of the anchor is an operational requirement for stronger
assurance. Neither the CLI nor the library provides that protection itself.

Use trusted local storage and an owner-controlled directory (0700 on Linux).
Symlink checks are defense in depth, not race-free protection against a
malicious process with filesystem access. Do not share the directory with
untrusted users. The component does not encrypt payloads: never log secrets.

A crash between the SQLite commit and anchor replacement can leave an
inconsistent ledger. Subsequent operations fail closed; there is no automated
reconciliation or repair. Preserve both files for review. A failed
initialization is not silently reset. SQLite WAL is rejected. Network filesystems and
adversarial concurrent writes outside the library are not supported or tested.

The actual transaction result is checked before committing an append.
Full history scans on append and verification are linear in ledger size.
Input and ledger sizes are not bounded; apply external limits for untrusted
or very large workloads. No remote attestation or external timestamping.
Windows primitives are inherited but not independently validated.

## Ambiguous append completion
The database commit and anchor replacement are separate operations. If commit
was attempted and completion cannot be confirmed, the library raises
AppendOutcomeUnknown and the CLI returns exit 3 with an unknown-outcome receipt.
Never automatically retry this state (including process interruption or lost
output). Follow the reconciliation procedure in README.md; do not reset the
anchor to silence a mismatch. A verified current state is not a guarantee of
physical durability after power loss. Exactly-once delivery is not provided.

Only the DELETE journal mode is supported. New ledgers use schema version 1;
the original compatible version 0 schema remains accepted. Unrecognized
versions and incompatible event tables are rejected.

## Reporting vulnerabilities
This alpha has no supported production or legacy release line. Please use
GitHub private vulnerability reporting for this repository when enabled:
https://github.com/ilabori/nexus-audit-core/security/advisories/new
If private reporting is unavailable, contact the maintainer through a private
channel to arrange disclosure. Do not post exploit details, logs, or secrets
in public issues. Activation of private reporting must be verified before
public release. No response-time SLA is promised.
