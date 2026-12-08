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
initialization is not silently reset. SQLite WAL, network filesystems and
adversarial concurrent writes outside the library are not supported or tested.

The actual transaction result is checked before committing an append.
Full history scans on append and verification are linear in ledger size.
Input and ledger sizes are not bounded; apply external limits for untrusted
or very large workloads. No remote attestation or external timestamping.
Windows primitives are inherited but not independently validated.
