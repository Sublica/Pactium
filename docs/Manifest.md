# Pactium Maintained Surface Manifest

[PRODUCT.md](../PRODUCT.md) owns the repository boundary and [CONTEXT.md](../CONTEXT.md) owns vocabulary. This internal manifest records the maintained source and documentation surface used by release validation.

## Runtime surface

- `pactium`: pure zero-I/O host-neutral proof-first library.
- `pactium/package.json`: package metadata.
- `bin/pactium.mjs`: offline zero-database `verify-envelope` and `verify-bundle` CLI.

## Owned implementation

- canonical values (JCS / CBOR), protocol hashes, and content identifiers;
- post-quantum ML-DSA-87 envelopes, quorum receipts, signed heads, and trust-policy primitives;
- MPC Shamir GF(256) secret sharing and epoch blind membership write tokens;
- Hash-DAG blind commitment verification, causal compaction planning, and snapshot proofs;
- RFC 6962 `createCompactRange` Merkle frontier and canonical Prolly Tree Verifiable Index Engine;
- Proof Envelopes, Proof Extensions, Proof Bundles, and structured verification failures.

## Excluded implementation

- database drivers, storage ports, HTTP servers, schedulers, repair executors, and host runtime state;
- framework-specific aspects, policies, permissions, routes, commands, or evidence namespaces;
- authentication, tenant isolation, public network security, business effects, hosted operation, and distributed consensus;
- automatic repair execution, a resident maintenance scheduler, and historical state readers.

## Documentation authorities

- root `PRODUCT.md` and `CONTEXT.md`;
- `docs/architecture/ARCHITECTURE.md`;
- `docs/protocols/PROTOCOLS.md`, `PROFILE.md`, `CANONICAL-ENCODING.md`, `TRUST-ANCHORS.md`, and `GATE-EVIDENCE-MAPPING.md`;
- `docs/API.md`, `TERM.md`, `FAQ.md`, and `MIGRATION.md`;
- `SECURITY.md`.

All projections must preserve the same content boundary: inputs and results are hashed by default; State Values and Proof Extension values are explicit caller-authorized persistence.
