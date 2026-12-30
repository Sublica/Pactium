# Source Status

`src/` is the pure zero-I/O Pactium v1 TypeScript algorithm and proof utility library.

- `index.ts` is the package root entrypoint and exports only pure zero-I/O proof and cryptographic primitives.
- `protocol/`, `canonical/`, and `shared/` own protocol constants, policy config validation, canonical JCS/CBOR serialization, domain-separated hashing, and pure byte/LRU helpers.
- `crypto/`, `mpc/`, `dag/`, and `snapshot/` own ML-DSA-87 post-quantum signatures and envelopes, GF(256) Shamir secret sharing, epoch blind tokens, Hash-DAG blind commitments, causal compaction planning, and verifiable snapshot proofs.
- `proof/` and `index-engine/` own RFC 6962 O(log N) Merkle frontiers, signed ledger heads, canonical Prolly tree indexes, Proof Envelopes, and portable Proof Bundles.
- Zero `node:*` imports, zero stateful database drivers, and zero HTTP/daemon runtimes live in `src/`.

Use [Architecture](../docs/architecture/ARCHITECTURE.md), [Protocols](../docs/protocols/PROTOCOLS.md), and [Protocol Profile](../docs/protocols/PROFILE.md) as the protocol authority.
