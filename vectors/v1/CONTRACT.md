# Pactium v1 Frozen Cross-Language Contract (`pactium.v1`)

This directory holds the normative `pactium.v1` golden test vectors (`1.0.0`) verified identically across TypeScript (`Pactium`, `Meshrix.js`, `BadTower.js`) and Rust (`Cordinary`).

## 1. TypeScript Package Entrypoints (`pactium@1.0.0`)

- `pactium` — Pure TypeScript, zero-I/O core (zero `node:*` imports; runs identically in Cloudflare Workers `workerd`, Node 22/24/26, and containers).
- `pactium/storage/memory` — In-memory `PactiumStoragePort`.
- `pactium/storage/do-sqlite` — Cloudflare Durable Objects `SqlStorage` synchronous transactional adapter (`createDurableObjectSqliteStoragePort`).
- `pactium/storage/d1` — Cloudflare D1 `batch()` adapter (`createD1StoragePort`).
- `pactium/storage/node-sqlite` — Node built-in `node:sqlite` (`DatabaseSync`) adapter (`createNodeSqliteStoragePort`).
- `pactium/http` — Optional Node HTTP server surface.

Authoritative TypeScript contract types: `src/protocol/types.ts` (emitted to `dist/protocol/types.d.ts`).

## 2. Canonicalization & Hashing Rules

- **JCS (`vectors/v1/canonical-jcs.json`)**: RFC 8785 JCS with Unicode NFC normalized on **both** object keys and string values, IEEE-754 safe integers only (`Number.isSafeInteger`, `-0` -> `0`), UTF-16 code-unit key sorting after NFC, strict rejection of floats, lone surrogates, duplicate keys, and post-NFC key collisions.
- **Deterministic CBOR (`vectors/v1/canonical-cbor.json`)**: RFC 8949 §4.2 deterministic CBOR; safe integers, byte strings, NFC text strings, arrays, string-keyed maps sorted by encoded key length then unsigned byte order; strict rejection of floats, indefinite lengths, non-minimal widths, duplicate keys, non-canonical key order, and trailing bytes.
- **Domain-separated SHA-256**: `protocolHash(domain, value) = "sha256:" + hex(SHA256(UTF8("pactium.v1:" + HASH_DOMAINS[domain] + "\0") || canonicalEncode(value)))`.
- **Content ID**: `cidForBytes(bytes) = "cid:sha256:" + hex(SHA256(bytes))`.
- **RFC 6962 Merkle Tree**:
  - `emptyTreeHash = "sha256:" + hex(SHA256(""))`
  - `ledgerLeafHash(leaf) = "sha256:" + hex(SHA256(0x00 || canonicalEncode(leaf)))`
  - `ledgerNodeHash(l, r) = "sha256:" + hex(SHA256(0x01 || raw32(l) || raw32(r)))`

## 3. Post-Quantum `SignedEnvelope`, `SignedReceipt` & `quorumPolicy` (`vectors/v1/signed-envelope.json`)

- Suite: `v: 1`, `cryptoSuite: "pq-mldsa87-v1"`, `alg: "ml-dsa-87"` (NIST FIPS 204 ML-DSA-87, empty context, 2,592-byte raw public key, 4,627-byte raw signature, strict RFC 4648 Base64).
- Signing input: `UTF-8("<domain>\0" + JCS(envelope_core))` where `envelope_core` is every top-level field except `signatures`.
- Domains: `"pactium.v1.envelope"`, `"pactium.v1.receipt"`, `"pactium.v1.blind-commit"`, `"pactium.v1.snapshot"`, `"pactium.v1.ledger-head"` (or host-defined ASCII domains).
- Signatures: `1..4` unique `(alg, keyId)` entries; quorum modes `"single"`, `"roles"` (`requiredRoles`), `"threshold"` (`t-of-n` over `eligibleSigners`).

## 4. MPC Shamir GF(256) & Epoch Blind Write Tokens (`vectors/v1/mpc-shamir-and-blind-token.json`)

- **Shamir Secret Sharing**: `GF(256)` modulo `0x11b` (`x^8 + x^4 + x^3 + x + 1`), 1-based evaluation points `1..n`, per-share salted `protocolHash("mpc.shamir.share", ...)` commitments anchored into an RFC 6962 Merkle `commitmentRoot` + salted `secretCommitment`.
- **Epoch Blind Write Token**:
  - `epochAuthKey = HKDF-SHA256(ikm = epochSecret, salt = UTF8("pactium.v1.blind-token.salt"), info = UTF8("pactium.v1.blind-token.key\0" + ledgerId + "\0" + epoch), len = 32)`
  - `mac = hex(HMAC-SHA256(epochAuthKey, UTF8("pactium.v1.blind-token\0" + JCS({ epoch, ledgerId, nonce, payloadCid, stateRoot }))))`

## 5. Blind Commitments, Hash-DAG & Verifiable Snapshots

- **`vectors/v1/hash-dag-and-blind-commit.json`**: `BlindCommit` (`payloadCid`, `payloadBytes`, sorted unique `parentHashes[]`, `stateRoot`, `epoch`, `seq`, `blindToken`, optional quorum `envelope`), deterministic multi-parent merge root `computeDagMergeStateRoot`, and light-client split-view / equivocation detection (`dag_split_view_detected`).
- **`vectors/v1/snapshot-proof.json`**: `SnapshotProof` binding `(prevStateRoot, deltaMerkleRoot, nextStateRoot)` via `transitionHash = protocolHash("snapshot.transition", ...)`, RFC 6962 `ledgerConsistencyProof`, `deltaInclusionProofs`, and ML-DSA-87 quorum signature.
