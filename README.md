<p align="center">
  <img src="docs/logo.svg" alt="Pactium" width="120" />
</p>

<h1 align="center">Pactium</h1>

<p align="center">Pure TypeScript, host-neutral, proof-first protocol substrate for post-quantum signed envelopes, Hash-DAG blind commitments, threshold quorum proofs, verifiable snapshots, and append-only operation ledgers.</p>

<p align="center">
  <a href="./README.zh-CN.md">中文文档</a> |
  <a href="./PRODUCT.md">Product Boundary</a> |
  <a href="./docs/API.md">API Reference</a> |
  <a href="./docs/protocols/PROTOCOLS.md">Protocol Spec</a> |
  <a href="./vectors/v1/CONTRACT.md">v1 Golden Vectors</a>
</p>

## What Pactium is

Pactium (`pactium.v1`) is a pure TypeScript, zero-I/O protocol substrate that runs identically on Cloudflare Workers (`workerd`), Node.js 22/24/26, and containers using WebCrypto (`crypto.subtle`) and pure TypeScript FIPS 204 `ML-DSA-87` (`@noble/post-quantum`). It provides:

- strict RFC 8785 JCS (Unicode NFC on both keys and strings, safe integers only, duplicate-key and float rejection) and RFC 8949 §4.2 deterministic CBOR;
- a host-neutral parameterized `ProofPolicyConfig` engine supporting `payloadMode` (`"blind_commitment"` | `"structured_fact"`), `topologyMode` (`"hash_dag"` | `"linear"`), `quorumPolicy` (`"single"` | `"roles"` | `"threshold"`), and `snapshotPolicy`;
- unified post-quantum `SignedEnvelope` (`v: 1`, `pq-mldsa87-v1`, 1–4 unique `(alg, keyId)` signatures) and `SignedReceipt`;
- MPC & threshold proof primitives: Shamir GF(256) (`0x11b`) secret sharing with verifiable Merkle share commitments (`splitSecret`, `verifyShareCommitment`, `combineShares`) and HKDF/HMAC-SHA256 epoch-derived blind membership write tokens (`deriveEpochAuthKey`, `deriveEpochBlindToken`, `verifyEpochBlindToken`);
- multi-parent causal Hash-DAG commitments (`BlindCommit`, `computeDagMergeStateRoot`, `verifyDagConsistency` with split-view and equivocation detection);
- verifiable snapshot compaction (`SnapshotProof`, `createSnapshotProof`, `verifySnapshotProof`, `commitSnapshot`) validating `(prevStateRoot, deltaMerkleRoot, nextStateRoot)` and RFC 6962 consistency/inclusion proofs prior to pruning intermediate deltas;
- RFC 6962 append-only Operation Ledger, Intent/Outcome/Receipt lifecycle facts, canonical Prolly Tree indexes, workspace projections, portable Proof Bundles, deterministic repair planning, and explicit maintenance tasks;
- thin subpath `StoragePort` adapters (`pactium/storage/memory`, `pactium/storage/do-sqlite`, `pactium/storage/d1`, `pactium/storage/node-sqlite`) plus an optional Node HTTP adapter (`pactium/http`); and
- cross-language golden test vectors under `vectors/v1/`.

Pactium is not a business database, workflow engine, authorization service, tenant boundary, public transparency service, distributed consensus system, or side-effect executor.

Meshrix is an independent downstream framework that consumes Pactium through its public package API. Meshrix owns platform governance, permissions, policies, services, plugins, execution, and operations; Pactium contains no Meshrix-specific aspect or product mode.

## Evidence and content boundary

Pactium records protocol hashes of operation input and result values. It does not retain those business values by default. In `"blind_commitment"` mode, Pactium validates only opaque `payloadCid`, byte-size bounds, `parentHashes[]`, `stateRoot`, `epoch`, blind write tokens, and quorum proofs with zero plaintext visibility.

Content is persisted only when the caller explicitly supplies it as:

- a `stateMutations` value, which becomes content-addressed verifiable state; or
- a Proof Extension `value`, which becomes a hash-bound block and travels with an exported Proof Bundle when reachable from the envelope.

The host owns content minimization, authorization, disclosure, retention, and redaction. Pactium proves integrity, not the truth or safety of host content.

## Installation

```bash
npm install pactium
```

Requirements: Cloudflare Workers (`workerd`) or Node.js `>=22.19.0 <23 || >=24.3.0 <25 || >=26.0.0 <27`, ESM only.

## Quick start

```ts
import { createPactium, verifyProofBundle } from "pactium";
import { createNodeSqliteStoragePort } from "pactium/storage/node-sqlite";

const pactium = createPactium({
  storage: createNodeSqliteStoragePort({ dataDir: "./.pactium" })
});

const envelope = await pactium.recordOperation({
  operationId: "workspace.file.write",
  workspaceId: "workspace-a",
  idempotencyKey: "intent-001",
  input: { path: "docs/readme.md" },
  result: { status: "written" }
});

const local = await pactium.verifyEnvelope(envelope);
const bundle = await pactium.exportProofBundle(envelope);
const portable = await verifyProofBundle(bundle);

console.log(local.ok, portable.ok);
```

## Public API

| Export | Purpose |
| --- | --- |
| `pactium` | Zero-I/O pure TypeScript protocol core (`workerd`, Node, containers) |
| `pactium/storage/memory` | In-memory `StoragePort` |
| `pactium/storage/do-sqlite` | Cloudflare Durable Objects `SqlStorage` synchronous transactional adapter |
| `pactium/storage/d1` | Cloudflare D1 `batch()` adapter |
| `pactium/storage/node-sqlite` | Node built-in `node:sqlite` (`DatabaseSync`) adapter |
| `pactium/http` | Host-controlled Node HTTP adapter |
| `pactium/package.json` | Package metadata |

The HTTP adapter starts read-only. Mutation routes require `enableMutations: true` and host-provided `authorize` controls.

## Important boundaries

- Workspace Projection proves logical ledger membership and workspace-local order. It does not provide tenant or authorization isolation.
- Proof Bundles include reachable proof and explicit extension blocks. They do not automatically include operation input or result values.
- State mutation values are deliberately persisted and may contain sensitive content.
- Repair Planner produces tasks; it does not execute repairs or append Repair Facts.
- Maintenance runs only when invoked. Pactium has no resident scheduler or daemon.

## CLI

```bash
pactium catalog --in-memory
pactium doctor --data-dir ./.pactium
pactium verify-envelope ./envelope.json
pactium verify-bundle ./bundle.json
pactium serve --data-dir ./.pactium --port 8787
```

## Documentation

| Authority | Purpose |
| --- | --- |
| [Product](./PRODUCT.md) | Durable goal and repository boundary |
| [Domain language](./CONTEXT.md) | Canonical terms and invariants |
| [Documentation index](./docs/README.md) | Maintained documentation map |
| [API](./docs/API.md) | Public JavaScript, TypeScript, HTTP, and CLI surfaces |
| [Architecture](./docs/architecture/ARCHITECTURE.md) | Modules, data flow, ownership, and storage behavior |
| [Protocols](./docs/protocols/PROTOCOLS.md) | Protocol facts and proof semantics |
| [Profile](./docs/protocols/PROFILE.md) | Fixed protocol parameters and current capability matrix |
| [v1 Golden Vectors](./vectors/v1/CONTRACT.md) | Cross-language wire contract and test vectors |
| [Security](./SECURITY.md) | Security scope and disclosure process |

## Verification

```bash
npm test
npm run verify:release
```

## License

Apache-2.0 License. See [LICENSE](./LICENSE).
