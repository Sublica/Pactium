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
- RFC 6962 `createCompactRange` Merkle frontier, inclusion/consistency proofs, subtree proof builders, canonical Prolly Tree index engine (`createMemoryBlockStore`, `createVerifiableIndexEngine`, `verifyIndexProof`), Proof Envelopes, and portable offline Proof Bundles;
- zero-I/O root export only (`"."` and `"./package.json"`), with no database drivers, storage ports, HTTP server, scheduler, or `node:*` imports inside `src/`; and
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
import {
  createMemoryBlockStore,
  createVerifiableIndexEngine,
  protocolHash,
  verifyIndexProof
} from "pactium";

const blocks = createMemoryBlockStore();
const engine = createVerifiableIndexEngine({ blocks, domain: "ws-member:project-alpha" });
const index = await engine.createIndex([
  {
    key: "evt_alpha_1",
    valueRef: "000000000000",
    valueHash: protocolHash("workspace.projection", { eventId: "evt_alpha_1", ordinal: 0 })
  }
]);

const proof = await engine.prove(index.root, "evt_alpha_1");
const ok = verifyIndexProof(proof, {
  expectedDomain: "ws-member:project-alpha",
  expectedRootHash: index.rootHash
});

console.log(ok);
```

## Public API

| Export | Purpose |
| --- | --- |
| `pactium` | Zero-I/O pure TypeScript protocol, crypto, Merkle frontier, Prolly index, Hash-DAG, and proof-bundle library (`workerd`, Node, browsers, containers) |
| `pactium/package.json` | Package metadata |

## Important boundaries

- Workspace Projection proves logical ledger membership and workspace-local order. It does not provide tenant or authorization isolation.
- Proof Bundles include reachable proof and explicit extension blocks. They do not automatically include operation input or result values.
- State mutation values are deliberately persisted by the host when supplied and may contain sensitive content.
- Pactium ships zero storage drivers, zero HTTP adapters, zero repair executors, and zero schedulers or daemons. Hosts own persistence, transport, authorization, and recovery.

## CLI

`bin/pactium.mjs` provides offline, zero-database proof verification only:

```bash
pactium verify-envelope ./envelope.json
pactium verify-bundle ./bundle.json
```

## Documentation

| Authority | Purpose |
| --- | --- |
| [Product](./PRODUCT.md) | Durable goal and repository boundary |
| [Domain language](./CONTEXT.md) | Canonical terms and invariants |
| [Documentation index](./docs/README.md) | Maintained documentation map |
| [API](./docs/API.md) | Public JavaScript, TypeScript, and offline CLI surfaces |
| [Architecture](./docs/architecture/ARCHITECTURE.md) | Zero-I/O modules, data flow, and host ownership |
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
