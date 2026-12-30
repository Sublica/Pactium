# Pactium Product

This document owns Pactium's durable product goal and repository boundary. Current protocol and API facts belong to the indexed technical documentation and executable package surface.

## Purpose

Pactium is a host-neutral proof-first protocol substrate. It records immutable operation facts, maintains verifiable projections and state commitments, and produces portable cryptographic evidence that a host can verify independently.

Meshrix is an independent downstream framework that consumes Pactium through the public `pactium` package contract. Meshrix owns its platform governance, policies, permissions, services, plugins, workspaces, execution, and operations. Pactium does not contain a Meshrix-specific aspect or product mode.

## Repository boundary

Pactium owns:

- canonical value encoding (RFC 8785 JCS and RFC 8949 deterministic CBOR), protocol hashing, content identifiers, and fixed protocol parameters;
- post-quantum `ML-DSA-87` signed envelopes, quorum policies, signed ledger heads, and receipt verification primitives;
- MPC & threshold proof primitives (Shamir GF(256) secret sharing with Merkle commitments and epoch blind membership write tokens);
- pure zero-I/O Hash-DAG blind commitment verification, `planDagCausalCompaction`, and verifiable snapshot proofs;
- RFC 6962 `createCompactRange` Merkle frontier algorithms, inclusion/consistency proofs, and subtree proof builders;
- the canonical Prolly Tree verifiable index engine (`createMemoryBlockStore`, `createVerifiableIndexEngine`, `verifyIndexProof`);
- Proof Envelopes, Proof Extensions, Proof Bundles, offline verification CLI (`bin/pactium.mjs`), and structured verification failures; and
- package-owned tests, `vectors/v1` golden vectors, quality gates, and release validation.

Pactium does not own:

- persistent storage drivers, SQLite/D1/Durable Object adapters, HTTP servers, schedulers, repair executors, or host runtime state;
- Meshrix or another host framework's product semantics, policy decisions, permissions, approvals, dispatch, side effects, or user interface;
- authentication, tenant isolation, transport security, public-service exposure, distributed consensus, or hosted operation;
- a business database, object store, queue, workflow engine, audit policy, or automatic repair executor; or
- the truth of host claims carried by a hash, reference, state value, or Proof Extension.

## Content and evidence boundary

Operation Intent and Outcome facts commit to caller inputs and results with protocol hashes. Pactium does not retain those business values by default.

A caller may explicitly persist content in two ways:

- a state mutation value becomes a content-addressed State Value because the caller requested durable verifiable state; or
- a Proof Extension value becomes a hash-bound block and is included in a Proof Bundle when reachable from the exported envelope.

Those explicit values may contain sensitive content. Pactium verifies their integrity, not their business meaning or disclosure safety. The host owns minimization, authorization, retention, and redaction before supplying them.

## Durable direction

Pactium remains independently usable by any conforming host. Host-specific integration code belongs to the host repository unless it is a protocol-neutral adapter useful to all Pactium consumers. Protocol or storage changes use complete current-schema migrations without permanent compatibility paths.
