import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";

import {
  ENVELOPE_DOMAINS,
  MAX_ENVELOPE_SIGNATURES,
  PACTIUM_SIGNATURE_ALGORITHM,
  cidForBytes,
  computeMerkleTreeRoot,
  createBlindCommit,
  createBlindCommitmentPolicy,
  createMemoryStoragePort,
  createPactium,
  createSnapshotProof,
  createVerifiableIndexEngine,
  deriveEpochAuthKey,
  deriveEpochBlindToken,
  encodeStandardBase64,
  generateMlDsa87KeyPair,
  ledgerLeafHash,
  protocolHash,
  signEnvelope,
  utf8Encode,
  validateProofPolicyConfig,
  verifyIndexProof,
  verifyQuorumEnvelope,
  verifySnapshotProof
} from "../../dist/index.js";
import { createD1StoragePort } from "../../dist/storage/d1.js";
import { createDurableObjectSqliteStoragePort } from "../../dist/storage/do-sqlite.js";
import { createNodeSqliteStoragePort } from "../../dist/storage/node-sqlite.js";

function makeSigner(keyId, seedByte, roles = ["member"]) {
  const kp = generateMlDsa87KeyPair(new Uint8Array(32).fill(seedByte));
  return {
    keyId,
    publicKey: kp.publicKey,
    secretKey: kp.secretKey,
    eligible: {
      keyId,
      alg: PACTIUM_SIGNATURE_ALGORITHM,
      pubkey: encodeStandardBase64(kp.publicKey),
      roles
    }
  };
}

test("P0-5: Prolly indexNonMembership & indexRange reject forged proofs and verify adjacent-leaf boundaries", async () => {
  const storage = createMemoryStoragePort();
  const engine = createVerifiableIndexEngine({ storage, domain: "prolly-sec" });

  // Create 260 keys (stride 2 so every odd key is absent, spanning multiple leaves)
  const entries = Array.from({ length: 260 }, (_, i) => ({
    key: `k:${String(i * 2).padStart(4, "0")}`,
    valueRef: `ref:${i * 2}`,
    valueHash: protocolHash("block", { i })
  }));
  const idx = await engine.createIndex(entries);
  assert.ok(idx.height >= 2);
  const snap = await engine.readSnapshot(idx.root);
  assert.ok(snap.chunkBoundaries.length >= 3);

  const leaf0End = snap.chunkBoundaries[0].endKey;
  const leaf1Start = snap.chunkBoundaries[1].startKey;
  const leaf1End = snap.chunkBoundaries[1].endKey;
  const leaf2Start = snap.chunkBoundaries[2].startKey;

  // 1. Forgery attack: prove non-membership of EXISTING key in leaf 1 using valid path to leaf 0 + fake leftKey/rightKey
  const validLeaf0Proof = await engine.prove(idx.root, snap.chunkBoundaries[0].startKey);
  const forgedNonMember = {
    protocol: validLeaf0Proof.protocol,
    engine: validLeaf0Proof.engine,
    proofType: "index.non-membership.compact-prolly-boundary",
    domain: validLeaf0Proof.domain,
    root: idx.root,
    rootHash: idx.rootHash,
    key: leaf1Start, // ACTUALLY EXISTS in leaf 1!
    empty: false,
    leftKey: leaf0End,
    rightKey: leaf1End,
    boundaryPaths: [validLeaf0Proof.path]
  };
  assert.equal(verifyIndexProof(forgedNonMember), false, "Must reject forged non-membership of existing key");

  // 2. Genuine non-membership falling STRICTLY BETWEEN leaf 0 and leaf 1
  const betweenKey = `${leaf0End}~gap`;
  assert.ok(leaf0End < betweenKey && betweenKey < leaf1Start);
  const betweenProof = await engine.prove(idx.root, betweenKey);
  assert.equal(betweenProof.boundaryPaths.length, 2);
  assert.equal(betweenProof.leftKey, leaf0End);
  assert.equal(betweenProof.rightKey, leaf1Start);
  assert.equal(verifyIndexProof(betweenProof), true);

  // Tampering with boundaryPaths (dropping one path or supplying non-adjacent leaf 0 + leaf 2) must fail
  assert.equal(verifyIndexProof({ ...betweenProof, boundaryPaths: [betweenProof.boundaryPaths[0]] }), false);
  assert.equal(verifyIndexProof({ ...betweenProof, boundaryPaths: [betweenProof.boundaryPaths[1]] }), false);
  const leaf2Proof = await engine.prove(idx.root, leaf2Start);
  assert.equal(
    verifyIndexProof({
      ...betweenProof,
      leftKey: leaf0End,
      rightKey: leaf2Start,
      boundaryPaths: [betweenProof.boundaryPaths[0], leaf2Proof.path]
    }),
    false,
    "Must reject non-adjacent leaves in non-membership proof"
  );

  // 3. Global min & max edge non-membership
  const beforeMin = await engine.prove(idx.root, "a:0000");
  assert.equal(beforeMin.boundaryPaths.length, 1);
  assert.equal(beforeMin.leftKey, "");
  assert.equal(verifyIndexProof(beforeMin), true);

  const afterMax = await engine.prove(idx.root, "z:9999");
  assert.equal(afterMax.boundaryPaths.length, 1);
  assert.equal(afterMax.rightKey, "");
  assert.equal(verifyIndexProof(afterMax), true);

  // Trying to claim "before global min" using an interior leaf (leaf 1) must fail
  assert.equal(
    verifyIndexProof({
      ...beforeMin,
      rightKey: leaf1Start,
      boundaryPaths: [betweenProof.boundaryPaths[1]]
    }),
    false
  );

  // 4. Multi-leaf indexRange proof + forgery checks
  const multiRange = await engine.proveRange(idx.root, { min: leaf0End, max: leaf2Start });
  assert.ok(multiRange.paths.length >= 3);
  assert.equal(verifyIndexProof(multiRange), true);

  // Fabricated, truncated, or mutated items MUST fail
  assert.equal(verifyIndexProof({ ...multiRange, items: [] }), false);
  assert.equal(verifyIndexProof({ ...multiRange, items: multiRange.items.slice(1) }), false);
  assert.equal(
    verifyIndexProof({
      ...multiRange,
      items: [{ ...multiRange.items[0], valueRef: "forged" }, ...multiRange.items.slice(1)]
    }),
    false
  );
  // Skipping middle leaf MUST fail
  assert.equal(
    verifyIndexProof({
      ...multiRange,
      paths: [multiRange.paths[0], multiRange.paths[multiRange.paths.length - 1]]
    }),
    false
  );
  // Empty range inside gap between two leaves
  const gapRange = await engine.proveRange(idx.root, { min: `${leaf0End}~a`, max: `${leaf0End}~z` });
  assert.equal(gapRange.items.length, 0);
  assert.equal(gapRange.paths.length, 2);
  assert.equal(verifyIndexProof(gapRange), true);

  // Range with limit
  const limitedRange = await engine.proveRange(idx.root, { min: leaf0End, limit: 5 });
  assert.equal(limitedRange.items.length, 5);
  assert.equal(verifyIndexProof(limitedRange), true);

  // 5. P1-1 delete normalization: `{ action: "delete", key }` deletes key instead of inserting empty value
  const afterDelete = await engine.mutate(idx.root, [{ action: "delete", key: leaf1Start }]);
  assert.equal(await engine.get(afterDelete.root, leaf1Start), null);
  assert.equal(afterDelete.count, idx.count - 1);
});

test("P0-5 & A-P0-02: SnapshotProof anchors signed ledger heads against live core & fails closed on invalid DAG compaction", async () => {
  const s1 = makeSigner("snap-s1", 101);
  const s2 = makeSigner("snap-s2", 102);
  const policy = createBlindCommitmentPolicy({
    policyId: "snap-anchor-policy",
    topologyMode: "hash_dag",
    quorumPolicy: { mode: "threshold", minSigners: 2, eligibleSigners: [s1.eligible, s2.eligible] },
    blindCommitment: { maxPayloadBytes: 4096, minPayloadBytes: 1, requireEpochBlindToken: true },
    snapshotPolicy: {
      enabled: true,
      requireConsistencyProof: true,
      requireQuorumSignature: true,
      pruneIntermediateDeltas: true
    }
  });
  const storage = createMemoryStoragePort();
  const pactium = createPactium({ storage, policy });
  const ledgerId = "room-anchor";
  const epoch0Key = deriveEpochAuthKey({ epochSecret: new Uint8Array(32).fill(7), ledgerId, epoch: 0 });

  const makeCommit = (seq, parentHashes, label) => {
    const payload = utf8Encode(label);
    const payloadCid = cidForBytes(payload);
    const stateRoot = protocolHash("state.commit", { seq, label });
    return createBlindCommit({
      ledgerId,
      epoch: 0,
      seq,
      parentHashes,
      payloadCid,
      payloadBytes: payload.byteLength,
      stateRoot,
      blindToken: deriveEpochBlindToken({
        epochAuthKey: epoch0Key,
        ledgerId,
        epoch: 0,
        stateRoot,
        payloadCid,
        nonce: label
      })
    });
  };

  const c0 = makeCommit(0, [], "c0");
  const c1 = makeCommit(1, [c0.commitHash], "c1");
  const c2 = makeCommit(2, [c1.commitHash], "c2");
  for (const c of [c0, c1, c2]) {
    assert.equal((await pactium.appendBlindCommit({ commit: c, epochAuthKey: epoch0Key })).ok, true);
  }

  const realLeaves = [];
  const head = await pactium.readLedgerHead();
  for (let i = 0; i < head.size; i += 1) {
    realLeaves.push((await pactium.readLedgerLeaf(i)).leafHash);
  }

  const deltas = [c1, c2].map((c) => ({
    commitHash: c.commitHash,
    payloadCid: c.payloadCid,
    seq: c.seq,
    epoch: c.epoch
  }));
  const snapBytes = utf8Encode("snap-payload");

  // 1. Forged ledger leaves not anchored in live transparency log -> rejected by commitSnapshot!
  const fakeLeaves = [ledgerLeafHash({ fake: 0 }), ledgerLeafHash({ fake: 1 }), ledgerLeafHash({ fake: 2 })];
  const unanchoredProof = createSnapshotProof({
    ledgerId,
    epoch: 0,
    fromSeq: 0,
    toSeq: 2,
    prevStateRoot: c0.stateRoot,
    nextStateRoot: protocolHash("state.commit", { snap: 1 }),
    deltas,
    snapshotCid: cidForBytes(snapBytes),
    snapshotBytes: snapBytes.byteLength,
    parentHeadHashes: [c2.commitHash],
    prevLedgerHead: { size: 1, rootHash: computeMerkleTreeRoot(fakeLeaves.slice(0, 1)) },
    ledgerLeafHashes: fakeLeaves,
    signers: [s1, s2]
  });
  const unanchoredRes = await pactium.commitSnapshot({
    proof: unanchoredProof,
    deltas,
    expectedPrevStateRoot: c0.stateRoot
  });
  assert.equal(unanchoredRes.ok, false);
  assert.ok(unanchoredRes.failures.some((f) => f.code === "snapshot_ledger_head_mismatch"));

  // 2. Real proof with tampered nextLedgerHead outside signature -> rejected by verifySnapshotProof!
  const realProof = createSnapshotProof({
    ledgerId,
    epoch: 0,
    fromSeq: 0,
    toSeq: 2,
    prevStateRoot: c0.stateRoot,
    nextStateRoot: protocolHash("state.commit", { snap: 1 }),
    deltas,
    snapshotCid: cidForBytes(snapBytes),
    snapshotBytes: snapBytes.byteLength,
    parentHeadHashes: [c2.commitHash],
    prevLedgerHead: { size: 1, rootHash: computeMerkleTreeRoot(realLeaves.slice(0, 1)) },
    ledgerLeafHashes: realLeaves,
    signers: [s1, s2]
  });
  assert.equal(realProof.checkpoint.nextLedgerSize, 3);
  assert.equal(realProof.checkpoint.nextLedgerRootHash, head.rootHash);

  const tamperedHead = verifySnapshotProof(
    {
      ...realProof,
      nextLedgerHead: { size: 3, rootHash: "sha256:" + "00".repeat(32) }
    },
    policy
  );
  assert.equal(tamperedHead.ok, false);
  assert.ok(tamperedHead.failures.some((f) => f.code === "snapshot_ledger_head_anchor_mismatch"));

  // 3. Concurrent append after snapshot built still verifies via live ledger consistency prefix!
  const c3 = makeCommit(3, [c2.commitHash], "c3");
  assert.equal((await pactium.appendBlindCommit({ commit: c3, epochAuthKey: epoch0Key })).ok, true);

  const okRes = await pactium.commitSnapshot({
    proof: realProof,
    deltas,
    expectedPrevStateRoot: c0.stateRoot
  });
  assert.equal(okRes.ok, true);
  assert.deepEqual(okRes.prunedCommitHashes.sort(), [c0.commitHash, c1.commitHash].sort());

  // 4. Post-compaction verifyDagConsistency succeeds with compacted frontier anchor [c1]
  const dagOk = await pactium.verifyDagConsistency({ ledgerId });
  assert.equal(dagOk.ok, true);
  assert.deepEqual(dagOk.heads, [c3.commitHash]);

  // 5. Deleting an UNCOMPACTED parent (c2) still causes verifyDagConsistency to fail hard!
  await storage.deleteProtocolObject(`core:dag-commit:${ledgerId}`, c2.commitHash);
  const dagBroken = await pactium.verifyDagConsistency({ ledgerId });
  assert.equal(dagBroken.ok, false);
  assert.ok(dagBroken.findings.some((f) => f.code === "dag_missing_parent" && f.relatedCommitHash === c2.commitHash));

  await pactium.close();
});

test("A-P0-03: Empty sweepKinds is a strict no-op across memory, node-sqlite, do-sqlite, and d1 + compactStorage with 0 workspaces", async () => {
  const checkEmptySweep = async (name, storage) => {
    await storage.initialize();
    const b1 = await storage.putBlock({ keep: 1 }, { kind: "important" });
    const b2 = await storage.putBlock(utf8Encode("raw-data"), { kind: "raw" });
    const gc = await storage.collectGarbage({ roots: [], sweepKinds: [], dryRun: false });
    assert.equal(gc.sweptCount, 0, `${name}: empty sweepKinds must sweep 0 blocks`);
    assert.equal(await storage.hasBlock(b1.cid), true, `${name}: block 1 must survive empty sweepKinds`);
    assert.equal(await storage.hasBlock(b2.cid), true, `${name}: block 2 must survive empty sweepKinds`);

    // PactiumCore.compactStorage with 0 workspaces must also preserve all live blocks
    const core = createPactium({ storage });
    const compacted = await core.compactStorage({ dryRun: false });
    assert.equal(compacted.gc.sweptCount, 0, `${name}: compactStorage with 0 workspaces must sweep 0 blocks`);
    assert.equal(await storage.hasBlock(b1.cid), true);
    assert.equal(await storage.hasBlock(b2.cid), true);
    await core.close();
  };

  await checkEmptySweep("memory", createMemoryStoragePort());
  await checkEmptySweep("node-sqlite", createNodeSqliteStoragePort({ inMemory: true }));

  const doDb = new DatabaseSync(":memory:");
  try {
    const doSql = {
      exec(query, ...bindings) {
        if (query.trim().toUpperCase().startsWith("SELECT")) {
          const rows = doDb.prepare(query).all(...bindings);
          return { toArray: () => rows, [Symbol.iterator]: () => rows[Symbol.iterator]() };
        }
        doDb.prepare(query).run(...bindings);
        return { toArray: () => [], [Symbol.iterator]: () => [][Symbol.iterator]() };
      }
    };
    await checkEmptySweep("do-sqlite", createDurableObjectSqliteStoragePort({ sql: doSql }));
  } finally {
    doDb.close();
  }

  const d1Db = new DatabaseSync(":memory:");
  try {
    const makeStmt = (query, bindings = []) => ({
      _query: query,
      _bindings: bindings,
      bind(...values) {
        return makeStmt(query, values);
      },
      async first(col) {
        const row = d1Db.prepare(query).get(...bindings);
        return !row ? null : col ? row[col] : row;
      },
      async all() {
        return { results: d1Db.prepare(query).all(...bindings) };
      },
      async run() {
        d1Db.prepare(query).run(...bindings);
        return { success: true, meta: {} };
      }
    });
    const d1 = {
      prepare: (q) => makeStmt(q),
      async batch(stmts) {
        return Promise.all(stmts.map((s) => s.run()));
      }
    };
    await checkEmptySweep("d1", createD1StoragePort(d1));
  } finally {
    d1Db.close();
  }
});

test("A-P0-08: Independent concurrent async writers strictly serialize without bypassing write lane, while nested transactions work", async () => {
  const base = createMemoryStoragePort();
  // Inject async delay into putProtocolObject so overlapping independent writers would race if lane were bypassed
  const delayedStorage = {
    ...base,
    withWriteLock: undefined, // Test core's own lane directly without relying on storage lock!
    async putProtocolObject(scope, key, value) {
      await new Promise((resolve) => setTimeout(resolve, 2));
      return base.putProtocolObject(scope, key, value);
    }
  };
  const core = createPactium({ storage: delayedStorage });

  // 1. Fire 6 independent concurrent recordOperation calls + 1 nested withMutationTransaction
  const order = [];
  const tx1 = core.withMutationTransaction(async () => {
    order.push("tx1:enter");
    await new Promise((resolve) => setTimeout(resolve, 15));
    await core.recordOperation({ operationId: "nested-op", workspaceId: "ws-conc" });
    order.push("tx1:exit");
  });

  await Promise.resolve();

  const tx2 = core.withMutationTransaction(async () => {
    order.push("tx2:enter");
    await core.recordOperation({ operationId: "tx2-op", workspaceId: "ws-conc" });
    order.push("tx2:exit");
  });

  const parallelOps = Array.from({ length: 4 }, (_, i) =>
    core.recordOperation({ operationId: `par-op-${i}`, workspaceId: "ws-conc" })
  );

  await Promise.all([tx1, tx2, ...parallelOps]);

  assert.deepEqual(order, ["tx1:enter", "tx1:exit", "tx2:enter", "tx2:exit"]);
  const doc = await core.doctor();
  assert.equal(doc.ok, true);
  // 6 operations * 2 entries (intent + outcome) = 12 ledger entries, zero lost updates
  assert.equal(doc.ledgerSize, 12);
  await core.close();
});

test("P1-2: MAX_ENVELOPE_SIGNATURES = 64 supports 5-of-7 ML-DSA-87 quorum envelopes", () => {
  assert.equal(MAX_ENVELOPE_SIGNATURES, 64);
  const signers = Array.from({ length: 7 }, (_, i) => makeSigner(`member-${i + 1}`, 150 + i, ["member"]));
  const policy = {
    mode: "threshold",
    minSigners: 5,
    maxSignatures: 64,
    eligibleSigners: signers.map((s) => s.eligible)
  };
  assert.ok(
    validateProofPolicyConfig({
      policyId: "room-64-quorum",
      payloadMode: "blind_commitment",
      topologyMode: "hash_dag",
      quorumPolicy: policy,
      blindCommitment: { maxPayloadBytes: 65536 },
      snapshotPolicy: { enabled: true, requireConsistencyProof: true, requireQuorumSignature: true }
    })
  );

  const env = signEnvelope({
    domain: ENVELOPE_DOMAINS.envelope,
    core: { action: "epoch-advance", epoch: 2, createdAt: "2026-06-15T00:00:00.000Z" },
    signers: signers.slice(0, 5),
    deterministic: true
  });
  const verified = verifyQuorumEnvelope(env, policy, { domain: ENVELOPE_DOMAINS.envelope });
  assert.equal(verified.ok, true);
  assert.equal(verified.satisfiedSigners.length, 5);
});

test("R2A-P0-03: DAG compaction preserves concurrent branches sharing seqs and retains compactedAnchors across meta rebuild/reopen", async () => {
  const s1 = makeSigner("r2-s1", 171);
  const policy = createBlindCommitmentPolicy({
    policyId: "r2-causal-compaction",
    topologyMode: "hash_dag",
    quorumPolicy: { mode: "single", minSigners: 1, eligibleSigners: [s1.eligible] },
    blindCommitment: { maxPayloadBytes: 4096, minPayloadBytes: 1, requireEpochBlindToken: true },
    snapshotPolicy: {
      enabled: true,
      requireConsistencyProof: true,
      requireQuorumSignature: true,
      pruneIntermediateDeltas: true
    }
  });
  const storage = createMemoryStoragePort();
  const pactium = createPactium({ storage, policy });
  const ledgerId = "room-causal";
  const epoch0Key = deriveEpochAuthKey({ epochSecret: new Uint8Array(32).fill(19), ledgerId, epoch: 0 });

  const mk = (seq, parentHashes, label) => {
    const payload = utf8Encode(label);
    const payloadCid = cidForBytes(payload);
    const stateRoot = protocolHash("state.commit", { seq, label });
    return createBlindCommit({
      ledgerId,
      epoch: 0,
      seq,
      parentHashes,
      payloadCid,
      payloadBytes: payload.byteLength,
      stateRoot,
      blindToken: deriveEpochBlindToken({
        epochAuthKey: epoch0Key,
        ledgerId,
        epoch: 0,
        stateRoot,
        payloadCid,
        nonce: label
      })
    });
  };

  const c0 = mk(0, [], "c0");
  const cA1 = mk(1, [c0.commitHash], "cA1");
  const cA2 = mk(2, [cA1.commitHash], "cA2");
  // Concurrent branch off c0 sharing seq=1 and seq=2 (NOT covered by snapshot of [cA2]!)
  const cB1 = mk(1, [c0.commitHash], "cB1");
  const cB2 = mk(2, [cB1.commitHash], "cB2");
  for (const c of [c0, cA1, cA2, cB1, cB2]) {
    assert.equal((await pactium.appendBlindCommit({ commit: c, epochAuthKey: epoch0Key })).ok, true);
  }

  const head = await pactium.readLedgerHead();
  const leaves = [];
  for (let i = 0; i < head.size; i += 1) leaves.push((await pactium.readLedgerLeaf(i)).leafHash);
  const deltas = [cA1, cA2].map((c) => ({ commitHash: c.commitHash, payloadCid: c.payloadCid, seq: c.seq, epoch: c.epoch }));
  const snapBytes = utf8Encode("snap-branch-a");
  const proof = createSnapshotProof({
    ledgerId,
    epoch: 0,
    fromSeq: 0,
    toSeq: 2,
    prevStateRoot: c0.stateRoot,
    nextStateRoot: protocolHash("state.commit", { snap: "A" }),
    deltas,
    snapshotCid: cidForBytes(snapBytes),
    snapshotBytes: snapBytes.byteLength,
    parentHeadHashes: [cA2.commitHash],
    prevLedgerHead: { size: 1, rootHash: computeMerkleTreeRoot(leaves.slice(0, 1)) },
    ledgerLeafHashes: leaves,
    signers: [s1]
  });

  const res = await pactium.commitSnapshot({ proof, deltas, expectedPrevStateRoot: c0.stateRoot });
  assert.equal(res.ok, true);
  // Only c0 and cA1 (strict causal ancestors of cA2) were pruned; concurrent branch cB1 & cB2 survived!
  assert.deepEqual([...res.prunedCommitHashes].sort(), [c0.commitHash, cA1.commitHash].sort());
  assert.ok(await pactium.getDagCommit(ledgerId, cB1.commitHash));
  assert.ok(await pactium.getDagCommit(ledgerId, cB2.commitHash));

  // Simulate reopen / deleted SCOPE_DAG_META -> lazy rebuild MUST restore compactedAnchors from SCOPE_DAG_COMPACTION!
  await storage.deleteProtocolObject("core:dag-meta", ledgerId);
  const reopened = createPactium({ storage, policy });
  const dagCheck = await reopened.verifyDagConsistency({ ledgerId });
  assert.equal(dagCheck.ok, true);
  assert.deepEqual([...dagCheck.heads].sort(), [cA2.commitHash, cB2.commitHash].sort());
  await reopened.close();
});

test("R2A-P0-04 & R2A-P0-05: explicit tx handle, rollback-only tainting on caught inner failure, detached child drain, and undefined sweepKinds safety", async () => {
  const storage = createMemoryStoragePort();
  const core = createPactium({ storage });

  // 1. Explicit tx handle works without needing AsyncLocalStorage lookup
  await core.withMutationTransaction(async (tx) => {
    await tx.recordOperation({ operationId: "tx-explicit-1", workspaceId: "ws-tx" });
    await tx.withMutationTransaction(async (innerTx) => {
      await innerTx.recordOperation({ operationId: "tx-explicit-2", workspaceId: "ws-tx" });
    });
  });
  assert.equal((await core.doctor()).ledgerSize, 4);

  // 2. Caught inner failure taints outer transaction rollback-only -> rolls back all outer writes
  await assert.rejects(
    () =>
      core.withMutationTransaction(async (tx) => {
        await tx.recordOperation({ operationId: "tx-should-rollback", workspaceId: "ws-tx" });
        try {
          await tx.appendOperationOutcome({ intentId: "nonexistent-intent" });
        } catch {
          // Swallowing inner error must NOT commit partial outer writes!
        }
      }),
    /transaction_rollback_only|rolled back/
  );
  assert.equal((await core.doctor()).ledgerSize, 4);

  // 3. Detached child work inside withMutationTransaction is drained before outer resolves
  let detachedFinished = false;
  await core.withMutationTransaction(async (tx) => {
    void tx.withMutationTransaction(async () => {
      await new Promise((resolve) => setTimeout(resolve, 20));
      detachedFinished = true;
    });
  });
  assert.equal(detachedFinished, true);

  // 4. R2A-P0-05: undefined sweepKinds sweeps 0 blocks unless allowUnrestrictedSweep: true
  const b = await storage.putBlock({ preserve: true }, { kind: "precious" });
  const gcImplicit = await storage.collectGarbage({ roots: [], dryRun: false });
  assert.equal(gcImplicit.sweptCount, 0);
  assert.equal(await storage.hasBlock(b.cid), true);

  // 5. Prolly Unicode NFC normalization parity across get, prove, multiproof, scan, prefix, proveRange, and verifyIndexProof
  const engine = createVerifiableIndexEngine({ storage, domain: "nfc-test" });
  const nfdKey = "cafe\u0301"; // e + combining acute
  const nfcKey = "caf\u00e9"; // precomposed e-acute
  const nfdKey2 = "cafe\u0301-2";
  const nfcKey2 = "caf\u00e9-2";
  const idx = await engine.createIndex([
    { key: nfdKey, valueRef: "ref:1" },
    { key: nfdKey2, valueRef: "ref:2" },
    { key: "z-last", valueRef: "ref:z" }
  ]);
  assert.equal((await engine.get(idx.root, nfcKey))?.valueRef, "ref:1");
  assert.equal((await engine.get(idx.root, nfdKey))?.valueRef, "ref:1");
  const proof = await engine.prove(idx.root, nfcKey);
  assert.equal(verifyIndexProof(proof), true);
  assert.equal(verifyIndexProof({ ...proof, key: nfdKey }), true);

  const mp = await engine.proveMembershipMultiproof(idx.root, [nfdKey, nfcKey2]);
  assert.deepEqual(mp.keys, [nfcKey, nfcKey2]);
  assert.equal(verifyIndexProof(mp), true);

  // Scan / prefix / proveRange with NFD bounds, cursors, and prefixes
  const scanned = await engine.scan(idx.root, { min: nfdKey, max: nfdKey2 });
  assert.deepEqual(scanned.map((e) => e.key), [nfcKey, nfcKey2]);
  const scannedAfter = await engine.scan(idx.root, { after: nfdKey, max: nfdKey2 });
  assert.deepEqual(scannedAfter.map((e) => e.key), [nfcKey2]);

  const prefixed = await engine.prefix(idx.root, nfdKey);
  assert.deepEqual(prefixed.map((e) => e.key), [nfcKey, nfcKey2]);
  const prefixedAfter = await engine.prefix(idx.root, nfdKey, { after: nfdKey });
  assert.deepEqual(prefixedAfter.map((e) => e.key), [nfcKey2]);

  const rangeProof = await engine.proveRange(idx.root, { min: nfdKey, max: nfdKey2 });
  assert.equal(rangeProof.min, nfcKey);
  assert.equal(rangeProof.max, nfcKey2);
  assert.deepEqual(rangeProof.items.map((e) => e.key), [nfcKey, nfcKey2]);
  assert.equal(verifyIndexProof(rangeProof), true);
  assert.equal(verifyIndexProof({ ...rangeProof, min: nfdKey, max: nfdKey2 }), true);

  const rangeAfterProof = await engine.proveRange(idx.root, { after: nfdKey, max: nfdKey2 });
  assert.equal(rangeAfterProof.after, nfcKey);
  assert.deepEqual(rangeAfterProof.items.map((e) => e.key), [nfcKey2]);
  assert.equal(verifyIndexProof(rangeAfterProof), true);

  // Forged NFD non-membership proof for an existing NFC key MUST be rejected
  assert.equal(
    verifyIndexProof({
      protocol: proof.protocol,
      engine: proof.engine,
      proofType: "index.non-membership.compact-prolly-boundary",
      domain: proof.domain,
      root: idx.root,
      rootHash: idx.rootHash,
      key: nfdKey,
      empty: false,
      leftKey: "",
      rightKey: nfcKey2,
      boundaryPaths: [proof.path]
    }),
    false,
    "Must reject forged NFD non-membership proof of an existing NFC key"
  );

  await core.close();
});

test("R3 P0-06 (1): aborted nested child transactions always release childTail and never deadlock subsequent children or outer tx", async () => {
  const storage = createMemoryStoragePort();
  const core = createPactium({ storage });

  let settled = null;
  await assert.rejects(
    async () => {
      await core.withMutationTransaction(async (tx) => {
        const c1 = tx.withMutationTransaction(async (child) => {
          await new Promise((resolve) => setTimeout(resolve, 10));
          await child.appendOperationOutcome({ intentId: "does-not-exist" });
        });
        const c2 = tx.withMutationTransaction(async (child) => {
          await child.recordOperation({ operationId: "child-2-should-abort", workspaceId: "ws-r3" });
        });
        const c3 = tx.withMutationTransaction(async (child) => {
          await child.recordOperation({ operationId: "child-3-should-abort", workspaceId: "ws-r3" });
        });
        settled = await Promise.allSettled([c1, c2, c3]);
      });
    },
    /transaction_rollback_only|rolled back/
  );

  assert.equal(settled.length, 3);
  assert.equal(settled[0].status, "rejected");
  assert.equal(settled[1].status, "rejected");
  assert.equal(settled[2].status, "rejected");
  assert.match(String(settled[1].reason?.message || settled[1].reason), /already-aborted|transaction_aborted/);
  assert.match(String(settled[2].reason?.message || settled[2].reason), /already-aborted|transaction_aborted/);

  // Subsequent outer transaction on the same core instance must succeed cleanly
  await core.withMutationTransaction(async (tx) => {
    await tx.recordOperation({ operationId: "post-abort-outer-ok", workspaceId: "ws-r3" });
  });
  const doc = await core.doctor();
  assert.equal(doc.ok, true);
  assert.equal(doc.ledgerSize, 2);

  await core.close();
});

test("R3 P0-06 (2): D1Storage destructive GC and PactiumCore.compactStorage never self-deadlock on write lock", async () => {
  const d1Db = new DatabaseSync(":memory:");
  try {
    const makeStmt = (query, bindings = []) => ({
      _query: query,
      _bindings: bindings,
      bind(...values) {
        return makeStmt(query, values);
      },
      async first(col) {
        const row = d1Db.prepare(query).get(...bindings);
        return !row ? null : col ? row[col] : row;
      },
      async all() {
        return { results: d1Db.prepare(query).all(...bindings) };
      },
      async run() {
        d1Db.prepare(query).run(...bindings);
        return { success: true, meta: {} };
      }
    });
    const d1 = {
      prepare: (q) => makeStmt(q),
      async batch(stmts) {
        return Promise.all(stmts.map((s) => s.run()));
      }
    };
    const storage = createD1StoragePort(d1);
    const core = createPactium({ storage });

    // Record an operation in workspace "ws-d1-gc" so sweepKinds is NON-EMPTY in compactStorage!
    await core.recordOperation({ operationId: "d1-op-1", workspaceId: "ws-d1-gc" });
    const orphanIndex = await storage.putBlock(
      { orphan: true, ts: 1 },
      { kind: "index-node:ws-order:ws-d1-gc" }
    );
    const orphanRaw = await storage.putBlock(
      { orphan: true, ts: 2 },
      { kind: "scratch-orphan" }
    );

    // 1. PactiumCore.compactStorage({ dryRun: false }) runs inside runInLane -> storage.withWriteLock -> collectGarbage!
    const compacted = await core.compactStorage({ dryRun: false });
    assert.equal(compacted.dryRun, false);
    assert.ok(compacted.gc.sweptCount >= 1);
    assert.ok(compacted.gc.sweptCids.includes(orphanIndex.cid));
    assert.equal(await storage.hasBlock(orphanIndex.cid), false, "Orphan workspace index block must be swept");
    assert.equal(await storage.hasBlock(orphanRaw.cid), true, "Unlisted kind must survive scoped compactStorage");

    // 2. Direct re-entrant withWriteLock -> collectGarbage({ dryRun: false, allowUnrestrictedSweep: true })
    const nestedGc = await storage.withWriteLock(() =>
      storage.collectGarbage({
        roots: [],
        dryRun: false,
        allowUnrestrictedSweep: true
      })
    );
    assert.equal(nestedGc.dryRun, false);
    assert.ok(nestedGc.sweptCount >= 1);
    assert.equal(await storage.hasBlock(orphanRaw.cid), false, "Unrestricted sweep inside withWriteLock must sweep orphanRaw");

    // 3. Standalone collectGarbage({ dryRun: false, allowUnrestrictedSweep: true })
    const orphanStandalone = await storage.putBlock({ orphan: true, ts: 3 }, { kind: "scratch-2" });
    const standaloneGc = await storage.collectGarbage({
      roots: [],
      dryRun: false,
      allowUnrestrictedSweep: true
    });
    assert.equal(standaloneGc.dryRun, false);
    assert.ok(standaloneGc.sweptCount >= 1);
    assert.equal(await storage.hasBlock(orphanStandalone.cid), false);

    await core.close();
  } finally {
    d1Db.close();
  }
});

test("R4 P0-06: D1Storage nested withWriteLock -> collectGarbage never self-deadlocks without AsyncLocalStorage", async () => {
  const prevAls = globalThis.AsyncLocalStorage;
  const prevGetBuiltin = process.getBuiltinModule;
  const d1Db = new DatabaseSync(":memory:");
  try {
    // Simulate Cloudflare workerd without nodejs_compat (no AsyncLocalStorage).
    globalThis.AsyncLocalStorage = undefined;
    process.getBuiltinModule = undefined;

    const makeStmt = (query, bindings = []) => ({
      bind(...values) {
        return makeStmt(query, values);
      },
      async first(col) {
        const row = d1Db.prepare(query).get(...bindings);
        return !row ? null : col ? row[col] : row;
      },
      async all() {
        return { results: d1Db.prepare(query).all(...bindings) };
      },
      async run() {
        d1Db.prepare(query).run(...bindings);
        return { success: true, meta: {} };
      }
    });
    const d1 = {
      prepare: (q) => makeStmt(q),
      async batch(stmts) {
        return Promise.all(stmts.map((s) => s.run()));
      }
    };
    const storage = createD1StoragePort(d1);
    const orphan1 = await storage.putBlock({ orphan: "no-als-1" }, { kind: "scratch-a" });

    // 1. Direct synchronous nested call (exact Astra R4 repro).
    const directGc = await storage.withWriteLock(() =>
      storage.collectGarbage({ roots: [], dryRun: false, allowUnrestrictedSweep: true })
    );
    assert.equal(directGc.dryRun, false);
    assert.ok(directGc.sweptCids.includes(orphan1.cid));
    assert.equal(await storage.hasBlock(orphan1.cid), false);

    // 2. Async nested call using explicit lock-scoped storage handle across await.
    const orphan2 = await storage.putBlock({ orphan: "no-als-2" }, { kind: "scratch-b" });
    const scopedGc = await storage.withWriteLock(async (tx) => {
      await new Promise((r) => setTimeout(r, 5));
      return tx.collectGarbage({
        roots: [],
        dryRun: false,
        allowUnrestrictedSweep: true
      });
    });
    assert.equal(scopedGc.dryRun, false);
    assert.ok(scopedGc.sweptCids.includes(orphan2.cid));
    assert.equal(await storage.hasBlock(orphan2.cid), false);

    // 3. Unrelated concurrent collectGarbage still serializes behind an active lock.
    const events = [];
    const firstLock = storage.withWriteLock(async () => {
      events.push("lock-enter");
      await new Promise((r) => setTimeout(r, 20));
      events.push("lock-exit");
    });
    await new Promise((r) => setTimeout(r, 2));
    const concurrentGc = storage
      .collectGarbage({ roots: [], dryRun: false, allowUnrestrictedSweep: true })
      .then(() => {
        events.push("concurrent-gc-done");
      });
    await Promise.all([firstLock, concurrentGc]);
    assert.deepEqual(events, ["lock-enter", "lock-exit", "concurrent-gc-done"]);

    await storage.close();
  } finally {
    globalThis.AsyncLocalStorage = prevAls;
    process.getBuiltinModule = prevGetBuiltin;
    d1Db.close();
  }
});

