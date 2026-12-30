import assert from "node:assert/strict";
import test from "node:test";

import {
  ENVELOPE_DOMAINS,
  MAX_ENVELOPE_SIGNATURES,
  PACTIUM_SIGNATURE_ALGORITHM,
  cidForBytes,
  computeMerkleTreeRoot,
  createBlindCommit,
  createBlindCommitmentPolicy,
  createSnapshotProof,
  createVerifiableIndexEngine,
  deriveEpochAuthKey,
  deriveEpochBlindToken,
  encodeStandardBase64,
  generateMlDsa87KeyPair,
  ledgerLeafHash,
  planDagCausalCompaction,
  protocolHash,
  signEnvelope,
  utf8Encode,
  validateProofPolicyConfig,
  verifyDagConsistency,
  verifyIndexProof,
  verifyQuorumEnvelope,
  verifySnapshotProof
} from "../../dist/index.js";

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
  const engine = createVerifiableIndexEngine({ domain: "prolly-sec" });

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

  const validLeaf0Proof = await engine.prove(idx.root, snap.chunkBoundaries[0].startKey);
  const forgedNonMember = {
    protocol: validLeaf0Proof.protocol,
    engine: validLeaf0Proof.engine,
    proofType: "index.non-membership.compact-prolly-boundary",
    domain: validLeaf0Proof.domain,
    root: idx.root,
    rootHash: idx.rootHash,
    key: leaf1Start,
    empty: false,
    leftKey: leaf0End,
    rightKey: leaf1End,
    boundaryPaths: [validLeaf0Proof.path]
  };
  const ctx = { expectedDomain: "prolly-sec", expectedRootHash: idx.rootHash };
  assert.equal(verifyIndexProof(forgedNonMember, ctx), false, "Must reject forged non-membership of existing key");

  const betweenKey = `${leaf0End}~gap`;
  assert.ok(leaf0End < betweenKey && betweenKey < leaf1Start);
  const betweenProof = await engine.prove(idx.root, betweenKey);
  assert.equal(betweenProof.boundaryPaths.length, 2);
  assert.equal(betweenProof.leftKey, leaf0End);
  assert.equal(betweenProof.rightKey, leaf1Start);
  assert.equal(verifyIndexProof(betweenProof, ctx), true);

  assert.equal(verifyIndexProof({ ...betweenProof, boundaryPaths: [betweenProof.boundaryPaths[0]] }, ctx), false);
  assert.equal(verifyIndexProof({ ...betweenProof, boundaryPaths: [betweenProof.boundaryPaths[1]] }, ctx), false);
  const leaf2Proof = await engine.prove(idx.root, leaf2Start);
  assert.equal(
    verifyIndexProof({
      ...betweenProof,
      leftKey: leaf0End,
      rightKey: leaf2Start,
      boundaryPaths: [betweenProof.boundaryPaths[0], leaf2Proof.path]
    }, ctx),
    false,
    "Must reject non-adjacent leaves in non-membership proof"
  );

  const beforeMin = await engine.prove(idx.root, "a:0000");
  assert.equal(beforeMin.boundaryPaths.length, 1);
  assert.equal(beforeMin.leftKey, "");
  assert.equal(verifyIndexProof(beforeMin, ctx), true);

  const afterMax = await engine.prove(idx.root, "z:9999");
  assert.equal(afterMax.boundaryPaths.length, 1);
  assert.equal(afterMax.rightKey, "");
  assert.equal(verifyIndexProof(afterMax, ctx), true);

  assert.equal(
    verifyIndexProof({
      ...beforeMin,
      rightKey: leaf1Start,
      boundaryPaths: [betweenProof.boundaryPaths[1]]
    }, ctx),
    false
  );

  const multiRange = await engine.proveRange(idx.root, { min: leaf0End, max: leaf2Start });
  assert.ok(multiRange.paths.length >= 3);
  assert.equal(verifyIndexProof(multiRange, ctx), true);
  assert.equal(verifyIndexProof({ ...multiRange, items: [] }, ctx), false);
  assert.equal(verifyIndexProof({ ...multiRange, items: multiRange.items.slice(1) }, ctx), false);
  assert.equal(
    verifyIndexProof({
      ...multiRange,
      items: [{ ...multiRange.items[0], valueRef: "forged" }, ...multiRange.items.slice(1)]
    }, ctx),
    false
  );
  assert.equal(
    verifyIndexProof({
      ...multiRange,
      paths: [multiRange.paths[0], multiRange.paths[multiRange.paths.length - 1]]
    }, ctx),
    false
  );

  const gapRange = await engine.proveRange(idx.root, { min: `${leaf0End}~a`, max: `${leaf0End}~z` });
  assert.equal(gapRange.items.length, 0);
  assert.equal(gapRange.paths.length, 2);
  assert.equal(verifyIndexProof(gapRange, ctx), true);

  const limitedRange = await engine.proveRange(idx.root, { min: leaf0End, limit: 5 });
  assert.equal(limitedRange.items.length, 5);
  assert.equal(verifyIndexProof(limitedRange, ctx), true);

  const afterDelete = await engine.mutate(idx.root, [{ action: "delete", key: leaf1Start }]);
  assert.equal(await engine.get(afterDelete.root, leaf1Start), null);
  assert.equal(afterDelete.count, idx.count - 1);
});

test("P0-5 & A-P0-02: SnapshotProof signed ledger head anchoring & causal DAG compaction", () => {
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
  const c3 = makeCommit(3, [c2.commitHash], "c3");

  const realLeaves = [c0, c1, c2].map((c, idx) => ledgerLeafHash({ idx, hash: c.commitHash }));
  const deltas = [c1, c2].map((c) => ({
    commitHash: c.commitHash,
    payloadCid: c.payloadCid,
    seq: c.seq,
    epoch: c.epoch
  }));
  const snapBytes = utf8Encode("snap-payload");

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

  // Tampered nextLedgerHead outside signature -> rejected!
  const tamperedHead = verifySnapshotProof(
    { ...realProof, nextLedgerHead: { size: 3, rootHash: "sha256:" + "00".repeat(32) } },
    policy
  );
  assert.equal(tamperedHead.ok, false);
  assert.ok(tamperedHead.failures.some((f) => f.code === "snapshot_ledger_head_anchor_mismatch"));

  // Wrong expectedNextLedgerHead -> rejected!
  const wrongExpectedNext = verifySnapshotProof(realProof, policy, {
    expectedNextLedgerHead: { size: 3, rootHash: "sha256:" + "11".repeat(32) }
  });
  assert.equal(wrongExpectedNext.ok, false);
  assert.ok(wrongExpectedNext.failures.some((f) => f.code === "snapshot_ledger_head_mismatch"));

  // Causal compaction prunes [c0, c1], keeps [c2, c3]
  const plan = planDagCausalCompaction({
    commits: [c0, c1, c2, c3],
    topologyMode: "hash_dag",
    fromSeq: 0,
    toSeq: 2,
    parentHeadHashes: [c2.commitHash],
    deltas
  });
  assert.equal(plan.ok, true);
  assert.deepEqual([...plan.prunedCommitHashes].sort(), [c0.commitHash, c1.commitHash].sort());
  assert.deepEqual(plan.heads, [c3.commitHash]);

  // Deleting uncompacted parent c2 causes verifyDagConsistency to fail hard
  const dagBroken = verifyDagConsistency({
    commits: [c3],
    topologyMode: "hash_dag",
    compactedAncestorHashes: plan.compactedAnchors
  });
  assert.equal(dagBroken.ok, false);
  assert.ok(dagBroken.findings.some((f) => f.code === "dag_missing_parent" && f.relatedCommitHash === c2.commitHash));
});

test("P1-2 & R2A-P0-03: 64-signer quorum envelopes, concurrent branch preservation, and Prolly Unicode NFC parity", async () => {
  assert.equal(MAX_ENVELOPE_SIGNATURES, 64);
  const signers = Array.from({ length: 7 }, (_, i) => makeSigner(`member-${i + 1}`, 150 + i, ["member"]));
  const qPolicy = {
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
      quorumPolicy: qPolicy,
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
  const verified = verifyQuorumEnvelope(env, qPolicy, { domain: ENVELOPE_DOMAINS.envelope });
  assert.equal(verified.ok, true);
  assert.equal(verified.satisfiedSigners.length, 5);

  // Concurrent branch preservation on planDagCausalCompaction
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
  const cB1 = mk(1, [c0.commitHash], "cB1");
  const cB2 = mk(2, [cB1.commitHash], "cB2");
  const deltas = [cA1, cA2].map((c) => ({ commitHash: c.commitHash, payloadCid: c.payloadCid, seq: c.seq, epoch: c.epoch }));

  const plan = planDagCausalCompaction({
    commits: [c0, cA1, cA2, cB1, cB2],
    topologyMode: "hash_dag",
    fromSeq: 0,
    toSeq: 2,
    parentHeadHashes: [cA2.commitHash],
    deltas
  });
  assert.equal(plan.ok, true);
  assert.deepEqual([...plan.prunedCommitHashes].sort(), [c0.commitHash, cA1.commitHash].sort());
  assert.deepEqual([...plan.heads].sort(), [cA2.commitHash, cB2.commitHash].sort());

  // Prolly Unicode NFC normalization parity
  const engine = createVerifiableIndexEngine({ domain: "nfc-test" });
  const nfdKey = "cafe\u0301";
  const nfcKey = "caf\u00e9";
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
  const nfcCtx = { expectedDomain: proof.domain, expectedRootHash: idx.rootHash };
  assert.equal(verifyIndexProof(proof, nfcCtx), true);
  assert.equal(verifyIndexProof({ ...proof, key: nfdKey }, nfcCtx), true);

  const mp = await engine.proveMembershipMultiproof(idx.root, [nfdKey, nfcKey2]);
  assert.deepEqual(mp.keys, [nfcKey, nfcKey2]);
  assert.equal(verifyIndexProof(mp, nfcCtx), true);

  const rangeProof = await engine.proveRange(idx.root, { min: nfdKey, max: nfdKey2 });
  assert.equal(verifyIndexProof(rangeProof, nfcCtx), true);
  assert.equal(verifyIndexProof({ ...rangeProof, min: nfdKey, max: nfdKey2 }, nfcCtx), true);

  const rangeAfterProof = await engine.proveRange(idx.root, { after: nfdKey, max: nfdKey2 });
  assert.equal(verifyIndexProof(rangeAfterProof, nfcCtx), true);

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
    false
  );
});
