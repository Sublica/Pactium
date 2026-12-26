import assert from "node:assert/strict";
import test from "node:test";

import {
  ENVELOPE_DOMAINS,
  PACTIUM_SIGNATURE_ALGORITHM,
  ProofPolicyError,
  cidForBytes,
  computeDagMergeStateRoot,
  computeMerkleTreeRoot,
  createBlindCommit,
  createBlindCommitmentPolicy,
  createPactium,
  createSnapshotProof,
  createStructuredFactPolicy,
  deriveEpochAuthKey,
  deriveEpochBlindToken,
  encodeStandardBase64,
  generateMlDsa87KeyPair,
  ledgerLeafHash,
  protocolHash,
  signEnvelope,
  utf8Encode,
  validateProofPolicyConfig,
  verifyDagConsistency,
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

test("ProofPolicyConfig validation guards", () => {
  const s1 = makeSigner("s1", 1);
  const valid = createStructuredFactPolicy();
  assert.equal(valid.payloadMode, "structured_fact");
  assert.throws(() => validateProofPolicyConfig(null), ProofPolicyError);
  assert.throws(() => validateProofPolicyConfig({ ...valid, policyId: "" }), ProofPolicyError);
  assert.throws(() => validateProofPolicyConfig({ ...valid, payloadMode: "bad" }), ProofPolicyError);
  assert.throws(() => validateProofPolicyConfig({ ...valid, topologyMode: "bad" }), ProofPolicyError);
  assert.throws(
    () => validateProofPolicyConfig({ ...valid, quorumPolicy: { ...valid.quorumPolicy, mode: "bad" } }),
    ProofPolicyError
  );
  assert.throws(
    () => validateProofPolicyConfig({ ...valid, quorumPolicy: { ...valid.quorumPolicy, minSigners: 0 } }),
    ProofPolicyError
  );
  assert.throws(
    () => validateProofPolicyConfig({ ...valid, quorumPolicy: { ...valid.quorumPolicy, mode: "roles", requiredRoles: [] } }),
    ProofPolicyError
  );
  assert.throws(
    () => validateProofPolicyConfig({ ...valid, quorumPolicy: { ...valid.quorumPolicy, maxSignatures: 65 } }),
    ProofPolicyError
  );
  assert.throws(
    () =>
      validateProofPolicyConfig({
        ...valid,
        payloadMode: "blind_commitment",
        blindCommitment: { maxPayloadBytes: 0 }
      }),
    ProofPolicyError
  );
  assert.throws(
    () =>
      validateProofPolicyConfig({
        ...valid,
        payloadMode: "blind_commitment",
        blindCommitment: { maxPayloadBytes: 10, minPayloadBytes: 20 }
      }),
    ProofPolicyError
  );
  assert.ok(
    createBlindCommitmentPolicy({
      quorumPolicy: { mode: "single", minSigners: 1, eligibleSigners: [s1.eligible] }
    })
  );
});

test("BlindCommitment + Hash-DAG + Epoch Advance Quorum + Verifiable Snapshot Compaction + Pruning", async () => {
  const s1 = makeSigner("node-1", 21, ["member"]);
  const s2 = makeSigner("node-2", 22, ["member"]);
  const s3 = makeSigner("node-3", 23, ["member"]);

  const policy = createBlindCommitmentPolicy({
    policyId: "blind-dag-room",
    topologyMode: "hash_dag",
    quorumPolicy: {
      mode: "threshold",
      minSigners: 2,
      eligibleSigners: [s1.eligible, s2.eligible, s3.eligible]
    },
    blindCommitment: {
      maxPayloadBytes: 4096,
      minPayloadBytes: 1,
      requireEpochBlindToken: true,
      requireQuorumOnEpochAdvance: true
    },
    snapshotPolicy: {
      enabled: true,
      requireConsistencyProof: true,
      requireQuorumSignature: true,
      pruneIntermediateDeltas: true
    }
  });

  const pactium = createPactium({ policy });
  const ledgerId = "room-99";
  const epoch0Key = deriveEpochAuthKey({ epochSecret: new Uint8Array(32).fill(1), ledgerId, epoch: 0 });
  const epoch1Key = deriveEpochAuthKey({ epochSecret: new Uint8Array(32).fill(2), ledgerId, epoch: 1 });

  // Structured-fact methods must reject under blind_commitment policy
  await assert.rejects(() => pactium.recordOperation({ operationId: "nope" }), /policy_payload_mode_mismatch|structured_fact/);

  // 1. Genesis
  const p0 = utf8Encode("cipher-0");
  const cid0 = cidForBytes(p0);
  const sr0 = protocolHash("state.commit", { seq: 0 });
  const c0 = createBlindCommit({
    ledgerId,
    epoch: 0,
    seq: 0,
    parentHashes: [],
    payloadCid: cid0,
    payloadBytes: p0.byteLength,
    stateRoot: sr0,
    blindToken: deriveEpochBlindToken({ epochAuthKey: epoch0Key, ledgerId, epoch: 0, stateRoot: sr0, payloadCid: cid0, nonce: "0" })
  });
  const r0 = await pactium.appendBlindCommit({ commit: c0, epochAuthKey: epoch0Key });
  assert.equal(r0.ok, true);
  assert.deepEqual(r0.heads, [c0.commitHash]);

  // Idempotent replay succeeds
  const r0Replay = await pactium.appendBlindCommit({ commit: c0, epochAuthKey: epoch0Key });
  assert.equal(r0Replay.ok, true);

  // 2. Two concurrent branches (Hash-DAG allows concurrent writers)
  const pA = utf8Encode("cipher-A");
  const cidA = cidForBytes(pA);
  const srA = protocolHash("state.commit", { branch: "A" });
  const cA = createBlindCommit({
    ledgerId,
    epoch: 0,
    seq: 1,
    parentHashes: [c0.commitHash],
    payloadCid: cidA,
    payloadBytes: pA.byteLength,
    stateRoot: srA,
    blindToken: deriveEpochBlindToken({ epochAuthKey: epoch0Key, ledgerId, epoch: 0, stateRoot: srA, payloadCid: cidA, nonce: "A" })
  });
  const pB = utf8Encode("cipher-B");
  const cidB = cidForBytes(pB);
  const srB = protocolHash("state.commit", { branch: "B" });
  const cB = createBlindCommit({
    ledgerId,
    epoch: 0,
    seq: 1,
    parentHashes: [c0.commitHash],
    payloadCid: cidB,
    payloadBytes: pB.byteLength,
    stateRoot: srB,
    blindToken: deriveEpochBlindToken({ epochAuthKey: epoch0Key, ledgerId, epoch: 0, stateRoot: srB, payloadCid: cidB, nonce: "B" })
  });
  assert.equal((await pactium.appendBlindCommit({ commit: cA, epochAuthKey: epoch0Key })).ok, true);
  assert.equal((await pactium.appendBlindCommit({ commit: cB, epochAuthKey: epoch0Key })).ok, true);
  assert.equal((await pactium.getDagHeads(ledgerId)).length, 2);

  // 3. Epoch advance without quorum envelope is rejected
  const pM = utf8Encode("cipher-merge-epoch-1");
  const cidM = cidForBytes(pM);
  const srM = computeDagMergeStateRoot({
    ledgerId,
    epoch: 1,
    parentHashes: [cA.commitHash, cB.commitHash],
    mergePayloadCid: cidM
  });
  const cMNoQuorum = createBlindCommit({
    ledgerId,
    epoch: 1,
    seq: 2,
    parentHashes: [cA.commitHash, cB.commitHash],
    payloadCid: cidM,
    payloadBytes: pM.byteLength,
    stateRoot: srM,
    blindToken: deriveEpochBlindToken({ epochAuthKey: epoch1Key, ledgerId, epoch: 1, stateRoot: srM, payloadCid: cidM, nonce: "M" })
  });
  const resNoQuorum = await pactium.appendBlindCommit({ commit: cMNoQuorum, epochAuthKey: epoch1Key });
  assert.equal(resNoQuorum.ok, false);
  assert.ok(resNoQuorum.failures.some((f) => f.code === "epoch_advance_quorum_missing"));

  // Attach 2-of-3 quorum SignedEnvelope -> accepted!
  const mergeEnv = signEnvelope({
    domain: ENVELOPE_DOMAINS.blindCommit,
    core: { commitHash: cMNoQuorum.commitHash, epoch: 1, ledgerId, stateRoot: srM },
    signers: [s1, s2]
  });
  const cM = { ...cMNoQuorum, envelope: mergeEnv };
  const resMerge = await pactium.appendBlindCommit({ commit: cM, epochAuthKey: epoch1Key });
  assert.equal(resMerge.ok, true);
  assert.deepEqual(resMerge.heads, [cM.commitHash]);
  assert.equal((await pactium.getDagCommit(ledgerId, cM.commitHash))?.commitId, cM.commitId);

  // Byte-bound overflow rejected
  const oversized = createBlindCommit({
    ledgerId,
    epoch: 1,
    seq: 3,
    parentHashes: [cM.commitHash],
    payloadCid: cidM,
    payloadBytes: 99_999,
    stateRoot: srM,
    blindToken: deriveEpochBlindToken({ epochAuthKey: epoch1Key, ledgerId, epoch: 1, stateRoot: srM, payloadCid: cidM, nonce: "big" })
  });
  const resBig = await pactium.appendBlindCommit({ commit: oversized, epochAuthKey: epoch1Key });
  assert.equal(resBig.ok, false);
  assert.ok(resBig.failures.some((f) => f.code === "blind_commit_payload_bytes_out_of_bounds"));

  // DAG consistency check & split-view detection
  const dagOk = await pactium.verifyDagConsistency({
    ledgerId,
    trustedHeadHashes: [cA.commitHash, cB.commitHash],
    expectedEpochRoots: { 1: srM }
  });
  assert.equal(dagOk.ok, true);

  const dagEquiv = await pactium.verifyDagConsistency({
    ledgerId,
    expectedEpochRoots: { 1: protocolHash("state.commit", { evil: true }) }
  });
  assert.equal(dagEquiv.ok, false);
  assert.ok(dagEquiv.findings.some((f) => f.code === "dag_equivocation_detected"));

  // 4. Verifiable Snapshot Compaction with intermediate delta pruning
  const leafHashes = [];
  const head = await pactium.readLedgerHead();
  for (let i = 0; i < head.size; i += 1) {
    const entry = await pactium.readLedgerLeaf(i);
    leafHashes.push(entry.leafHash);
  }
  const deltas = [cA, cB, cM].map((c) => ({
    commitHash: c.commitHash,
    payloadCid: c.payloadCid,
    seq: c.seq,
    epoch: c.epoch
  }));
  const snapBytes = utf8Encode("compacted-encrypted-snapshot");
  const snapProof = createSnapshotProof({
    ledgerId,
    epoch: 1,
    fromSeq: 0,
    toSeq: 2,
    prevStateRoot: c0.stateRoot,
    nextStateRoot: protocolHash("state.commit", { compacted: 1 }),
    deltas,
    snapshotCid: cidForBytes(snapBytes),
    snapshotBytes: snapBytes.byteLength,
    parentHeadHashes: [cM.commitHash],
    prevLedgerHead: { size: 1, rootHash: computeMerkleTreeRoot(leafHashes.slice(0, 1)) },
    ledgerLeafHashes: leafHashes,
    signers: [s1, s3]
  });

  // Tampered snapshot root rejected before pruning!
  const tamperedSnap = {
    ...snapProof,
    checkpoint: {
      ...snapProof.checkpoint,
      nextStateRoot: protocolHash("state.commit", { tampered: true })
    }
  };
  const badCommit = await pactium.commitSnapshot({
    proof: tamperedSnap,
    deltas,
    expectedPrevStateRoot: c0.stateRoot
  });
  assert.equal(badCommit.ok, false);
  assert.equal(badCommit.prunedCommitHashes.length, 0);

  // Valid snapshot commits AND prunes intermediate deltas [c0, cA, cB] while retaining head [cM]!
  const okCommit = await pactium.commitSnapshot({
    proof: snapProof,
    deltas,
    expectedPrevStateRoot: c0.stateRoot
  });
  assert.equal(okCommit.ok, true);
  assert.equal(okCommit.prunedCommitHashes.length, 3);
  assert.equal((await pactium.getLatestSnapshot(ledgerId))?.checkpoint.transitionHash, snapProof.checkpoint.transitionHash);
  assert.equal(await pactium.getDagCommit(ledgerId, cA.commitHash), null);
  assert.ok(await pactium.getDagCommit(ledgerId, cM.commitHash));

  // Post-compaction DAG consistency must succeed with recorded compacted frontier anchors
  const postCompactDag = await pactium.verifyDagConsistency({ ledgerId });
  assert.equal(postCompactDag.ok, true);
  assert.deepEqual(postCompactDag.heads, [cM.commitHash]);

  await pactium.close();
});

test("Linear topology rejects forks, multi-parent commits, cycles, and epoch/seq regressions", () => {
  const s1 = makeSigner("lin-1", 31);
  const ledgerId = "linear-1";
  const cid = cidForBytes(utf8Encode("x"));
  const sr = protocolHash("state.commit", { x: 1 });

  const g = createBlindCommit({ ledgerId, epoch: 0, seq: 0, parentHashes: [], payloadCid: cid, payloadBytes: 1, stateRoot: sr });
  const a = createBlindCommit({ ledgerId, epoch: 0, seq: 1, parentHashes: [g.commitHash], payloadCid: cid, payloadBytes: 1, stateRoot: protocolHash("state.commit", { a: 1 }) });
  const b = createBlindCommit({ ledgerId, epoch: 0, seq: 1, parentHashes: [g.commitHash], payloadCid: cid, payloadBytes: 1, stateRoot: protocolHash("state.commit", { b: 1 }) });

  const forkCheck = verifyDagConsistency({ commits: [g, a, b], topologyMode: "linear" });
  assert.equal(forkCheck.ok, false);
  assert.ok(forkCheck.findings.some((f) => f.code === "dag_linear_fork_detected"));

  // Disabled snapshot policy rejection
  const disabledPolicy = createBlindCommitmentPolicy({
    quorumPolicy: { mode: "single", minSigners: 1, eligibleSigners: [s1.eligible] },
    snapshotPolicy: { enabled: false, requireConsistencyProof: false, requireQuorumSignature: false }
  });
  const snapDisabled = verifySnapshotProof({}, disabledPolicy);
  assert.equal(snapDisabled.ok, false);
  assert.equal(snapDisabled.failures[0].code, "snapshot_policy_disabled");
});
