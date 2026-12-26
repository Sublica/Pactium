import assert from "node:assert/strict";
import test from "node:test";

import {
  PACTIUM_TRUST_POLICIES,
  advanceTo,
  computeMerkleTreeRoot,
  covers,
  createAppendCondition,
  createAppendOnlyEventLog,
  createCompactRange,
  createContentAddressedStore,
  createLedgerConsistencyProof,
  createLedgerInclusionProof,
  createLedgerTransparencyLog,
  createMaintenanceTaskEngine,
  createMemoryStoragePort,
  createPactium,
  createRepairPlanner,
  createStateCommitStore,
  createTrackingCursor,
  createVerifiableIndexEngine,
  createVerifierManifest,
  emptyTreeHash,
  encodeStandardBase64,
  generateMlDsa87KeyPair,
  ledgerLeafHash,
  ledgerNodeHash,
  protocolHash,
  runPactiumQualityGateProfile,
  samePositionAs,
  signLedgerHead,
  verifyIndexProof,
  verifyLedgerConsistencyProof,
  verifyLedgerInclusionProof,
  verifyProofBundle,
  verifyProofEnvelope,
  verifyTrackingCursor
} from "../../dist/index.js";

test("RFC 6962 Transparency Log: compact range parity, inclusion & consistency proofs", async () => {
  assert.equal(emptyTreeHash(), computeMerkleTreeRoot([]));
  const range = createCompactRange();
  const leaves = [];
  for (let i = 0; i < 17; i += 1) {
    const h = ledgerLeafHash({ idx: i });
    leaves.push(h);
    range.append(h);
    assert.equal(range.size, i + 1);
    assert.equal(range.rootHash(), computeMerkleTreeRoot(leaves));
  }
  assert.equal(range.snapshot().size, 17);

  // Inclusion proof for every leaf
  for (let i = 0; i < leaves.length; i += 1) {
    const proof = createLedgerInclusionProof({ leafHashes: leaves, index: i });
    assert.equal(verifyLedgerInclusionProof({ proof }), true);
    assert.equal(
      verifyLedgerInclusionProof({
        head: { size: leaves.length, rootHash: ledgerNodeHash(leaves[0], leaves[1]) },
        proof
      }),
      false
    );
  }

  // Consistency proofs across multiple sizes
  for (const m of [0, 1, 2, 3, 4, 7, 8, 9, 16, 17]) {
    const oldHead = { size: m, rootHash: computeMerkleTreeRoot(leaves.slice(0, m)) };
    const newHead = { size: 17, rootHash: computeMerkleTreeRoot(leaves) };
    const cProof = createLedgerConsistencyProof({ oldHead, newLeafHashes: leaves });
    assert.equal(verifyLedgerConsistencyProof({ oldHead, newHead, proof: cProof }), true);
    if (m > 0 && m < 17) {
      assert.equal(
        verifyLedgerConsistencyProof({
          oldHead: { size: m, rootHash: ledgerLeafHash({ wrong: true }) },
          newHead,
          proof: cProof
        }),
        false
      );
    }
  }

  // Ledger log pagination
  const log = createLedgerTransparencyLog({ storage: createMemoryStoragePort() });
  await log.appendBatch([{ a: 1 }, { a: 2 }, { a: 3 }]);
  const page = await log.pageEntries({ start: 1, limit: 2 });
  assert.equal(page.entries.length, 2);
  assert.equal(page.nextPosition, 3);
});

test("Prolly Verifiable Index Engine: order independence, membership, non-membership, multiproof, range, diff", async () => {
  const storage = createMemoryStoragePort();
  const engine = createVerifiableIndexEngine({ storage, domain: "prolly-test" });

  // Empty index non-membership & range
  const empty = await engine.createIndex([]);
  const emptyNonMember = await engine.prove(empty.root, "any");
  assert.equal(verifyIndexProof(emptyNonMember), true);
  const emptyRange = await engine.proveRange(empty.root);
  assert.equal(verifyIndexProof(emptyRange), true);

  // 200 entries insertion-order independence
  const entries = Array.from({ length: 200 }, (_, i) => ({
    key: `key:${String(i).padStart(4, "0")}`,
    valueRef: `ref:${i}`,
    valueHash: protocolHash("block", { i })
  }));
  const reversed = [...entries].reverse();
  const idxA = await engine.createIndex(entries);
  const idxB = await engine.createIndex(reversed);
  assert.equal(idxA.root, idxB.root);
  assert.equal(idxA.rootHash, idxB.rootHash);
  assert.ok(idxA.height >= 2);

  // Get, membership, non-membership, multiproof, range, prefix, diff
  assert.equal((await engine.get(idxA.root, "key:0050"))?.valueRef, "ref:50");
  assert.equal(await engine.get(idxA.root, "key:9999"), null);

  const mp = await engine.prove(idxA.root, "key:0100");
  assert.equal(verifyIndexProof(mp), true);
  assert.equal(verifyIndexProof({ ...mp, key: "key:0101" }), false);

  const nmp = await engine.prove(idxA.root, "key:0050a");
  assert.equal(verifyIndexProof(nmp), true);

  const multi = await engine.proveMembershipMultiproof(idxA.root, ["key:0001", "key:0199"]);
  assert.equal(verifyIndexProof(multi), true);

  const range = await engine.proveRange(idxA.root, { min: "key:0010", max: "key:0020" });
  assert.equal(range.items.length, 11);
  assert.equal(verifyIndexProof(range), true);

  const prefixed = await engine.prefix(idxA.root, "key:019");
  assert.equal(prefixed.length, 10);

  const mutated = await engine.delete((await engine.put(idxA.root, "key:extra", { valueRef: "ref:extra" })).root, "key:0000");
  const diff = await engine.diff(idxA.root, mutated.root);
  assert.equal(diff.length, 2);
  const snap = await engine.readSnapshot(mutated.root);
  assert.equal(snap.count, 200);
});

test("Structured-Fact PactiumCore lifecycle, bundles, cursors, CAS, event-log, state-commit, repair, maintenance, quality runner", async () => {
  const pactium = createPactium({ storage: createMemoryStoragePort() });

  // Intent -> Outcome + idempotency + append condition
  const intent = await pactium.beginOperationIntent({
    operationId: "op-1",
    workspaceId: "ws-1",
    idempotencyKey: "idem-1",
    input: { step: 1 },
    subject: { actor: "svc-a" }
  });
  assert.equal((await pactium.lookupOpenIntent(intent.factId)).found, true);

  // Replay same idempotencyKey + same input -> replayed
  const replayed = await pactium.beginOperationIntent({
    operationId: "op-1",
    workspaceId: "ws-1",
    idempotencyKey: "idem-1",
    input: { step: 1 }
  });
  assert.equal(replayed.replayed, true);

  // Conflict on different input
  await assert.rejects(
    () =>
      pactium.beginOperationIntent({
        operationId: "op-1",
        workspaceId: "ws-1",
        idempotencyKey: "idem-1",
        input: { step: 999 }
      }),
    /Idempotency conflict/
  );

  // Append condition check
  const cond = createAppendCondition({
    workspaceId: "ws-1",
    requiredLedgerHead: intent.ledgerHead.headId,
    expectedCausalityRefs: [intent.envelopeId]
  });
  const outcome = await pactium.appendOperationOutcome({
    intentId: intent.factId,
    workspaceId: "ws-1",
    status: "succeeded",
    appendCondition: cond,
    stateMutations: [{ key: "plan:1", value: { state: "done" } }],
    extensions: [{ name: "ext.audit", critical: false, value: { ok: true } }]
  });
  assert.equal((await pactium.lookupOutcome(intent.factId)).found, true);
  assert.equal((await pactium.lookupOpenIntent(intent.factId)).found, false);

  // Receipt & on-change unchanged disposition & finalizeEnvelopeExtensions
  const rcpt1 = await pactium.recordOperationReceipt({
    operationId: "op-rcpt",
    workspaceId: "ws-1",
    profile: "on-change",
    changeKey: "k-1",
    changeDigest: "sha256:" + "11".repeat(32),
    finalizeEnvelopeExtensions: async () => [{ name: "ext.post", critical: true, value: { signed: true } }]
  });
  assert.equal(rcpt1.disposition, "recorded");
  assert.equal((await pactium.lookupReceipt(rcpt1.factId)).found, true);

  const rcpt2 = await pactium.recordOperationReceipt({
    operationId: "op-rcpt",
    workspaceId: "ws-1",
    profile: "on-change",
    changeKey: "k-1",
    changeDigest: "sha256:" + "11".repeat(32)
  });
  assert.equal(rcpt2.disposition, "unchanged");

  // Envelope verification: critical extension rejected unless supported
  const unsupportedCrit = await pactium.verifyEnvelope(rcpt1);
  assert.equal(unsupportedCrit.ok, false);
  const supportedCrit = await pactium.verifyEnvelope(rcpt1, {
    supportedCriticalExtensions: ["ext.post"]
  });
  assert.equal(supportedCrit.ok, true);

  // Proof bundle export & verify (+ ML-DSA-87 trusted-manifest check)
  const kp = generateMlDsa87KeyPair(new Uint8Array(32).fill(44));
  const manifest = createVerifierManifest({
    quorum: 1,
    signers: [{ signerId: "head-signer", publicKey: encodeStandardBase64(kp.publicKey), roles: ["ledger-head"] }]
  });
  const headSig = signLedgerHead(outcome.ledgerHead, {
    secretKey: kp.secretKey,
    signerId: "head-signer",
    manifest
  });
  const signedOutcome = { ...outcome, ledgerHead: { ...outcome.ledgerHead, signatures: [headSig] } };
  const trustedCheck = await verifyProofEnvelope(signedOutcome, {
    trustPolicy: PACTIUM_TRUST_POLICIES.trustedManifestRequired,
    trustedManifest: manifest
  });
  assert.equal(trustedCheck.ok, true);
  assert.equal(trustedCheck.ledgerHeadTrusted, true);

  const bundle = await pactium.exportProofBundle(outcome.envelopeId);
  const bundleOk = await verifyProofBundle(bundle);
  assert.equal(bundleOk.ok, true);
  const bundleBad = await verifyProofBundle({ ...bundle, bundleHash: "sha256:" + "00".repeat(32) });
  assert.equal(bundleBad.ok, false);

  // Workspace projection, membership proof, cursors
  const wsProj = await pactium.getWorkspaceProjection("ws-1");
  assert.ok(wsProj.nextOrdinal >= 3);
  const memProof = await pactium.proveWorkspaceMembership({
    workspaceId: "ws-1",
    ledgerEventId: String(outcome.factRef.eventId)
  });
  assert.equal(memProof.verified, true);

  const { cursor: lCur, head: lHead } = await pactium.getLedgerCursor();
  assert.equal(pactium.verifyCursor(lCur, { head: lHead }), true);
  const { cursor: wCur, workspace: ws } = await pactium.getWorkspaceCursor({ workspaceId: "ws-1" });
  assert.equal(pactium.verifyCursor(wCur, { head: lHead, orderRoot: ws.orderRoot }), true);
  const c1 = createTrackingCursor({ scope: "ledger", position: 5, gaps: [2] });
  assert.equal(covers(c1, 1), true);
  assert.equal(covers(c1, 2), false);
  const c2 = advanceTo(c1, 6);
  assert.equal(samePositionAs(c1, c2), false);
  assert.equal(verifyTrackingCursor(c2), true);

  // Doctor, compactStorage, repairPlanner, maintenanceTaskEngine
  const doc = await pactium.doctor({ rebuild: true });
  assert.equal(doc.ok, true);
  const compact = await pactium.compactStorage({ dryRun: true });
  assert.equal(compact.dryRun, true);

  const planner = createRepairPlanner();
  const recovery = pactium.planRecovery({
    cursor: lCur,
    failures: [{ code: "dag_split_view_detected", layer: "dag" }, { code: "derived_index_missing", layer: "workspace-projection" }]
  });
  assert.equal(recovery.tasks.length, 3);
  assert.equal(planner.plan([{ code: "unsupported_critical_extension" }]).tasks[0].action, "install-verifier-support");

  const maint = createMaintenanceTaskEngine({ pactium });
  const tDoc = maint.planTask("doctor");
  assert.equal((await maint.runTask(tDoc)).ok, true);
  const tGc = maint.planTask("storage-gc", { dryRun: true });
  assert.equal((await maint.runTask(tGc)).ok, true);
  const tOther = maint.planTask("custom");
  assert.equal((await maint.runTask(tOther)).result.plannedOnly, true);

  // Record batch + CAS + EventLog + StateCommitStore
  const batch = await pactium.recordOperations([{ operationId: "b-1" }, { operationId: "b-2" }]);
  assert.equal(batch.count, 2);

  const mem = createMemoryStoragePort();
  const cas = createContentAddressedStore({ storage: mem });
  const putBlock = await cas.put({ hello: "cas" });
  assert.equal(await cas.has(putBlock.cid), true);
  await cas.pin("root", putBlock.cid);
  assert.deepEqual(await cas.listPins(), ["root"]);
  await cas.unpin("root");

  const eventLog = createAppendOnlyEventLog({ storage: mem });
  const e1 = await eventLog.append({ partition: "p1", type: "ev", payload: { n: 1 } });
  assert.equal((await eventLog.getEventById(e1.eventId)).seq, 0);
  assert.equal((await eventLog.verifyPartition("p1")).ok, true);

  const scs = createStateCommitStore({
    storage: mem,
    indexEngine: createVerifiableIndexEngine({ storage: mem, domain: "scs" })
  });
  const cmt = await scs.commitMutations({
    namespace: "ns",
    mutations: [{ key: "a", value: { v: 1 } }],
    idempotencyKey: "k1"
  });
  assert.equal(cmt.replayed, false);
  const cmtReplay = await scs.commitMutations({
    namespace: "ns",
    mutations: [{ key: "a", value: { v: 1 } }],
    idempotencyKey: "k1"
  });
  assert.equal(cmtReplay.replayed, true);
  const cmtVerify = await scs.verifyCommit(cmt.commitId);
  assert.equal(cmtVerify.ok, true);
  assert.equal(cmtVerify.detailsAuthenticated, true);
  assert.ok(await scs.currentRoot("ns"));

  // Quality gate profiles
  for (const profile of ["api:operation-lifecycle", "api:index-engine", "api:proof-bundle", "api:recovery"]) {
    const qr = await runPactiumQualityGateProfile({ profile, operations: 5, membershipProofs: 3, nonMembershipProofs: 3, requireDiff: true });
    assert.equal(qr.ok, true);
  }

  await pactium.close();
});
