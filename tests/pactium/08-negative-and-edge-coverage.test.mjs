import assert from "node:assert/strict";
import test from "node:test";

import {
  ENVELOPE_DOMAINS,
  PACTIUM_PROOF_TYPES,
  PACTIUM_PROTOCOL,
  PACTIUM_SCHEMA_VERSION,
  PACTIUM_SIGNATURE_ALGORITHM,
  PACTIUM_TRUST_POLICIES,
  PactiumLifecycleError,
  advanceTrustedHead,
  buildProofBundle,
  cidForBytes,
  createBlindCommit,
  createBlindCommitmentPolicy,
  createDefaultProofVerifierRegistry,
  createLedgerConsistencyProof,
  createLedgerInclusionProof,
  createMemoryBlockStore,
  createProofRef,
  createSignedReceipt,
  createSnapshotProof,
  createSubtreeConsistencyProof,
  createSubtreeInclusionProof,
  createVerifiableIndexEngine,
  createVerifierManifest,
  decodeStrictStandardBase64,
  deriveEpochAuthKey,
  deriveEpochAuthKeyAsync,
  deriveEpochBlindToken,
  deriveEpochBlindTokenAsync,
  encodeStandardBase64,
  finalizeEnvelope,
  generateMlDsa87KeyPair,
  hexFromCid,
  ledgerLeafHash,
  materializeExtension,
  planDagCausalCompaction,
  protocolHash,
  signEnvelope,
  signLedgerHead,
  utf8Encode,
  validateBlindCommitAgainstPolicy,
  verifyDagConsistency,
  verifyEpochBlindTokenAsync,
  verifyLedgerHeadSignature,
  verifyProofBundle,
  verifyProofEnvelope,
  verifyQuorumEnvelope,
  verifySignedEnvelope,
  verifySignedEnvelopeSync,
  verifySignedReceipt,
  verifySnapshotProof
} from "../../dist/index.js";

function makeSigner(keyId, seedByte, roles = ["member"], extra = {}) {
  const kp = generateMlDsa87KeyPair(new Uint8Array(32).fill(seedByte));
  return {
    keyId,
    publicKey: kp.publicKey,
    secretKey: kp.secretKey,
    eligible: {
      keyId,
      alg: PACTIUM_SIGNATURE_ALGORITHM,
      pubkey: encodeStandardBase64(kp.publicKey),
      roles,
      ...extra
    }
  };
}

test("SignedEnvelope & SignedReceipt exhaustive negative branches", async () => {
  const s1 = makeSigner("s1", 61, ["admin"]);
  const validEnv = signEnvelope({
    domain: ENVELOPE_DOMAINS.envelope,
    core: { createdAt: "2026-06-15T00:00:00.000Z", n: 1 },
    signers: [s1]
  });
  const resolver = ({ keyId }) => (keyId === "s1" ? s1.eligible : null);

  assert.equal(verifySignedEnvelopeSync("bad", { domain: ENVELOPE_DOMAINS.envelope, resolvePinnedSigner: resolver }).code, "envelope_not_object");
  assert.equal(verifySignedEnvelopeSync(validEnv, { domain: ENVELOPE_DOMAINS.envelope, maxSerializedBytes: 10, resolvePinnedSigner: resolver }).code, "verifier_budget_invalid");
  assert.equal(verifySignedEnvelopeSync({ ...validEnv, cryptoSuite: "ed25519" }, { domain: ENVELOPE_DOMAINS.envelope, resolvePinnedSigner: resolver }).code, "crypto_suite_disallowed");
  assert.equal(verifySignedEnvelopeSync({ ...validEnv, v: 99 }, { domain: ENVELOPE_DOMAINS.envelope, resolvePinnedSigner: resolver }).code, "envelope_version_mismatch");
  assert.equal(verifySignedEnvelopeSync(validEnv, { domain: "INVALID DOMAIN", resolvePinnedSigner: resolver }).code, "envelope_domain_invalid");
  assert.equal(verifySignedEnvelopeSync({ ...validEnv, signatures: [] }, { domain: ENVELOPE_DOMAINS.envelope, resolvePinnedSigner: resolver }).code, "signature_count_invalid");
  assert.equal(verifySignedEnvelopeSync(validEnv, { domain: ENVELOPE_DOMAINS.envelope, maxSerializedBytes: 300, resolvePinnedSigner: resolver }).code, "envelope_byte_budget_exceeded");
  assert.equal(verifySignedEnvelopeSync({ ...validEnv, signatures: ["not-obj"] }, { domain: ENVELOPE_DOMAINS.envelope, resolvePinnedSigner: resolver }).code, "signature_entry_not_object");
  assert.equal(verifySignedEnvelopeSync({ ...validEnv, signatures: [{ ...validEnv.signatures[0], extra: 1 }] }, { domain: ENVELOPE_DOMAINS.envelope, resolvePinnedSigner: resolver }).code, "signature_entry_unknown_field");
  assert.equal(verifySignedEnvelopeSync({ ...validEnv, signatures: [{ ...validEnv.signatures[0], alg: "rsa" }] }, { domain: ENVELOPE_DOMAINS.envelope, resolvePinnedSigner: resolver }).code, "signature_alg_unsupported");
  assert.equal(verifySignedEnvelopeSync({ ...validEnv, signatures: [{ ...validEnv.signatures[0], keyId: "!" }] }, { domain: ENVELOPE_DOMAINS.envelope, resolvePinnedSigner: resolver }).code, "signature_key_id_invalid");
  assert.equal(verifySignedEnvelopeSync({ ...validEnv, signatures: [{ ...validEnv.signatures[0], pubkey: "bad" }] }, { domain: ENVELOPE_DOMAINS.envelope, resolvePinnedSigner: resolver }).code, "signature_pubkey_invalid");
  assert.equal(verifySignedEnvelopeSync({ ...validEnv, signatures: [{ ...validEnv.signatures[0], sig: "bad" }] }, { domain: ENVELOPE_DOMAINS.envelope, resolvePinnedSigner: resolver }).code, "signature_value_invalid");
  assert.equal(verifySignedEnvelopeSync(validEnv, { domain: ENVELOPE_DOMAINS.envelope, resolvePinnedSigner: () => null }).code, "signer_unpinned");
  assert.equal(
    verifySignedEnvelopeSync(validEnv, {
      domain: ENVELOPE_DOMAINS.envelope,
      requireAllEntriesPinned: false,
      resolvePinnedSigner: () => null
    }).code,
    "no_verified_pinned_signatures"
  );
  assert.equal(
    verifySignedEnvelopeSync(validEnv, {
      domain: ENVELOPE_DOMAINS.envelope,
      resolvePinnedSigner: () => ({ ...s1.eligible, alg: "other" })
    }).code,
    "signature_alg_unsupported"
  );
  assert.equal(
    verifySignedEnvelopeSync(validEnv, {
      domain: ENVELOPE_DOMAINS.envelope,
      resolvePinnedSigner: () => ({ ...s1.eligible, pubkey: "malformed" })
    }).code,
    "pinned_key_malformed"
  );
  const s2 = makeSigner("s1", 62);
  assert.equal(
    verifySignedEnvelopeSync(validEnv, {
      domain: ENVELOPE_DOMAINS.envelope,
      resolvePinnedSigner: () => s2.eligible
    }).code,
    "pinned_key_mismatch"
  );

  assert.equal(
    (await verifySignedEnvelope("bad", { domain: ENVELOPE_DOMAINS.envelope, resolvePinnedSigner: async () => null })).code,
    "envelope_not_object"
  );
  assert.equal(
    (await verifySignedEnvelope(validEnv, {
      domain: ENVELOPE_DOMAINS.envelope,
      requireAllEntriesPinned: false,
      resolvePinnedSigner: async () => null
    })).code,
    "no_verified_pinned_signatures"
  );

  assert.equal(verifyQuorumEnvelope(validEnv, null, { domain: ENVELOPE_DOMAINS.envelope }).code, "quorum_policy_invalid");
  assert.equal(
    verifyQuorumEnvelope(validEnv, { mode: "threshold", minSigners: 0, eligibleSigners: [] }, { domain: ENVELOPE_DOMAINS.envelope }).code,
    "quorum_policy_invalid"
  );
  assert.equal(
    verifyQuorumEnvelope(validEnv, { mode: "threshold", minSigners: 3, eligibleSigners: [s1.eligible] }, { domain: ENVELOPE_DOMAINS.envelope }).code,
    "quorum_policy_invalid"
  );
  assert.equal(
    verifyQuorumEnvelope(validEnv, { mode: "roles", minSigners: 1, requiredRoles: [], eligibleSigners: [s1.eligible] }, { domain: ENVELOPE_DOMAINS.envelope }).code,
    "quorum_policy_invalid"
  );

  const badKindRcpt = signEnvelope({
    domain: ENVELOPE_DOMAINS.receipt,
    core: { kind: "", receiptId: "r1", issuedAt: "2026-06-15T00:00:00.000Z", subject: "s", claims: {} },
    signers: [s1]
  });
  assert.equal(
    verifySignedReceipt(badKindRcpt, { mode: "single", minSigners: 1, eligibleSigners: [s1.eligible] }).code,
    "receipt_kind_invalid"
  );
  const badIdRcpt = signEnvelope({
    domain: ENVELOPE_DOMAINS.receipt,
    core: { kind: "k", receiptId: "", issuedAt: "2026-06-15T00:00:00.000Z", subject: "s", claims: {} },
    signers: [s1]
  });
  assert.equal(
    verifySignedReceipt(badIdRcpt, { mode: "single", minSigners: 1, eligibleSigners: [s1.eligible] }).code,
    "receipt_id_invalid"
  );
  const badIssuedRcpt = signEnvelope({
    domain: ENVELOPE_DOMAINS.receipt,
    core: { kind: "k", receiptId: "r1", issuedAt: "", subject: "s", claims: {} },
    signers: [s1]
  });
  assert.equal(
    verifySignedReceipt(badIssuedRcpt, { mode: "single", minSigners: 1, eligibleSigners: [s1.eligible] }).code,
    "receipt_issued_at_invalid"
  );
  const badExpRcpt = signEnvelope({
    domain: ENVELOPE_DOMAINS.receipt,
    core: { kind: "k", receiptId: "r1", issuedAt: "2026-06-15T00:00:00.000Z", expiresAt: "", subject: "s", claims: {} },
    signers: [s1]
  });
  assert.equal(
    verifySignedReceipt(badExpRcpt, { mode: "single", minSigners: 1, eligibleSigners: [s1.eligible] }).code,
    "receipt_expires_at_invalid"
  );
  const nonObjClaimsRcpt = signEnvelope({
    domain: ENVELOPE_DOMAINS.receipt,
    core: { kind: "k", receiptId: "r1", issuedAt: "2026-06-15T00:00:00.000Z", subject: "s", claims: [] },
    signers: [s1]
  });
  assert.equal(
    verifySignedReceipt(nonObjClaimsRcpt, { mode: "single", minSigners: 1, eligibleSigners: [s1.eligible] }).code,
    "receipt_claims_invalid"
  );
  assert.ok(createSignedReceipt({ kind: "k", receiptId: "r1", issuedAt: "2026-06-15T00:00:00.000Z", subject: "s", claims: {}, signers: [s1] }));
});

test("SignedHead exhaustive negative branches", () => {
  const s1 = makeSigner("h1", 71, ["ledger-head"]);
  const sNoRole = makeSigner("h-norole", 72, ["other"]);
  const sRevoked = makeSigner("h-rev", 73, ["ledger-head"]);
  const sWindow = makeSigner("h-win", 74, ["ledger-head"]);

  const manifest = createVerifierManifest({
    quorum: 1,
    signers: [
      { signerId: s1.keyId, publicKey: s1.eligible.pubkey, roles: ["ledger-head"] },
      { signerId: sNoRole.keyId, publicKey: sNoRole.eligible.pubkey, roles: ["other"] },
      { signerId: sRevoked.keyId, publicKey: sRevoked.eligible.pubkey, roles: ["ledger-head"], revokedAt: "2026-06-01T00:00:00.000Z" },
      { signerId: sWindow.keyId, publicKey: sWindow.eligible.pubkey, roles: ["ledger-head"], validFrom: "2026-07-01T00:00:00.000Z", validTo: "2026-08-01T00:00:00.000Z" },
      { signerId: "h-badkey", publicKey: "not-base64", roles: ["ledger-head"] }
    ],
    revokedSigners: ["h-rev"],
    witnesses: [{ witnessId: "w1", publicKey: s1.eligible.pubkey, roles: ["witness"] }]
  });

  const l0 = ledgerLeafHash({ x: 0 });
  const head = { size: 1, rootHash: l0, root: l0, headId: "hd-1", createdAt: "2026-06-15T00:00:00.000Z" };
  const sig1 = signLedgerHead(head, { secretKey: s1.secretKey, signerId: s1.keyId, manifest });

  assert.ok(verifyLedgerHeadSignature(head, manifest, { signatures: [{ ...sig1, manifestId: "wrong" }] }).failures.some((f) => f.code === "signature_manifest_mismatch"));
  assert.ok(verifyLedgerHeadSignature(head, manifest, { signatures: [{ ...sig1, manifestHash: "wrong" }] }).failures.some((f) => f.code === "signature_manifest_mismatch"));
  assert.ok(verifyLedgerHeadSignature(head, manifest, { signatures: [{ ...sig1, algorithm: "ed25519" }] }).failures.some((f) => f.code === "unsupported_signature_algorithm"));
  assert.ok(verifyLedgerHeadSignature(head, manifest, { signatures: [{ ...sig1, signerId: sNoRole.keyId }] }).failures.some((f) => f.code === "signer_role_missing"));
  assert.ok(verifyLedgerHeadSignature(head, manifest, { signatures: [{ ...sig1, signedPayloadHash: "wrong" }] }).failures.some((f) => f.code === "bad_signed_head_payload"));
  assert.ok(verifyLedgerHeadSignature(head, manifest, { signatures: [{ ...sig1, signerId: sRevoked.keyId }] }).failures.some((f) => f.code === "signer_revoked"));
  assert.ok(verifyLedgerHeadSignature(head, manifest, { signatures: [{ ...sig1, signerId: sWindow.keyId }] }).failures.some((f) => f.code === "signer_not_yet_valid"));
  assert.ok(
    verifyLedgerHeadSignature(
      { ...head, createdAt: "2026-09-01T00:00:00.000Z" },
      manifest,
      {
        signatures: [
          signLedgerHead(
            { ...head, createdAt: "2026-09-01T00:00:00.000Z" },
            { secretKey: sWindow.secretKey, signerId: sWindow.keyId, manifest }
          )
        ]
      }
    ).failures.some((f) => f.code === "signer_expired")
  );
  assert.ok(verifyLedgerHeadSignature(head, manifest, { signatures: [{ ...sig1, signerId: "h-badkey" }] }).failures.some((f) => f.code === "bad_signer_public_key"));
  assert.ok(verifyLedgerHeadSignature(head, manifest, { signatures: [{ ...sig1, signature: "bad" }] }).failures.some((f) => f.code === "bad_head_signature"));
  assert.equal(advanceTrustedHead({ oldHead: head, newHead: head, proof: null }).ok, false);
});

test("BlindCommit, Hash-DAG, planDagCausalCompaction, and SnapshotProof exhaustive negative branches", () => {
  const s1 = makeSigner("d1", 81, ["member"]);
  const policy = createBlindCommitmentPolicy({
    policyId: "p-neg",
    topologyMode: "hash_dag",
    quorumPolicy: { mode: "single", minSigners: 1, eligibleSigners: [s1.eligible] },
    blindCommitment: { maxPayloadBytes: 100, minPayloadBytes: 2, requireEpochBlindToken: true }
  });
  const linearPolicy = createBlindCommitmentPolicy({
    policyId: "p-lin",
    topologyMode: "linear",
    quorumPolicy: { mode: "single", minSigners: 1, eligibleSigners: [s1.eligible] },
    blindCommitment: { maxPayloadBytes: 100, minPayloadBytes: 1, requireEpochBlindToken: false }
  });

  const cid = cidForBytes(utf8Encode("abc"));
  const sr = protocolHash("state.commit", { v: 1 });
  const key = deriveEpochAuthKey({ epochSecret: new Uint8Array(32).fill(5), ledgerId: "L1", epoch: 0 });
  const validGenesis = createBlindCommit({
    ledgerId: "L1",
    epoch: 0,
    seq: 0,
    parentHashes: [],
    payloadCid: cid,
    payloadBytes: 3,
    stateRoot: sr,
    blindToken: deriveEpochBlindToken({ epochAuthKey: key, ledgerId: "L1", epoch: 0, stateRoot: sr, payloadCid: cid })
  });

  assert.equal(
    validateBlindCommitAgainstPolicy({
      commit: validGenesis,
      policy: { ...policy, payloadMode: "structured_fact" },
      existingCommitsByHash: new Map()
    }).failures[0].code,
    "policy_payload_mode_mismatch"
  );
  assert.equal(
    validateBlindCommitAgainstPolicy({ commit: null, policy, existingCommitsByHash: new Map() }).failures[0].code,
    "blind_commit_malformed"
  );
  const badFields = validateBlindCommitAgainstPolicy({
    commit: {
      ...validGenesis,
      protocol: "wrong",
      ledgerId: "",
      epoch: -1,
      seq: -1,
      payloadCid: "bad",
      stateRoot: "bad",
      payloadBytes: 1,
      parentHashes: ["not-a-hash"]
    },
    policy,
    existingCommitsByHash: new Map()
  });
  assert.equal(badFields.ok, false);
  assert.ok(badFields.failures.some((f) => f.code === "protocol_version_mismatch"));
  assert.ok(badFields.failures.some((f) => f.code === "blind_commit_payload_cid_invalid"));
  assert.ok(badFields.failures.some((f) => f.code === "blind_commit_state_root_invalid"));
  assert.ok(badFields.failures.some((f) => f.code === "dag_unsorted_or_duplicate_parents"));
  assert.ok(badFields.failures.some((f) => f.code === "blind_token_key_missing"));

  const tamperedHash = validateBlindCommitAgainstPolicy({
    commit: { ...validGenesis, commitHash: "sha256:" + "00".repeat(32) },
    policy: linearPolicy,
    existingCommitsByHash: new Map()
  });
  assert.ok(tamperedHash.failures.some((f) => f.code === "dag_commit_hash_mismatch"));

  const nonGenNoParent = createBlindCommit({
    ledgerId: "L1",
    epoch: 0,
    seq: 1,
    parentHashes: [],
    payloadCid: cid,
    payloadBytes: 3,
    stateRoot: sr
  });
  assert.ok(
    validateBlindCommitAgainstPolicy({
      commit: nonGenNoParent,
      policy: linearPolicy,
      existingCommitsByHash: new Map()
    }).failures.some((f) => f.code === "dag_missing_parent")
  );

  const existing = new Map([[validGenesis.commitHash, validGenesis]]);
  assert.ok(
    validateBlindCommitAgainstPolicy({ commit: validGenesis, policy: linearPolicy, existingCommitsByHash: existing }).failures.some(
      (f) => f.code === "dag_linear_fork_detected"
    )
  );
  const c1 = createBlindCommit({
    ledgerId: "L1",
    epoch: 1,
    seq: 1,
    parentHashes: [validGenesis.commitHash],
    payloadCid: cid,
    payloadBytes: 3,
    stateRoot: sr
  });
  existing.set(c1.commitHash, c1);

  const multiLinear = createBlindCommit({
    ledgerId: "L1",
    epoch: 1,
    seq: 2,
    parentHashes: [validGenesis.commitHash, c1.commitHash],
    payloadCid: cid,
    payloadBytes: 3,
    stateRoot: sr
  });
  assert.ok(
    validateBlindCommitAgainstPolicy({ commit: multiLinear, policy: linearPolicy, existingCommitsByHash: existing }).failures.some(
      (f) => f.code === "dag_linear_parent_count_invalid"
    )
  );

  const epochRegress = createBlindCommit({
    ledgerId: "L2",
    epoch: 0,
    seq: 1,
    parentHashes: [c1.commitHash],
    payloadCid: cid,
    payloadBytes: 3,
    stateRoot: sr
  });
  const regRes = validateBlindCommitAgainstPolicy({
    commit: epochRegress,
    policy: { ...linearPolicy, topologyMode: "hash_dag" },
    existingCommitsByHash: existing
  });
  assert.ok(regRes.failures.some((f) => f.code === "dag_parent_ledger_mismatch"));
  assert.ok(regRes.failures.some((f) => f.code === "dag_epoch_regression"));
  assert.ok(regRes.failures.some((f) => f.code === "dag_seq_regression"));

  const badEnv = signEnvelope({
    domain: ENVELOPE_DOMAINS.blindCommit,
    core: { commitHash: "sha256:" + "aa".repeat(32) },
    signers: [s1]
  });
  const badBind = validateBlindCommitAgainstPolicy({
    commit: { ...validGenesis, envelope: badEnv },
    policy: linearPolicy,
    existingCommitsByHash: new Map()
  });
  assert.ok(badBind.failures.some((f) => f.code === "blind_commit_envelope_binding_mismatch"));

  const cycA = { ...validGenesis, commitHash: "sha256:" + "11".repeat(32), parentHashes: ["sha256:" + "22".repeat(32)] };
  const cycB = { ...validGenesis, commitHash: "sha256:" + "22".repeat(32), parentHashes: ["sha256:" + "11".repeat(32)] };
  const cycRes = verifyDagConsistency({ commits: [cycA, cycB], topologyMode: "hash_dag" });
  assert.equal(cycRes.ok, false);
  assert.ok(cycRes.findings.some((f) => f.code === "dag_cycle_detected"));

  const g2 = createBlindCommit({ ledgerId: "L1", epoch: 0, seq: 0, parentHashes: [], payloadCid: cid, payloadBytes: 4, stateRoot: sr });
  const badLin = verifyDagConsistency({
    commits: [
      validGenesis,
      g2,
      { ...c1, parentHashes: ["sha256:" + "ff".repeat(32)], epoch: 0, seq: 5 },
      { ...multiLinear, parentHashes: [validGenesis.commitHash, validGenesis.commitHash] }
    ],
    topologyMode: "linear"
  });
  assert.equal(badLin.ok, false);
  assert.ok(badLin.findings.some((f) => f.code === "dag_missing_parent"));
  assert.ok(badLin.findings.some((f) => f.code === "dag_linear_fork_detected"));
  assert.ok(badLin.findings.some((f) => f.code === "dag_linear_parent_count_invalid"));
  assert.ok(badLin.findings.some((f) => f.code === "dag_unsorted_or_duplicate_parents"));

  // planDagCausalCompaction rejects missing delta commit from commits set
  const missingDeltaCompaction = planDagCausalCompaction({
    commits: [validGenesis, c1],
    topologyMode: "hash_dag",
    fromSeq: 0,
    toSeq: 0,
    parentHeadHashes: [c1.commitHash],
    deltas: [{ commitHash: "sha256:" + "dd".repeat(32), payloadCid: cid, seq: 0, epoch: 0 }]
  });
  assert.equal(missingDeltaCompaction.ok, false);
  assert.ok(missingDeltaCompaction.failures.some((f) => f.code === "snapshot_delta_not_found"));

  // planDagCausalCompaction rejects delta outside causal closure
  const sideBranch = createBlindCommit({
    ledgerId: "L1",
    epoch: 0,
    seq: 1,
    parentHashes: [validGenesis.commitHash],
    payloadCid: cid,
    payloadBytes: 5,
    stateRoot: protocolHash("state.commit", { side: true })
  });
  const badCompaction = planDagCausalCompaction({
    commits: [validGenesis, c1, sideBranch],
    topologyMode: "hash_dag",
    fromSeq: 0,
    toSeq: 1,
    parentHeadHashes: [c1.commitHash],
    deltas: [{ commitHash: sideBranch.commitHash, payloadCid: cid, seq: 1, epoch: 0 }]
  });
  assert.equal(badCompaction.ok, false);
  assert.equal(badCompaction.failures[0].code, "snapshot_delta_not_in_causal_closure");

  // SnapshotProof negative branches + 0 deltas + >4 deltas
  const l0 = ledgerLeafHash({ i: 0 });
  const l1 = ledgerLeafHash({ i: 1 });
  const deltas = [{ commitHash: validGenesis.commitHash, payloadCid: cid, seq: 0, epoch: 0 }];
  const validSnap = createSnapshotProof({
    ledgerId: "L1",
    epoch: 0,
    fromSeq: 0,
    toSeq: 0,
    prevStateRoot: sr,
    nextStateRoot: sr,
    deltas,
    snapshotCid: cid,
    snapshotBytes: 10,
    parentHeadHashes: [validGenesis.commitHash],
    prevLedgerHead: { size: 1, rootHash: l0 },
    ledgerLeafHashes: [l0, l1],
    signers: [s1]
  });
  assert.equal(verifySnapshotProof(null, policy).failures[0].code, "snapshot_proof_malformed");
  assert.equal(verifySnapshotProof({ ...validSnap, checkpoint: null }, policy).failures[0].code, "snapshot_checkpoint_malformed");
  assert.ok(
    verifySnapshotProof(
      { ...validSnap, checkpoint: { ...validSnap.checkpoint, prevStateRoot: "bad", fromSeq: 5, toSeq: 1 } },
      policy
    ).failures.some((f) => f.code === "snapshot_root_format_invalid")
  );
  assert.ok(
    verifySnapshotProof(validSnap, policy, { expectedPrevStateRoot: "sha256:" + "ff".repeat(32) }).failures.some(
      (f) => f.code === "snapshot_prev_root_mismatch"
    )
  );
  assert.ok(verifySnapshotProof(validSnap, policy, { deltas: [] }).failures.some((f) => f.code === "snapshot_delta_count_mismatch"));
  assert.ok(
    verifySnapshotProof(validSnap, policy, {
      deltas: [{ commitHash: "sha256:" + "ee".repeat(32), payloadCid: cid, seq: 0, epoch: 0 }]
    }).failures.some((f) => f.code === "snapshot_delta_root_mismatch")
  );
  assert.ok(verifySnapshotProof({ ...validSnap, deltaInclusionProofs: [] }, policy).failures.some((f) => f.code === "snapshot_delta_inclusion_missing"));
  assert.ok(
    verifySnapshotProof(
      { ...validSnap, ledgerConsistencyProof: { ...validSnap.ledgerConsistencyProof, secondRootHash: "sha256:" + "00".repeat(32) } },
      policy
    ).failures.some((f) => f.code === "snapshot_consistency_proof_invalid")
  );
  assert.ok(
    verifySnapshotProof({ ...validSnap, indexTransitionProof: { bad: true } }, policy, { verifyIndexProof: () => false }).failures.some(
      (f) => f.code === "snapshot_index_proof_invalid"
    )
  );

  const emptySnap = createSnapshotProof({
    ledgerId: "L-empty",
    epoch: 0,
    fromSeq: 0,
    toSeq: 0,
    prevStateRoot: sr,
    nextStateRoot: sr,
    deltas: [],
    snapshotCid: cid,
    snapshotBytes: 1,
    parentHeadHashes: [],
    prevLedgerHead: { size: 1, rootHash: l0 },
    ledgerLeafHashes: [l0, l1],
    signers: [s1]
  });
  assert.equal(verifySnapshotProof(emptySnap, policy).ok, true);

  const sixDeltas = Array.from({ length: 6 }, (_, i) => ({
    commitHash: protocolHash("blind.commit", { i }),
    payloadCid: cid,
    seq: i,
    epoch: 0
  }));
  const sixSnap = createSnapshotProof({
    ledgerId: "L-six",
    epoch: 0,
    fromSeq: 0,
    toSeq: 5,
    prevStateRoot: sr,
    nextStateRoot: sr,
    deltas: sixDeltas,
    snapshotCid: cid,
    snapshotBytes: 10,
    parentHeadHashes: [sixDeltas[5].commitHash],
    prevLedgerHead: { size: 1, rootHash: l0 },
    ledgerLeafHashes: [l0, l1],
    signers: [s1]
  });
  assert.equal(sixSnap.deltaInclusionProofs.length, 3);
  assert.equal(verifySnapshotProof(sixSnap, policy, { deltas: sixDeltas }).ok, true);
  assert.ok(
    verifySnapshotProof(
      { ...sixSnap, deltaInclusionProofs: [{ ...sixSnap.deltaInclusionProofs[0], leafHash: "sha256:" + "00".repeat(32) }] },
      policy
    ).failures.some((f) => f.code === "snapshot_delta_inclusion_invalid")
  );
});

test("ProofEnvelope, ProofBundle, Subtree proof guards, and BlindToken error branches", async () => {
  const err = new PactiumLifecycleError("code_x", "msg", { a: 1 });
  assert.equal(err.code, "code_x");

  const blocks = createMemoryBlockStore();
  const rawPut = blocks.putBlock(utf8Encode("raw-bytes"));
  assert.equal(blocks.getBlock(rawPut.cid).value, undefined);
  assert.equal(blocks.getBlock("cid:sha256:" + "00".repeat(32)), null);
  await assert.rejects(() => materializeExtension(blocks, { name: "" }), TypeError);

  const factBlock = await blocks.putBlock({ a: 1 });
  const leaf = ledgerLeafHash({ a: 1 });
  const inc = createLedgerInclusionProof({ leafHashes: [leaf], index: 0 });
  const ref = await createProofRef(blocks, inc);
  const ext = await materializeExtension(blocks, { name: "ext.test", critical: false, value: { a: 1 } });
  assert.equal(hexFromCid(factBlock.cid).length, 64);
  assert.equal(hexFromCid("bad"), "");

  const env = finalizeEnvelope({
    envelopeKind: "receipt",
    factType: "operation.receipt",
    factId: "f1",
    factRef: { cid: factBlock.cid },
    ledgerHead: {
      protocol: PACTIUM_PROTOCOL,
      schema: PACTIUM_SCHEMA_VERSION,
      size: 1,
      rootHash: leaf,
      root: leaf
    },
    proofRefs: [ref],
    extensions: [ext]
  });

  assert.equal((await verifyProofEnvelope(null)).ok, false);
  assert.ok((await verifyProofEnvelope({ ...env, protocol: "old" })).failures.some((f) => f.code === "protocol_version_mismatch"));
  assert.ok(
    (await verifyProofEnvelope({ ...env, extensions: [{ ...ext, extensionHash: "sha256:" + "00".repeat(32) }] })).failures.some(
      (f) => f.code === "bad_extension_hash"
    )
  );
  assert.ok(
    (await verifyProofEnvelope({ ...env, proofRefs: [{ proofType: PACTIUM_PROOF_TYPES.ledgerInclusion, cid: "cid:sha256:" + "00".repeat(32) }] })).failures.some(
      (f) => f.code === "missing_proof_material"
    )
  );
  assert.ok(
    (await verifyProofEnvelope({ ...env, proofRefs: [{ ...ref, cid: "cid:sha256:" + "00".repeat(32) }] })).failures.some(
      (f) => f.code === "proof_cid_mismatch"
    )
  );
  const sizeWarn = await verifyProofEnvelope(env, { maxProofBytes: 1, failOnProofSizeWarning: false });
  assert.equal(sizeWarn.ok, true);
  assert.ok(sizeWarn.warnings.length > 0);
  assert.equal((await verifyProofEnvelope(env, { maxProofBytes: 1, failOnProofSizeWarning: true })).ok, false);
  assert.ok(
    (await verifyProofEnvelope({ ...env, proofRefs: [{ proofType: "custom.unknown", proof: { a: 1 } }] }, { requireAllProofs: true })).failures.some(
      (f) => f.code === "missing_proof_verifier"
    )
  );
  assert.ok(
    (await verifyProofEnvelope(env, { trustPolicy: PACTIUM_TRUST_POLICIES.trustedManifestRequired })).failures.some(
      (f) => f.code === "missing_trusted_manifest"
    )
  );
  assert.ok(
    (await verifyProofEnvelope(env, { trustPolicy: PACTIUM_TRUST_POLICIES.selfCarriedManifest })).failures.some(
      (f) => f.code === "missing_verifier_manifest"
    )
  );

  // Self-carried manifest pass
  const kp = generateMlDsa87KeyPair(new Uint8Array(32).fill(91));
  const manifest = createVerifierManifest({
    quorum: 1,
    signers: [{ signerId: "self-1", publicKey: encodeStandardBase64(kp.publicKey), roles: ["ledger-head"] }]
  });
  const sig = signLedgerHead(env.ledgerHead, { secretKey: kp.secretKey, signerId: "self-1", manifest });
  const selfEnv = { ...env, ledgerHead: { ...env.ledgerHead, verifierManifest: manifest, signatures: [sig] } };
  assert.equal((await verifyProofEnvelope(selfEnv, { trustPolicy: PACTIUM_TRUST_POLICIES.selfCarriedManifest })).ok, true);

  // Bundle CID-only lookup + corruption / truncation
  const cidOnlyEnv = { ...env, proofRefs: [{ proofType: ref.proofType, cid: ref.cid, proofHash: ref.proofHash }] };
  const cidOnlyBundle = await buildProofBundle({ envelope: cidOnlyEnv, blocks });
  assert.equal((await verifyProofBundle(cidOnlyBundle)).ok, true);
  assert.equal((await verifyProofBundle(null)).ok, false);
  assert.equal((await verifyProofBundle({ ...cidOnlyBundle, binaryBase64: "bad!" })).ok, false);
  assert.equal((await verifyProofBundle(cidOnlyBundle, { maxBundleBytes: 4 })).ok, false);
  assert.equal((await verifyProofBundle({ ...cidOnlyBundle, binaryBase64: encodeStandardBase64(utf8Encode("BADMAGIC1234")) })).ok, false);

  const rawBin = decodeStrictStandardBase64(cidOnlyBundle.binaryBase64);
  const corrupted = rawBin.slice();
  corrupted[corrupted.byteLength - 1] ^= 0xff;
  assert.ok(
    (await verifyProofBundle({ ...cidOnlyBundle, binaryBase64: encodeStandardBase64(corrupted) })).failures.some(
      (f) => f.code === "bundle_block_cid_mismatch"
    )
  );
  const trunc1 = utf8Encode("PACTIUM1\x00\x00\x00\x20abc");
  assert.ok(
    (await verifyProofBundle({ ...cidOnlyBundle, binaryBase64: encodeStandardBase64(trunc1) })).failures.some(
      (f) => f.code === "truncated_bundle_record"
    )
  );
  const trunc2 = Uint8Array.of(...utf8Encode("PACTIUM1"), 0, 0, 0, 1, 0x61, 0, 0, 0, 10, 0x01);
  assert.ok(
    (await verifyProofBundle({ ...cidOnlyBundle, binaryBase64: encodeStandardBase64(trunc2) })).failures.some(
      (f) => f.code === "truncated_bundle_record"
    )
  );

  // Bad proofs inside verifyProofEnvelope
  const badIncProof = { ...inc, leafHash: "sha256:" + "00".repeat(32) };
  assert.ok(
    (await verifyProofEnvelope({ ...env, proofRefs: [{ proofType: PACTIUM_PROOF_TYPES.ledgerInclusion, proof: badIncProof }] })).failures.some(
      (f) => f.code === "bad_ledger_inclusion_proof"
    )
  );
  assert.ok(
    (await verifyProofEnvelope({ ...env, proofRefs: [{ proofType: PACTIUM_PROOF_TYPES.ledgerConsistency, proof: { proofType: PACTIUM_PROOF_TYPES.ledgerConsistency } }] })).failures.some(
      (f) => f.code === "bad_ledger_consistency"
    )
  );
  assert.ok(
    (await verifyProofEnvelope({ ...env, proofRefs: [{ proofType: PACTIUM_PROOF_TYPES.indexMembership, proof: { proofType: PACTIUM_PROOF_TYPES.indexMembership } }] })).failures.some(
      (f) => f.code === "bad_index_proof"
    )
  );

  const reg = createDefaultProofVerifierRegistry();
  const cProof = createLedgerConsistencyProof({ oldHead: { size: 1, rootHash: leaf }, newLeafHashes: [leaf] });
  assert.equal(
    reg.get(PACTIUM_PROOF_TYPES.ledgerConsistency)(cProof, {
      oldHead: { size: 1, rootHash: leaf },
      newHead: { size: 1, rootHash: leaf }
    }),
    true
  );

  // Subtree proof error guards
  await assert.rejects(() => createSubtreeInclusionProof({ treeSize: 0, index: 0, getSubtreeHash: () => null }), RangeError);
  await assert.rejects(() => createSubtreeConsistencyProof({ firstSize: 3, secondSize: 1, getSubtreeHash: () => null }), RangeError);
  await assert.rejects(() => createSubtreeInclusionProof({ treeSize: 2, index: 0, getSubtreeHash: () => null }), /Missing Merkle leaf/);
  await assert.rejects(() => createSubtreeInclusionProof({ treeSize: 2, index: 0, getSubtreeHash: () => "bad-hash" }), /Corrupt Merkle subtree/);

  // Blind token input guards
  assert.throws(() => deriveEpochAuthKey({ epochSecret: new Uint8Array(4), ledgerId: "a", epoch: 0 }), TypeError);
  assert.throws(() => deriveEpochAuthKey({ epochSecret: new Uint8Array(32), ledgerId: "", epoch: 0 }), TypeError);
  assert.throws(() => deriveEpochAuthKey({ epochSecret: new Uint8Array(32), ledgerId: "a", epoch: -1 }), RangeError);
  assert.throws(() => deriveEpochBlindToken({ ledgerId: "a", epoch: 0, stateRoot: "sha256:" + "00".repeat(32) }), TypeError);
  assert.throws(() => deriveEpochBlindToken({ epochAuthKey: new Uint8Array(4), ledgerId: "a", epoch: 0, stateRoot: "sr" }), TypeError);
  assert.throws(() => deriveEpochBlindToken({ epochAuthKey: new Uint8Array(32), ledgerId: "a", epoch: 0, stateRoot: "" }), TypeError);
  await assert.rejects(() => deriveEpochAuthKeyAsync({ epochSecret: new Uint8Array(2), ledgerId: "a", epoch: 0 }));
  await assert.rejects(() => deriveEpochBlindTokenAsync({ epochAuthKey: new Uint8Array(32), ledgerId: "a", epoch: 0, stateRoot: "" }));
  assert.equal(
    (await verifyEpochBlindTokenAsync({ token: null, epochAuthKey: new Uint8Array(4), expectedLedgerId: "a", expectedEpoch: 0 })).code,
    "blind_token_key_invalid"
  );
  assert.equal(
    (await verifyEpochBlindTokenAsync({ token: { v: 99 }, epochAuthKey: new Uint8Array(32), expectedLedgerId: "a", expectedEpoch: 0 })).code,
    "blind_token_version_invalid"
  );

  // Prolly index edge branches: empty mutate, no-op mutate, bulk rebuild (> threshold), root height collapse, readIndexRoot/readNode, proveRange limit=0 & min>max
  const idxEngine = createVerifiableIndexEngine({ domain: "edge-prolly" });
  assert.equal(await idxEngine.get("", "a"), null);
  assert.deepEqual(await idxEngine.scan(""), []);
  const fromEmptyMutate = await idxEngine.mutate("", [
    { op: "put", key: "k1", valueRef: "v1" },
    { op: "put", key: "k2", valueRef: "v2" }
  ]);
  assert.equal(fromEmptyMutate.count, 2);
  const noopMutate = await idxEngine.mutate(fromEmptyMutate.root, []);
  assert.equal(noopMutate.rootHash, fromEmptyMutate.rootHash);
  const noopSameVal = await idxEngine.put(fromEmptyMutate.root, "k1", "v1");
  assert.equal(noopSameVal.rootHash, fromEmptyMutate.rootHash);
  const noopMissingDel = await idxEngine.delete(fromEmptyMutate.root, "missing");
  assert.equal(noopMissingDel.rootHash, fromEmptyMutate.rootHash);
  assert.ok(await idxEngine.readIndexRoot(fromEmptyMutate.root));
  assert.ok(await idxEngine.readNode(fromEmptyMutate.root));
  await assert.rejects(() => idxEngine.readNode("cid:sha256:" + "00".repeat(32)), /not found/);

  // Negative verifyIndexProof malformed structure branches
  assert.equal(idxEngine.verifyProof(null), false);
  assert.equal(idxEngine.verifyProof({ protocol: PACTIUM_PROTOCOL, engine: "pactium.verifiable-index-engine" }), false);
  assert.equal(
    idxEngine.verifyProof({
      protocol: PACTIUM_PROTOCOL,
      engine: "pactium.verifiable-index-engine",
      domain: "edge-prolly",
      rootHash: fromEmptyMutate.rootHash,
      proofType: "unknown.kind"
    }),
    false
  );
  const validMemProof = await idxEngine.prove(fromEmptyMutate.root, "k1");
  const idxCtx = { expectedDomain: "edge-prolly", expectedRootHash: fromEmptyMutate.rootHash };
  assert.equal(idxEngine.verifyProof(validMemProof), false);
  assert.equal(idxEngine.verifyProof(validMemProof, { expectedDomain: "edge-prolly" }), false);
  assert.equal(idxEngine.verifyProof(validMemProof, { expectedRootHash: fromEmptyMutate.rootHash }), false);
  assert.equal(idxEngine.verifyProof(validMemProof, idxCtx), true);
  assert.equal(idxEngine.verifyProof({ ...validMemProof, key: "" }, idxCtx), false);
  assert.equal(idxEngine.verifyProof({ ...validMemProof, path: [] }, idxCtx), false);
  assert.equal(idxEngine.verifyProof({ ...validMemProof, path: [{ level: 99, entries: [] }] }, idxCtx), false);
  assert.equal(
    idxEngine.verifyProof({
      ...validMemProof,
      path: [{ ...validMemProof.path[0], entries: [{ key: "b", valueRef: "1", valueHash: "h" }, { key: "a", valueRef: "1", valueHash: "h" }] }]
    }, idxCtx),
    false
  );
  const validRangeProof = await idxEngine.proveRange(fromEmptyMutate.root);
  assert.equal(idxEngine.verifyProof({ ...validRangeProof, limit: -1 }, idxCtx), false);
  assert.equal(idxEngine.verifyProof({ ...validRangeProof, paths: [] }, idxCtx), false);

  // Empty range proofs (limit=0 and min > max)
  const zeroLimRange = await idxEngine.proveRange(fromEmptyMutate.root, { limit: 0 });
  assert.equal(zeroLimRange.items.length, 0);
  assert.equal(idxEngine.verifyProof(zeroLimRange, idxCtx), true);
  const invRange = await idxEngine.proveRange(fromEmptyMutate.root, { min: "z", max: "a" });
  assert.equal(invRange.items.length, 0);
  assert.equal(idxEngine.verifyProof(invRange, idxCtx), true);

  // Grow tree to height >= 2, trigger bulk rebuild (> 64 mutations), then delete down to collapse root height
  const bulkInsert = Array.from({ length: 140 }, (_, i) => ({
    op: "put",
    key: `bk:${String(i).padStart(4, "0")}`,
    valueRef: `bv:${i}`
  }));
  const tall = await idxEngine.mutate(fromEmptyMutate.root, bulkInsert);
  assert.ok(tall.height >= 2);
  // Delete entries one-by-one or in small batches to exercise multi-level root collapse
  let curRoot = tall.root;
  for (let i = 0; i < 140; i += 20) {
    const batchDel = Array.from({ length: 20 }, (_, j) => ({
      op: "delete",
      key: `bk:${String(i + j).padStart(4, "0")}`
    }));
    curRoot = (await idxEngine.mutate(curRoot, batchDel)).root;
  }
  const collapsedEmpty = await idxEngine.mutate(curRoot, [
    { op: "delete", key: "k1" },
    { op: "delete", key: "k2" }
  ]);
  assert.equal(collapsedEmpty.count, 0);

  // Hash-DAG existingChildForParent callback + planDagCausalCompaction remaining DAG failure branch
  const cbKp = generateMlDsa87KeyPair(new Uint8Array(32).fill(55));
  const linPol = createBlindCommitmentPolicy({
    policyId: "lin-cb",
    topologyMode: "linear",
    quorumPolicy: { mode: "single", minSigners: 1, eligibleSigners: [{ keyId: "k1", alg: PACTIUM_SIGNATURE_ALGORITHM, pubkey: encodeStandardBase64(cbKp.publicKey) }] },
    blindCommitment: { maxPayloadBytes: 100, minPayloadBytes: 1, requireEpochBlindToken: false }
  });
  const cid = cidForBytes(utf8Encode("abc"));
  const sr = protocolHash("state.commit", { cb: 1 });
  const g = createBlindCommit({ ledgerId: "L", epoch: 0, seq: 0, parentHashes: [], payloadCid: cid, payloadBytes: 3, stateRoot: sr });
  const child = createBlindCommit({ ledgerId: "L", epoch: 0, seq: 1, parentHashes: [g.commitHash], payloadCid: cid, payloadBytes: 3, stateRoot: sr });
  const cbFork = validateBlindCommitAgainstPolicy({
    commit: child,
    policy: linPol,
    existingCommitsByHash: new Map([[g.commitHash, g]]),
    existingChildForParent: () => "sha256:" + "ee".repeat(32)
  });
  assert.ok(cbFork.failures.some((f) => f.code === "dag_linear_fork_detected"));

  const brokenOrphan = createBlindCommit({
    ledgerId: "L",
    epoch: 0,
    seq: 2,
    parentHashes: ["sha256:" + "99".repeat(32)],
    payloadCid: cid,
    payloadBytes: 3,
    stateRoot: sr
  });
  const failedPlan = planDagCausalCompaction({
    commits: [g, child, brokenOrphan],
    topologyMode: "hash_dag",
    fromSeq: 0,
    toSeq: 1,
    parentHeadHashes: [child.commitHash]
  });
  assert.equal(failedPlan.ok, false);
});
