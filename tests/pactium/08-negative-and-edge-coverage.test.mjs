import assert from "node:assert/strict";
import test from "node:test";

import {
  ENVELOPE_DOMAINS,
  PACTIUM_PROOF_BUNDLE_TYPE,
  PACTIUM_PROOF_TYPES,
  PACTIUM_PROTOCOL,
  PACTIUM_SIGNATURE_ALGORITHM,
  PACTIUM_TRUST_POLICIES,
  advanceTrustedHead,
  assertAppendCondition,
  cidForBytes,
  computeMerkleTreeRoot,
  createAppendCondition,
  createAppendOnlyEventLog,
  createBlindCommit,
  createBlindCommitmentPolicy,
  createContentAddressedStore,
  createDefaultProofVerifierRegistry,
  createLedgerConsistencyProof,
  createLedgerInclusionProof,
  createMemoryStoragePort,
  createPactium,
  createSignedReceipt,
  createSnapshotProof,
  createStateCommitStore,
  createTrackingCursor,
  createVerifiableIndexEngine,
  createVerifierManifest,
  deriveEpochAuthKey,
  deriveEpochBlindToken,
  encodeStandardBase64,
  generateMlDsa87KeyPair,
  hexFromCid,
  ledgerLeafHash,
  protocolHash,
  signEnvelope,
  signLedgerHead,
  utf8Encode,
  validateBlindCommitAgainstPolicy,
  verifyDagConsistency,
  verifyLedgerHeadSignature,
  verifyProofBundle,
  verifyProofEnvelope,
  verifyQuorumEnvelope,
  verifySignedEnvelope,
  verifySignedEnvelopeSync,
  verifySignedReceipt,
  verifySnapshotProof,
  verifyTrackingCursor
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

test("append-condition exhaustive conflict checks", async () => {
  const cond = createAppendCondition({
    workspaceId: "ws",
    requiredLedgerHead: "head-expected",
    requiredWorkspaceOrderRoot: "order-expected",
    requiredWorkspaceMembershipRoot: "member-expected",
    requiredOpenIntentState: { exists: false, intentId: "i1" },
    requiredOutcomeState: { exists: false, outcomeId: "o1" },
    expectedCausalityRefs: ["ref-1"]
  });

  await assert.rejects(
    () => assertAppendCondition(cond, { currentHead: { headId: "other" } }),
    /Ledger head/
  );
  await assert.rejects(
    () =>
      assertAppendCondition(cond, {
        currentHead: { headId: "head-expected" },
        workspace: { orderRoot: "wrong", membershipRoot: "member-expected" }
      }),
    /order root/
  );
  await assert.rejects(
    () =>
      assertAppendCondition(cond, {
        currentHead: { headId: "head-expected" },
        workspace: { orderRoot: "order-expected", membershipRoot: "wrong" }
      }),
    /membership root/
  );
  await assert.rejects(
    () =>
      assertAppendCondition(cond, {
        phase: "intent",
        currentHead: { headId: "head-expected" },
        workspace: { orderRoot: "order-expected", membershipRoot: "member-expected" },
        openIntentState: { exists: true, intentId: "i1" }
      }),
    /open-intent/
  );
  await assert.rejects(
    () =>
      assertAppendCondition(cond, {
        phase: "outcome",
        currentHead: { headId: "head-expected" },
        workspace: { orderRoot: "order-expected", membershipRoot: "member-expected" },
        outcomeState: { exists: true, outcomeId: "o1" }
      }),
    /outcome state/
  );
  await assert.rejects(
    () =>
      assertAppendCondition(cond, {
        phase: "outcome",
        currentHead: { headId: "head-expected" },
        workspace: { orderRoot: "order-expected", membershipRoot: "member-expected" },
        outcomeState: { exists: false, outcomeId: "o1" },
        hasCausalityRef: async () => false
      }),
    /unknown causality/
  );
  assert.equal(await assertAppendCondition(null), true);
  assert.equal(
    await assertAppendCondition(cond, {
      phase: "outcome",
      currentHead: { headId: "head-expected" },
      workspace: { orderRoot: "order-expected", membershipRoot: "member-expected" },
      outcomeState: { exists: false, outcomeId: "o1" },
      knownCausalityRefs: new Set(["ref-1"])
    }),
    true
  );
});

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

  // Async failure paths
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

  // Quorum policy invalid configs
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

  // SignedReceipt invalid core fields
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
  const badClaimsRcpt = signEnvelope({
    domain: ENVELOPE_DOMAINS.receipt,
    core: { kind: "k", receiptId: "r1", issuedAt: "2026-06-15T00:00:00.000Z", expiresAt: "", subject: "s", claims: {} },
    signers: [s1]
  });
  assert.equal(
    verifySignedReceipt(badClaimsRcpt, { mode: "single", minSigners: 1, eligibleSigners: [s1.eligible] }).code,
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

  assert.ok(
    verifyLedgerHeadSignature(head, manifest, { signatures: [{ ...sig1, manifestId: "wrong" }] }).failures.some(
      (f) => f.code === "signature_manifest_mismatch"
    )
  );
  assert.ok(
    verifyLedgerHeadSignature(head, manifest, { signatures: [{ ...sig1, manifestHash: "wrong" }] }).failures.some(
      (f) => f.code === "signature_manifest_mismatch"
    )
  );
  assert.ok(
    verifyLedgerHeadSignature(head, manifest, { signatures: [{ ...sig1, algorithm: "ed25519" }] }).failures.some(
      (f) => f.code === "unsupported_signature_algorithm"
    )
  );
  assert.ok(
    verifyLedgerHeadSignature(head, manifest, { signatures: [{ ...sig1, signerId: sNoRole.keyId }] }).failures.some(
      (f) => f.code === "signer_role_missing"
    )
  );
  assert.ok(
    verifyLedgerHeadSignature(head, manifest, { signatures: [{ ...sig1, signedPayloadHash: "wrong" }] }).failures.some(
      (f) => f.code === "bad_signed_head_payload"
    )
  );
  assert.ok(
    verifyLedgerHeadSignature(head, manifest, { signatures: [{ ...sig1, signerId: sRevoked.keyId }] }).failures.some(
      (f) => f.code === "signer_revoked"
    )
  );
  assert.ok(
    verifyLedgerHeadSignature(head, manifest, { signatures: [{ ...sig1, signerId: sWindow.keyId }] }).failures.some(
      (f) => f.code === "signer_not_yet_valid"
    )
  );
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
  assert.ok(
    verifyLedgerHeadSignature(head, manifest, { signatures: [{ ...sig1, signerId: "h-badkey" }] }).failures.some(
      (f) => f.code === "bad_signer_public_key"
    )
  );
  assert.ok(
    verifyLedgerHeadSignature(head, manifest, { signatures: [{ ...sig1, signature: "bad" }] }).failures.some(
      (f) => f.code === "bad_head_signature"
    )
  );
  assert.equal(advanceTrustedHead({ oldHead: head, newHead: head, proof: null }).ok, false);
});

test("BlindCommit, Hash-DAG, and SnapshotProof exhaustive negative branches", () => {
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

  // Wrong payload mode
  assert.equal(
    validateBlindCommitAgainstPolicy({
      commit: validGenesis,
      policy: { ...policy, payloadMode: "structured_fact" },
      existingCommitsByHash: new Map()
    }).failures[0].code,
    "policy_payload_mode_mismatch"
  );
  // Malformed commit
  assert.equal(
    validateBlindCommitAgainstPolicy({ commit: null, policy, existingCommitsByHash: new Map() }).failures[0].code,
    "blind_commit_malformed"
  );
  // Bad fields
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

  // Tampered commitHash & non-genesis missing parent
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

  // Linear second genesis, multi-parent, missing parent, wrong ledger, epoch/seq regression, linear fork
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

  // Wrong envelope commitHash binding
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

  // DAG cycle detection & missing parent & unsorted parents & commitHash mismatch & linear checks
  const cycA = { ...validGenesis, commitHash: "sha256:" + "11".repeat(32), parentHashes: ["sha256:" + "22".repeat(32)] };
  const cycB = { ...validGenesis, commitHash: "sha256:" + "22".repeat(32), parentHashes: ["sha256:" + "11".repeat(32)] };
  const cycRes = verifyDagConsistency({ commits: [cycA, cycB], topologyMode: "hash_dag" });
  assert.equal(cycRes.ok, false);
  assert.ok(cycRes.findings.some((f) => f.code === "dag_cycle_detected"));

  // Missing parent, multiple linear genesis, linear seq skip, unsorted parents, epoch regression in verifyDagConsistency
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

  // DAG missing parent on validateBlindCommitAgainstPolicy + linear fork on append
  const forkChild = createBlindCommit({
    ledgerId: "L1",
    epoch: 1,
    seq: 1,
    parentHashes: [validGenesis.commitHash],
    payloadCid: cid,
    payloadBytes: 4,
    stateRoot: protocolHash("state.commit", { fork: true })
  });
  assert.ok(
    validateBlindCommitAgainstPolicy({
      commit: forkChild,
      policy: linearPolicy,
      existingCommitsByHash: existing
    }).failures.some((f) => f.code === "dag_linear_fork_detected")
  );
  const missingParentCommit = createBlindCommit({
    ledgerId: "L1",
    epoch: 0,
    seq: 1,
    parentHashes: ["sha256:" + "99".repeat(32)],
    payloadCid: cid,
    payloadBytes: 3,
    stateRoot: sr
  });
  assert.ok(
    validateBlindCommitAgainstPolicy({
      commit: missingParentCommit,
      policy: linearPolicy,
      existingCommitsByHash: existing
    }).failures.some((f) => f.code === "dag_missing_parent")
  );
  // Linear seq gap check on append
  const seqGapLinear = createBlindCommit({
    ledgerId: "L1",
    epoch: 1,
    seq: 5,
    parentHashes: [c1.commitHash],
    payloadCid: cid,
    payloadBytes: 3,
    stateRoot: sr
  });
  assert.ok(
    validateBlindCommitAgainstPolicy({
      commit: seqGapLinear,
      policy: linearPolicy,
      existingCommitsByHash: existing
    }).failures.some((f) => f.code === "dag_seq_regression")
  );

  // SnapshotProof negative branches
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
  assert.equal(
    verifySnapshotProof({ ...validSnap, checkpoint: null }, policy).failures[0].code,
    "snapshot_checkpoint_malformed"
  );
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
  assert.ok(
    verifySnapshotProof(validSnap, policy, { deltas: [] }).failures.some((f) => f.code === "snapshot_delta_count_mismatch")
  );
  assert.ok(
    verifySnapshotProof(validSnap, policy, {
      deltas: [{ commitHash: "sha256:" + "ee".repeat(32), payloadCid: cid, seq: 0, epoch: 0 }]
    }).failures.some((f) => f.code === "snapshot_delta_root_mismatch")
  );
  assert.ok(
    verifySnapshotProof({ ...validSnap, deltaInclusionProofs: [] }, policy).failures.some(
      (f) => f.code === "snapshot_delta_inclusion_missing"
    )
  );
  assert.ok(
    verifySnapshotProof(
      {
        ...validSnap,
        ledgerConsistencyProof: { ...validSnap.ledgerConsistencyProof, secondRootHash: "sha256:" + "00".repeat(32) }
      },
      policy
    ).failures.some((f) => f.code === "snapshot_consistency_proof_invalid")
  );
  assert.ok(
    verifySnapshotProof({ ...validSnap, indexTransitionProof: { bad: true } }, policy, {
      verifyIndexProof: () => false
    }).failures.some((f) => f.code === "snapshot_index_proof_invalid")
  );
});

test("ProofEnvelope, ProofBundle, PactiumCore extra getters, and EventLog/StateCommit failure branches", async () => {
  const pactium = createPactium({ storage: createMemoryStoragePort() });
  const env = await pactium.recordOperation({
    operationId: "op-cov",
    workspaceId: "ws-cov",
    extensions: [{ name: "ext.test", critical: false, value: { a: 1 } }]
  });

  // Exercise remaining PactiumCore helpers
  assert.ok(await pactium.protocolCatalog());
  assert.ok(await pactium.hasBlock(String(env.factRef.cid)));
  assert.ok(await pactium.resolveBlock(String(env.factRef.cid)));
  assert.ok(await pactium.readLedgerHead(env.ledgerHead.headId));
  assert.ok(await pactium.readProtocolObject("core:envelope", env.envelopeId));
  assert.ok((await pactium.listProtocolObjectKeys("core:envelope")).length >= 1);
  assert.ok(await pactium.createExtension({ name: "ext.extra", value: { ok: 1 } }));
  assert.ok(await pactium.storeEnvelope(env));
  assert.equal(await pactium.withMutationTransaction(async () => 42), 42);
  assert.equal(hexFromCid(String(env.factRef.cid)).length, 64);
  assert.equal(hexFromCid("bad"), "");

  // ProofEnvelope failure branches
  assert.equal((await verifyProofEnvelope(null)).ok, false);
  assert.ok((await verifyProofEnvelope({ ...env, protocol: "old" })).failures.some((f) => f.code === "protocol_version_mismatch"));
  assert.ok(
    (
      await verifyProofEnvelope({
        ...env,
        extensions: [{ ...env.extensions[0], extensionHash: "sha256:" + "00".repeat(32) }]
      })
    ).failures.some((f) => f.code === "bad_extension_hash")
  );
  assert.ok(
    (
      await verifyProofEnvelope({
        ...env,
        proofRefs: [{ proofType: PACTIUM_PROOF_TYPES.ledgerInclusion, cid: "cid:sha256:" + "00".repeat(32) }]
      })
    ).failures.some((f) => f.code === "missing_proof_material")
  );
  assert.ok(
    (
      await verifyProofEnvelope({
        ...env,
        proofRefs: [{ ...env.proofRefs[0], cid: "cid:sha256:" + "00".repeat(32) }]
      })
    ).failures.some((f) => f.code === "proof_cid_mismatch")
  );
  const sizeWarn = await verifyProofEnvelope(env, { maxProofBytes: 1, failOnProofSizeWarning: false });
  assert.equal(sizeWarn.ok, true);
  assert.ok(sizeWarn.warnings.length > 0);
  const sizeFail = await verifyProofEnvelope(env, { maxProofBytes: 1, failOnProofSizeWarning: true });
  assert.equal(sizeFail.ok, false);
  assert.ok(
    (
      await verifyProofEnvelope(
        { ...env, proofRefs: [{ proofType: "custom.unknown", proof: { a: 1 } }] },
        { requireAllProofs: true }
      )
    ).failures.some((f) => f.code === "missing_proof_verifier")
  );
  assert.ok(
    (
      await verifyProofEnvelope(env, { trustPolicy: PACTIUM_TRUST_POLICIES.trustedManifestRequired })
    ).failures.some((f) => f.code === "missing_trusted_manifest")
  );
  assert.ok(
    (
      await verifyProofEnvelope(env, { trustPolicy: PACTIUM_TRUST_POLICIES.selfCarriedManifest })
    ).failures.some((f) => f.code === "missing_verifier_manifest")
  );

  // ProofBundle negative branches
  const bundle = await pactium.exportProofBundle(env);
  assert.equal((await verifyProofBundle(null)).ok, false);
  assert.equal((await verifyProofBundle({ ...bundle, binaryBase64: "bad!" })).ok, false);
  assert.equal((await verifyProofBundle(bundle, { maxBundleBytes: 4 })).ok, false);
  assert.equal(
    (await verifyProofBundle({ ...bundle, binaryBase64: encodeStandardBase64(utf8Encode("BADMAGIC1234")) })).ok,
    false
  );
  assert.equal(
    (await verifyProofBundle({ ...bundle, binaryBase64: encodeStandardBase64(utf8Encode("PACTIUM1\x00\x01")) })).ok,
    false
  );

  // Default registry consistency verifier
  const reg = createDefaultProofVerifierRegistry();
  const l0 = ledgerLeafHash({ z: 0 });
  const cProof = createLedgerConsistencyProof({ oldHead: { size: 1, rootHash: l0 }, newLeafHashes: [l0] });
  assert.equal(
    reg.get(PACTIUM_PROOF_TYPES.ledgerConsistency)(cProof, {
      oldHead: { size: 1, rootHash: l0 },
      newHead: { size: 1, rootHash: l0 }
    }),
    true
  );

  // Tracking cursor negative checks
  assert.equal(verifyTrackingCursor(null), false);
  const cur = createTrackingCursor({ scope: "workspace", workspaceId: "w", position: 1, headRef: "h1", orderRoot: "r1" });
  assert.equal(verifyTrackingCursor(cur, { head: { headId: "other" } }), false);
  assert.equal(verifyTrackingCursor(cur, { head: { headId: "h1" }, orderRoot: "other" }), false);

  // EventLog & StateCommitStore tamper detection + CAS walk
  const mem = createMemoryStoragePort();
  const cas = createContentAddressedStore({ storage: mem });
  const blk = await cas.put({ x: 1 });
  assert.ok(await cas.get(blk.cid));
  assert.equal((await cas.walk(blk.cid)).count, 1);

  const evLog = createAppendOnlyEventLog({ storage: mem });
  const ev = await evLog.append({ partition: "p", type: "t", payload: { v: 1 } });
  await mem.putProtocolObject("event-log", "partition:p:seq:0", { ...ev, eventHash: "sha256:" + "00".repeat(32) });
  assert.equal((await evLog.verifyPartition("p")).ok, false);

  const scs = createStateCommitStore({
    storage: mem,
    indexEngine: createVerifiableIndexEngine({ storage: mem, domain: "scs-neg" })
  });
  assert.equal((await scs.verifyCommit("missing")).ok, false);

  // Outcome missing intent & terminal outcome exists
  await assert.rejects(() => pactium.appendOperationOutcome({}), /intentId/);
  await assert.rejects(() => pactium.appendOperationOutcome({ intentId: "nope" }), /not found/);
  await assert.rejects(() => pactium.exportProofBundle("missing-env"), /not found/);

  await pactium.close();
});

test("deep edge coverage: bundle CID-only lookup, event-log/state-commit tamper, blind-token & DAG edge errors", async () => {
  const pactium = createPactium({ storage: createMemoryStoragePort() });
  const env = await pactium.recordOperation({ operationId: "op-cid-only", workspaceId: "ws-b" });
  const kp = generateMlDsa87KeyPair(new Uint8Array(32).fill(91));
  const manifest = createVerifierManifest({
    quorum: 1,
    signers: [{ signerId: "self-1", publicKey: encodeStandardBase64(kp.publicKey), roles: ["ledger-head"] }]
  });
  const sig = signLedgerHead(env.ledgerHead, { secretKey: kp.secretKey, signerId: "self-1", manifest });
  const selfEnv = {
    ...env,
    ledgerHead: { ...env.ledgerHead, verifierManifest: manifest, signatures: [sig] }
  };
  assert.equal(
    (await verifyProofEnvelope(selfEnv, { trustPolicy: PACTIUM_TRUST_POLICIES.selfCarriedManifest })).ok,
    true
  );

  // Strip inline proof so verifyProofBundle exercises bundleBlockView.getBlock()
  const cidOnlyEnv = {
    ...env,
    proofRefs: env.proofRefs.map((r) => ({ proofType: r.proofType, cid: r.cid, proofHash: r.proofHash }))
  };
  const cidOnlyBundle = await pactium.exportProofBundle(cidOnlyEnv);
  assert.equal((await verifyProofBundle(cidOnlyBundle)).ok, true);

  // Corrupt one block's payload bytes inside bundle stream to trigger bundle_block_cid_mismatch
  const rawBin = Buffer.from(cidOnlyBundle.binaryBase64, "base64");
  const corrupted = Uint8Array.from(rawBin);
  corrupted[corrupted.byteLength - 1] ^= 0xff;
  const corruptRes = await verifyProofBundle({
    ...cidOnlyBundle,
    binaryBase64: encodeStandardBase64(corrupted)
  });
  assert.equal(corruptRes.ok, false);
  assert.ok(corruptRes.failures.some((f) => f.code === "bundle_block_cid_mismatch"));

  // Truncated bundle record after cid length
  const trunc1 = utf8Encode("PACTIUM1\x00\x00\x00\x20abc");
  assert.ok(
    (await verifyProofBundle({ ...cidOnlyBundle, binaryBase64: encodeStandardBase64(trunc1) })).failures.some(
      (f) => f.code === "truncated_bundle_record"
    )
  );
  // Truncated bundle record after data length
  const trunc2 = Uint8Array.of(
    ...utf8Encode("PACTIUM1"),
    0, 0, 0, 1, 0x61, // cidLen=1, "a"
    0, 0, 0, 10, 0x01 // dataLen=10, only 1 byte
  );
  assert.ok(
    (await verifyProofBundle({ ...cidOnlyBundle, binaryBase64: encodeStandardBase64(trunc2) })).failures.some(
      (f) => f.code === "truncated_bundle_record"
    )
  );

  // Bad inclusion / consistency / index proof inside verifyProofEnvelope
  const badIncProof = { ...env.proofRefs[0].proof, leafHash: "sha256:" + "00".repeat(32) };
  assert.ok(
    (
      await verifyProofEnvelope({
        ...env,
        proofRefs: [{ proofType: PACTIUM_PROOF_TYPES.ledgerInclusion, proof: badIncProof }]
      })
    ).failures.some((f) => f.code === "bad_ledger_inclusion_proof")
  );
  assert.ok(
    (
      await verifyProofEnvelope({
        ...env,
        proofRefs: [{ proofType: PACTIUM_PROOF_TYPES.ledgerConsistency, proof: { proofType: PACTIUM_PROOF_TYPES.ledgerConsistency } }]
      })
    ).failures.some((f) => f.code === "bad_ledger_consistency")
  );
  assert.ok(
    (
      await verifyProofEnvelope({
        ...env,
        proofRefs: [{ proofType: PACTIUM_PROOF_TYPES.indexMembership, proof: { proofType: PACTIUM_PROOF_TYPES.indexMembership } }]
      })
    ).failures.some((f) => f.code === "bad_index_proof")
  );

  // EventLog & StateCommitStore deep tamper branches
  const mem = createMemoryStoragePort();
  const evLog = createAppendOnlyEventLog({ storage: mem });
  assert.equal(await evLog.getEventById("none"), null);
  const e0 = await evLog.append({ partition: "p2", type: "t", payload: 1 });
  const e1 = await evLog.append({ partition: "p2", type: "t", payload: 2 });
  // Prev hash mismatch
  await mem.putProtocolObject("event-log", "partition:p2:seq:1", { ...e1, prevHash: "wrong" });
  assert.equal((await evLog.verifyPartition("p2")).error, "prev_hash_mismatch_at_1");
  // Restore e1, break tail hash
  await mem.putProtocolObject("event-log", "partition:p2:seq:1", e1);
  await mem.putProtocolObject("event-log", "partition:p2:meta", { count: 2, tailHash: "wrong" });
  assert.equal((await evLog.verifyPartition("p2")).error, "tail_hash_mismatch");
  // Missing event
  await mem.deleteProtocolObject("event-log", "partition:p2:seq:0");
  assert.equal((await evLog.verifyPartition("p2")).error, "missing_event_at_0");

  const mem2 = createMemoryStoragePort();
  const scs = createStateCommitStore({
    storage: mem2,
    indexEngine: createVerifiableIndexEngine({ storage: mem2, domain: "scs2" })
  });
  const cmt = await scs.commitMutations({ namespace: "n", mutations: [{ key: "k", value: 1 }] });
  // Tamper commit details -> commit_details_hash_mismatch
  await mem2.putProtocolObject("state-commit", cmt.commitId, { ...cmt, mutations: [{ key: "k", value: 999 }] });
  assert.equal((await scs.verifyCommit(cmt.commitId)).error, "commit_details_hash_mismatch");
  // Tamper nextRoot -> commit_event_mismatch
  await mem2.putProtocolObject("state-commit", cmt.commitId, { ...cmt, nextRoot: "cid:sha256:" + "00".repeat(32) });
  assert.equal((await scs.verifyCommit(cmt.commitId)).error, "commit_event_mismatch");
  // Delete event -> commit_event_missing
  await mem2.putProtocolObject("state-commit", cmt.commitId, cmt);
  await mem2.deleteProtocolObject("state-event-log", `event:${cmt.eventId}`);
  assert.equal((await scs.verifyCommit(cmt.commitId)).error, "commit_event_missing");

  // Blind token input guards
  assert.throws(() => deriveEpochAuthKey({ epochSecret: new Uint8Array(4), ledgerId: "a", epoch: 0 }), TypeError);
  assert.throws(() => deriveEpochAuthKey({ epochSecret: new Uint8Array(32), ledgerId: "", epoch: 0 }), TypeError);
  assert.throws(() => deriveEpochAuthKey({ epochSecret: new Uint8Array(32), ledgerId: "a", epoch: -1 }), RangeError);
  assert.throws(() => deriveEpochBlindToken({ ledgerId: "a", epoch: 0, stateRoot: "sha256:" + "00".repeat(32) }), TypeError);
  assert.throws(
    () => deriveEpochBlindToken({ epochAuthKey: new Uint8Array(4), ledgerId: "a", epoch: 0, stateRoot: "sr" }),
    TypeError
  );
  assert.throws(
    () => deriveEpochBlindToken({ epochAuthKey: new Uint8Array(32), ledgerId: "a", epoch: 0, stateRoot: "" }),
    TypeError
  );

  // DAG verifyDagConsistency: epoch regression, hash_dag seq regression, missing trusted ancestor (disconnected cycle)
  const cid = cidForBytes(utf8Encode("x"));
  const sr = protocolHash("state.commit", { k: 1 });
  const g = createBlindCommit({ ledgerId: "L", epoch: 0, seq: 0, parentHashes: [], payloadCid: cid, payloadBytes: 1, stateRoot: sr });
  const pHigh = createBlindCommit({ ledgerId: "L", epoch: 2, seq: 1, parentHashes: [g.commitHash], payloadCid: cid, payloadBytes: 1, stateRoot: sr });
  const cReg = createBlindCommit({ ledgerId: "L", epoch: 1, seq: 1, parentHashes: [pHigh.commitHash], payloadCid: cid, payloadBytes: 1, stateRoot: sr });
  const regDag = verifyDagConsistency({ commits: [g, pHigh, cReg], topologyMode: "hash_dag" });
  assert.ok(regDag.findings.some((f) => f.code === "dag_epoch_regression"));
  assert.ok(regDag.findings.some((f) => f.code === "dag_seq_regression"));

  // signEnvelope input guards
  const s1 = makeSigner("sg1", 92);
  assert.throws(() => signEnvelope({ domain: ENVELOPE_DOMAINS.envelope, core: null, signers: [s1] }));
  assert.throws(() => signEnvelope({ domain: ENVELOPE_DOMAINS.envelope, core: {}, signers: [s1, s1, s1, s1, s1] }));
  assert.throws(() =>
    signEnvelope({ domain: ENVELOPE_DOMAINS.envelope, core: {}, signers: [{ ...s1, keyId: "!" }] })
  );
  assert.throws(() =>
    signEnvelope({ domain: ENVELOPE_DOMAINS.envelope, core: {}, signers: [{ ...s1, publicKey: new Uint8Array(4) }] })
  );

  // Additional branch coverage: blind-token async errors, repair planner all actions, snapshot empty deltas, tracking cursor gaps
  const {
    createRepairPlanner,
    deriveEpochAuthKeyAsync,
    deriveEpochBlindTokenAsync,
    verifyEpochBlindTokenAsync,
    advanceTo,
    covers,
    samePositionAs
  } = await import("../../dist/index.js");

  await assert.rejects(() => deriveEpochAuthKeyAsync({ epochSecret: new Uint8Array(2), ledgerId: "a", epoch: 0 }));
  await assert.rejects(() =>
    deriveEpochBlindTokenAsync({ epochAuthKey: new Uint8Array(32), ledgerId: "a", epoch: 0, stateRoot: "" })
  );
  assert.equal(
    (await verifyEpochBlindTokenAsync({ token: null, epochAuthKey: new Uint8Array(4), expectedLedgerId: "a", expectedEpoch: 0 })).code,
    "blind_token_key_invalid"
  );
  assert.equal(
    (await verifyEpochBlindTokenAsync({ token: { v: 99 }, epochAuthKey: new Uint8Array(32), expectedLedgerId: "a", expectedEpoch: 0 })).code,
    "blind_token_version_invalid"
  );

  const rp = createRepairPlanner();
  const planActions = rp.plan([
    { code: "intent_missing" },
    { code: "missing_proof_material" },
    { code: "signature_invalid" },
    { code: "idempotency_conflict" },
    { code: "bad_index" },
    { code: "unsupported_critical_extension" },
    { code: "completely_unknown_code" }
  ]).tasks.map((t) => t.action);
  assert.deepEqual(planActions, [
    "resume-open-intent",
    "restore-missing-proof-material",
    "request-host-evidence",
    "manual-conflict-resolution",
    "rebuild-derived-index",
    "install-verifier-support",
    "manual-investigation"
  ]);

  // Tracking cursor binary search left/right branches + advanceTo with gaps
  const gapCur = createTrackingCursor({ scope: "ledger", position: 10, gaps: [2, 5, 8] });
  assert.equal(covers(gapCur, 1), true);
  assert.equal(covers(gapCur, 2), false);
  assert.equal(covers(gapCur, 5), false);
  assert.equal(covers(gapCur, 8), false);
  assert.equal(covers(gapCur, 9), true);
  assert.equal(covers(gapCur, 10), false);
  const advCur = advanceTo(gapCur, 12, { gaps: [10, 11], headRef: "h-new" });
  assert.equal(samePositionAs(advCur, advCur), true);
  assert.equal(verifyTrackingCursor({ ...advCur, scope: "invalid" }), false);
  assert.equal(verifyTrackingCursor({ ...advCur, position: -1 }), false);

  // Snapshot with 0 deltas + >4 deltas (sampling 3 indices) + invalid delta inclusion proof
  const l0 = ledgerLeafHash({ d: 0 });
  const l1 = ledgerLeafHash({ d: 1 });
  const s1Policy = createBlindCommitmentPolicy({
    policyId: "p-snap-edge",
    quorumPolicy: { mode: "single", minSigners: 1, eligibleSigners: [s1.eligible] }
  });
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
  assert.equal(verifySnapshotProof(emptySnap, s1Policy).ok, true);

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
  assert.equal(verifySnapshotProof(sixSnap, s1Policy, { deltas: sixDeltas }).ok, true);
  assert.ok(
    verifySnapshotProof(
      {
        ...sixSnap,
        deltaInclusionProofs: [{ ...sixSnap.deltaInclusionProofs[0], leafHash: "sha256:" + "00".repeat(32) }]
      },
      s1Policy
    ).failures.some((f) => f.code === "snapshot_delta_inclusion_invalid")
  );

  await pactium.close();
});
