import assert from "node:assert/strict";
import test from "node:test";

import {
  ENVELOPE_DOMAINS,
  EnvelopeCryptoError,
  PACTIUM_SIGNATURE_ALGORITHM,
  advanceTrustedHead,
  createLedgerConsistencyProof,
  createSignedReceipt,
  createVerifierManifest,
  encodeMlDsa87PublicKeyToSpki,
  encodeMlDsa87SeedToPkcs8,
  encodeStandardBase64,
  extractEnvelopeCore,
  extractRawMlDsa87PublicKeyFromSpki,
  generateMlDsa87KeyPair,
  ledgerLeafHash,
  normalizeEnvelopeDomain,
  signEnvelope,
  signLedgerHead,
  signMlDsa87,
  utf8Encode,
  verifyLedgerHeadSignature,
  verifyMlDsa87,
  verifyQuorumEnvelope,
  verifySignedEnvelope,
  verifySignedEnvelopeSync,
  verifySignedReceipt
} from "../../dist/index.js";

function makeSigner(keyId, seedByte, roles = ["member"], extra = {}) {
  const seed = new Uint8Array(32).fill(seedByte);
  const kp = generateMlDsa87KeyPair(seed);
  return {
    keyId,
    publicKey: kp.publicKey,
    secretKey: kp.secretKey,
    seed,
    eligible: {
      keyId,
      alg: PACTIUM_SIGNATURE_ALGORITHM,
      pubkey: encodeStandardBase64(kp.publicKey),
      roles,
      ...extra
    }
  };
}

test("ML-DSA-87 primitives, SPKI/PKCS8 DER helpers, and error guards", () => {
  const randomKp = generateMlDsa87KeyPair();
  const msg = utf8Encode("pactium.v1.message");
  const sig = signMlDsa87(msg, randomKp.secretKey);
  assert.equal(verifyMlDsa87(randomKp.publicKey, msg, sig), true);
  assert.equal(verifyMlDsa87(randomKp.publicKey, utf8Encode("tampered"), sig), false);
  assert.equal(verifyMlDsa87(new Uint8Array(10), msg, sig), false);
  assert.equal(verifyMlDsa87(randomKp.publicKey, msg, new Uint8Array(10)), false);

  const spki = encodeMlDsa87PublicKeyToSpki(randomKp.publicKey);
  const raw = extractRawMlDsa87PublicKeyFromSpki(spki);
  assert.deepEqual(raw, randomKp.publicKey);

  const seed = new Uint8Array(32).fill(5);
  const pkcs8 = encodeMlDsa87SeedToPkcs8(seed);
  assert.equal(pkcs8.byteLength, 54);

  assert.throws(() => generateMlDsa87KeyPair(new Uint8Array(4)), EnvelopeCryptoError);
  assert.throws(() => signMlDsa87(msg, new Uint8Array(10)), EnvelopeCryptoError);
  assert.throws(() => signMlDsa87(new Uint8Array(300_000), randomKp.secretKey), EnvelopeCryptoError);
  assert.throws(() => encodeMlDsa87PublicKeyToSpki(new Uint8Array(10)), EnvelopeCryptoError);
  assert.throws(() => extractRawMlDsa87PublicKeyFromSpki(new Uint8Array(10)), EnvelopeCryptoError);
  assert.throws(() => encodeMlDsa87SeedToPkcs8(new Uint8Array(10)), EnvelopeCryptoError);
});

test("SignedEnvelope, Quorum modes (single/roles/threshold), validity windows, and SignedReceipt", async () => {
  const s1 = makeSigner("k-1", 1, ["admin", "member"], {
    validFrom: "2026-01-01T00:00:00.000Z",
    validTo: "2027-01-01T00:00:00.000Z"
  });
  const s2 = makeSigner("k-2", 2, ["auditor", "member"]);
  const s3 = makeSigner("k-3", 3, ["member"], { revokedAt: "2026-06-01T00:00:00.000Z" });

  assert.equal(normalizeEnvelopeDomain("pactium.v1.custom"), "pactium.v1.custom\0");
  assert.equal(normalizeEnvelopeDomain("pactium.v1.custom\0"), "pactium.v1.custom\0");
  assert.throws(() => normalizeEnvelopeDomain(""), EnvelopeCryptoError);
  assert.throws(() => normalizeEnvelopeDomain("BAD UPPER"), EnvelopeCryptoError);
  assert.throws(() => extractEnvelopeCore("not-obj"), EnvelopeCryptoError);

  const env = signEnvelope({
    domain: ENVELOPE_DOMAINS.envelope,
    core: { action: "approve", createdAt: "2026-06-15T00:00:00.000Z", seq: 7 },
    signers: [s1, s2],
    deterministic: true
  });

  // Sync & Async verification
  const syncOk = verifySignedEnvelopeSync(env, {
    domain: ENVELOPE_DOMAINS.envelope,
    allowedCoreKeys: ["v", "cryptoSuite", "action", "createdAt", "seq"],
    resolvePinnedSigner: ({ keyId }) => [s1.eligible, s2.eligible].find((e) => e.keyId === keyId)
  });
  assert.equal(syncOk.ok, true);
  assert.equal(syncOk.verifiedSignatures.length, 2);

  const asyncOk = await verifySignedEnvelope(env, {
    domain: ENVELOPE_DOMAINS.envelope,
    resolvePinnedSigner: async ({ keyId }) => [s1.eligible, s2.eligible].find((e) => e.keyId === keyId)
  });
  assert.equal(asyncOk.ok, true);

  // Unknown core key fails closed
  const unknownField = verifySignedEnvelopeSync(env, {
    domain: ENVELOPE_DOMAINS.envelope,
    allowedCoreKeys: ["v", "cryptoSuite", "action"],
    resolvePinnedSigner: ({ keyId }) => [s1.eligible, s2.eligible].find((e) => e.keyId === keyId)
  });
  assert.equal(unknownField.ok, false);
  assert.equal(unknownField.code, "envelope_unknown_core_field");

  // Rotation overlap: requireAllEntriesPinned=false accepts when at least 1 pinned signer verifies
  const overlapOk = verifySignedEnvelopeSync(env, {
    domain: ENVELOPE_DOMAINS.envelope,
    requireAllEntriesPinned: false,
    resolvePinnedSigner: ({ keyId }) => (keyId === "k-1" ? s1.eligible : null)
  });
  assert.equal(overlapOk.ok, true);
  assert.equal(overlapOk.verifiedSignatures.length, 1);

  // Validity window & revocation checks
  const notYetValid = verifySignedEnvelopeSync(env, {
    domain: ENVELOPE_DOMAINS.envelope,
    at: "2025-01-01T00:00:00.000Z",
    resolvePinnedSigner: ({ keyId }) => [s1.eligible, s2.eligible].find((e) => e.keyId === keyId)
  });
  assert.equal(notYetValid.ok, false);
  assert.equal(notYetValid.code, "signer_not_yet_valid");

  const expired = verifySignedEnvelopeSync(env, {
    domain: ENVELOPE_DOMAINS.envelope,
    at: "2028-01-01T00:00:00.000Z",
    resolvePinnedSigner: ({ keyId }) => [s1.eligible, s2.eligible].find((e) => e.keyId === keyId)
  });
  assert.equal(expired.ok, false);
  assert.equal(expired.code, "signer_expired");

  const revokedEnv = signEnvelope({
    domain: ENVELOPE_DOMAINS.envelope,
    core: { createdAt: "2026-06-15T00:00:00.000Z", x: 1 },
    signers: [s3]
  });
  const revokedRes = verifyQuorumEnvelope(
    revokedEnv,
    { mode: "single", minSigners: 1, eligibleSigners: [s3.eligible] },
    { domain: ENVELOPE_DOMAINS.envelope }
  );
  assert.equal(revokedRes.ok, false);
  assert.equal(revokedRes.code, "signer_revoked");

  // Quorum missing role
  const missingRole = verifyQuorumEnvelope(
    env,
    {
      mode: "roles",
      minSigners: 2,
      requiredRoles: ["admin", "security-officer"],
      eligibleSigners: [s1.eligible, s2.eligible]
    },
    { domain: ENVELOPE_DOMAINS.envelope }
  );
  assert.equal(missingRole.ok, false);
  assert.equal(missingRole.code, "quorum_required_role_missing");

  // Duplicate signer entry rejected
  const dupSig = { ...env, signatures: [env.signatures[0], env.signatures[0]] };
  const dupRes = verifySignedEnvelopeSync(dupSig, {
    domain: ENVELOPE_DOMAINS.envelope,
    resolvePinnedSigner: () => s1.eligible
  });
  assert.equal(dupRes.ok, false);
  assert.equal(dupRes.code, "duplicate_signature_key");

  // SignedReceipt kind mismatch & valid
  const receipt = createSignedReceipt({
    kind: "op.done",
    receiptId: "r-1",
    issuedAt: "2026-06-15T00:00:00.000Z",
    subject: "task-1",
    claims: { ok: true },
    signers: [s1]
  });
  const badKind = verifySignedReceipt(
    receipt,
    { mode: "single", minSigners: 1, eligibleSigners: [s1.eligible] },
    { expectedKind: "other.kind" }
  );
  assert.equal(badKind.ok, false);
  assert.equal(badKind.code, "receipt_kind_mismatch");

  // signEnvelope invalid counts
  assert.throws(() => signEnvelope({ domain: "pactium.v1.e", core: {}, signers: [] }), EnvelopeCryptoError);
  assert.throws(
    () => signEnvelope({ domain: "pactium.v1.e", core: {}, signers: [s1, s1] }),
    EnvelopeCryptoError
  );
});

test("ML-DSA-87 Ledger Head signing, verifier manifest, and advanceTrustedHead", () => {
  const s1 = makeSigner("head-1", 11, ["ledger-head"], {
    validFrom: "2026-01-01T00:00:00.000Z",
    validTo: "2027-12-31T23:59:59.000Z"
  });
  const s2 = makeSigner("head-2", 12, ["ledger-head"]);
  const manifest = createVerifierManifest({
    quorum: 2,
    signers: [
      { signerId: s1.keyId, publicKey: s1.eligible.pubkey, roles: ["ledger-head"], validFrom: "2026-01-01T00:00:00.000Z", validTo: "2027-12-31T23:59:59.000Z" },
      { signerId: s2.keyId, publicKey: s2.eligible.pubkey, roles: ["ledger-head"] }
    ]
  });

  const l0 = ledgerLeafHash({ idx: 0 });
  const l1 = ledgerLeafHash({ idx: 1 });
  const oldHead = { size: 1, rootHash: l0, root: l0, headId: "h-1", createdAt: "2026-06-15T00:00:00.000Z" };
  const proof = createLedgerConsistencyProof({ oldHead, newLeafHashes: [l0, l1] });
  const newHead = {
    size: 2,
    rootHash: proof.secondRootHash,
    root: proof.secondRootHash,
    headId: "h-2",
    previousHeadId: "h-1",
    createdAt: "2026-06-15T00:01:00.000Z"
  };

  const sig1 = signLedgerHead(newHead, { secretKey: s1.secretKey, signerId: s1.keyId, manifest });
  const sig2 = signLedgerHead(newHead, { secretKey: s2.secretKey, signerId: s2.keyId, manifest });

  const verified = verifyLedgerHeadSignature(newHead, manifest, { signatures: [sig1, sig2] });
  assert.equal(verified.ok, true);
  assert.equal(verified.accepted, 2);

  // Trusted head advance with manifest vs consistency-only
  const trustedAdv = advanceTrustedHead({
    oldHead,
    newHead,
    proof,
    trustedManifest: manifest,
    signatures: [sig1, sig2]
  });
  assert.equal(trustedAdv.ok, true);
  assert.equal(trustedAdv.trustStoreType, "pactium.trusted-head-store");

  const consistencyOnly = advanceTrustedHead({ oldHead, newHead, proof });
  assert.equal(consistencyOnly.ok, true);
  assert.equal(consistencyOnly.consistencyOnly, true);
  assert.equal(consistencyOnly.trusted, false);

  // Insufficient quorum rejected
  const insufficient = verifyLedgerHeadSignature(newHead, manifest, { signatures: [sig1] });
  assert.equal(insufficient.ok, false);
  assert.ok(insufficient.failures.some((f) => f.code === "manifest_quorum_not_met"));

  // Unknown signer & duplicate signer rejected
  const bad = verifyLedgerHeadSignature(newHead, manifest, {
    signatures: [sig1, sig1, { ...sig2, signerId: "unknown" }]
  });
  assert.equal(bad.ok, false);
  assert.ok(bad.failures.some((f) => f.code === "duplicate_signature_signer"));
  assert.ok(bad.failures.some((f) => f.code === "unknown_signer"));
});
