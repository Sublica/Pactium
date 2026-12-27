import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  ENVELOPE_DOMAINS,
  PACTIUM_PROTOCOL,
  PACTIUM_SIGNATURE_ALGORITHM,
  bytesToHex,
  canonicalString,
  cborDecode,
  cborEncode,
  combineShares,
  createBlindCommitmentPolicy,
  deriveEpochAuthKey,
  deriveEpochAuthKeyAsync,
  deriveEpochBlindToken,
  deriveEpochBlindTokenAsync,
  encodeEnvelopeSigningInput,
  encodeMlDsa87PublicKeyToSpki,
  generateMlDsa87KeyPair,
  hashBytes,
  hexToBytes,
  hkdfSha256Async,
  hmacSha256Async,
  parseStrictCanonicalJson,
  sha256Async,
  splitSecret,
  utf8Encode,
  validateBlindCommitAgainstPolicy,
  verifyDagConsistency,
  verifyEpochBlindToken,
  verifyEpochBlindTokenAsync,
  verifyQuorumEnvelope,
  verifyShareCommitment,
  verifySignedEnvelope,
  verifySignedReceipt,
  verifySnapshotProof
} from "../../dist/index.js";

const REPO_ROOT = path.resolve(fileURLToPath(new URL("../..", import.meta.url)));
const SRC_ROOT = path.join(REPO_ROOT, "src");
const VECTORS_DIR = path.join(REPO_ROOT, "vectors", "v1");

async function listFiles(dir) {
  const entries = await fs.readdir(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) files.push(...(await listFiles(abs)));
    else if (entry.isFile()) files.push(abs);
  }
  return files;
}

async function readVector(name) {
  return JSON.parse(await fs.readFile(path.join(VECTORS_DIR, name), "utf8"));
}

test("architecture firewall: zero node:* imports, zero Buffer, zero host business vocabulary in core src/", async () => {
  const allSrcFiles = (await listFiles(SRC_ROOT)).filter((f) => f.endsWith(".ts"));
  const allowedNodeFiles = new Set(["src/storage/node-sqlite.ts", "src/http.ts"]);

  for (const abs of allSrcFiles) {
    const rel = path.relative(REPO_ROOT, abs).split(path.sep).join("/");
    const text = await fs.readFile(abs, "utf8");

    assert.equal(
      /\b(?:meshrix|badtower)\b/i.test(text),
      false,
      `Host product vocabulary leaked into ${rel}`
    );

    if (!allowedNodeFiles.has(rel)) {
      assert.equal(
        /from\s+["']node:/.test(text),
        false,
        `Core file ${rel} must not import node:* modules`
      );
      assert.equal(
        /\bBuffer\./.test(text),
        false,
        `Core file ${rel} must not reference Node Buffer`
      );
    }
  }
});

test("golden vectors: vectors/v1/canonical-jcs.json", async () => {
  const vec = await readVector("canonical-jcs.json");
  assert.equal(vec.protocol, PACTIUM_PROTOCOL);

  for (const c of vec.cases) {
    const actual = c.rawJson
      ? canonicalString(parseStrictCanonicalJson(c.rawJson))
      : canonicalString(c.input);
    assert.equal(actual, c.expectedCanonical, `JCS mismatch for ${c.name}`);
    assert.equal(bytesToHex(utf8Encode(actual)), c.expectedUtf8Hex);
    assert.equal(hashBytes(utf8Encode(actual)), c.expectedSha256);
    assert.equal(bytesToHex(await sha256Async(utf8Encode(actual))), c.expectedSha256);
  }

  for (const bad of vec.invalidRawJsonCases) {
    assert.throws(
      () => parseStrictCanonicalJson(bad.rawJson),
      (err) => err?.code === bad.expectedErrorCode,
      `Expected ${bad.expectedErrorCode} for ${bad.name}`
    );
  }
});

test("golden vectors: vectors/v1/canonical-cbor.json", async () => {
  const vec = await readVector("canonical-cbor.json");
  assert.equal(vec.protocol, PACTIUM_PROTOCOL);

  for (const c of vec.cases) {
    const raw = hexToBytes(c.encodedHex);
    const decoded = cborDecode(raw);
    assert.equal(bytesToHex(cborEncode(decoded)), c.encodedHex, `CBOR roundtrip failed: ${c.name}`);
    if (c.jsonValue !== undefined) {
      assert.equal(bytesToHex(cborEncode(c.jsonValue)), c.encodedHex);
    }
  }

  for (const bad of vec.invalidHexCases) {
    assert.throws(
      () => cborDecode(hexToBytes(bad.hex)),
      (err) => err?.code === bad.expectedErrorCode,
      `Expected ${bad.expectedErrorCode} for ${bad.name}`
    );
  }
});

test("golden vectors: vectors/v1/signed-envelope.json", async () => {
  const vec = await readVector("signed-envelope.json");
  const eligibleSigners = vec.signers.map((s) => {
    const kp = generateMlDsa87KeyPair(hexToBytes(s.seedHex));
    const spki = encodeMlDsa87PublicKeyToSpki(kp.publicKey);
    assert.equal(hashBytes(spki), s.spkiSha256);
    return {
      keyId: s.keyId,
      alg: PACTIUM_SIGNATURE_ALGORITHM,
      pubkey: s.pubkeyBase64,
      roles: s.roles,
      validFrom: s.validFrom,
      validTo: s.validTo
    };
  });

  // Single envelope
  const singleIn = encodeEnvelopeSigningInput(vec.singleEnvelope.domain, vec.singleEnvelope.envelope);
  assert.equal(singleIn.canonicalCoreJson, vec.singleEnvelope.canonicalCoreJson);
  assert.equal(bytesToHex(singleIn.signingInput), vec.singleEnvelope.signingInputHex);
  const singleVerify = verifyQuorumEnvelope(
    vec.singleEnvelope.envelope,
    { mode: "single", minSigners: 1, eligibleSigners },
    { domain: vec.singleEnvelope.domain }
  );
  assert.equal(singleVerify.ok, true);

  // Async verifySignedEnvelope parity
  const asyncVerify = await verifySignedEnvelope(vec.singleEnvelope.envelope, {
    domain: vec.singleEnvelope.domain,
    resolvePinnedSigner: async ({ keyId }) => eligibleSigners.find((s) => s.keyId === keyId)
  });
  assert.equal(asyncVerify.ok, true);

  // Roles & Threshold quorum envelope
  const rolesVerify = verifyQuorumEnvelope(
    vec.quorumEnvelope.envelope,
    { ...vec.quorumEnvelope.rolesPolicy, eligibleSigners },
    { domain: vec.quorumEnvelope.domain }
  );
  assert.equal(rolesVerify.ok, true);
  const thresholdVerify = verifyQuorumEnvelope(
    vec.quorumEnvelope.envelope,
    { ...vec.quorumEnvelope.thresholdPolicy, eligibleSigners },
    { domain: vec.quorumEnvelope.domain }
  );
  assert.equal(thresholdVerify.ok, true);

  // SignedReceipt
  const rcptOk = verifySignedReceipt(
    vec.signedReceipt.receipt,
    { mode: "threshold", minSigners: 2, eligibleSigners },
    { expectedKind: "quorum.approval", now: vec.signedReceipt.verifyNow }
  );
  assert.equal(rcptOk.ok, true);
  const rcptExp = verifySignedReceipt(
    vec.signedReceipt.receipt,
    { mode: "threshold", minSigners: 2, eligibleSigners },
    { now: vec.signedReceipt.expiredNow }
  );
  assert.equal(rcptExp.ok, false);
  assert.equal(rcptExp.code, "receipt_expired");

  // Tampered & wrong domain
  const tampered = verifyQuorumEnvelope(
    { ...vec.singleEnvelope.envelope, epoch: 999 },
    { mode: "single", minSigners: 1, eligibleSigners },
    { domain: ENVELOPE_DOMAINS.envelope }
  );
  assert.equal(tampered.ok, false);
  assert.equal(tampered.code, "signature_invalid");
});

test("golden vectors: vectors/v1/mpc-shamir-and-blind-token.json + WebCrypto async parity", async () => {
  const vec = await readVector("mpc-shamir-and-blind-token.json");

  for (const key of ["case2of3", "case3of5"]) {
    const c = vec.shamir[key];
    const secret = hexToBytes(c.secretHex);
    const rebuilt = splitSecret(secret, {
      threshold: c.split.threshold,
      totalShares: c.split.totalShares,
      deterministicEntropy: hexToBytes(c.deterministicEntropyHex)
    });
    assert.equal(rebuilt.commitmentRoot, c.split.commitmentRoot);
    assert.equal(rebuilt.secretCommitment, c.split.secretCommitment);
    for (const share of c.split.shares) {
      assert.equal(verifyShareCommitment(share, c.split.commitmentRoot), true);
    }
    const subset = c.split.shares.slice(0, c.split.threshold);
    const recovered = combineShares(subset, {
      expectedCommitmentRoot: c.split.commitmentRoot,
      expectedSecretCommitment: c.split.secretCommitment,
      secretSaltBase64: c.split.secretSaltBase64
    });
    assert.equal(bytesToHex(recovered), c.secretHex);
  }

  // Blind write token sync + WebCrypto async parity
  const bt = vec.blindWriteToken;
  const epochSecret = hexToBytes(bt.epochSecretHex);
  const syncKey = deriveEpochAuthKey({ epochSecret, ledgerId: bt.ledgerId, epoch: bt.epoch });
  const asyncKey = await deriveEpochAuthKeyAsync({ epochSecret, ledgerId: bt.ledgerId, epoch: bt.epoch });
  assert.equal(bytesToHex(syncKey), bt.epochAuthKeyHex);
  assert.equal(bytesToHex(asyncKey), bt.epochAuthKeyHex);

  const syncToken = deriveEpochBlindToken({
    epochAuthKey: syncKey,
    ledgerId: bt.ledgerId,
    epoch: bt.epoch,
    stateRoot: bt.stateRoot,
    payloadCid: bt.payloadCid,
    nonce: bt.nonce
  });
  const asyncToken = await deriveEpochBlindTokenAsync({
    epochSecret,
    ledgerId: bt.ledgerId,
    epoch: bt.epoch,
    stateRoot: bt.stateRoot,
    payloadCid: bt.payloadCid,
    nonce: bt.nonce
  });
  assert.deepEqual(syncToken, bt.token);
  assert.deepEqual(asyncToken, bt.token);

  assert.equal(
    verifyEpochBlindToken({
      token: bt.token,
      epochAuthKey: syncKey,
      expectedLedgerId: bt.ledgerId,
      expectedEpoch: bt.epoch,
      expectedStateRoot: bt.stateRoot,
      expectedPayloadCid: bt.payloadCid
    }).ok,
    true
  );
  assert.equal(
    (
      await verifyEpochBlindTokenAsync({
        token: bt.token,
        epochAuthKey: asyncKey,
        expectedLedgerId: bt.ledgerId,
        expectedEpoch: bt.epoch,
        expectedStateRoot: bt.stateRoot,
        expectedPayloadCid: bt.payloadCid
      })
    ).ok,
    true
  );

  // Direct WebCrypto hkdf/hmac parity sanity check
  const hkdfOut = await hkdfSha256Async(epochSecret, utf8Encode("s"), utf8Encode("i"), 32);
  assert.equal(hkdfOut.byteLength, 32);
  const hmacOut = await hmacSha256Async(syncKey, utf8Encode("data"));
  assert.equal(hmacOut.byteLength, 32);
});

test("golden vectors: vectors/v1/hash-dag-and-blind-commit.json & snapshot-proof.json", async () => {
  const sigVec = await readVector("signed-envelope.json");
  const dagVec = await readVector("hash-dag-and-blind-commit.json");
  const snapVec = await readVector("snapshot-proof.json");

  const eligibleSigners = sigVec.signers.map((s) => ({
    keyId: s.keyId,
    alg: PACTIUM_SIGNATURE_ALGORITHM,
    pubkey: s.pubkeyBase64,
    roles: s.roles,
    validFrom: s.validFrom,
    validTo: s.validTo
  }));
  const policy = createBlindCommitmentPolicy({
    policyId: "policy-v1-vector-test",
    topologyMode: "hash_dag",
    quorumPolicy: { mode: "threshold", minSigners: 2, eligibleSigners },
    blindCommitment: { maxPayloadBytes: 65_536, minPayloadBytes: 1 }
  });

  const { genesis, branchA, branchB, mergeCommit } = dagVec.commits;
  const epochAuthKey = hexToBytes(dagVec.epoch0AuthKeyHex);
  const existing = new Map();
  for (const c of [genesis, branchA, branchB, mergeCommit]) {
    const res = validateBlindCommitAgainstPolicy({
      commit: c,
      policy,
      existingCommitsByHash: existing,
      epochAuthKey
    });
    assert.equal(res.ok, true);
    existing.set(c.commitHash, c);
  }

  const dagOk = verifyDagConsistency({
    commits: [genesis, branchA, branchB, mergeCommit],
    topologyMode: "hash_dag",
    trustedHeadHashes: [branchA.commitHash]
  });
  assert.equal(dagOk.ok, true);
  assert.deepEqual(dagOk.heads, dagVec.expectedHeads);

  const splitView = verifyDagConsistency({
    commits: [genesis, branchB],
    topologyMode: "hash_dag",
    trustedHeadHashes: dagVec.splitViewAttack.trustedHeadHashes
  });
  assert.equal(splitView.ok, false);
  assert.ok(splitView.findings.some((f) => f.code === dagVec.splitViewAttack.expectedFindingCode));

  const snapOk = verifySnapshotProof(snapVec.snapshotProof, policy, {
    expectedPrevStateRoot: snapVec.expectedPrevStateRoot,
    deltas: snapVec.deltas
  });
  assert.equal(snapOk.ok, true);

  const anchoredSnapVec = await readVector("snapshot-proof-ledger-anchored.json");
  const anchoredSnapOk = verifySnapshotProof(anchoredSnapVec.snapshotProof, policy, {
    expectedPrevStateRoot: anchoredSnapVec.expectedPrevStateRoot,
    expectedPrevLedgerHead: anchoredSnapVec.snapshotProof.prevLedgerHead,
    expectedNextLedgerHead: anchoredSnapVec.snapshotProof.nextLedgerHead,
    requireSignedLedgerHeads: true,
    deltas: anchoredSnapVec.deltas
  });
  assert.equal(anchoredSnapOk.ok, true);
});
