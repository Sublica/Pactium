#!/usr/bin/env node
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { cborDecode, cborEncode } from "../dist/canonical/cbor.js";
import { canonicalString, parseStrictCanonicalJson } from "../dist/canonical/jcs.js";
import { createBlindCommitmentPolicy } from "../dist/core/policy.js";
import {
  createSignedReceipt,
  encodeEnvelopeSigningInput,
  signEnvelope,
  verifyQuorumEnvelope,
  verifySignedReceipt
} from "../dist/crypto/envelope.js";
import {
  encodeMlDsa87PublicKeyToSpki,
  generateMlDsa87KeyPair
} from "../dist/crypto/mldsa87.js";
import {
  computeDagMergeStateRoot,
  createBlindCommit,
  validateBlindCommitAgainstPolicy,
  verifyDagConsistency
} from "../dist/dag/hash-dag.js";
import {
  computeMerkleTreeRoot,
  emptyTreeHash,
  ledgerLeafHash
} from "../dist/ledger/transparency-log.js";
import {
  deriveEpochAuthKey,
  deriveEpochBlindToken,
  verifyEpochBlindToken
} from "../dist/mpc/blind-token.js";
import {
  combineShares,
  splitSecret,
  verifyShareCommitment
} from "../dist/mpc/shamir.js";
import {
  ENVELOPE_DOMAINS,
  PACTIUM_CRYPTO_SUITE,
  PACTIUM_PROTOCOL,
  PACTIUM_SIGNATURE_ALGORITHM
} from "../dist/protocol/constants.js";
import { cidForBytes, hashBytes, protocolHash } from "../dist/protocol/hashing.js";
import {
  bytesToHex,
  encodeStandardBase64,
  hexToBytes,
  utf8Encode
} from "../dist/shared/bytes.js";
import {
  createSnapshotProof,
  verifySnapshotProof
} from "../dist/snapshot/snapshot-proof.js";

const REPO_ROOT = path.resolve(fileURLToPath(new URL("..", import.meta.url)));
const VECTORS_DIR = path.join(REPO_ROOT, "vectors", "v1");

function assert(condition, message) {
  if (!condition) throw new Error(`Vector self-check failed: ${message}`);
}

function stableJson(value) {
  return `${JSON.stringify(value, null, 2)}\n`;
}

function buildJcsVectors() {
  // NFD "e\u0301" -> NFC "\u00e9"
  const nfdKey = "cafe\u0301";
  const nfcKey = "caf\u00e9";
  const nfdVal = "re\u0301sume\u0301";
  const nfcVal = "r\u00e9sum\u00e9";

  const cases = [
    {
      name: "sorted_ascii_and_primitives",
      input: { z: true, a: [1, -42, 0, null, false, "hello"], m: { b: 2, a: 1 } },
      expectedCanonical: canonicalString({ z: true, a: [1, -42, 0, null, false, "hello"], m: { b: 2, a: 1 } })
    },
    {
      name: "unicode_nfc_keys_and_values",
      rawJson: `{"b":1,"${nfdKey}":"${nfdVal}","a":0}`,
      expectedCanonical: canonicalString({ b: 1, [nfcKey]: nfcVal, a: 0 })
    },
    {
      name: "safe_integer_boundaries",
      input: { min: -9007199254740991, max: 9007199254740991, negZero: -0 },
      expectedCanonical: canonicalString({ min: -9007199254740991, max: 9007199254740991, negZero: -0 })
    },
    {
      name: "utf16_code_unit_key_order",
      input: { "\uE000": 1, "\uD83D\uDE00": 2, a: 3 },
      expectedCanonical: canonicalString({ "\uE000": 1, "\uD83D\uDE00": 2, a: 3 })
    }
  ];

  for (const c of cases) {
    c.expectedUtf8Hex = bytesToHex(utf8Encode(c.expectedCanonical));
    c.expectedSha256 = hashBytes(utf8Encode(c.expectedCanonical));
    if (c.rawJson) {
      const parsed = parseStrictCanonicalJson(c.rawJson);
      assert(canonicalString(parsed) === c.expectedCanonical, `JCS NFC roundtrip failed for ${c.name}`);
    }
  }

  const invalidRawJsonCases = [
    { name: "duplicate_key_exact", rawJson: '{"a":1,"a":2}', expectedErrorCode: "jcs_duplicate_key" },
    { name: "duplicate_key_after_nfc", rawJson: `{"${nfcKey}":1,"${nfdKey}":2}`, expectedErrorCode: "jcs_duplicate_key" },
    { name: "float_rejected", rawJson: '{"amount":1.5}', expectedErrorCode: "jcs_unsafe_number" },
    { name: "exponent_rejected", rawJson: '{"amount":1e3}', expectedErrorCode: "jcs_unsafe_number" },
    { name: "unsafe_integer_rejected", rawJson: '{"big":9007199254740992}', expectedErrorCode: "jcs_unsafe_number" },
    { name: "trailing_garbage_rejected", rawJson: '{"a":1} trailing', expectedErrorCode: "json_syntax_error" }
  ];

  for (const bad of invalidRawJsonCases) {
    let threw = false;
    try {
      parseStrictCanonicalJson(bad.rawJson);
    } catch (err) {
      threw = true;
      assert(err.code === bad.expectedErrorCode, `Expected ${bad.expectedErrorCode}, got ${err.code} for ${bad.name}`);
    }
    assert(threw, `Invalid JCS case did not throw: ${bad.name}`);
  }

  return {
    protocol: PACTIUM_PROTOCOL,
    vectorSet: "canonical-jcs",
    cases,
    invalidRawJsonCases
  };
}

function buildCborVectors() {
  const byteSample = hexToBytes("deadbeef00ff");
  const cases = [
    {
      name: "integers_and_null_booleans",
      jsonValue: [0, 23, 24, 255, 256, 65535, 65536, -1, -24, -25, -1000, true, false, null],
      encodedHex: bytesToHex(cborEncode([0, 23, 24, 255, 256, 65535, 65536, -1, -24, -25, -1000, true, false, null]))
    },
    {
      name: "canonical_map_key_order_rfc8949",
      // RFC 8949 §4.2.1: shorter encoded keys precede longer keys ("a" < "b" < "aa" < "ab")
      jsonValue: { aa: 3, b: 2, ab: 4, a: 1 },
      encodedHex: bytesToHex(cborEncode({ aa: 3, b: 2, ab: 4, a: 1 }))
    },
    {
      name: "nested_binary_and_nfc_string",
      description: "Map with {bytes: 0xdeadbeef00ff, label: 'café' (NFC)}",
      bytesFieldHex: "deadbeef00ff",
      label: "caf\u00e9",
      encodedHex: bytesToHex(cborEncode({ bytes: byteSample, label: "cafe\u0301" }))
    }
  ];

  for (const c of cases) {
    const decoded = cborDecode(hexToBytes(c.encodedHex));
    const reencoded = bytesToHex(cborEncode(decoded));
    assert(reencoded === c.encodedHex, `CBOR roundtrip failed for ${c.name}`);
  }

  const invalidHexCases = [
    { name: "non_canonical_uint_24_in_1byte", hex: "1817", expectedErrorCode: "cbor_non_canonical_integer" },
    { name: "float64_rejected", hex: "fb3ff8000000000000", expectedErrorCode: "cbor_unsupported_simple_or_float" },
    { name: "indefinite_array_rejected", hex: "9fff", expectedErrorCode: "cbor_indefinite_length" },
    { name: "non_canonical_map_key_order", hex: "a262616101616202", expectedErrorCode: "cbor_non_canonical_map_order" },
    { name: "duplicate_map_key", hex: "a2616101616102", expectedErrorCode: "cbor_duplicate_key" },
    { name: "trailing_bytes_rejected", hex: "0102", expectedErrorCode: "cbor_trailing_bytes" }
  ];

  for (const bad of invalidHexCases) {
    let threw = false;
    try {
      cborDecode(hexToBytes(bad.hex));
    } catch (err) {
      threw = true;
      assert(err.code === bad.expectedErrorCode, `Expected ${bad.expectedErrorCode}, got ${err.code} for ${bad.name}`);
    }
    assert(threw, `Invalid CBOR case did not throw: ${bad.name}`);
  }

  return {
    protocol: PACTIUM_PROTOCOL,
    vectorSet: "canonical-cbor",
    cases,
    invalidHexCases
  };
}

function buildSigners() {
  const defs = [
    { keyId: "signer-alpha", seedByte: 0x11, roles: ["coordinator", "member"] },
    { keyId: "signer-beta", seedByte: 0x22, roles: ["reviewer", "member"] },
    { keyId: "signer-gamma", seedByte: 0x33, roles: ["member"] }
  ];
  return defs.map((d) => {
    const seed = new Uint8Array(32).fill(d.seedByte);
    const kp = generateMlDsa87KeyPair(seed);
    const pubkeyBase64 = encodeStandardBase64(kp.publicKey);
    const spkiDer = encodeMlDsa87PublicKeyToSpki(kp.publicKey);
    return {
      keyId: d.keyId,
      roles: d.roles,
      seedHex: bytesToHex(seed),
      publicKey: kp.publicKey,
      secretKey: kp.secretKey,
      pubkeyBase64,
      spkiSha256: hashBytes(spkiDer),
      eligible: {
        keyId: d.keyId,
        alg: PACTIUM_SIGNATURE_ALGORITHM,
        pubkey: pubkeyBase64,
        roles: d.roles,
        validFrom: "2026-01-01T00:00:00.000Z",
        validTo: "2027-12-31T23:59:59.000Z"
      }
    };
  });
}

function buildSignedEnvelopeVectors(signers) {
  const [alpha, beta, gamma] = signers;
  const eligibleSigners = signers.map((s) => s.eligible);

  // 1. 1-of-1 Single Signer Envelope
  const singleCore = {
    action: "state.checkpoint",
    createdAt: "2026-06-15T12:00:00.000Z",
    epoch: 1,
    ledgerId: "ledger-v1-alpha",
    stateRoot: protocolHash("state.commit", { seq: 1 })
  };
  const singleEnvelope = signEnvelope({
    domain: ENVELOPE_DOMAINS.envelope,
    core: singleCore,
    signers: [alpha],
    deterministic: true
  });
  const singleInput = encodeEnvelopeSigningInput(ENVELOPE_DOMAINS.envelope, singleEnvelope);
  const singlePolicy = { mode: "single", minSigners: 1, eligibleSigners };
  assert(
    verifyQuorumEnvelope(singleEnvelope, singlePolicy, { domain: ENVELOPE_DOMAINS.envelope }).ok,
    "single envelope verify"
  );

  // 2. Multi-Role Conjunction + 2-of-3 Threshold Envelope
  const quorumCore = {
    action: "epoch.advance",
    createdAt: "2026-06-15T12:05:00.000Z",
    epoch: 2,
    ledgerId: "ledger-v1-alpha",
    nextStateRoot: protocolHash("state.commit", { seq: 2 })
  };
  const quorumEnvelope = signEnvelope({
    domain: ENVELOPE_DOMAINS.envelope,
    core: quorumCore,
    signers: [alpha, beta],
    deterministic: true
  });
  const quorumInput = encodeEnvelopeSigningInput(ENVELOPE_DOMAINS.envelope, quorumEnvelope);
  const rolesPolicy = {
    mode: "roles",
    minSigners: 2,
    requiredRoles: ["coordinator", "reviewer"],
    eligibleSigners
  };
  const thresholdPolicy = {
    mode: "threshold",
    minSigners: 2,
    eligibleSigners
  };
  assert(
    verifyQuorumEnvelope(quorumEnvelope, rolesPolicy, { domain: ENVELOPE_DOMAINS.envelope }).ok,
    "roles quorum verify"
  );
  assert(
    verifyQuorumEnvelope(quorumEnvelope, thresholdPolicy, { domain: ENVELOPE_DOMAINS.envelope }).ok,
    "threshold quorum verify"
  );

  // 3. SignedReceipt
  const receipt = createSignedReceipt({
    kind: "quorum.approval",
    receiptId: "rcpt_0001",
    issuedAt: "2026-06-15T12:10:00.000Z",
    expiresAt: "2026-06-16T12:10:00.000Z",
    subject: { ledgerId: "ledger-v1-alpha", epoch: 2 },
    claims: { approved: true, quorumMet: 2 },
    signers: [alpha, gamma],
    deterministic: true
  });
  const receiptInput = encodeEnvelopeSigningInput(ENVELOPE_DOMAINS.receipt, receipt);
  assert(
    verifySignedReceipt(receipt, thresholdPolicy, {
      expectedKind: "quorum.approval",
      now: "2026-06-15T13:00:00.000Z"
    }).ok,
    "signed receipt verify"
  );

  // Negative checks
  const tamperedEnvelope = { ...singleEnvelope, epoch: 99 };
  const tamperedRes = verifyQuorumEnvelope(tamperedEnvelope, singlePolicy, {
    domain: ENVELOPE_DOMAINS.envelope
  });
  assert(!tamperedRes.ok && tamperedRes.code === "signature_invalid", "tampered envelope rejected");

  const wrongDomainRes = verifyQuorumEnvelope(singleEnvelope, singlePolicy, {
    domain: ENVELOPE_DOMAINS.receipt
  });
  assert(!wrongDomainRes.ok && wrongDomainRes.code === "signature_invalid", "wrong domain rejected");

  const insufficientQuorumRes = verifyQuorumEnvelope(singleEnvelope, thresholdPolicy, {
    domain: ENVELOPE_DOMAINS.envelope
  });
  assert(
    !insufficientQuorumRes.ok && insufficientQuorumRes.code === "quorum_threshold_not_met",
    "insufficient quorum rejected"
  );

  const expiredReceiptRes = verifySignedReceipt(receipt, thresholdPolicy, {
    now: "2026-06-17T00:00:00.000Z"
  });
  assert(!expiredReceiptRes.ok && expiredReceiptRes.code === "receipt_expired", "expired receipt rejected");

  return {
    protocol: PACTIUM_PROTOCOL,
    cryptoSuite: PACTIUM_CRYPTO_SUITE,
    signatureAlgorithm: PACTIUM_SIGNATURE_ALGORITHM,
    vectorSet: "signed-envelope",
    signers: signers.map((s) => ({
      keyId: s.keyId,
      roles: s.roles,
      seedHex: s.seedHex,
      pubkeyBase64: s.pubkeyBase64,
      spkiSha256: s.spkiSha256,
      validFrom: s.eligible.validFrom,
      validTo: s.eligible.validTo
    })),
    singleEnvelope: {
      domain: ENVELOPE_DOMAINS.envelope,
      canonicalCoreJson: singleInput.canonicalCoreJson,
      signingInputHex: bytesToHex(singleInput.signingInput),
      envelope: singleEnvelope
    },
    quorumEnvelope: {
      domain: ENVELOPE_DOMAINS.envelope,
      canonicalCoreJson: quorumInput.canonicalCoreJson,
      signingInputHex: bytesToHex(quorumInput.signingInput),
      rolesPolicy: { mode: "roles", minSigners: 2, requiredRoles: ["coordinator", "reviewer"] },
      thresholdPolicy: { mode: "threshold", minSigners: 2 },
      envelope: quorumEnvelope
    },
    signedReceipt: {
      domain: ENVELOPE_DOMAINS.receipt,
      canonicalCoreJson: receiptInput.canonicalCoreJson,
      signingInputHex: bytesToHex(receiptInput.signingInput),
      verifyNow: "2026-06-15T13:00:00.000Z",
      expiredNow: "2026-06-17T00:00:00.000Z",
      receipt
    },
    negativeExpectations: [
      { case: "tampered_core_field", expectedCode: "signature_invalid" },
      { case: "wrong_domain_separator", expectedCode: "signature_invalid" },
      { case: "single_sig_against_2of3_threshold", expectedCode: "quorum_threshold_not_met" },
      { case: "receipt_past_expiresAt", expectedCode: "receipt_expired" }
    ]
  };
}

function buildMpcAndBlindTokenVectors() {
  const secret2of3 = hexToBytes("00112233445566778899aabbccddeeff0123456789abcdef0f1e2d3c4b5a6978");
  const entropy2of3 = new Uint8Array(32).fill(0xaa);
  const split2of3 = splitSecret(secret2of3, {
    threshold: 2,
    totalShares: 3,
    deterministicEntropy: entropy2of3
  });
  for (const s of split2of3.shares) {
    assert(verifyShareCommitment(s, split2of3.commitmentRoot), "2-of-3 share commitment");
  }
  const recon12 = combineShares([split2of3.shares[0], split2of3.shares[1]], {
    expectedCommitmentRoot: split2of3.commitmentRoot,
    expectedSecretCommitment: split2of3.secretCommitment,
    secretSaltBase64: split2of3.secretSaltBase64
  });
  const recon23 = combineShares([split2of3.shares[1], split2of3.shares[2]], {
    expectedCommitmentRoot: split2of3.commitmentRoot,
    expectedSecretCommitment: split2of3.secretCommitment,
    secretSaltBase64: split2of3.secretSaltBase64
  });
  assert(bytesToHex(recon12) === bytesToHex(secret2of3), "2-of-3 recon (1,2)");
  assert(bytesToHex(recon23) === bytesToHex(secret2of3), "2-of-3 recon (2,3)");

  const secret3of5 = hexToBytes("cafebabedeadbeef0102030405060708");
  const entropy3of5 = new Uint8Array(32).fill(0x55);
  const split3of5 = splitSecret(secret3of5, {
    threshold: 3,
    totalShares: 5,
    deterministicEntropy: entropy3of5
  });
  const recon135 = combineShares([split3of5.shares[0], split3of5.shares[2], split3of5.shares[4]], {
    expectedCommitmentRoot: split3of5.commitmentRoot,
    expectedSecretCommitment: split3of5.secretCommitment,
    secretSaltBase64: split3of5.secretSaltBase64
  });
  assert(bytesToHex(recon135) === bytesToHex(secret3of5), "3-of-5 recon (1,3,5)");

  // Blind Membership Write Token
  const epochSecret = hexToBytes("a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf");
  const ledgerId = "blind-room-001";
  const epoch = 3;
  const stateRoot = protocolHash("state.commit", { room: ledgerId, epoch });
  const payloadCid = cidForBytes(utf8Encode("opaque-ciphertext-bytes-001"));
  const nonce = "n-20260615-001";
  const epochAuthKey = deriveEpochAuthKey({ epochSecret, ledgerId, epoch });
  const token = deriveEpochBlindToken({
    epochAuthKey,
    ledgerId,
    epoch,
    stateRoot,
    payloadCid,
    nonce
  });
  assert(
    verifyEpochBlindToken({
      token,
      epochAuthKey,
      expectedLedgerId: ledgerId,
      expectedEpoch: epoch,
      expectedStateRoot: stateRoot,
      expectedPayloadCid: payloadCid
    }).ok,
    "blind token verify"
  );
  const wrongEpoch = verifyEpochBlindToken({
    token,
    epochAuthKey,
    expectedLedgerId: ledgerId,
    expectedEpoch: epoch + 1,
    expectedStateRoot: stateRoot,
    expectedPayloadCid: payloadCid
  });
  assert(!wrongEpoch.ok && wrongEpoch.code === "blind_token_epoch_mismatch", "wrong epoch rejected");

  return {
    protocol: PACTIUM_PROTOCOL,
    vectorSet: "mpc-shamir-and-blind-token",
    shamir: {
      field: "gf256-0x11b",
      case2of3: {
        secretHex: bytesToHex(secret2of3),
        deterministicEntropyHex: bytesToHex(entropy2of3),
        split: split2of3
      },
      case3of5: {
        secretHex: bytesToHex(secret3of5),
        deterministicEntropyHex: bytesToHex(entropy3of5),
        split: split3of5
      }
    },
    blindWriteToken: {
      epochSecretHex: bytesToHex(epochSecret),
      ledgerId,
      epoch,
      epochAuthKeyHex: bytesToHex(epochAuthKey),
      stateRoot,
      payloadCid,
      nonce,
      token
    }
  };
}

function buildDagAndSnapshotVectors(signers) {
  const [alpha, beta] = signers;
  const eligibleSigners = signers.map((s) => s.eligible);
  const policy = createBlindCommitmentPolicy({
    policyId: "policy-v1-blind-dag",
    topologyMode: "hash_dag",
    quorumPolicy: { mode: "threshold", minSigners: 2, eligibleSigners },
    blindCommitment: {
      maxPayloadBytes: 65_536,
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

  const ledgerId = "blind-dag-001";
  const epoch0Secret = new Uint8Array(32).fill(0x77);
  const epoch0Key = deriveEpochAuthKey({ epochSecret: epoch0Secret, ledgerId, epoch: 0 });

  const genesisPayload = utf8Encode("ciphertext-genesis");
  const genesisCid = cidForBytes(genesisPayload);
  const genesisStateRoot = protocolHash("state.commit", { seq: 0, cid: genesisCid });
  const genesis = createBlindCommit({
    ledgerId,
    epoch: 0,
    seq: 0,
    parentHashes: [],
    payloadCid: genesisCid,
    payloadBytes: genesisPayload.byteLength,
    stateRoot: genesisStateRoot,
    createdAt: "2026-06-15T12:00:00.000Z",
    blindToken: deriveEpochBlindToken({
      epochAuthKey: epoch0Key,
      ledgerId,
      epoch: 0,
      stateRoot: genesisStateRoot,
      payloadCid: genesisCid,
      nonce: "g-0"
    })
  });

  const branchAPayload = utf8Encode("ciphertext-branch-a");
  const branchACid = cidForBytes(branchAPayload);
  const branchAStateRoot = protocolHash("state.commit", { seq: 1, branch: "a", cid: branchACid });
  const branchA = createBlindCommit({
    ledgerId,
    epoch: 0,
    seq: 1,
    parentHashes: [genesis.commitHash],
    payloadCid: branchACid,
    payloadBytes: branchAPayload.byteLength,
    stateRoot: branchAStateRoot,
    createdAt: "2026-06-15T12:00:01.000Z",
    blindToken: deriveEpochBlindToken({
      epochAuthKey: epoch0Key,
      ledgerId,
      epoch: 0,
      stateRoot: branchAStateRoot,
      payloadCid: branchACid,
      nonce: "a-1"
    })
  });

  const branchBPayload = utf8Encode("ciphertext-branch-b");
  const branchBCid = cidForBytes(branchBPayload);
  const branchBStateRoot = protocolHash("state.commit", { seq: 1, branch: "b", cid: branchBCid });
  const branchB = createBlindCommit({
    ledgerId,
    epoch: 0,
    seq: 1,
    parentHashes: [genesis.commitHash],
    payloadCid: branchBCid,
    payloadBytes: branchBPayload.byteLength,
    stateRoot: branchBStateRoot,
    createdAt: "2026-06-15T12:00:02.000Z",
    blindToken: deriveEpochBlindToken({
      epochAuthKey: epoch0Key,
      ledgerId,
      epoch: 0,
      stateRoot: branchBStateRoot,
      payloadCid: branchBCid,
      nonce: "b-1"
    })
  });

  // Deterministic multi-parent merge commit
  const mergePayload = utf8Encode("ciphertext-merge-ab");
  const mergeCid = cidForBytes(mergePayload);
  const mergeStateRoot = computeDagMergeStateRoot({
    ledgerId,
    epoch: 0,
    parentHashes: [branchA.commitHash, branchB.commitHash],
    mergePayloadCid: mergeCid
  });
  const mergeCommit = createBlindCommit({
    ledgerId,
    epoch: 0,
    seq: 2,
    parentHashes: [branchA.commitHash, branchB.commitHash],
    payloadCid: mergeCid,
    payloadBytes: mergePayload.byteLength,
    stateRoot: mergeStateRoot,
    createdAt: "2026-06-15T12:00:03.000Z",
    blindToken: deriveEpochBlindToken({
      epochAuthKey: epoch0Key,
      ledgerId,
      epoch: 0,
      stateRoot: mergeStateRoot,
      payloadCid: mergeCid,
      nonce: "m-2"
    })
  });

  // Validate sequentially against policy
  const map = new Map();
  for (const commit of [genesis, branchA, branchB, mergeCommit]) {
    const res = validateBlindCommitAgainstPolicy({
      commit,
      policy,
      existingCommitsByHash: map,
      epochAuthKey: epoch0Key
    });
    assert(res.ok, `BlindCommit validation failed for ${commit.commitId}: ${JSON.stringify(res.failures)}`);
    map.set(commit.commitHash, commit);
  }

  const dagCheck = verifyDagConsistency({
    commits: [genesis, branchA, branchB, mergeCommit],
    topologyMode: "hash_dag",
    trustedHeadHashes: [branchA.commitHash]
  });
  assert(dagCheck.ok && dagCheck.heads.length === 1 && dagCheck.heads[0] === mergeCommit.commitHash, "DAG check");

  // Simulate split-view attack (malicious server omits trusted branchA and presents only genesis + branchB)
  const splitViewCheck = verifyDagConsistency({
    commits: [genesis, branchB],
    topologyMode: "hash_dag",
    trustedHeadHashes: [branchA.commitHash]
  });
  assert(
    !splitViewCheck.ok && splitViewCheck.findings.some((f) => f.code === "dag_split_view_detected"),
    "split-view rejection"
  );

  // Build SnapshotProof folding [branchA, branchB, mergeCommit] over genesis
  const allCommits = [genesis, branchA, branchB, mergeCommit];
  const ledgerLeafHashes = allCommits.map((c, idx) =>
    ledgerLeafHash({ index: idx, commitHash: c.commitHash, payloadCid: c.payloadCid })
  );
  const prevLedgerHead = { size: 1, rootHash: computeMerkleTreeRoot(ledgerLeafHashes.slice(0, 1)) };
  const deltas = [branchA, branchB, mergeCommit].map((c) => ({
    commitHash: c.commitHash,
    payloadCid: c.payloadCid,
    seq: c.seq,
    epoch: c.epoch
  }));
  const snapshotBytes = utf8Encode("opaque-encrypted-compacted-snapshot-v1");
  const snapshotCid = cidForBytes(snapshotBytes);
  const nextStateRoot = protocolHash("state.commit", {
    compacted: true,
    snapshotCid,
    toSeq: 2
  });

  const snapshotProof = createSnapshotProof({
    ledgerId,
    epoch: 0,
    fromSeq: 0,
    toSeq: 2,
    prevStateRoot: genesis.stateRoot,
    nextStateRoot,
    deltas,
    snapshotCid,
    snapshotBytes: snapshotBytes.byteLength,
    parentHeadHashes: [mergeCommit.commitHash],
    prevLedgerHead,
    ledgerLeafHashes,
    signers: [alpha, beta],
    createdAt: "2026-06-15T12:01:00.000Z",
    deterministic: true
  });

  const verifySnapOk = verifySnapshotProof(snapshotProof, policy, {
    expectedPrevStateRoot: genesis.stateRoot,
    deltas
  });
  assert(verifySnapOk.ok, `Snapshot verify failed: ${JSON.stringify(verifySnapOk.failures)}`);

  // Negative snapshot: tampered nextStateRoot
  const tamperedSnap = {
    ...snapshotProof,
    checkpoint: {
      ...snapshotProof.checkpoint,
      nextStateRoot: protocolHash("state.commit", { tampered: true })
    }
  };
  const verifySnapTampered = verifySnapshotProof(tamperedSnap, policy, {
    expectedPrevStateRoot: genesis.stateRoot,
    deltas
  });
  assert(
    !verifySnapTampered.ok &&
      verifySnapTampered.failures.some((f) => f.code === "snapshot_transition_hash_mismatch"),
    "tampered snapshot rejected"
  );

  return {
    dagVector: {
      protocol: PACTIUM_PROTOCOL,
      vectorSet: "hash-dag-and-blind-commit",
      ledgerId,
      epoch0SecretHex: bytesToHex(epoch0Secret),
      epoch0AuthKeyHex: bytesToHex(epoch0Key),
      commits: {
        genesis,
        branchA,
        branchB,
        mergeCommit
      },
      expectedHeads: dagCheck.heads,
      splitViewAttack: {
        trustedHeadHashes: [branchA.commitHash],
        maliciousCommits: [genesis.commitHash, branchB.commitHash],
        expectedFindingCode: "dag_split_view_detected"
      }
    },
    snapshotVector: {
      protocol: PACTIUM_PROTOCOL,
      vectorSet: "snapshot-proof",
      emptyTreeHash: emptyTreeHash(),
      ledgerLeafHashes,
      deltas,
      expectedPrevStateRoot: genesis.stateRoot,
      snapshotProof,
      negativeExpectations: [
        { case: "tampered_next_state_root", expectedCode: "snapshot_transition_hash_mismatch" },
        { case: "wrong_expected_prev_root", expectedCode: "snapshot_prev_root_mismatch" },
        { case: "corrupted_consistency_proof", expectedCode: "snapshot_consistency_proof_invalid" }
      ]
    }
  };
}

async function main() {
  await fs.mkdir(VECTORS_DIR, { recursive: true });
  const signers = buildSigners();
  const jcs = buildJcsVectors();
  const cbor = buildCborVectors();
  const signedEnvelope = buildSignedEnvelopeVectors(signers);
  const mpc = buildMpcAndBlindTokenVectors();
  const { dagVector, snapshotVector } = buildDagAndSnapshotVectors(signers);

  const outputs = [
    ["canonical-jcs.json", jcs],
    ["canonical-cbor.json", cbor],
    ["signed-envelope.json", signedEnvelope],
    ["mpc-shamir-and-blind-token.json", mpc],
    ["hash-dag-and-blind-commit.json", dagVector],
    ["snapshot-proof.json", snapshotVector]
  ];

  for (const [filename, data] of outputs) {
    await fs.writeFile(path.join(VECTORS_DIR, filename), stableJson(data), "utf8");
  }

  console.log(
    JSON.stringify(
      {
        ok: true,
        protocol: PACTIUM_PROTOCOL,
        generated: outputs.map(([f]) => `vectors/v1/${f}`)
      },
      null,
      2
    )
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
