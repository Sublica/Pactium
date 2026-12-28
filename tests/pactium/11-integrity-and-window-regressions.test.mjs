import assert from "node:assert/strict";
import test from "node:test";

import {
  advanceTrustedHead,
  createMemoryStoragePort,
  createPactium,
  createTrackingCursor,
  emptyTreeHash,
  generateMlDsa87KeyPair,
  signEnvelope,
  verifyProofEnvelope,
  verifyQuorumEnvelope,
  verifyTrackingCursor
} from "../../dist/index.js";
import { createLedgerTransparencyLog } from "../../dist/ledger/transparency-log.js";
import { ENVELOPE_DOMAINS } from "../../dist/protocol/constants.js";

test("verifyQuorumEnvelope compares signer windows chronologically across RFC3339 offsets", () => {
  const kp = generateMlDsa87KeyPair();
  const env = signEnvelope({
    domain: ENVELOPE_DOMAINS.blindCommit,
    core: { msg: "window-check" },
    signers: [{ keyId: "s1", publicKey: kp.publicKey, secretKey: kp.secretKey }]
  });
  // Equivalent instant: 2026-06-01T00:00:00Z === 2026-06-01T08:00:00+08:00 === 2026-06-01T00:00:00.000Z
  const revokedPolicy = {
    mode: "single",
    minSigners: 1,
    eligibleSigners: [
      {
        keyId: "s1",
        alg: "ml-dsa-87",
        pubkey: env.signatures[0].pubkey,
        revokedAt: "2026-06-01T00:00:00.000Z"
      }
    ]
  };
  // Lexicographically "+08:00" string "2026-06-01T08:00:00+08:00" > ".000Z" and
  // "2026-06-01T00:00:00Z" > "2026-06-01T00:00:00.000Z" — both represent the exact revocation instant.
  const atRevokeOffset = verifyQuorumEnvelope(env, revokedPolicy, {
    domain: ENVELOPE_DOMAINS.blindCommit,
    at: "2026-06-01T08:00:00+08:00"
  });
  assert.equal(atRevokeOffset.ok, false);

  const beforeRevokeOffset = verifyQuorumEnvelope(env, revokedPolicy, {
    domain: ENVELOPE_DOMAINS.blindCommit,
    at: "2026-06-01T07:59:59+08:00"
  });
  assert.equal(beforeRevokeOffset.ok, true);

  // Reject >9 fractional digits strictly
  const badFrac = verifyQuorumEnvelope(env, revokedPolicy, {
    domain: ENVELOPE_DOMAINS.blindCommit,
    at: "2026-05-31T23:59:59.1234567890Z"
  });
  assert.equal(badFrac.ok, false);
});

test("signEnvelope strips non-NFC top-level keys", () => {
  const kp = generateMlDsa87KeyPair();
  const nfdKey = "e\u0301";
  const env = signEnvelope({
    domain: ENVELOPE_DOMAINS.blindCommit,
    core: { [nfdKey]: "bad", clean: "ok" },
    signers: [{ keyId: "s1", publicKey: kp.publicKey, secretKey: kp.secretKey }]
  });
  assert.equal(Object.prototype.hasOwnProperty.call(env, nfdKey), false);
  assert.equal(env.clean, "ok");
});

test("verifyProofEnvelope fails closed on malformed non-object proofRefs entries", async () => {
  const res = await verifyProofEnvelope({
    protocol: "pactium.v1",
    envelopeType: "pactium.proof-envelope",
    ledgerHead: { size: 0, rootHash: emptyTreeHash() },
    proofRefs: [null, "bad-ref", 123]
  });
  assert.equal(res.ok, false);
  assert.ok(res.failures.some((f) => f.code === "missing_proof_material"));
});

test("verifyTrackingCursor and advanceTrustedHead reject malformed inputs cleanly", () => {
  assert.equal(verifyTrackingCursor(null), false);
  assert.equal(verifyTrackingCursor([]), false);
  const valid = createTrackingCursor({ scope: "ledger", position: 3 });
  assert.equal(verifyTrackingCursor(valid), true);

  const pactium = createPactium({ storage: createMemoryStoragePort() });
  const bad = pactium.advanceTrustedHead({ newHead: { size: -1, rootHash: "" } });
  assert.equal(bad.ok, false);
  assert.equal(bad.failures[0].code, "invalid_new_head");

  const ok = advanceTrustedHead({
    oldHead: { size: 0, rootHash: emptyTreeHash() },
    newHead: { size: 0, rootHash: emptyTreeHash() },
    proof: {
      protocol: "pactium.v1",
      proofType: "ledger.consistency.audit-path",
      firstSize: 0,
      secondSize: 0,
      firstRootHash: emptyTreeHash(),
      secondRootHash: emptyTreeHash(),
      consistencyPath: []
    }
  });
  assert.equal(ok.ok, true);
});

test("transparency-log rejects corrupt empty metadata and never persists bogus reconstructed nodes", async () => {
  const storage = createMemoryStoragePort();
  await storage.initialize();
  await storage.putProtocolObject("ledger:bad:meta", "state", {
    size: 0,
    rootHash: `sha256:${"a".repeat(64)}`
  });
  const badLog = createLedgerTransparencyLog({ storage, ledgerId: "bad" });
  await assert.rejects(() => badLog.append({ k: 1 }), /non-empty rootHash/);

  const storage2 = createMemoryStoragePort();
  await storage2.initialize();
  await storage2.putProtocolObject("ledger:mismatch:meta", "state", {
    size: 2,
    rootHash: `sha256:${"b".repeat(64)}`
  });
  await storage2.putProtocolObject("ledger:mismatch:entry", "0", {
    leafHash: `sha256:${"1".repeat(64)}`
  });
  await storage2.putProtocolObject("ledger:mismatch:entry", "1", {
    leafHash: `sha256:${"2".repeat(64)}`
  });
  const mismatchLog = createLedgerTransparencyLog({ storage: storage2, ledgerId: "mismatch" });
  await assert.rejects(() => mismatchLog.append({ k: 2 }), /reconstructed root mismatch/);
  const node = await storage2.getProtocolObject("ledger:mismatch:node", "1:0", null);
  assert.equal(node, null);
});
