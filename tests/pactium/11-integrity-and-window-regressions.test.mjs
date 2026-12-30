import assert from "node:assert/strict";
import test from "node:test";

import {
  ENVELOPE_DOMAINS,
  PACTIUM_PROOF_TYPES as kinds,
  PACTIUM_PROTOCOL,
  PACTIUM_SCHEMA_VERSION,
  advanceTrustedHead,
  buildProofBundle,
  createCompactRange,
  createDefaultProofVerifierRegistry,
  createLedgerInclusionProof,
  createMemoryBlockStore,
  createProofRef,
  createSubtreeConsistencyProof,
  createSubtreeInclusionProof,
  createVerifiableIndexEngine,
  createWeightedLruCache,
  emptyTreeHash,
  finalizeEnvelope,
  generateMlDsa87KeyPair,
  ledgerLeafHash,
  signEnvelope,
  verifyLedgerConsistencyProof,
  verifyLedgerInclusionProof,
  verifyProofBundle,
  verifyProofEnvelope,
  verifyQuorumEnvelope
} from "../../dist/index.js";

test("verifyQuorumEnvelope compares signer windows chronologically across RFC3339 offsets", () => {
  const kp = generateMlDsa87KeyPair();
  const env = signEnvelope({
    domain: ENVELOPE_DOMAINS.blindCommit,
    core: { msg: "window-check" },
    signers: [{ keyId: "s1", publicKey: kp.publicKey, secretKey: kp.secretKey }]
  });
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
  assert.equal(
    verifyQuorumEnvelope(env, revokedPolicy, {
      domain: ENVELOPE_DOMAINS.blindCommit,
      at: "2026-06-01T08:00:00+08:00"
    }).ok,
    false
  );
  assert.equal(
    verifyQuorumEnvelope(env, revokedPolicy, {
      domain: ENVELOPE_DOMAINS.blindCommit,
      at: "2026-06-01T07:59:59+08:00"
    }).ok,
    true
  );
  assert.equal(
    verifyQuorumEnvelope(env, revokedPolicy, {
      domain: ENVELOPE_DOMAINS.blindCommit,
      at: "2026-05-31T23:59:59.1234567890Z"
    }).ok,
    false
  );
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

test("verifyProofEnvelope, advanceTrustedHead, registry, bundle index, and Merkle proof boundaries", async () => {
  const res = await verifyProofEnvelope({
    protocol: "pactium.v1",
    envelopeType: "pactium.proof-envelope",
    ledgerHead: { size: 0, rootHash: emptyTreeHash() },
    proofRefs: [null, "bad-ref", 123]
  });
  assert.equal(res.ok, false);
  assert.ok(res.failures.some((f) => f.code === "missing_proof_material"));

  const badHead = advanceTrustedHead({ newHead: { size: -1, rootHash: "" } });
  assert.equal(badHead.ok, false);
  assert.equal(badHead.failures[0].code, "invalid_new_head");

  const okHead = advanceTrustedHead({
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
  assert.equal(okHead.ok, true);

  // Registry strict proof-kind matching (with mandatory trusted context)
  const engine = createVerifiableIndexEngine({ domain: "test" });
  const { root, rootHash } = await engine.createIndex([{ key: "a", valueRef: "1" }, { key: "c", valueRef: "3" }]);
  const registry = createDefaultProofVerifierRegistry();
  const member = await engine.prove(root, "a");
  const missing = await engine.prove(root, "b");
  const multi = await engine.proveMembershipMultiproof(root, ["a", "c"]);
  const range = await engine.proveRange(root, { min: "a", max: "c" });
  const indexCtx = { expectedDomain: "test", expectedRootHash: rootHash };
  for (const proof of [member, missing, multi, range]) {
    for (const kind of [kinds.indexMembership, kinds.indexNonMembership, kinds.indexMembershipMultiproof, kinds.indexRange]) {
      assert.equal(registry.get(kind)(proof), false);
      assert.equal(registry.get(kind)(proof, indexCtx), kind === proof.proofType);
    }
  }
  for (const proofs of [null, {}, [member, missing], [null]]) {
    assert.equal(registry.get(multi.proofType)({ ...multi, proofs }, indexCtx), false);
  }
  for (const kind of [kinds.ledgerInclusion, kinds.ledgerConsistency]) {
    assert.equal(registry.get(kind)({}), false);
  }

  // Bundle index location validation
  const blocks = createMemoryBlockStore();
  const factBlock = await blocks.putBlock({ op: "x" });
  const leaf = ledgerLeafHash({ op: "x" });
  const inc = createLedgerInclusionProof({ leafHashes: [leaf], index: 0 });
  const ref = await createProofRef(blocks, inc);
  const env = finalizeEnvelope({
    envelopeKind: "intent",
    factType: "operation.intent",
    factId: "i1",
    factRef: { cid: factBlock.cid },
    ledgerHead: { protocol: PACTIUM_PROTOCOL, schema: PACTIUM_SCHEMA_VERSION, size: 1, rootHash: leaf, root: leaf },
    proofRefs: [ref]
  });
  const bundle = await buildProofBundle({ envelope: env, blocks });
  for (const index of [null, {}, [], [null], [{ ...bundle.index[0], offset: 0 }]]) {
    const result = await verifyProofBundle({ ...bundle, index });
    assert.ok(result.failures.some((f) => f.code === "invalid_bundle_index"));
  }
  assert.equal((await verifyProofEnvelope({ ...env, proofRefs: {} })).ok, false);

  // Merkle proof paths mandatory at singleton & empty boundaries
  const frontier = createCompactRange();
  const subtrees = new Map();
  for (let n = 0; n < 9; n += 1) {
    for (const node of frontier.append(ledgerLeafHash({ n }))) {
      subtrees.set(`${node.level}:${node.index}`, node.hash);
    }
  }
  const getSubtreeHash = (l, i) => subtrees.get(`${l}:${i}`) ?? null;
  for (const size of [1, 3, 5, 8, 9]) {
    const inclusion = await createSubtreeInclusionProof({ treeSize: size, index: size - 1, getSubtreeHash });
    const consistency = await createSubtreeConsistencyProof({
      firstSize: size === 1 ? 0 : size - 1,
      secondSize: size,
      getSubtreeHash
    });
    assert.equal(verifyLedgerInclusionProof({ proof: inclusion }), true);
    assert.equal(verifyLedgerConsistencyProof({ proof: consistency }), true);
    for (const auditPath of [undefined, null, {}, ["bad"], [false]]) {
      assert.equal(verifyLedgerInclusionProof({ proof: { ...inclusion, auditPath } }), false);
      assert.equal(verifyLedgerConsistencyProof({ proof: { ...consistency, consistencyPath: auditPath } }), false);
    }
    assert.equal(verifyLedgerConsistencyProof({ proof: consistency, oldHead: { size, rootHash: "" } }), false);
    assert.equal(verifyLedgerConsistencyProof({ proof: consistency, newHead: { size, rootHash: "" } }), false);
  }

  // Weighted LRU cache replacement & eviction accounting
  const cache = createWeightedLruCache({ maxEntries: 2, maxWeight: 8 });
  cache.set("a", "one");
  cache.set("b", "two", 7);
  assert.equal(cache.get("a"), "one");
  cache.set("c", "three", 6);
  assert.deepEqual([...cache.keys()], ["a", "c"]);
  assert.equal(cache.weight, 7);
  cache.set("c", "large", 9);
  assert.equal(cache.has("c"), false);
  assert.equal(cache.weight, 1);
  cache.clear();
  assert.equal(cache.size, 0);
  assert.equal(cache.weight, 0);
});
