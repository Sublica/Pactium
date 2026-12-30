import assert from "node:assert/strict";
import test from "node:test";

import {
  PACTIUM_PROTOCOL,
  PACTIUM_SCHEMA_VERSION,
  PACTIUM_TRUST_POLICIES,
  buildProofBundle,
  computeMerkleTreeRoot,
  createCompactRange,
  createLedgerConsistencyProof,
  createLedgerInclusionProof,
  createMemoryBlockStore,
  createProofRef,
  createSubtreeConsistencyProof,
  createSubtreeInclusionProof,
  createVerifiableIndexEngine,
  createVerifierManifest,
  emptyTreeHash,
  encodeStandardBase64,
  finalizeEnvelope,
  generateMlDsa87KeyPair,
  ledgerLeafHash,
  ledgerNodeHash,
  materializeExtension,
  protocolHash,
  signLedgerHead,
  verifyIndexProof,
  verifyLedgerConsistencyProof,
  verifyLedgerInclusionProof,
  verifyProofBundle,
  verifyProofEnvelope
} from "../../dist/index.js";

test("RFC 6962 Merkle Frontier: compact range parity, >2^32 safe-integer frontier, inclusion & consistency proofs", async () => {
  assert.equal(emptyTreeHash(), computeMerkleTreeRoot([]));
  const range = createCompactRange();
  const subtrees = new Map();
  const leaves = [];
  for (let i = 0; i < 17; i += 1) {
    const h = ledgerLeafHash({ idx: i });
    leaves.push(h);
    for (const node of range.append(h)) {
      subtrees.set(`${node.level}:${node.index}`, node.hash);
    }
    assert.equal(range.size, i + 1);
    assert.equal(range.rootHash(), computeMerkleTreeRoot(leaves));
  }
  assert.equal(range.snapshot().size, 17);

  // Corrupted frontier snapshots must be rejected (#18 P0 check)
  assert.throws(() => createCompactRange({ size: -1, hashes: [] }), RangeError);
  assert.throws(() => createCompactRange({ size: 0, hashes: [emptyTreeHash()] }), RangeError);
  assert.throws(() => createCompactRange({ size: 3, hashes: [leaves[0]] }), RangeError);
  assert.throws(() => createCompactRange({ size: 1, hashes: ["not-hex"] }), RangeError);
  assert.throws(() => range.append("not-hex"), TypeError);

  // Safe-integer > 2^32 frontier division without 32-bit bitwise truncation (#18 P0 check)
  const largeBase = 2 ** 33; // 8,589,934,592 (1 bit set -> 1 hash)
  const largeFrontier = createCompactRange({ size: largeBase, hashes: [leaves[0]] });
  largeFrontier.append(leaves[1]); // size = 2^33 + 1 (2 bits set -> 2 hashes)
  assert.equal(largeFrontier.size, largeBase + 1);
  assert.equal(largeFrontier.hashes.length, 2);
  const completedAtOdd = largeFrontier.append(leaves[2]); // merges lowest pair cleanly without 32-bit overflow
  assert.equal(largeFrontier.size, largeBase + 2);
  assert.equal(largeFrontier.hashes.length, 2);
  assert.equal(completedAtOdd[1].index, largeBase / 2);

  // Inclusion proof for every leaf (both array and O(log N) subtree lookup)
  const lookup = (level, idx) => subtrees.get(`${level}:${idx}`) ?? null;
  for (let i = 0; i < leaves.length; i += 1) {
    const proof = createLedgerInclusionProof({ leafHashes: leaves, index: i });
    const subtreeProof = await createSubtreeInclusionProof({
      treeSize: leaves.length,
      index: i,
      getSubtreeHash: lookup
    });
    assert.deepEqual(subtreeProof, proof);
    assert.equal(verifyLedgerInclusionProof({ proof }), true);
    assert.equal(
      verifyLedgerInclusionProof({
        head: { size: leaves.length, rootHash: ledgerNodeHash(leaves[0], leaves[1]) },
        proof
      }),
      false
    );
  }

  // Consistency proofs across multiple sizes (both array and O(log N) subtree lookup)
  for (const m of [0, 1, 2, 3, 4, 7, 8, 9, 16, 17]) {
    const oldHead = { size: m, rootHash: computeMerkleTreeRoot(leaves.slice(0, m)) };
    const newHead = { size: 17, rootHash: computeMerkleTreeRoot(leaves) };
    const cProof = createLedgerConsistencyProof({ oldHead, newLeafHashes: leaves });
    const subCProof = await createSubtreeConsistencyProof({
      firstSize: m,
      secondSize: 17,
      getSubtreeHash: lookup
    });
    assert.deepEqual(subCProof, cProof);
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
  // MAX_SAFE_INTEGER overflow guard in CompactRange.append()
  const maxHashes = Array.from({ length: 53 }, (_, i) =>
    ledgerLeafHash({ maxSafeTest: i })
  );
  const fullRange = createCompactRange({ size: Number.MAX_SAFE_INTEGER, hashes: maxHashes });
  assert.throws(() => fullRange.append(ledgerLeafHash({ overflow: true })), RangeError);
});

test("Prolly Verifiable Index Engine: order independence, context enforcement, membership, non-membership, multiproof, range, diff", async () => {
  const blocks = createMemoryBlockStore();
  const engine = createVerifiableIndexEngine({ blocks, domain: "prolly-test" });

  // Empty index non-membership & range
  const empty = await engine.createIndex([]);
  const emptyNonMember = await engine.prove(empty.root, "any");
  assert.equal(verifyIndexProof(emptyNonMember, { expectedDomain: "prolly-test", expectedRootHash: empty.rootHash }), true);
  assert.equal(verifyIndexProof(emptyNonMember, { expectedDomain: "wrong-domain" }), false);
  const emptyRange = await engine.proveRange(empty.root);
  assert.equal(verifyIndexProof(emptyRange), false);
  assert.equal(verifyIndexProof(emptyRange, { expectedDomain: "prolly-test", expectedRootHash: empty.rootHash }), true);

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

  assert.equal((await engine.get(idxA.root, "key:0050"))?.valueRef, "ref:50");
  assert.equal(await engine.get(idxA.root, "key:9999"), null);

  const mp = await engine.prove(idxA.root, "key:0100");
  assert.equal(verifyIndexProof(mp), false);
  assert.equal(verifyIndexProof(mp, { expectedDomain: "prolly-test" }), false);
  assert.equal(verifyIndexProof(mp, { expectedRootHash: idxA.rootHash }), false);
  assert.equal(verifyIndexProof(mp, { root: idxA.root, rootHash: idxA.rootHash, domain: "prolly-test" }), true);
  assert.equal(verifyIndexProof(mp, { expectedRoot: "cid:sha256:" + "00".repeat(32), expectedDomain: "prolly-test", expectedRootHash: idxA.rootHash }), false);
  assert.equal(verifyIndexProof(mp, { expectedRootHash: "sha256:" + "00".repeat(32), expectedDomain: "prolly-test" }), false);
  assert.equal(verifyIndexProof(mp, { expectedDomain: "other-domain", expectedRootHash: idxA.rootHash }), false);
  assert.equal(verifyIndexProof({ ...mp, key: "key:0101" }, { expectedDomain: "prolly-test", expectedRootHash: idxA.rootHash }), false);

  const nmp = await engine.prove(idxA.root, "key:0050a");
  assert.equal(verifyIndexProof(nmp, { expectedDomain: "prolly-test", expectedRootHash: idxA.rootHash }), true);

  const multi = await engine.proveMembershipMultiproof(idxA.root, ["key:0001", "key:0199"]);
  assert.equal(verifyIndexProof(multi, { expectedDomain: "prolly-test", expectedRootHash: idxA.rootHash }), true);

  const range = await engine.proveRange(idxA.root, { min: "key:0010", max: "key:0020" });
  assert.equal(range.items.length, 11);
  assert.equal(verifyIndexProof(range, { expectedDomain: "prolly-test", expectedRootHash: idxA.rootHash }), true);

  // verifyProofEnvelope fails closed for index proofs when indexContext is omitted
  const idxRef = await createProofRef(blocks, mp);
  const idxEnv = finalizeEnvelope({
    envelopeKind: "outcome",
    factType: "operation.outcome",
    factId: "idx_out_1",
    factRef: { cid: protocolHash("block", { id: "idx_out_1" }) },
    ledgerHead: {
      protocol: PACTIUM_PROTOCOL,
      schema: PACTIUM_SCHEMA_VERSION,
      size: 1,
      rootHash: empty.rootHash,
      root: empty.rootHash,
      headId: "head_idx_1",
      createdAt: "2026-06-15T00:00:00.000Z"
    },
    proofRefs: [idxRef],
    disposition: "recorded",
    createdAt: "2026-06-15T00:00:00.000Z"
  });
  assert.equal((await verifyProofEnvelope(idxEnv, { blocks })).ok, false);
  assert.equal(
    (await verifyProofEnvelope(idxEnv, {
      blocks,
      indexContext: { expectedDomain: "prolly-test", expectedRootHash: idxA.rootHash }
    })).ok,
    true
  );
  const idxBundle = await buildProofBundle({ envelope: idxEnv, blocks });
  assert.equal((await verifyProofBundle(idxBundle)).ok, false);
  assert.equal(
    (await verifyProofBundle(idxBundle, {
      indexContext: { expectedDomain: "prolly-test", expectedRootHash: idxA.rootHash }
    })).ok,
    true
  );

  const prefixed = await engine.prefix(idxA.root, "key:019");
  assert.equal(prefixed.length, 10);

  const mutated = await engine.delete((await engine.put(idxA.root, "key:extra", { valueRef: "ref:extra" })).root, "key:0000");
  const diff = await engine.diff(idxA.root, mutated.root);
  assert.equal(diff.length, 2);
  const snap = await engine.readSnapshot(mutated.root);
  assert.equal(snap.count, 200);
});

test("Zero-I/O Proof Envelopes, Extensions, Trusted Manifests, and Portable Proof Bundles", async () => {
  const blocks = createMemoryBlockStore();
  const fact = {
    factType: "operation.outcome",
    operationId: "op-1",
    status: "succeeded",
    resultHash: protocolHash("operation.outcome", { ok: true })
  };
  const factBlock = await blocks.putBlock(fact);
  assert.equal(blocks.hasBlock(factBlock.cid), true);

  const leaf0 = ledgerLeafHash({ idx: 0 });
  const leaf1 = ledgerLeafHash(fact);
  const incProof = createLedgerInclusionProof({ leafHashes: [leaf0, leaf1], index: 1 });
  const proofRef = await createProofRef(blocks, incProof);
  const critExt = await materializeExtension(blocks, {
    name: "ext.post",
    critical: true,
    value: { signed: true }
  });

  const head = {
    protocol: PACTIUM_PROTOCOL,
    schema: PACTIUM_SCHEMA_VERSION,
    size: 2,
    rootHash: incProof.rootHash,
    root: incProof.rootHash,
    headId: "head_2",
    createdAt: "2026-06-15T00:00:00.000Z"
  };

  const envelope = finalizeEnvelope({
    envelopeKind: "outcome",
    factType: "operation.outcome",
    factId: "out_1",
    factRef: { cid: factBlock.cid },
    ledgerHead: head,
    proofRefs: [proofRef],
    extensions: [critExt],
    disposition: "recorded",
    createdAt: "2026-06-15T00:00:00.000Z"
  });

  // Critical extension rejected unless explicitly supported
  assert.equal((await verifyProofEnvelope(envelope, { blocks })).ok, false);
  assert.equal(
    (await verifyProofEnvelope(envelope, { blocks, supportedCriticalExtensions: ["ext.post"] })).ok,
    true
  );

  // ML-DSA-87 trusted-manifest verification + portable bundle verification
  const kp = generateMlDsa87KeyPair(new Uint8Array(32).fill(44));
  const manifest = createVerifierManifest({
    quorum: 1,
    signers: [{ signerId: "head-signer", publicKey: encodeStandardBase64(kp.publicKey), roles: ["ledger-head"] }]
  });
  const headSig = signLedgerHead(head, {
    secretKey: kp.secretKey,
    signerId: "head-signer",
    manifest
  });
  const signedEnvelope = { ...envelope, ledgerHead: { ...head, signatures: [headSig] } };
  const trustedCheck = await verifyProofEnvelope(signedEnvelope, {
    blocks,
    supportedCriticalExtensions: ["ext.post"],
    trustPolicy: PACTIUM_TRUST_POLICIES.trustedManifestRequired,
    trustedManifest: manifest
  });
  assert.equal(trustedCheck.ok, true);
  assert.equal(trustedCheck.ledgerHeadTrusted, true);

  const bundle = await buildProofBundle({ envelope, blocks });
  assert.equal((await verifyProofBundle(bundle, { supportedCriticalExtensions: ["ext.post"] })).ok, true);
  assert.equal((await verifyProofBundle({ ...bundle, bundleHash: "sha256:" + "00".repeat(32) })).ok, false);
});
