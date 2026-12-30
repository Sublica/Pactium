import assert from "node:assert/strict";
import test from "node:test";

import {
  PACTIUM_SIGNATURE_ALGORITHM,
  cidForBytes,
  computeMerkleTreeRoot,
  createBlindCommit,
  createBlindCommitmentPolicy,
  createCompactRange,
  createMemoryBlockStore,
  createSubtreeConsistencyProof,
  createSubtreeInclusionProof,
  createVerifiableIndexEngine,
  deriveEpochAuthKey,
  deriveEpochBlindToken,
  encodeStandardBase64,
  generateMlDsa87KeyPair,
  ledgerLeafHash,
  protocolHash,
  utf8Encode,
  validateBlindCommitAgainstPolicy,
  verifyDagConsistency,
  verifyIndexProof,
  verifyLedgerConsistencyProof,
  verifyLedgerInclusionProof
} from "../../dist/index.js";

test("Merkle Frontier: 1,000+ incremental appends & subtree proofs run in O(log N) lookups with exact RFC 6962 parity", async () => {
  const frontier = createCompactRange();
  const subtrees = new Map();
  let lookups = 0;
  const getSubtreeHash = (level, idx) => {
    lookups += 1;
    return subtrees.get(`${level}:${idx}`) ?? null;
  };

  const leafHashes = [];
  const total = 1025;
  for (let i = 0; i < total; i += 1) {
    const leafHash = ledgerLeafHash({ seq: i, tag: `item-${i}` });
    leafHashes.push(leafHash);
    const completed = frontier.append(leafHash);
    for (const node of completed) {
      subtrees.set(`${node.level}:${node.index}`, node.hash);
    }
    if (i === 0 || i === 1 || i === 2 || i === 15 || i === 16 || i === 127 || i === 512 || i === total - 1) {
      assert.equal(frontier.rootHash(), computeMerkleTreeRoot(leafHashes));
    }
  }

  const finalHead = { size: frontier.size, rootHash: frontier.rootHash() };
  for (const idx of [0, 1, 7, 511, 512, 1023, 1024]) {
    lookups = 0;
    const proof = await createSubtreeInclusionProof({
      treeSize: finalHead.size,
      index: idx,
      expectedRootHash: finalHead.rootHash,
      getSubtreeHash
    });
    assert.equal(verifyLedgerInclusionProof({ head: finalHead, proof }), true);
    assert.ok(lookups < 30, `Inclusion proof at ${idx} took ${lookups} lookups`);
  }

  for (const firstSize of [1, 2, 16, 100, 512, 777, 1024]) {
    lookups = 0;
    const cp = await createSubtreeConsistencyProof({
      firstSize,
      secondSize: finalHead.size,
      expectedSecondRootHash: finalHead.rootHash,
      getSubtreeHash
    });
    assert.equal(
      verifyLedgerConsistencyProof({
        oldHead: { size: firstSize, rootHash: computeMerkleTreeRoot(leafHashes.slice(0, firstSize)) },
        newHead: finalHead,
        proof: cp
      }),
      true
    );
    assert.ok(lookups < 40, `Consistency proof from ${firstSize} took ${lookups} lookups`);
  }

  // Fallback recursive derivation when an internal node is omitted from subtree map
  subtrees.delete("1:0");
  const fallbackProof = await createSubtreeInclusionProof({
    treeSize: finalHead.size,
    index: 0,
    expectedRootHash: finalHead.rootHash,
    getSubtreeHash
  });
  assert.equal(verifyLedgerInclusionProof({ head: finalHead, proof: fallbackProof }), true);
});

test("Hash-DAG: 1,000+ incremental blind commits validate in O(parents) lookups", () => {
  const kp = generateMlDsa87KeyPair(new Uint8Array(32).fill(77));
  const policy = createBlindCommitmentPolicy({
    policyId: "dag-scale",
    topologyMode: "hash_dag",
    quorumPolicy: {
      mode: "single",
      minSigners: 1,
      eligibleSigners: [{ keyId: "k1", alg: PACTIUM_SIGNATURE_ALGORITHM, pubkey: encodeStandardBase64(kp.publicKey) }]
    },
    blindCommitment: { maxPayloadBytes: 1024, requireEpochBlindToken: true, requireQuorumOnEpochAdvance: false }
  });

  const ledgerId = "room-scale";
  const epochKey = deriveEpochAuthKey({ epochSecret: new Uint8Array(32).fill(11), ledgerId, epoch: 0 });
  const allCommits = [];
  let prevCommit = null;

  for (let seq = 0; seq < 1005; seq += 1) {
    const payload = utf8Encode(`evt-${seq}`);
    const cid = cidForBytes(payload);
    const stateRoot = protocolHash("state.commit", { seq });
    const commit = createBlindCommit({
      ledgerId,
      epoch: 0,
      seq,
      parentHashes: prevCommit ? [prevCommit.commitHash] : [],
      payloadCid: cid,
      payloadBytes: payload.byteLength,
      stateRoot,
      blindToken: deriveEpochBlindToken({
        epochAuthKey: epochKey,
        ledgerId,
        epoch: 0,
        stateRoot,
        payloadCid: cid,
        nonce: String(seq)
      })
    });
    // Pass ONLY the immediate parent in existingCommitsByHash (O(parents) validation!)
    const parentOnlyMap = prevCommit ? new Map([[prevCommit.commitHash, prevCommit]]) : new Map();
    const res = validateBlindCommitAgainstPolicy({
      commit,
      policy,
      existingCommitsByHash: parentOnlyMap,
      existingCommitCount: seq,
      epochAuthKey: epochKey
    });
    assert.equal(res.ok, true);
    allCommits.push(commit);
    prevCommit = commit;
  }

  const audit = verifyDagConsistency({
    commits: allCommits,
    topologyMode: "hash_dag",
    trustedHeadHashes: [prevCommit.commitHash]
  });
  assert.equal(audit.ok, true);
  assert.deepEqual(audit.heads, [prevCommit.commitHash]);
});

test("Prolly Merkle Index: incremental mutate() matches full createIndex() bit-for-bit in O(log N) block reads", async () => {
  const baseBlocks = createMemoryBlockStore();
  let blockReads = 0;
  const spyBlocks = {
    putBlock: (value, options) => baseBlocks.putBlock(value, options),
    getBlock: (cid) => {
      blockReads += 1;
      return baseBlocks.getBlock(cid);
    },
    hasBlock: (cid) => baseBlocks.hasBlock(cid)
  };
  const engine = createVerifiableIndexEngine({ blocks: spyBlocks, domain: "prolly-inc" });

  const state = new Map();
  const initialEntries = [];
  for (let i = 0; i < 260; i += 1) {
    const key = `k:${String(i * 3).padStart(5, "0")}`;
    const valueRef = `v:${i}`;
    const valueHash = protocolHash("block", { key, valueRef });
    state.set(key, { key, valueRef, valueHash });
    initialEntries.push({ key, valueRef, valueHash });
  }
  let root = (await engine.createIndex(initialEntries)).root;

  let rng = 0x12345678;
  function nextRand() {
    rng = (Math.imul(rng, 1664525) + 1013904223) >>> 0;
    return rng;
  }

  for (let step = 0; step < 120; step += 1) {
    const mode = step % 5;
    let res;
    if (mode === 0) {
      const idx = nextRand() % 1000;
      const key = `k:${String(idx).padStart(5, "0")}`;
      const valueRef = `ins:${step}:${idx}`;
      const valueHash = protocolHash("block", { key, valueRef });
      state.set(key, { key, valueRef, valueHash });
      res = await engine.put(root, key, { valueRef, valueHash });
    } else if (mode === 1) {
      const keys = [...state.keys()];
      const key = keys[nextRand() % keys.length];
      const valueRef = `upd:${step}`;
      const valueHash = protocolHash("block", { key, valueRef });
      state.set(key, { key, valueRef, valueHash });
      res = await engine.put(root, key, { valueRef, valueHash });
    } else if (mode === 2) {
      const keys = [...state.keys()];
      const key = keys[nextRand() % keys.length];
      state.delete(key);
      res = await engine.delete(root, key);
    } else if (mode === 3) {
      const key = `z:${String(step).padStart(6, "0")}`;
      const valueRef = `ord:${step}`;
      const valueHash = protocolHash("block", { key, valueRef });
      state.set(key, { key, valueRef, valueHash });
      res = await engine.put(root, key, { valueRef, valueHash });
    } else {
      const k1 = `b:${String(step).padStart(4, "0")}:a`;
      const k2 = `b:${String(step).padStart(4, "0")}:b`;
      const e1 = { key: k1, valueRef: `r1:${step}`, valueHash: protocolHash("block", { k1, step }) };
      const e2 = { key: k2, valueRef: `r2:${step}`, valueHash: protocolHash("block", { k2, step }) };
      state.set(k1, e1);
      state.set(k2, e2);
      res = await engine.mutate(root, [
        { op: "put", ...e1 },
        { op: "put", ...e2 }
      ]);
    }
    root = res.root;

    if (step % 10 === 0 || step === 119) {
      const referenceEngine = createVerifiableIndexEngine({ domain: "prolly-inc" });
      const expected = await referenceEngine.createIndex([...state.values()]);
      assert.equal(res.rootHash, expected.rootHash, `rootHash mismatch at step ${step}`);
      assert.equal(res.root, expected.root, `root CID mismatch at step ${step}`);
      assert.equal(res.count, expected.count, `count mismatch at step ${step}`);
    }
  }

  blockReads = 0;
  const tailKey = "z:999999";
  const tailRes = await engine.put(root, tailKey, { valueRef: "tail" });
  assert.ok(blockReads < 15, `Expected O(log N) block reads (< 15), got ${blockReads}`);
  const proof = await engine.prove(tailRes.root, tailKey);
  assert.equal(verifyIndexProof(proof, { expectedDomain: "prolly-inc", expectedRootHash: tailRes.rootHash }), true);

  const onDemandSnap = await engine.readSnapshot(tailRes.root);
  assert.equal(onDemandSnap.count, state.size + 1);
  assert.ok(Array.isArray(onDemandSnap.chunkBoundaries) && onDemandSnap.chunkBoundaries.length > 0);
});
