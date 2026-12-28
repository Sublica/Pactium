import assert from "node:assert/strict";
import test from "node:test";
import {
  createMemoryStoragePort, createPactium, createVerifiableIndexEngine,
  verifyProofBundle, verifyProofEnvelope, emptyTreeHash, PACTIUM_PROOF_TYPES as kinds,
} from "../../dist/index.js";
import { createLedgerTransparencyLog } from "../../dist/ledger/transparency-log.js";
import { createDefaultProofVerifierRegistry } from "../../dist/proof/registry.js";
import { startPactiumHttpServer } from "../../dist/http.js";

test("only absent metadata means a new ledger; only absent frontiers can be hydrated", async () => {
  const storage = createMemoryStoragePort();
  const log = createLedgerTransparencyLog({ storage, ledgerId: "example" });
  const scope = "ledger:example:meta";
  assert.equal((await log.head()).size, 0);
  await log.append({ n: 1 });
  const meta = await storage.getProtocolObject(scope, "state");
  const { compactRange, ...legacy } = meta;
  for (const bad of [
    null, [], true, "x", {}, { size: -1 }, { size: 0 }, { size: "0" },
    { size: 1, rootHash: "bad" }, { size: 1, rootHash: null },
    ...[null, {}, { size: 2, hashes: [] }, { size: 1, hashes: [] },
      { size: 1, hashes: ["bad"] }, { size: 1, hashes: [emptyTreeHash()] }]
      .map(value => ({ ...meta, compactRange: value })),
  ]) {
    await storage.putProtocolObject(scope, "state", bad);
    await assert.rejects(log.head(), /Corrupt/);
    await assert.rejects(log.append({ n: 2 }), /Corrupt/);
    assert.deepEqual(await storage.getProtocolObject(scope, "state"), bad);
  }
  await storage.putProtocolObject(scope, "state", legacy);
  await log.append({ n: 2 });
  assert.equal((await log.head()).size, 2);
  await storage.putProtocolObject("ledger:example:entry", "0", { leafHash: "bad" });
  await assert.rejects(log.readEntry(0), /Corrupt/);
  await assert.rejects(log.getInclusionProof(0), /Corrupt/);
  assert.equal(await log.readEntry(99), null);
});

test("all replay paths require the original envelope, including completed outcomes", async () => {
  const storage = createMemoryStoragePort();
  const core = createPactium({ storage });
  const args = { operationId: "op", idempotencyKey: "one" };
  const intent = await core.beginOperationIntent(args);
  const finish = () => core.appendOperationOutcome({ intentId: intent.factId, idempotencyKey: "done" });
  const receipt = () => core.recordOperationReceipt(args);
  for (const [record, replay] of [[intent, () => core.beginOperationIntent(args)], [await finish(), finish], [await receipt(), receipt]]) {
    assert.equal((await replay()).replayed, true);
    for (const patch of [{ envelopeId: "other" }, { factId: null }, { ledgerHead: {} }, { proofRefs: [null] }, { schema: "invalid" }]) {
      await storage.putProtocolObject("core:envelope", record.envelopeId, { ...record, ...patch });
      await assert.rejects(replay(), /Corrupt/);
    }
    await storage.deleteProtocolObject("core:envelope", record.envelopeId);
    await assert.rejects(replay(), /Corrupt/);
  }
});

test("index proofs match the requested kind including membership multiproof children", async () => {
  const engine = createVerifiableIndexEngine({ storage: createMemoryStoragePort(), domain: "test" });
  const { root } = await engine.createIndex([{ key: "a", valueRef: "1" }, { key: "c", valueRef: "3" }]);
  const registry = createDefaultProofVerifierRegistry();
  const member = await engine.prove(root, "a");
  const missing = await engine.prove(root, "b");
  const multi = await engine.proveMembershipMultiproof(root, ["a", "c"]);
  const range = await engine.proveRange(root, { min: "a", max: "c" });
  for (const proof of [member, missing, multi, range]) {
    for (const kind of [kinds.indexMembership, kinds.indexNonMembership, kinds.indexMembershipMultiproof, kinds.indexRange]) {
      assert.equal(registry.get(kind)(proof), kind === proof.proofType);
    }
  }
  for (const proofs of [null, {}, [member, missing], [null]]) {
    assert.equal(registry.get(multi.proofType)({ ...multi, proofs }), false);
  }
  for (const kind of [kinds.ledgerInclusion, kinds.ledgerConsistency]) {
    assert.equal(registry.get(kind)({}), false);
  }
});

test("bundle index agrees with decoded block locations and malformed refs fail", async () => {
  const core = createPactium();
  const intent = await core.beginOperationIntent({ operationId: "x" });
  const bundle = await core.exportProofBundle(intent.envelopeId);
  for (const index of [null, {}, [], [null], [{ ...bundle.index[0], offset: 0 }]]) {
    const result = await verifyProofBundle({ ...bundle, index });
    assert.ok(result.failures.some(f => f.code === "invalid_bundle_index"));
  }
  assert.equal((await verifyProofEnvelope({ ...intent, proofRefs: {} })).ok, false);
});

test("HTTP shutdown can be awaited repeatedly", async () => {
  const service = await startPactiumHttpServer({ inMemory: true });
  await Promise.all([service.close(), service.close()]);
  assert.equal(service.server.listening, false);
});

test("ledger proof paths are mandatory even at singleton and empty boundaries", async () => {
  const { verifyLedgerConsistencyProof, verifyLedgerInclusionProof } = await import("../../dist/index.js");
  const storage = createMemoryStoragePort();
  const log = createLedgerTransparencyLog({ storage, ledgerId: "sizes" });
  for (let n = 0; n < 9; n++) await log.append({ n });
  for (const size of [1, 3, 5, 8, 9]) {
    const inclusion = await log.getInclusionProof(size - 1, size);
    const consistency = await log.getConsistencyProof(size === 1 ? 0 : size - 1, size);
    assert.equal(verifyLedgerInclusionProof({ proof: inclusion }), true);
    assert.equal(verifyLedgerConsistencyProof({ proof: consistency }), true);
    for (const path of [undefined, null, {}, ["bad"], [false]]) {
      assert.equal(verifyLedgerInclusionProof({ proof: { ...inclusion, auditPath: path } }), false);
      assert.equal(verifyLedgerConsistencyProof({ proof: { ...consistency, consistencyPath: path } }), false);
    }
    assert.equal(verifyLedgerConsistencyProof({ proof: consistency, oldHead: { size, rootHash: "" } }), false);
    assert.equal(verifyLedgerConsistencyProof({ proof: consistency, newHead: { size, rootHash: "" } }), false);
    assert.equal((await log.readEntry(size - 1)).index, size - 1);
  }
  await assert.rejects(log.getConsistencyProof(2, 1), RangeError);
  await assert.rejects(log.getInclusionProof(1, 0), RangeError);
  await storage.putProtocolObject("ledger:sizes:node", "1:0", "bad");
  await assert.rejects(log.getInclusionProof(2, 3), /Corrupt/);
});

test("snapshot verification propagates storage failures reading the live ledger", async () => {
  const { createBlindCommitmentPolicy, createSnapshotProof, cidForBytes, protocolHash,
    generateMlDsa87KeyPair, encodeStandardBase64, PACTIUM_SIGNATURE_ALGORITHM } = await import("../../dist/index.js");
  const keys = generateMlDsa87KeyPair();
  const policy = createBlindCommitmentPolicy({
    policyId: "snapshot-log",
    quorumPolicy: { mode: "single", minSigners: 1, eligibleSigners: [
      { keyId: "test", alg: PACTIUM_SIGNATURE_ALGORITHM, pubkey: encodeStandardBase64(keys.publicKey) }
    ] },
    snapshotPolicy: { enabled: true, requireConsistencyProof: true, requireQuorumSignature: true }
  });
  const storage = createMemoryStoragePort();
  const log = createLedgerTransparencyLog({ storage, ledgerId: policy.policyId });
  const first = await log.append({ n: 1 });
  await log.append({ n: 2 });
  const proof = createSnapshotProof({
    ledgerId: "snapshot-log", epoch: 0, fromSeq: 0, toSeq: 0,
    prevStateRoot: protocolHash("state.commit", { n: 1 }), nextStateRoot: protocolHash("state.commit", { n: 2 }),
    snapshotCid: cidForBytes(new Uint8Array(4)), snapshotBytes: 4, parentHeadHashes: [], deltas: [],
    prevLedgerHead: { size: 0, rootHash: emptyTreeHash() }, ledgerLeafHashes: [first.entry.leafHash],
    signers: [{ keyId: "test", ...keys }], createdAt: "2026-06-15T00:00:00.000Z"
  });
  await storage.putProtocolObject("ledger:snapshot-log:entry", "0", {});
  const core = createPactium({ storage, policy });
  await assert.rejects(core.commitSnapshot({ proof }), /Corrupt ledger entry/);
});

test("corrupt replay mappings never become new operations", async () => {
  const storage = createMemoryStoragePort();
  const core = createPactium({ storage });
  for (const bad of [null, {}, { envelopeId: 1 }, { envelopeId: "" }]) {
    await storage.putProtocolObject("core:idempotency", "intent:default:key", bad);
    await assert.rejects(core.beginOperationIntent({ idempotencyKey: "key" }), /Corrupt replay/);
  }
  const args = { operationId: "receipt", profile: "on-change", changeKey: "status" };
  const receipt = await core.recordOperationReceipt(args);
  await storage.deleteProtocolObject("core:envelope", receipt.envelopeId);
  await assert.rejects(core.recordOperationReceipt(args), /Corrupt/);
});

test("ledger reads and paged exports surface a missing committed leaf", async () => {
  const storage = createMemoryStoragePort();
  const log = createLedgerTransparencyLog({ storage, ledgerId: "export" });
  const { head } = await log.append({ message: "first" });
  assert.equal((await log.readHeadById()).size, 1);
  assert.equal((await log.readHeadById(head.headId)).rootHash, head.rootHash);
  assert.equal(await log.readHeadById("absent"), null);
  assert.equal((await log.entries()).length, 1);
  assert.equal((await log.pageEntries()).start, 0);
  await storage.deleteProtocolObject("ledger:export:entry", "0");
  await assert.rejects(log.entries(), /Corrupt/);
  await assert.rejects(log.pageEntries(), /Corrupt/);
});

test("bounded index caches release old keys and their weights on replacement and eviction", async () => {
  const { cacheSet, cacheGet, createWeightedLruCache } = await import("../../dist/shared/lru-cache.js");
  const entries = new Map();
  for (const key of ["node", "root", "node", "leaf"]) cacheSet(entries, key, key, 2);
  assert.equal(cacheGet(entries, "root"), undefined);
  assert.equal(cacheGet(entries, "node"), "node");
  assert.deepEqual([...entries.keys()], ["leaf", "node"]);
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
