import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";

import {
  PACTIUM_SIGNATURE_ALGORITHM,
  cidForBytes,
  computeMerkleTreeRoot,
  createAppendOnlyEventLog,
  createBlindCommit,
  createBlindCommitmentPolicy,
  createLedgerTransparencyLog,
  createMemoryStoragePort,
  createPactium,
  createStateCommitStore,
  createVerifiableIndexEngine,
  deriveEpochAuthKey,
  deriveEpochBlindToken,
  encodeStandardBase64,
  generateMlDsa87KeyPair,
  protocolHash,
  utf8Encode,
  verifyIndexProof,
  verifyLedgerConsistencyProof,
  verifyLedgerInclusionProof
} from "../../dist/index.js";
import { createDurableObjectSqliteStoragePort } from "../../dist/storage/do-sqlite.js";

function wrapWithReadCounter(storage) {
  let objectReads = 0;
  let blockReads = 0;
  let listCalls = 0;
  const wrapped = {
    ...storage,
    async getProtocolObject(scope, key, fallback) {
      objectReads += 1;
      return storage.getProtocolObject(scope, key, fallback);
    },
    async getBlock(cid) {
      blockReads += 1;
      return storage.getBlock(cid);
    },
    async listProtocolObjectKeys(scope) {
      listCalls += 1;
      return storage.listProtocolObjectKeys ? storage.listProtocolObjectKeys(scope) : [];
    }
  };
  return {
    storage: wrapped,
    reset() {
      objectReads = 0;
      blockReads = 0;
      listCalls = 0;
    },
    counts() {
      return { objectReads, blockReads, listCalls };
    }
  };
}

test("Transparency Log: 1,000+ incremental appends run in O(log N) reads with exact RFC 6962 parity", async () => {
  const base = createMemoryStoragePort();
  const spy = wrapWithReadCounter(base);
  const log = createLedgerTransparencyLog({ storage: spy.storage, ledgerId: "scale-log" });

  const leafHashes = [];
  const total = 1025;
  let lastResult;
  for (let i = 0; i < total; i += 1) {
    if (i === total - 1) spy.reset();
    lastResult = await log.append({ seq: i, tag: `item-${i}` });
    leafHashes.push(lastResult.entry.leafHash);
    if (i === 0 || i === 1 || i === 2 || i === 15 || i === 16 || i === 127 || i === 512 || i === total - 1) {
      assert.equal(lastResult.head.rootHash, computeMerkleTreeRoot(leafHashes));
      assert.equal(verifyLedgerInclusionProof({ head: lastResult.head, proof: lastResult.inclusionProof }), true);
      assert.equal(
        verifyLedgerConsistencyProof({
          oldHead: lastResult.previousHead,
          newHead: lastResult.head,
          proof: lastResult.consistencyProof
        }),
        true
      );
    }
  }

  // Appending leaf #1025 must take O(log N) object reads (well below 40), never O(N)=1025!
  const finalAppendReads = spy.counts().objectReads;
  assert.ok(finalAppendReads < 40, `Expected O(log N) reads (< 40), got ${finalAppendReads}`);

  // On-demand inclusion & consistency proofs for arbitrary historical indices & sizes
  for (const idx of [0, 1, 7, 511, 512, 1023, 1024]) {
    spy.reset();
    const proof = await log.getInclusionProof(idx);
    assert.equal(verifyLedgerInclusionProof({ head: lastResult.head, proof }), true);
    assert.ok(spy.counts().objectReads < 30, `Inclusion proof at ${idx} took ${spy.counts().objectReads} reads`);
  }
  for (const firstSize of [1, 2, 16, 100, 512, 777, 1024]) {
    spy.reset();
    const cp = await log.getConsistencyProof(firstSize);
    assert.equal(
      verifyLedgerConsistencyProof({
        oldHead: { size: firstSize, rootHash: computeMerkleTreeRoot(leafHashes.slice(0, firstSize)) },
        newHead: lastResult.head,
        proof: cp
      }),
      true
    );
    assert.ok(spy.counts().objectReads < 40, `Consistency proof from ${firstSize} took ${spy.counts().objectReads} reads`);
  }

  // Lazy backward-compatible hydration when persisted compactRange is stripped
  const meta = await base.getProtocolObject("ledger:scale-log:meta", "state", null);
  const { compactRange: _dropped, ...legacyMeta } = meta;
  await base.putProtocolObject("ledger:scale-log:meta", "state", legacyMeta);
  const afterHydration = await log.append({ seq: total, tag: "post-hydrate" });
  leafHashes.push(afterHydration.entry.leafHash);
  assert.equal(afterHydration.head.rootHash, computeMerkleTreeRoot(leafHashes));
  assert.equal(verifyLedgerInclusionProof({ head: afterHydration.head, proof: afterHydration.inclusionProof }), true);
});

test("Hash-DAG: 1,000+ incremental blind commits validate in O(parents) reads without full-graph scans", async () => {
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

  const base = createMemoryStoragePort();
  const spy = wrapWithReadCounter(base);
  const pactium = createPactium({ storage: spy.storage, policy });
  const ledgerId = "room-scale";
  const epochKey = deriveEpochAuthKey({ epochSecret: new Uint8Array(32).fill(11), ledgerId, epoch: 0 });

  let prevHash = null;
  const total = 1005;
  for (let seq = 0; seq < total; seq += 1) {
    const payload = utf8Encode(`evt-${seq}`);
    const cid = cidForBytes(payload);
    const stateRoot = protocolHash("state.commit", { seq });
    const commit = createBlindCommit({
      ledgerId,
      epoch: 0,
      seq,
      parentHashes: prevHash ? [prevHash] : [],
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
    if (seq === total - 1) spy.reset();
    const res = await pactium.appendBlindCommit({ commit, epochAuthKey: epochKey });
    assert.equal(res.ok, true);
    prevHash = commit.commitHash;
  }

  // Final append at seq=1004 must NEVER call listProtocolObjectKeys and must do O(log N) reads total!
  const finalCounts = spy.counts();
  assert.equal(finalCounts.listCalls, 0, "appendBlindCommit must not scan all DAG commit keys");
  assert.ok(finalCounts.objectReads < 50, `Expected O(parents + log N) reads (< 50), got ${finalCounts.objectReads}`);

  // getDagHeads must be O(1) (1 read, 0 listCalls)
  spy.reset();
  const heads = await pactium.getDagHeads(ledgerId);
  assert.deepEqual(heads, [prevHash]);
  assert.equal(spy.counts().listCalls, 0);
  assert.ok(spy.counts().objectReads <= 2);

  // Explicit cold audit still agrees 100%
  const audit = await pactium.verifyDagConsistency({ ledgerId, trustedHeadHashes: [prevHash] });
  assert.equal(audit.ok, true);
  assert.deepEqual(audit.heads, [prevHash]);
});

test("Prolly Merkle Index: incremental mutate() matches full createIndex() bit-for-bit with zero unpruned snapshot bloat", async () => {
  const base = createMemoryStoragePort();
  const spy = wrapWithReadCounter(base);
  const engine = createVerifiableIndexEngine({ storage: spy.storage, domain: "prolly-inc" });

  // Seed 260 keys so tree has height >= 2 and multiple leaf chunks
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

  // Deterministic pseudo-random sequence of inserts, updates, deletes, and boundary mutations
  let rng = 0x12345678;
  function nextRand() {
    rng = (Math.imul(rng, 1664525) + 1013904223) >>> 0;
    return rng;
  }

  for (let step = 0; step < 120; step += 1) {
    const mode = step % 5;
    let res;
    if (mode === 0) {
      // Insert new key in middle/prefix/suffix
      const idx = nextRand() % 1000;
      const key = `k:${String(idx).padStart(5, "0")}`;
      const valueRef = `ins:${step}:${idx}`;
      const valueHash = protocolHash("block", { key, valueRef });
      state.set(key, { key, valueRef, valueHash });
      res = await engine.put(root, key, { valueRef, valueHash });
    } else if (mode === 1) {
      // Update existing key
      const keys = [...state.keys()];
      const key = keys[nextRand() % keys.length];
      const valueRef = `upd:${step}`;
      const valueHash = protocolHash("block", { key, valueRef });
      state.set(key, { key, valueRef, valueHash });
      res = await engine.put(root, key, { valueRef, valueHash });
    } else if (mode === 2) {
      // Delete existing key
      const keys = [...state.keys()];
      const key = keys[nextRand() % keys.length];
      state.delete(key);
      res = await engine.delete(root, key);
    } else if (mode === 3) {
      // Append strictly increasing key (workspace ws-order pattern)
      const key = `z:${String(step).padStart(6, "0")}`;
      const valueRef = `ord:${step}`;
      const valueHash = protocolHash("block", { key, valueRef });
      state.set(key, { key, valueRef, valueHash });
      res = await engine.put(root, key, { valueRef, valueHash });
    } else {
      // Small multi-key batch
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

    // Verify bit-for-bit equality against fresh full build every 10 steps (and final step)
    if (step % 10 === 0 || step === 119) {
      const referenceEngine = createVerifiableIndexEngine({
        storage: createMemoryStoragePort(),
        domain: "prolly-inc"
      });
      const expected = await referenceEngine.createIndex([...state.values()]);
      assert.equal(res.rootHash, expected.rootHash, `rootHash mismatch at step ${step}`);
      assert.equal(res.root, expected.root, `root CID mismatch at step ${step}`);
      assert.equal(res.count, expected.count, `count mismatch at step ${step}`);
    }
  }

  // Single mutation on the ~300-entry tree must read only a handful of blocks, not all chunks
  spy.reset();
  const tailKey = "z:999999";
  const tailRes = await engine.put(root, tailKey, { valueRef: "tail" });
  assert.ok(spy.counts().blockReads < 15, `Expected O(log N) block reads (< 15), got ${spy.counts().blockReads}`);
  const proof = await engine.prove(tailRes.root, tailKey);
  assert.equal(verifyIndexProof(proof), true);

  // Verify ZERO unpruned historical index-snapshot objects were accumulated in storage
  const snapshotKeys = await base.listProtocolObjectKeys("index-snapshot:prolly-inc");
  assert.equal(snapshotKeys.length, 0, "mutate/createIndex must not accumulate unpruned index-snapshot objects");

  // readSnapshot still works on demand
  const onDemandSnap = await engine.readSnapshot(tailRes.root);
  assert.equal(onDemandSnap.count, state.size + 1);
  assert.ok(Array.isArray(onDemandSnap.chunkBoundaries) && onDemandSnap.chunkBoundaries.length > 0);
});

test("AppendOnlyEventLog & StateCommitStore: verifyCommit runs in O(1) reads after 150 commits", async () => {
  const base = createMemoryStoragePort();
  const spy = wrapWithReadCounter(base);
  const scs = createStateCommitStore({
    storage: spy.storage,
    indexEngine: createVerifiableIndexEngine({ storage: spy.storage, domain: "scs-scale" })
  });

  let lastCommit;
  for (let i = 0; i < 150; i += 1) {
    lastCommit = await scs.commitMutations({
      namespace: "ns1",
      mutations: [{ key: `k:${i}`, value: { i } }]
    });
  }

  spy.reset();
  const verified = await scs.verifyCommit(lastCommit.commitId);
  assert.equal(verified.ok, true);
  assert.equal(verified.detailsAuthenticated, true);
  assert.ok(spy.counts().objectReads <= 10, `Expected O(1) reads (<= 10), got ${spy.counts().objectReads}`);

  // Full cold partition audit still available explicitly
  const fullCheck = await scs.verifyCommit(lastCommit.commitId, { fullPartitionAudit: true });
  assert.equal(fullCheck.ok, true);
});

test("DO SQLite adapter stores native BLOBs without Base64 bloat and reads legacy payload_b64 rows", async () => {
  const db = new DatabaseSync(":memory:");
  const sql = {
    exec(query, ...bindings) {
      const trimmed = query.trim().toUpperCase();
      if (trimmed.startsWith("SELECT")) {
        const rows = db.prepare(query).all(...bindings);
        return { toArray: () => rows, [Symbol.iterator]: () => rows[Symbol.iterator]() };
      }
      db.prepare(query).run(...bindings);
      return { toArray: () => [], [Symbol.iterator]: () => [][Symbol.iterator]() };
    }
  };
  try {
    // 1. Fresh table uses native BLOB column `payload` (no `payload_b64` column)
    const fresh = createDurableObjectSqliteStoragePort({ sql }, { tablePrefix: "fresh_do" });
    await fresh.initialize();
    const rawBytes = Uint8Array.from({ length: 2048 }, (_, i) => (i * 131) & 0xff);
    const putRes = await fresh.putBlock(rawBytes, { kind: "blind-room-event" });
    const rawRow = db.prepare("SELECT typeof(payload) AS t, length(payload) AS len FROM fresh_do_blocks WHERE cid = ?").get(putRes.cid);
    assert.equal(rawRow.t, "blob");
    assert.equal(rawRow.len, 2048);
    const loaded = await fresh.getBlock(putRes.cid);
    assert.deepEqual(loaded.bytes, rawBytes);

    // 2. Legacy pre-upgrade table with `payload_b64 TEXT NOT NULL` stays readable AND new writes use `payload` BLOB
    db.exec(`CREATE TABLE legacy_do_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`);
    db.exec(`INSERT INTO legacy_do_meta (key, value) VALUES ('protocol', 'pactium.v1'), ('schema', 'pactium.v1.schema.latest')`);
    db.exec(`CREATE TABLE legacy_do_blocks (
      cid TEXT PRIMARY KEY, kind TEXT NOT NULL, codec TEXT NOT NULL,
      refs_json TEXT NOT NULL, byte_length INTEGER NOT NULL, created_at TEXT NOT NULL,
      is_raw INTEGER NOT NULL, payload_b64 TEXT NOT NULL
    )`);
    db.exec(`CREATE TABLE legacy_do_objects (
      scope TEXT NOT NULL, key TEXT NOT NULL, value_json TEXT NOT NULL, updated_at TEXT NOT NULL,
      PRIMARY KEY (scope, key)
    )`);
    const legacyBytes = utf8Encode("legacy-base64-block");
    const legacyCid = cidForBytes(legacyBytes);
    db.prepare(
      `INSERT INTO legacy_do_blocks (cid, kind, codec, refs_json, byte_length, created_at, is_raw, payload_b64)
       VALUES (?, 'raw', 'raw-bytes', '[]', ?, '2026-01-01T00:00:00.000Z', 1, ?)`
    ).run(legacyCid, legacyBytes.byteLength, encodeStandardBase64(legacyBytes));

    const migrated = createDurableObjectSqliteStoragePort({ sql }, { tablePrefix: "legacy_do" });
    await migrated.initialize();
    const oldRead = await migrated.getBlock(legacyCid);
    assert.deepEqual(oldRead.bytes, legacyBytes);

    const newBytes = utf8Encode("new-binary-blob-after-upgrade");
    const newPut = await migrated.putBlock(newBytes, { kind: "raw" });
    const newRow = db.prepare("SELECT typeof(payload) AS t, length(payload) AS len, payload_b64 FROM legacy_do_blocks WHERE cid = ?").get(newPut.cid);
    assert.equal(newRow.t, "blob");
    assert.equal(newRow.len, newBytes.byteLength);
    assert.equal(newRow.payload_b64, "");
    const newRead = await migrated.getBlock(newPut.cid);
    assert.deepEqual(newRead.bytes, newBytes);
  } finally {
    db.close();
  }
});
