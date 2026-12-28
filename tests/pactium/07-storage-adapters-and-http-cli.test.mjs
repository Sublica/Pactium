import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import {
  PACTIUM_SIGNATURE_ALGORITHM,
  cidForBytes,
  createBlindCommit,
  createBlindCommitmentPolicy,
  createPactium,
  deriveEpochAuthKey,
  deriveEpochBlindToken,
  encodeStandardBase64,
  generateMlDsa87KeyPair,
  protocolHash,
  utf8Encode
} from "../../dist/index.js";
import { startPactiumHttpServer } from "../../dist/http.js";
import { createD1StoragePort } from "../../dist/storage/d1.js";
import { createDurableObjectSqliteStoragePort } from "../../dist/storage/do-sqlite.js";
import { createMemoryStoragePort } from "../../dist/storage/memory.js";
import { createNodeSqliteStoragePort } from "../../dist/storage/node-sqlite.js";

const execFileAsync = promisify(execFile);
const REPO_ROOT = path.resolve(fileURLToPath(new URL("../..", import.meta.url)));

/**
 * Real SQLite-backed Cloudflare Durable Objects SqlStorage + transactionSync harness.
 * Executes real SQL statements through SQLite so all DDL, UPSERTs, scans, and GC are genuinely tested.
 */
function createRealDurableObjectHarness() {
  const db = new DatabaseSync(":memory:");
  const sql = {
    exec(query, ...bindings) {
      const trimmed = query.trim().toUpperCase();
      if (trimmed.startsWith("SELECT")) {
        const rows = db.prepare(query).all(...bindings);
        return {
          toArray: () => rows,
          [Symbol.iterator]: () => rows[Symbol.iterator]()
        };
      }
      db.prepare(query).run(...bindings);
      return { toArray: () => [], [Symbol.iterator]: () => [][Symbol.iterator]() };
    }
  };
  return {
    storage: {
      sql,
      transactionSync(closure) {
        db.exec("BEGIN IMMEDIATE");
        try {
          const result = closure();
          db.exec("COMMIT");
          return result;
        } catch (err) {
          db.exec("ROLLBACK");
          throw err;
        }
      }
    },
    closeDb: () => db.close()
  };
}

/**
 * Real SQLite-backed Cloudflare D1Database harness implementing prepare().bind() and atomic batch().
 */
function createRealD1Harness() {
  const db = new DatabaseSync(":memory:");
  function makeStmt(query, bindings = []) {
    return {
      _query: query,
      _bindings: bindings,
      bind(...values) {
        return makeStmt(query, values);
      },
      async first(colName) {
        const row = db.prepare(query).get(...bindings);
        if (!row) return null;
        return colName ? row[colName] : row;
      },
      async all() {
        return { results: db.prepare(query).all(...bindings) };
      },
      async run() {
        db.prepare(query).run(...bindings);
        return { success: true, meta: {} };
      }
    };
  }
  return {
    d1: {
      prepare: (query) => makeStmt(query),
      async batch(statements) {
        db.exec("BEGIN IMMEDIATE");
        const results = [];
        try {
          for (const stmt of statements) {
            const trimmed = stmt._query.trim().toUpperCase();
            if (trimmed.startsWith("SELECT")) {
              results.push({ results: db.prepare(stmt._query).all(...stmt._bindings) });
            } else {
              db.prepare(stmt._query).run(...stmt._bindings);
              results.push({ success: true });
            }
          }
          db.exec("COMMIT");
          return results;
        } catch (err) {
          db.exec("ROLLBACK");
          throw err;
        }
      }
    },
    closeDb: () => db.close()
  };
}

async function runStorageConformance(name, storage, extraCheck = null) {
  await storage.initialize();

  // Put / Get / Has / Deduplicate / Raw bytes / Walk
  const leaf = await storage.putBlock({ child: 1 }, { kind: "node" });
  const leafDup = await storage.putBlock({ child: 1 }, { kind: "node" });
  assert.equal(leafDup.existed, true, `${name}: dedup failed`);
  const parent = await storage.putBlock({ parent: true }, { kind: "node", refs: [leaf.cid] });
  const raw = await storage.putBlock(Uint8Array.of(9, 8, 7), { kind: "raw" });
  const rawLoaded = await storage.getBlock(raw.cid);
  assert.deepEqual(rawLoaded.bytes, Uint8Array.of(9, 8, 7));
  assert.equal(await storage.hasBlock(parent.cid), true);
  assert.equal(await storage.hasBlock("cid:sha256:" + "00".repeat(32)), false);

  const walked = await storage.walk(parent.cid);
  assert.equal(walked.count, 2);
  assert.equal(walked.missing.length, 0);

  // Protocol objects CRUD
  await storage.putProtocolObject("scope-a", "k2", { n: 2 });
  await storage.putProtocolObject("scope-a", "k1", { n: 1 });
  assert.deepEqual(await storage.getProtocolObject("scope-a", "k1"), { n: 1 });
  assert.equal(await storage.getProtocolObject("scope-a", "missing", "fb"), "fb");
  assert.deepEqual(await storage.listProtocolObjectKeys("scope-a"), ["k1", "k2"]);
  await storage.deleteProtocolObject("scope-a", "k1");
  assert.deepEqual(await storage.listProtocolObjectKeys("scope-a"), ["k2"]);

  // Scan & GC (dryRun vs execute)
  const scanned = await storage.scanBlocks({ limit: 2 });
  assert.equal(scanned.items.length, 2);
  assert.equal(scanned.done, false);

  const gcDry = await storage.collectGarbage({ roots: [parent.cid], sweepKinds: ["raw"], dryRun: true });
  assert.equal(gcDry.sweptCount, 1);
  assert.equal(await storage.hasBlock(raw.cid), true);

  const gcLive = await storage.collectGarbage({ roots: [parent.cid], sweepKinds: ["raw"], dryRun: false });
  assert.equal(gcLive.sweptCount, 1);
  assert.equal(await storage.hasBlock(raw.cid), false);

  // Full PactiumCore blind-commitment + structured-fact parity on this adapter
  const kp = generateMlDsa87KeyPair(new Uint8Array(32).fill(51));
  const blindPolicy = createBlindCommitmentPolicy({
    policyId: `policy-${name}`,
    topologyMode: "hash_dag",
    quorumPolicy: {
      mode: "single",
      minSigners: 1,
      eligibleSigners: [{ keyId: "k1", alg: PACTIUM_SIGNATURE_ALGORITHM, pubkey: encodeStandardBase64(kp.publicKey) }]
    },
    blindCommitment: { maxPayloadBytes: 1024, minPayloadBytes: 1 }
  });
  const core = createPactium({ storage, policy: blindPolicy });
  const epochKey = deriveEpochAuthKey({ epochSecret: new Uint8Array(32).fill(9), ledgerId: "r1", epoch: 0 });
  const payload = utf8Encode("opaque-room-event");
  const cid = cidForBytes(payload);
  const sr = protocolHash("state.commit", { r: 1 });
  const commit = createBlindCommit({
    ledgerId: "r1",
    epoch: 0,
    seq: 0,
    parentHashes: [],
    payloadCid: cid,
    payloadBytes: payload.byteLength,
    stateRoot: sr,
    blindToken: deriveEpochBlindToken({ epochAuthKey: epochKey, ledgerId: "r1", epoch: 0, stateRoot: sr, payloadCid: cid, nonce: "1" })
  });
  const appendRes = await core.appendBlindCommit({ commit, epochAuthKey: epochKey });
  assert.equal(appendRes.ok, true, `${name}: blind commit failed`);
  assert.equal((await core.doctor()).ok, true, `${name}: doctor failed`);

  if (extraCheck) await extraCheck(storage);

  await storage.close();
  await assert.rejects(() => storage.hasBlock(parent.cid), /closed/);
}

test("StoragePort conformance: pactium/storage/memory", async () => {
  const mem = createMemoryStoragePort();
  await runStorageConformance("memory", mem, async (s) => {
    assert.equal((await s.reclaimDatabasePages()).supported, false);
    assert.ok(s.pruneBlocks(() => false) === 0);
    assert.ok(s.pruneProtocolObjects(() => false) === 0);
  });
});

test("StoragePort conformance: pactium/storage/do-sqlite (real SQLite + transactionSync)", async () => {
  const { storage: doStorage, closeDb } = createRealDurableObjectHarness();
  try {
    const adapter = createDurableObjectSqliteStoragePort(doStorage);
    await runStorageConformance("do-sqlite", adapter, async (s) => {
      s.runTransactionSync(() => {
        s.putBlockSync({ syncTx: true }, { kind: "sync" });
        s.putProtocolObjectSync("sync-scope", "k", { ok: 1 });
      });
      assert.deepEqual(s.getProtocolObjectSync("sync-scope", "k"), { ok: 1 });
    });
  } finally {
    closeDb();
  }
});

test("StoragePort conformance: pactium/storage/d1 (real SQLite + atomic batch())", async () => {
  const { d1, closeDb } = createRealD1Harness();
  try {
    const adapter = createD1StoragePort(d1);
    await runStorageConformance("d1", adapter, async (s) => {
      const res = await s.commitBatch([
        { kind: "putBlock", value: { batched: 1 } },
        { kind: "putProtocolObject", scope: "batch-s", key: "k1", value: { v: 1 } },
        { kind: "putProtocolObject", scope: "batch-s", key: "k2", value: { v: 2 } },
        { kind: "deleteProtocolObject", scope: "batch-s", key: "k2" }
      ]);
      assert.equal(res.applied, 4);
      assert.deepEqual(await s.listProtocolObjectKeys("batch-s"), ["k1"]);
    });
  } finally {
    closeDb();
  }
});

test("StoragePort conformance: pactium/storage/node-sqlite (real file persistence + reopen)", async () => {
  const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "pactium-node-sqlite-"));
  try {
    const adapter = createNodeSqliteStoragePort({ dataDir: tempDir });
    await runStorageConformance("node-sqlite", adapter, async (s) => {
      assert.equal((await s.reclaimDatabasePages({ pages: 2 })).supported, true);
    });
    // Reopen persisted file and verify previous write survived
    const reopened = createNodeSqliteStoragePort({ dataDir: tempDir });
    await reopened.initialize();
    assert.deepEqual(await reopened.getProtocolObject("scope-a", "k2"), { n: 2 });
    await reopened.close();
  } finally {
    await fs.rm(tempDir, { recursive: true, force: true });
  }
});

test("pactium/http server and bin/pactium.mjs CLI", async () => {
  const started = await startPactiumHttpServer({
    inMemory: true,
    enableMutations: true,
    authorize: ({ headers }) => headers["x-auth"] === "ok"
  });
  try {
    const health = await fetch(`${started.url}/health`).then((r) => r.json());
    assert.equal(health.ok, true);

    const catalog = await fetch(`${started.url}/catalog`).then((r) => r.json());
    assert.equal(catalog.protocol, "pactium.v1");

    const unauth = await fetch(`${started.url}/operations`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ operationId: "op-http-1" })
    });
    assert.equal(unauth.status, 403);

    const opRes = await fetch(`${started.url}/operations`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-auth": "ok" },
      body: JSON.stringify({ operationId: "op-http-1" })
    }).then((r) => r.json());
    assert.equal(opRes.ok, true);

    const verEnv = await fetch(`${started.url}/verify/envelope`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ envelope: opRes.envelope })
    }).then((r) => r.json());
    assert.equal(verEnv.ok, true);

    const notFound = await fetch(`${started.url}/missing`);
    assert.equal(notFound.status, 404);
  } finally {
    started.server.closeAllConnections?.();
    await new Promise((resolve) => started.server.close(resolve));
  }

  // CLI smoke check
  const cliPath = path.join(REPO_ROOT, "bin", "pactium.mjs");
  const { stdout: verOut } = await execFileAsync(process.execPath, [cliPath, "--version"]);
  assert.equal(verOut.trim(), "1.0.0");
  const { stdout: docOut } = await execFileAsync(process.execPath, [cliPath, "doctor", "--in-memory"]);
  assert.equal(JSON.parse(docOut).ok, true);
});

test("StoragePort error guards: schema mismatch, invalid tablePrefix, direct SqlStorage, and in-memory node-sqlite", async () => {
  // Invalid prefixes & invalid targets
  assert.throws(() => createDurableObjectSqliteStoragePort({}), TypeError);
  assert.throws(() => createD1StoragePort(null), TypeError);
  assert.throws(() => createNodeSqliteStoragePort({ tablePrefix: "bad-prefix!" }), TypeError);

  // Direct SqlStorage without transactionSync wrapper + schema mismatch rejection
  const { storage: doHarness, closeDb: closeDo } = createRealDurableObjectHarness();
  try {
    const direct = createDurableObjectSqliteStoragePort(doHarness.sql);
    await direct.initialize();
    direct.runTransactionSync(() => direct.putProtocolObjectSync("s", "k", { a: 1 }));
    await direct.close();
    // Corrupt schema version in underlying SQLite and verify fail-closed
    doHarness.sql.exec("UPDATE pactium_meta SET value = ? WHERE key = ?", "pactium.v0.legacy", "schema");
    const badSchema = createDurableObjectSqliteStoragePort(doHarness.sql);
    await assert.rejects(() => badSchema.initialize(), /schema mismatch/);
  } finally {
    closeDo();
  }

  // D1 empty batch + schema mismatch rejection
  const { d1, closeDb: closeD1 } = createRealD1Harness();
  try {
    const d1Adapter = createD1StoragePort(d1);
    assert.equal((await d1Adapter.commitBatch([])).applied, 0);
    await d1Adapter.close();
    await d1.prepare("UPDATE pactium_meta SET value = ? WHERE key = ?").bind("pactium.v0.legacy", "schema").run();
    const badD1 = createD1StoragePort(d1);
    await assert.rejects(() => badD1.initialize(), /schema mismatch/);
  } finally {
    closeD1();
  }

  // node-sqlite in-memory mode + schema mismatch on disk + atomic rollback on throw inside withMutationTransaction
  const memSqlite = createNodeSqliteStoragePort({ inMemory: true });
  await memSqlite.initialize();
  assert.equal((await memSqlite.reclaimDatabasePages()).supported, false);

  const sqliteCore = createPactium({ storage: memSqlite });
  await assert.rejects(
    () =>
      sqliteCore.withMutationTransaction(async () => {
        await sqliteCore.recordOperation({ operationId: "op-will-rollback", workspaceId: "ws-rb" });
        // Nested savepoint rollback inside outer transaction
        await assert.rejects(
          () =>
            memSqlite.withWriteLock(async () => {
              await memSqlite.putProtocolObject("nested", "k", { v: 1 });
              throw new Error("inner abort");
            }),
          /inner abort/
        );
        throw new Error("outer abort");
      }),
    /outer abort/
  );
  assert.equal((await sqliteCore.doctor()).ledgerSize, 0);
  await sqliteCore.close();
  await memSqlite.close(); // idempotent close

  // Memory storage atomic rollback on throw inside withMutationTransaction
  const memCore = createPactium({ storage: createMemoryStoragePort() });
  await assert.rejects(
    () =>
      memCore.withMutationTransaction(async () => {
        await memCore.recordOperation({ operationId: "mem-rb", workspaceId: "ws-rb" });
        throw new Error("mem abort");
      }),
    /mem abort/
  );
  assert.equal((await memCore.doctor()).ledgerSize, 0);
  await memCore.close();
});

test("node-sqlite withWriteLock isolates concurrent independent transactions via AsyncLocalStorage and preserves nested savepoint semantics", async () => {
  const storage = createNodeSqliteStoragePort({ inMemory: true });
  await storage.initialize();

  const events = [];
  let releaseFirst;
  const firstGate = new Promise((resolve) => {
    releaseFirst = resolve;
  });

  // Start two independent concurrent top-level transactions.
  // tx1 suspends across an await boundary, writes, and then aborts.
  // tx2 must queue on lockTail instead of entering as a fake nested savepoint,
  // and tx2's commit must survive tx1's rollback.
  const tx1 = storage.withWriteLock(async () => {
    events.push("tx1:start");
    await storage.putProtocolObject("conc", "from-tx1", { ok: false });
    await firstGate;
    events.push("tx1:throw");
    throw new Error("tx1 rollback");
  });

  // Yield a microtask so tx1 is definitely inside its active transaction before tx2 starts.
  await Promise.resolve();

  const tx2 = storage.withWriteLock(async () => {
    events.push("tx2:start");
    // tx1 must already have rolled back before tx2 can observe storage.
    const leaked = await storage.getProtocolObject("conc", "from-tx1", null);
    assert.equal(leaked, null);
    await storage.putProtocolObject("conc", "from-tx2", { ok: true });
    events.push("tx2:commit");
    return "tx2-ok";
  });

  // Give tx2 a chance to run if it were mistakenly bypassing lockTail.
  await new Promise((resolve) => setTimeout(resolve, 15));
  assert.deepEqual(events, ["tx1:start"]);

  releaseFirst();
  await assert.rejects(() => tx1, /tx1 rollback/);
  assert.equal(await tx2, "tx2-ok");
  assert.deepEqual(events, ["tx1:start", "tx1:throw", "tx2:start", "tx2:commit"]);
  assert.equal(await storage.getProtocolObject("conc", "from-tx1", null), null);
  assert.deepEqual(await storage.getProtocolObject("conc", "from-tx2", null), { ok: true });

  // Inner savepoint rollback must not discard outer transaction writes; sibling nested
  // withWriteLock calls inside one transaction must also serialize cleanly.
  await storage.withWriteLock(async () => {
    await storage.putProtocolObject("nested", "outer", { kept: true });
    await assert.rejects(
      () =>
        storage.withWriteLock(async () => {
          await storage.putProtocolObject("nested", "inner-fail", { kept: false });
          throw new Error("inner savepoint fail");
        }),
      /inner savepoint fail/
    );
    const siblingOrder = [];
    await Promise.all([
      storage.withWriteLock(async () => {
        siblingOrder.push("s1:begin");
        await new Promise((resolve) => setTimeout(resolve, 10));
        await storage.putProtocolObject("nested", "s1", { v: 1 });
        siblingOrder.push("s1:end");
      }),
      storage.withWriteLock(async () => {
        siblingOrder.push("s2:begin");
        await storage.putProtocolObject("nested", "s2", { v: 2 });
        siblingOrder.push("s2:end");
      })
    ]);
    assert.deepEqual(siblingOrder, ["s1:begin", "s1:end", "s2:begin", "s2:end"]);
  });

  assert.deepEqual(await storage.getProtocolObject("nested", "outer", null), { kept: true });
  assert.equal(await storage.getProtocolObject("nested", "inner-fail", null), null);
  assert.deepEqual(await storage.getProtocolObject("nested", "s1", null), { v: 1 });
  assert.deepEqual(await storage.getProtocolObject("nested", "s2", null), { v: 2 });

  // Inner savepoint commit followed by outer rollback must roll back both.
  await assert.rejects(
    () =>
      storage.withWriteLock(async () => {
        await storage.putProtocolObject("outer-rb", "outer", { v: 1 });
        await storage.withWriteLock(async () => {
          await storage.putProtocolObject("outer-rb", "inner", { v: 2 });
        });
        throw new Error("outer fail after inner commit");
      }),
    /outer fail after inner commit/
  );
  assert.equal(await storage.getProtocolObject("outer-rb", "outer", null), null);
  assert.equal(await storage.getProtocolObject("outer-rb", "inner", null), null);

  await storage.close();
});

test("GC validates all refs before removing candidates on every SQL adapter", async t => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "gc-check-"));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const databasePath = path.join(dir, "test.db");
  const db = new DatabaseSync(databasePath);
  const durable = createRealDurableObjectHarness();
  const cloud = createRealD1Harness();
  t.after(() => { db.close(); durable.closeDb(); cloud.closeDb(); });
  const update = "UPDATE pactium_blocks SET refs_json = ? WHERE cid = ?";
  for (const [port, change] of [
    [createNodeSqliteStoragePort({ databasePath }), (...args) => db.prepare(update).run(...args)],
    [createDurableObjectSqliteStoragePort(durable.storage), (...args) => durable.storage.sql.exec(update, ...args)],
    [createD1StoragePort(cloud.d1), (...args) => cloud.d1.prepare(update).bind(...args).run()],
  ]) {
    await port.initialize();
    const first = await port.putBlock({ value: 1 }, { kind: "node" });
    const last = await port.putBlock({ value: 2 }, { kind: "node", refs: [first.cid] });
    for (const refs of ["null", '"text"', "[{}]", "[0]", '[""]']) {
      await change(refs, last.cid);
      for (const roots of [[], [last.cid]]) {
        await assert.rejects(port.collectGarbage({ roots, dryRun: false, sweepKinds: ["node"] }), /refs_json/);
        assert.ok(await port.getBlock(first.cid));
      }
    }
    await port.close();
  }
});
