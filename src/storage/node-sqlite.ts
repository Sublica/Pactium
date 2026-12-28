import { parseBlockRefs } from "../shared/records.js";
import { AsyncLocalStorage } from "node:async_hooks";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { canonicalDecode, canonicalEncode, normalizeCanonicalValue } from "../canonical/jcs.js";
import { PACTIUM_PROTOCOL, PACTIUM_SCHEMA_VERSION } from "../protocol/constants.js";
import { cidForBytes } from "../protocol/hashing.js";
import type {
  PactiumCanonicalValue,
  PactiumRecord,
  PactiumStoragePort
} from "../protocol/types.js";
import { asArray, nowIso } from "../shared/records.js";

export const PACTIUM_SQLITE_FILE = "pactium.sqlite" as const;

export interface NodeSqliteStorageOptions {
  /** Explicit SQLite file path (or `":memory:"`). Takes precedence over `dataDir`. */
  readonly databasePath?: string | undefined;
  /** Directory containing `pactium.sqlite`. */
  readonly dataDir?: string | undefined;
  /** Run an ephemeral in-memory `node:sqlite` database. */
  readonly inMemory?: boolean;
  /** SQLite busy timeout in milliseconds (default 5000). */
  readonly busyTimeoutMs?: number;
  readonly tablePrefix?: string;
}

const IDENTIFIER_PATTERN = /^[a-zA-Z_][a-zA-Z0-9_]{0,31}$/u;

/**
 * Official thin Node.js & Docker container SQLite adapter built on Node's built-in
 * `node:sqlite` (`DatabaseSync`) — zero native C++ compilation required.
 *
 * Lives on subpath `pactium/storage/node-sqlite` so the core `pactium` package stays
 * 100% zero-I/O and runs identically in Cloudflare Workers (`workerd`).
 */
export function createNodeSqliteStoragePort(
  options: NodeSqliteStorageOptions = {}
): PactiumStoragePort & { readonly sqlitePath: string } {
  const prefix = options.tablePrefix ?? "pactium";
  if (!IDENTIFIER_PATTERN.test(prefix)) {
    throw new TypeError(`Invalid tablePrefix: ${prefix}`);
  }
  const inMemory = Boolean(options.inMemory) || options.databasePath === ":memory:";
  const resolvedDataDir = inMemory
    ? ":memory:"
    : path.resolve(
        options.dataDir ||
          (options.databasePath ? path.dirname(path.resolve(options.databasePath)) : process.cwd())
      );
  const sqlitePath = inMemory
    ? ":memory:"
    : options.databasePath
      ? path.resolve(options.databasePath)
      : path.join(resolvedDataDir, PACTIUM_SQLITE_FILE);

  const blocksTable = `${prefix}_blocks`;
  const objectsTable = `${prefix}_objects`;
  const metaTable = `${prefix}_meta`;
  const busyTimeoutMs = Math.max(100, Number(options.busyTimeoutMs ?? 5000));

  interface WriteTxContext {
    readonly depth: number;
    readonly root: { nextSavepointId: number };
    childLockTail: Promise<void>;
  }

  let db: DatabaseSync | null = null;
  let closed = false;
  let lockTail: Promise<void> = Promise.resolve();
  const txContext = new AsyncLocalStorage<WriteTxContext>();

  async function runWithWriteLock<T>(task: () => T | Promise<T>): Promise<T> {
    ensureDb();
    const parentTx = txContext.getStore();
    if (parentTx) {
      let releaseChild!: () => void;
      const nextChild = new Promise<void>((resolve) => {
        releaseChild = resolve;
      });
      const prevChild = parentTx.childLockTail;
      parentTx.childLockTail = prevChild.then(() => nextChild);
      await prevChild;

      const spName = `pactium_sp_${++parentTx.root.nextSavepointId}`;
      let savepointActive = false;
      let activeDb: DatabaseSync | null = null;
      const childTx: WriteTxContext = {
        depth: parentTx.depth + 1,
        root: parentTx.root,
        childLockTail: Promise.resolve()
      };
      try {
        activeDb = ensureDb();
        activeDb.exec(`SAVEPOINT ${spName}`);
        savepointActive = true;
        const result = await txContext.run(childTx, () => task());
        activeDb.exec(`RELEASE SAVEPOINT ${spName}`);
        savepointActive = false;
        return result;
      } catch (err) {
        if (savepointActive && activeDb) {
          try {
            activeDb.exec(`ROLLBACK TO SAVEPOINT ${spName}`);
            activeDb.exec(`RELEASE SAVEPOINT ${spName}`);
          } catch {
            // Preserve the original failure if rollback fails on a closed/aborted handle.
          }
        }
        throw err;
      } finally {
        releaseChild();
      }
    }

    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    const prev = lockTail;
    lockTail = prev.then(() => next);
    await prev;

    let txActive = false;
    let activeDb: DatabaseSync | null = null;
    const rootTx: WriteTxContext = {
      depth: 1,
      root: { nextSavepointId: 0 },
      childLockTail: Promise.resolve()
    };
    try {
      activeDb = ensureDb();
      activeDb.exec("BEGIN IMMEDIATE");
      txActive = true;
      const result = await txContext.run(rootTx, () => task());
      activeDb.exec("COMMIT");
      txActive = false;
      return result;
    } catch (err) {
      if (txActive && activeDb) {
        try {
          activeDb.exec("ROLLBACK");
        } catch {
          // Preserve the original failure if rollback fails on a closed/aborted handle.
        }
      }
      throw err;
    } finally {
      release();
    }
  }

  function assertOpen(): void {
    if (closed) {
      const error = new Error("Pactium node-sqlite storage is closed.") as Error & { code?: string };
      error.code = "PACTIUM_STORAGE_CLOSED";
      throw error;
    }
  }

  function ensureDb(): DatabaseSync {
    assertOpen();
    if (db) return db;
    if (!inMemory) {
      fs.mkdirSync(path.dirname(sqlitePath), { recursive: true, mode: 0o700 });
    }
    const instance = new DatabaseSync(sqlitePath);
    instance.exec(`PRAGMA busy_timeout = ${busyTimeoutMs}`);
    if (!inMemory) {
      instance.exec("PRAGMA journal_mode = WAL");
      instance.exec("PRAGMA synchronous = NORMAL");
      instance.exec("PRAGMA auto_vacuum = INCREMENTAL");
    }
    instance.exec(`CREATE TABLE IF NOT EXISTS ${metaTable} (key TEXT PRIMARY KEY, value TEXT NOT NULL)`);
    instance.exec(
      `CREATE TABLE IF NOT EXISTS ${blocksTable} (
        cid TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        codec TEXT NOT NULL,
        refs_json TEXT NOT NULL,
        byte_length INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        is_raw INTEGER NOT NULL,
        payload BLOB NOT NULL
      )`
    );
    instance.exec(`CREATE INDEX IF NOT EXISTS ${blocksTable}_kind_idx ON ${blocksTable}(kind)`);
    instance.exec(
      `CREATE TABLE IF NOT EXISTS ${objectsTable} (
        scope TEXT NOT NULL,
        key TEXT NOT NULL,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (scope, key)
      )`
    );
    const schemaRow = instance
      .prepare(`SELECT value FROM ${metaTable} WHERE key = ?`)
      .get("schema") as { value?: string } | undefined;
    if (!schemaRow) {
      instance
        .prepare(`INSERT INTO ${metaTable} (key, value) VALUES (?, ?)`)
        .run("protocol", PACTIUM_PROTOCOL);
      instance
        .prepare(`INSERT INTO ${metaTable} (key, value) VALUES (?, ?)`)
        .run("schema", PACTIUM_SCHEMA_VERSION);
    } else if (schemaRow.value !== PACTIUM_SCHEMA_VERSION) {
      instance.close();
      throw new Error(
        `Pactium latest-schema-only boundary rejected SQLite database at ${sqlitePath} (found schema=${schemaRow.value}, expected=${PACTIUM_SCHEMA_VERSION}).`
      );
    }
    db = instance;
    return instance;
  }

  return {
    protocol: PACTIUM_PROTOCOL,
    schema: PACTIUM_SCHEMA_VERSION,
    dataDir: resolvedDataDir,
    sqlitePath,
    inMemory,
    storageBackend: "node-sqlite",
    selectedStorageBackend: "node-sqlite",
    atomicTransactions: true,

    async initialize(): Promise<void> {
      ensureDb();
    },

    async close(): Promise<void> {
      if (closed) return;
      closed = true;
      if (db) {
        db.close();
        db = null;
      }
    },

    async putBlock(value: unknown, opts: PactiumRecord = {}): Promise<PactiumRecord> {
      const database = ensureDb();
      const isRaw = value instanceof Uint8Array;
      const bytes = isRaw ? value : canonicalEncode(value);
      const cid = cidForBytes(bytes);
      const existing = database
        .prepare(
          `SELECT cid, kind, codec, refs_json, byte_length, created_at FROM ${blocksTable} WHERE cid = ?`
        )
        .get(cid) as
        | {
            cid: string;
            kind: string;
            codec: string;
            refs_json: string;
            byte_length: number;
            created_at: string;
          }
        | undefined;
      if (existing) {
        return {
          cid: existing.cid,
          kind: existing.kind,
          codec: existing.codec,
          refs: parseBlockRefs(existing.refs_json),
          byteLength: Number(existing.byte_length),
          createdAt: existing.created_at,
          existed: true
        };
      }
      const refs = [...new Set(asArray<string>(opts["refs"]).map(String).filter(Boolean))].sort();
      const kind = String(opts["kind"] || (isRaw ? "raw" : "canonical"));
      const codec = String(opts["codec"] || (isRaw ? "raw-bytes" : "pactium-jcs"));
      const createdAt = typeof opts["createdAt"] === "string" ? opts["createdAt"] : nowIso();
      database
        .prepare(
          `INSERT INTO ${blocksTable} (cid, kind, codec, refs_json, byte_length, created_at, is_raw, payload)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(cid, kind, codec, JSON.stringify(refs), bytes.byteLength, createdAt, isRaw ? 1 : 0, bytes);
      return { cid, kind, codec, refs, byteLength: bytes.byteLength, createdAt, existed: false };
    },

    async getBlock(cid: string): Promise<(PactiumRecord & { bytes?: Uint8Array }) | null> {
      const database = ensureDb();
      const row = database
        .prepare(
          `SELECT cid, kind, codec, refs_json, byte_length, created_at, is_raw, payload
           FROM ${blocksTable} WHERE cid = ?`
        )
        .get(cid) as
        | {
            cid: string;
            kind: string;
            codec: string;
            refs_json: string;
            byte_length: number;
            created_at: string;
            is_raw: number;
            payload: Uint8Array;
          }
        | undefined;
      if (!row) return null;
      const bytes = new Uint8Array(row.payload);
      const isRaw = Number(row.is_raw) === 1;
      return {
        cid: row.cid,
        kind: row.kind,
        codec: row.codec,
        refs: parseBlockRefs(row.refs_json),
        byteLength: Number(row.byte_length),
        createdAt: row.created_at,
        bytes,
        value: isRaw ? undefined : canonicalDecode(bytes)
      };
    },

    async hasBlock(cid: string): Promise<boolean> {
      const database = ensureDb();
      const row = database.prepare(`SELECT cid FROM ${blocksTable} WHERE cid = ?`).get(cid);
      return Boolean(row);
    },

    async walk(rootCid: string): Promise<PactiumRecord> {
      const database = ensureDb();
      const visited = new Set<string>();
      const missing: string[] = [];
      const order: string[] = [];
      const queue = [rootCid];
      const stmt = database.prepare(`SELECT refs_json FROM ${blocksTable} WHERE cid = ?`);
      while (queue.length > 0) {
        const current = queue.shift()!;
        if (!current || visited.has(current)) continue;
        visited.add(current);
        const row = stmt.get(current) as { refs_json: string } | undefined;
        if (!row) {
          missing.push(current);
          continue;
        }
        order.push(current);
        for (const ref of parseBlockRefs(row.refs_json)) {
          if (!visited.has(ref)) queue.push(ref);
        }
      }
      return { rootCid, visited: order, missing, count: order.length };
    },

    async putProtocolObject(
      scope: string,
      key: string,
      value: unknown
    ): Promise<PactiumCanonicalValue> {
      const database = ensureDb();
      const normalized = normalizeCanonicalValue(value);
      const encoded = new TextDecoder().decode(canonicalEncode(normalized));
      database
        .prepare(
          `INSERT INTO ${objectsTable} (scope, key, value_json, updated_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(scope, key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`
        )
        .run(scope, key, encoded, nowIso());
      return canonicalDecode(encoded);
    },

    async getProtocolObject(scope: string, key: string, fallback: unknown = null): Promise<unknown> {
      const database = ensureDb();
      const row = database
        .prepare(`SELECT value_json FROM ${objectsTable} WHERE scope = ? AND key = ?`)
        .get(scope, key) as { value_json: string } | undefined;
      if (!row) return fallback;
      return canonicalDecode(row.value_json);
    },

    async deleteProtocolObject(scope: string, key: string): Promise<void> {
      const database = ensureDb();
      database.prepare(`DELETE FROM ${objectsTable} WHERE scope = ? AND key = ?`).run(scope, key);
    },

    async listProtocolObjectKeys(scope: string): Promise<string[]> {
      const database = ensureDb();
      const rows = database
        .prepare(`SELECT key FROM ${objectsTable} WHERE scope = ? ORDER BY key ASC`)
        .all(scope) as { key: string }[];
      return rows.map((r) => r.key);
    },

    async scanBlocks(opts = {}): Promise<{
      supported: boolean;
      items: PactiumRecord[];
      nextCursor: string;
      done: boolean;
    }> {
      const database = ensureDb();
      const afterCid = String(opts.afterCid || "");
      const limit = Math.max(1, Math.min(1000, Number(opts.limit ?? 200)));
      const kindFilter = opts.kinds && opts.kinds.length > 0 ? new Set(opts.kinds) : null;
      const rows = database
        .prepare(
          `SELECT cid, kind, codec, refs_json, byte_length, created_at
           FROM ${blocksTable} WHERE cid > ? ORDER BY cid ASC`
        )
        .all(afterCid) as Array<{
        cid: string;
        kind: string;
        codec: string;
        refs_json: string;
        byte_length: number;
        created_at: string;
      }>;
      const items: PactiumRecord[] = [];
      let lastCid = afterCid;
      let more = false;
      for (const row of rows) {
        if (kindFilter && !kindFilter.has(row.kind)) continue;
        if (items.length >= limit) {
          more = true;
          break;
        }
        items.push({
          cid: row.cid,
          kind: row.kind,
          codec: row.codec,
          refs: parseBlockRefs(row.refs_json),
          byteLength: Number(row.byte_length),
          createdAt: row.created_at
        });
        lastCid = row.cid;
      }
      return { supported: true, items, nextCursor: more ? lastCid : "", done: !more };
    },

    async collectGarbage(opts = {}): Promise<PactiumRecord> {
      const runSweep = () => {
        const database = ensureDb();
        const roots = [...asArray<string>(opts.roots), ...asArray<string>(opts.retain)].filter(Boolean);
        const reachable = new Set<string>();
        const queue = [...roots];
        const refsStmt = database.prepare(`SELECT refs_json FROM ${blocksTable} WHERE cid = ?`);
        while (queue.length > 0) {
          const cid = queue.shift()!;
          if (reachable.has(cid)) continue;
          const row = refsStmt.get(cid) as { refs_json: string } | undefined;
          if (!row) continue;
          reachable.add(cid);
          for (const ref of parseBlockRefs(row.refs_json)) {
            if (!reachable.has(ref)) queue.push(ref);
          }
        }
        const allowUnrestricted = opts.allowUnrestrictedSweep === true;
        const hasExplicitSweepKinds = Array.isArray(opts.sweepKinds);
        const sweepKinds = hasExplicitSweepKinds ? new Set(opts.sweepKinds) : null;
        const dryRun = opts.dryRun !== false;
        if ((!hasExplicitSweepKinds && !allowUnrestricted) || (hasExplicitSweepKinds && sweepKinds!.size === 0)) {
          return { dryRun, reachableCount: reachable.size, sweptCount: 0, sweptCids: [] };
        }
        const allRows = database
          .prepare(`SELECT cid, kind, created_at, refs_json FROM ${blocksTable}`)
          .all() as Array<{ cid: string; kind: string; created_at: string; refs_json: string }>;
        const swept: string[] = [];
        const delStmt = dryRun ? null : database.prepare(`DELETE FROM ${blocksTable} WHERE cid = ?`);
        for (const row of allRows) parseBlockRefs(row.refs_json);
        for (const row of allRows) {
          if (reachable.has(row.cid)) continue;
          if (sweepKinds && !sweepKinds.has(row.kind)) continue;
          if (opts.createdBefore && row.created_at >= opts.createdBefore) continue;
          swept.push(row.cid);
          if (delStmt) delStmt.run(row.cid);
        }
        return { dryRun, reachableCount: reachable.size, sweptCount: swept.length, sweptCids: swept };
      };
      if (opts.dryRun === false) {
        return runWithWriteLock(runSweep);
      }
      return runSweep();
    },

    async reclaimDatabasePages(opts = {}): Promise<PactiumRecord> {
      const database = ensureDb();
      const pages = Math.max(0, Number(opts.pages ?? 0));
      if (!inMemory) {
        database.exec(pages > 0 ? `PRAGMA incremental_vacuum(${pages})` : "PRAGMA incremental_vacuum");
      }
      return { reclaimed: pages, supported: !inMemory };
    },

    async withWriteLock<T>(task: () => T | Promise<T>): Promise<T> {
      return runWithWriteLock(task);
    }
  };
}
