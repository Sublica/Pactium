import { parseBlockRefs } from "../shared/records.js";
import { canonicalDecode, canonicalEncode, normalizeCanonicalValue } from "../canonical/jcs.js";
import { PACTIUM_PROTOCOL, PACTIUM_SCHEMA_VERSION } from "../protocol/constants.js";
import { cidForBytes } from "../protocol/hashing.js";
import type {
  D1DatabaseLike,
  D1PreparedStatementLike,
  PactiumCanonicalValue,
  PactiumRecord,
  PactiumStoragePort
} from "../protocol/types.js";
import { decodeStrictStandardBase64, encodeStandardBase64 } from "../shared/bytes.js";
import { asArray, nowIso } from "../shared/records.js";

export interface D1StorageOptions {
  readonly tablePrefix?: string;
  readonly dataDir?: string;
}

export interface D1BatchOperation {
  readonly kind: "putBlock" | "putProtocolObject" | "deleteProtocolObject";
  readonly scope?: string;
  readonly key?: string;
  readonly value?: unknown;
  readonly options?: PactiumRecord;
}

export interface D1StoragePort extends PactiumStoragePort {
  /** Executes a batch of block/object mutations in a single atomic Cloudflare D1 `batch()` round-trip. */
  commitBatch(operations: readonly D1BatchOperation[]): Promise<{ readonly applied: number }>;
  withWriteLock<T>(
    task: (scopedStorage?: D1StoragePort) => T | Promise<T>,
    options?: { name?: string; timeoutMs?: number; retryMs?: number; staleMs?: number }
  ): Promise<T>;
}

const IDENTIFIER_PATTERN = /^[a-zA-Z_][a-zA-Z0-9_]{0,31}$/u;
const COLLECT_GARBAGE_UNLOCKED = Symbol.for("pactium.storage.collectGarbageUnlocked");

interface AsyncContextStore<T> {
  getStore(): T | undefined;
  run<R>(store: T, fn: () => R): R;
}

function createAsyncLockContextStore<T>(): AsyncContextStore<T> | null {
  const g = globalThis as {
    AsyncLocalStorage?: new <V>() => AsyncContextStore<V>;
    process?: {
      getBuiltinModule?: (id: string) => {
        AsyncLocalStorage?: new <V>() => AsyncContextStore<V>;
      } | undefined;
    };
  };
  const Ctor =
    g.AsyncLocalStorage ??
    g.process?.getBuiltinModule?.("node:async_hooks")?.AsyncLocalStorage;
  return typeof Ctor === "function" ? new Ctor<T>() : null;
}

/**
 * Official thin Cloudflare D1 `batch()` storage adapter.
 *
 * - Zero `node:*` imports (runs natively in Cloudflare Workers `workerd`)
 * - Uses `d1.batch([...])` for atomic multi-statement commits and schema bootstrap
 */
export function createD1StoragePort(
  db: D1DatabaseLike,
  options: D1StorageOptions = {}
): D1StoragePort {
  if (!db || typeof db.prepare !== "function" || typeof db.batch !== "function") {
    throw new TypeError("Expected a Cloudflare D1Database instance with prepare() and batch().");
  }
  const prefix = options.tablePrefix ?? "pactium";
  if (!IDENTIFIER_PATTERN.test(prefix)) {
    throw new TypeError(`Invalid tablePrefix: ${prefix}`);
  }
  const blocksTable = `${prefix}_blocks`;
  const objectsTable = `${prefix}_objects`;
  const metaTable = `${prefix}_meta`;

  let initialized = false;
  let closed = false;
  let lockTail: Promise<void> = Promise.resolve();
  const lockToken = Symbol("pactium-d1-write-lock");
  const lockContext = createAsyncLockContextStore<{ readonly token: symbol }>();
  // Tracks the active lock owner during the synchronous turn of `task(scoped)`
  // and live owner tokens for explicit lock-scoped handles so nested
  // `withWriteLock` / `collectGarbage` never self-deadlocks even when
  // `AsyncLocalStorage` is unavailable (e.g. `workerd` without `nodejs_compat`).
  let activeLockOwner: symbol | null = null;
  let syncOwnerToken: symbol | null = null;

  function makeScopedPort(owner: symbol): D1StoragePort {
    const isOwnerLive = (): boolean => activeLockOwner === owner;
    const scoped: D1StoragePort = {
      ...port,
      async collectGarbage(opts = {}): Promise<PactiumRecord> {
        const dryRun = opts.dryRun !== false;
        if (dryRun || isOwnerLive()) {
          return executeCollectGarbage(opts);
        }
        return runWithWriteLock(() => executeCollectGarbage(opts));
      },
      async withWriteLock<T>(
        task: (scopedStorage?: D1StoragePort) => T | Promise<T>
      ): Promise<T> {
        if (isOwnerLive()) {
          const prevSync = syncOwnerToken;
          syncOwnerToken = owner;
          try {
            const pending = task(scoped);
            syncOwnerToken = prevSync;
            return await pending;
          } catch (err) {
            syncOwnerToken = prevSync;
            throw err;
          }
        }
        return runWithWriteLock(task);
      }
    };
    Object.defineProperty(scoped, COLLECT_GARBAGE_UNLOCKED, {
      value: executeCollectGarbage,
      enumerable: false
    });
    return scoped;
  }

  function hasCurrentLockOwnership(): boolean {
    if (lockContext?.getStore()?.token === lockToken) {
      return true;
    }
    return activeLockOwner !== null && syncOwnerToken === activeLockOwner;
  }

  async function runWithWriteLock<T>(
    task: (scopedStorage?: D1StoragePort) => T | Promise<T>
  ): Promise<T> {
    assertOpen();
    if (hasCurrentLockOwnership()) {
      const owner = activeLockOwner!;
      const scoped = makeScopedPort(owner);
      const prevSync = syncOwnerToken;
      syncOwnerToken = owner;
      try {
        const pending = task(scoped);
        syncOwnerToken = prevSync;
        return await pending;
      } catch (err) {
        syncOwnerToken = prevSync;
        throw err;
      }
    }
    await ensureSchema();
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    const prev = lockTail;
    lockTail = prev.then(() => next);
    await prev;
    const owner = Symbol("pactium-d1-lock-owner");
    const scoped = makeScopedPort(owner);
    activeLockOwner = owner;
    const invokeTask = (): T | Promise<T> => {
      const prevSync = syncOwnerToken;
      syncOwnerToken = owner;
      try {
        return task(scoped);
      } finally {
        syncOwnerToken = prevSync;
      }
    };
    try {
      const ctx = { token: lockToken };
      return lockContext ? await lockContext.run(ctx, invokeTask) : await invokeTask();
    } finally {
      if (activeLockOwner === owner) {
        activeLockOwner = null;
      }
      release();
    }
  }

  function assertOpen(): void {
    if (closed) {
      const error = new Error("Pactium D1 storage is closed.") as Error & { code?: string };
      error.code = "PACTIUM_STORAGE_CLOSED";
      throw error;
    }
  }

  async function ensureSchema(): Promise<void> {
    assertOpen();
    if (initialized) return;
    await db.batch([
      db.prepare(`CREATE TABLE IF NOT EXISTS ${metaTable} (key TEXT PRIMARY KEY, value TEXT NOT NULL)`),
      db.prepare(
        `CREATE TABLE IF NOT EXISTS ${blocksTable} (
          cid TEXT PRIMARY KEY,
          kind TEXT NOT NULL,
          codec TEXT NOT NULL,
          refs_json TEXT NOT NULL,
          byte_length INTEGER NOT NULL,
          created_at TEXT NOT NULL,
          is_raw INTEGER NOT NULL,
          payload_b64 TEXT NOT NULL
        )`
      ),
      db.prepare(`CREATE INDEX IF NOT EXISTS ${blocksTable}_kind_idx ON ${blocksTable}(kind)`),
      db.prepare(
        `CREATE TABLE IF NOT EXISTS ${objectsTable} (
          scope TEXT NOT NULL,
          key TEXT NOT NULL,
          value_json TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          PRIMARY KEY (scope, key)
        )`
      )
    ]);
    const row = await db
      .prepare(`SELECT value FROM ${metaTable} WHERE key = ?`)
      .bind("schema")
      .first<{ value: string }>();
    if (!row) {
      await db.batch([
        db
          .prepare(`INSERT OR IGNORE INTO ${metaTable} (key, value) VALUES (?, ?)`)
          .bind("protocol", PACTIUM_PROTOCOL),
        db
          .prepare(`INSERT OR IGNORE INTO ${metaTable} (key, value) VALUES (?, ?)`)
          .bind("schema", PACTIUM_SCHEMA_VERSION)
      ]);
    } else if (row.value !== PACTIUM_SCHEMA_VERSION) {
      throw new Error(
        `Pactium schema mismatch in D1 database: expected ${PACTIUM_SCHEMA_VERSION}, got ${row.value}.`
      );
    }
    initialized = true;
  }

  function buildPutBlockStatement(
    value: unknown,
    opts: PactiumRecord = {}
  ): { statement: D1PreparedStatementLike; meta: PactiumRecord } {
    const isRaw = value instanceof Uint8Array;
    const bytes = isRaw ? value : canonicalEncode(value);
    const cid = cidForBytes(bytes);
    const refs = [...new Set(asArray<string>(opts["refs"]).map(String).filter(Boolean))].sort();
    const kind = String(opts["kind"] || (isRaw ? "raw" : "canonical"));
    const codec = String(opts["codec"] || (isRaw ? "raw-bytes" : "pactium-jcs"));
    const createdAt = typeof opts["createdAt"] === "string" ? opts["createdAt"] : nowIso();
    const payloadB64 = encodeStandardBase64(bytes);
    const statement = db
      .prepare(
        `INSERT OR IGNORE INTO ${blocksTable} (cid, kind, codec, refs_json, byte_length, created_at, is_raw, payload_b64)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .bind(cid, kind, codec, JSON.stringify(refs), bytes.byteLength, createdAt, isRaw ? 1 : 0, payloadB64);
    return {
      statement,
      meta: { cid, kind, codec, refs, byteLength: bytes.byteLength, createdAt }
    };
  }

  function buildPutObjectStatement(
    scope: string,
    key: string,
    value: unknown
  ): { statement: D1PreparedStatementLike; normalized: PactiumCanonicalValue } {
    const normalized = normalizeCanonicalValue(value);
    const encoded = new TextDecoder().decode(canonicalEncode(normalized));
    const statement = db
      .prepare(
        `INSERT INTO ${objectsTable} (scope, key, value_json, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(scope, key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`
      )
      .bind(scope, key, encoded, nowIso());
    return { statement, normalized: canonicalDecode(encoded) };
  }

  async function executeCollectGarbage(opts: {
    roots?: readonly string[];
    retain?: readonly string[];
    sweepKinds?: readonly string[];
    allowUnrestrictedSweep?: boolean;
    createdBefore?: string;
    dryRun?: boolean;
  } = {}): Promise<PactiumRecord> {
    const dryRun = opts.dryRun !== false;
    const allowUnrestricted = opts.allowUnrestrictedSweep === true;
    const hasExplicitSweepKinds = Array.isArray(opts.sweepKinds);
    const sweepKinds = hasExplicitSweepKinds ? new Set(opts.sweepKinds) : null;

    await ensureSchema();
    const roots = [...asArray<string>(opts.roots), ...asArray<string>(opts.retain)].filter(Boolean);
    const reachable = new Set<string>();
    const queue = [...roots];
    while (queue.length > 0) {
      const cid = queue.shift()!;
      if (reachable.has(cid)) continue;
      const row = await db
        .prepare(`SELECT refs_json FROM ${blocksTable} WHERE cid = ?`)
        .bind(cid)
        .first<{ refs_json: string }>();
      if (!row) continue;
      reachable.add(cid);
      for (const ref of parseBlockRefs(row.refs_json)) {
        if (!reachable.has(ref)) queue.push(ref);
      }
    }
    if ((!hasExplicitSweepKinds && !allowUnrestricted) || (hasExplicitSweepKinds && sweepKinds!.size === 0)) {
      return { dryRun, reachableCount: reachable.size, sweptCount: 0, sweptCids: [] };
    }
    const all = await db
      .prepare(`SELECT cid, kind, created_at, refs_json FROM ${blocksTable}`)
      .all<{ cid: string; kind: string; created_at: string; refs_json: string }>();
    const swept: string[] = [];
    const deleteStatements: D1PreparedStatementLike[] = [];
    for (const row of all.results ?? []) parseBlockRefs(row.refs_json);
    for (const row of all.results ?? []) {
      if (reachable.has(row.cid)) continue;
      if (sweepKinds && !sweepKinds.has(row.kind)) continue;
      if (opts.createdBefore && row.created_at >= opts.createdBefore) continue;
      swept.push(row.cid);
      if (!dryRun) {
        deleteStatements.push(db.prepare(`DELETE FROM ${blocksTable} WHERE cid = ?`).bind(row.cid));
      }
    }
    if (!dryRun && deleteStatements.length > 0) {
      const BATCH_LIMIT = 100;
      for (let i = 0; i < deleteStatements.length; i += BATCH_LIMIT) {
        await db.batch(deleteStatements.slice(i, i + BATCH_LIMIT));
      }
    }
    return { dryRun, reachableCount: reachable.size, sweptCount: swept.length, sweptCids: swept };
  }

  const port: D1StoragePort = {
    protocol: PACTIUM_PROTOCOL,
    schema: PACTIUM_SCHEMA_VERSION,
    dataDir: options.dataDir ?? "d1://cloudflare-d1",
    inMemory: false,
    storageBackend: "d1",
    selectedStorageBackend: "d1",
    atomicTransactions: true,

    async initialize(): Promise<void> {
      await ensureSchema();
    },

    async close(): Promise<void> {
      closed = true;
    },

    async commitBatch(operations: readonly D1BatchOperation[]): Promise<{ readonly applied: number }> {
      await ensureSchema();
      if (operations.length === 0) return { applied: 0 };
      const statements: D1PreparedStatementLike[] = [];
      for (const op of operations) {
        if (op.kind === "putBlock") {
          statements.push(buildPutBlockStatement(op.value, op.options).statement);
        } else if (op.kind === "putProtocolObject") {
          statements.push(buildPutObjectStatement(op.scope!, op.key!, op.value).statement);
        } else if (op.kind === "deleteProtocolObject") {
          statements.push(
            db.prepare(`DELETE FROM ${objectsTable} WHERE scope = ? AND key = ?`).bind(op.scope!, op.key!)
          );
        }
      }
      await db.batch(statements);
      return { applied: statements.length };
    },

    async putBlock(value: unknown, opts: PactiumRecord = {}): Promise<PactiumRecord> {
      await ensureSchema();
      const { statement, meta } = buildPutBlockStatement(value, opts);
      const existing = await db
        .prepare(`SELECT cid, kind, codec, refs_json, byte_length, created_at FROM ${blocksTable} WHERE cid = ?`)
        .bind(meta["cid"])
        .first<{
          cid: string;
          kind: string;
          codec: string;
          refs_json: string;
          byte_length: number;
          created_at: string;
        }>();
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
      await statement.run();
      return { ...meta, existed: false };
    },

    async getBlock(cid: string): Promise<(PactiumRecord & { bytes?: Uint8Array }) | null> {
      await ensureSchema();
      const row = await db
        .prepare(
          `SELECT cid, kind, codec, refs_json, byte_length, created_at, is_raw, payload_b64
           FROM ${blocksTable} WHERE cid = ?`
        )
        .bind(cid)
        .first<{
          cid: string;
          kind: string;
          codec: string;
          refs_json: string;
          byte_length: number;
          created_at: string;
          is_raw: number;
          payload_b64: string;
        }>();
      if (!row) return null;
      const bytes = decodeStrictStandardBase64(row.payload_b64);
      if (!bytes) throw new Error(`Corrupt Base64 payload in D1 block ${cid}.`);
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
      await ensureSchema();
      const row = await db
        .prepare(`SELECT cid FROM ${blocksTable} WHERE cid = ?`)
        .bind(cid)
        .first<{ cid: string }>();
      return Boolean(row);
    },

    async walk(rootCid: string): Promise<PactiumRecord> {
      await ensureSchema();
      const visited = new Set<string>();
      const missing: string[] = [];
      const order: string[] = [];
      const queue = [rootCid];
      while (queue.length > 0) {
        const current = queue.shift()!;
        if (!current || visited.has(current)) continue;
        visited.add(current);
        const row = await db
          .prepare(`SELECT refs_json FROM ${blocksTable} WHERE cid = ?`)
          .bind(current)
          .first<{ refs_json: string }>();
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
      await ensureSchema();
      const { statement, normalized } = buildPutObjectStatement(scope, key, value);
      await statement.run();
      return normalized;
    },

    async getProtocolObject(scope: string, key: string, fallback: unknown = null): Promise<unknown> {
      await ensureSchema();
      const row = await db
        .prepare(`SELECT value_json FROM ${objectsTable} WHERE scope = ? AND key = ?`)
        .bind(scope, key)
        .first<{ value_json: string }>();
      if (!row) return fallback;
      return canonicalDecode(row.value_json);
    },

    async deleteProtocolObject(scope: string, key: string): Promise<void> {
      await ensureSchema();
      await db
        .prepare(`DELETE FROM ${objectsTable} WHERE scope = ? AND key = ?`)
        .bind(scope, key)
        .run();
    },

    async listProtocolObjectKeys(scope: string): Promise<string[]> {
      await ensureSchema();
      const res = await db
        .prepare(`SELECT key FROM ${objectsTable} WHERE scope = ? ORDER BY key ASC`)
        .bind(scope)
        .all<{ key: string }>();
      return (res.results ?? []).map((r) => r.key);
    },

    async scanBlocks(opts = {}): Promise<{
      supported: boolean;
      items: PactiumRecord[];
      nextCursor: string;
      done: boolean;
    }> {
      await ensureSchema();
      const afterCid = String(opts.afterCid || "");
      const limit = Math.max(1, Math.min(1000, Number(opts.limit ?? 200)));
      const kindFilter = opts.kinds && opts.kinds.length > 0 ? new Set(opts.kinds) : null;
      const res = await db
        .prepare(
          `SELECT cid, kind, codec, refs_json, byte_length, created_at
           FROM ${blocksTable} WHERE cid > ? ORDER BY cid ASC`
        )
        .bind(afterCid)
        .all<{
          cid: string;
          kind: string;
          codec: string;
          refs_json: string;
          byte_length: number;
          created_at: string;
        }>();
      const items: PactiumRecord[] = [];
      let lastCid = afterCid;
      let more = false;
      for (const row of res.results ?? []) {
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
      const dryRun = opts.dryRun !== false;
      if (dryRun || hasCurrentLockOwnership()) {
        return executeCollectGarbage(opts);
      }
      return runWithWriteLock(() => executeCollectGarbage(opts));
    },

    async reclaimDatabasePages(): Promise<PactiumRecord> {
      await ensureSchema();
      return { reclaimed: 0, supported: false };
    },

    async withWriteLock<T>(
      task: (scopedStorage?: D1StoragePort) => T | Promise<T>
    ): Promise<T> {
      return runWithWriteLock(task);
    }
  };
  Object.defineProperty(port, COLLECT_GARBAGE_UNLOCKED, {
    value: executeCollectGarbage,
    enumerable: false
  });
  return port;
}
