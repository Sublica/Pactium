import { parseBlockRefs } from "../shared/records.js";
import { canonicalDecode, canonicalEncode, normalizeCanonicalValue } from "../canonical/jcs.js";
import { PACTIUM_PROTOCOL, PACTIUM_SCHEMA_VERSION } from "../protocol/constants.js";
import { cidForBytes } from "../protocol/hashing.js";
import type {
  DurableObjectSqlStorageLike,
  DurableObjectStorageLike,
  PactiumCanonicalValue,
  PactiumRecord,
  PactiumStoragePort
} from "../protocol/types.js";
import { decodeStrictStandardBase64 } from "../shared/bytes.js";
import { asArray, nowIso } from "../shared/records.js";

export interface DurableObjectSqliteStorageOptions {
  readonly tablePrefix?: string;
  readonly dataDir?: string;
}

export interface DurableObjectSqliteStoragePort extends PactiumStoragePort {
  /** Executes a synchronous transactional closure on Durable Object `SqlStorage` (preserves WebSocket Hibernation). */
  runTransactionSync<T>(closure: () => T): T;
  /** Synchronous block write for use inside Durable Object `transactionSync`. */
  putBlockSync(value: unknown, options?: PactiumRecord): PactiumRecord;
  /** Synchronous protocol object write for use inside Durable Object `transactionSync`. */
  putProtocolObjectSync(scope: string, key: string, value: unknown): PactiumCanonicalValue;
  /** Synchronous protocol object read for use inside Durable Object `transactionSync`. */
  getProtocolObjectSync(scope: string, key: string, fallback?: unknown): unknown;
}

const IDENTIFIER_PATTERN = /^[a-zA-Z_][a-zA-Z0-9_]{0,31}$/u;

function resolveSqlTarget(target: DurableObjectSqlStorageLike | DurableObjectStorageLike): {
  sql: DurableObjectSqlStorageLike;
  transactionSync?: (<T>(closure: () => T) => T) | undefined;
} {
  if ("sql" in target && target.sql && typeof target.sql.exec === "function") {
    return {
      sql: target.sql,
      transactionSync:
        typeof target.transactionSync === "function"
          ? target.transactionSync.bind(target)
          : undefined
    };
  }
  if ("exec" in target && typeof target.exec === "function") {
    return { sql: target };
  }
  throw new TypeError("Expected a Cloudflare Durable Objects SqlStorage or DurableObjectStorage instance.");
}

function toBytesFromSqlValue(raw: unknown): Uint8Array {
  if (raw instanceof Uint8Array) return raw.slice();
  if (raw instanceof ArrayBuffer) return new Uint8Array(raw).slice();
  if (ArrayBuffer.isView(raw)) {
    return new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength).slice();
  }
  if (typeof raw === "string") {
    const decoded = decodeStrictStandardBase64(raw);
    if (decoded) return decoded;
  }
  throw new Error("Unexpected SQLite blob representation in Durable Object SqlStorage.");
}

/**
 * Official thin Cloudflare Durable Objects `SqlStorage` synchronous transactional adapter.
 *
 * - Zero `node:*` imports (runs natively in `workerd`)
 * - Preserves WebSocket Hibernation (zero background timers/intervals)
 * - Uses synchronous SQLite transactions via `DurableObjectStorage.transactionSync`
 */
export function createDurableObjectSqliteStoragePort(
  target: DurableObjectSqlStorageLike | DurableObjectStorageLike,
  options: DurableObjectSqliteStorageOptions = {}
): DurableObjectSqliteStoragePort {
  const { sql, transactionSync } = resolveSqlTarget(target);
  const prefix = options.tablePrefix ?? "pactium";
  if (!IDENTIFIER_PATTERN.test(prefix)) {
    throw new TypeError(`Invalid tablePrefix: ${prefix}`);
  }
  const blocksTable = `${prefix}_blocks`;
  const objectsTable = `${prefix}_objects`;
  const metaTable = `${prefix}_meta`;

  let initialized = false;
  let hasLegacyB64Col = false;
  let closed = false;
  let lockTail: Promise<void> = Promise.resolve();

  function assertOpen(): void {
    if (closed) {
      const error = new Error("Pactium Durable Object SQLite storage is closed.") as Error & {
        code?: string;
      };
      error.code = "PACTIUM_STORAGE_CLOSED";
      throw error;
    }
  }

  function ensureSchemaSync(): void {
    assertOpen();
    if (initialized) return;
    sql.exec(
      `CREATE TABLE IF NOT EXISTS ${metaTable} (key TEXT PRIMARY KEY, value TEXT NOT NULL)`
    );
    sql.exec(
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
    const cols = sql
      .exec<{ name: string }>(`SELECT name FROM pragma_table_info('${blocksTable}')`)
      .toArray()
      .map((c) => c.name);
    const hasPayloadCol = cols.includes("payload");
    hasLegacyB64Col = cols.includes("payload_b64");
    if (!hasPayloadCol) {
      sql.exec(`ALTER TABLE ${blocksTable} ADD COLUMN payload BLOB`);
    }
    sql.exec(
      `CREATE INDEX IF NOT EXISTS ${blocksTable}_kind_idx ON ${blocksTable}(kind)`
    );
    sql.exec(
      `CREATE TABLE IF NOT EXISTS ${objectsTable} (
        scope TEXT NOT NULL,
        key TEXT NOT NULL,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (scope, key)
      )`
    );
    const metaRows = sql
      .exec<{ value: string }>(`SELECT value FROM ${metaTable} WHERE key = ?`, "schema")
      .toArray();
    if (metaRows.length === 0) {
      sql.exec(
        `INSERT INTO ${metaTable} (key, value) VALUES (?, ?)`,
        "protocol",
        PACTIUM_PROTOCOL
      );
      sql.exec(
        `INSERT INTO ${metaTable} (key, value) VALUES (?, ?)`,
        "schema",
        PACTIUM_SCHEMA_VERSION
      );
    } else if (metaRows[0]?.value !== PACTIUM_SCHEMA_VERSION) {
      throw new Error(
        `Pactium schema mismatch in Durable Object SqlStorage: expected ${PACTIUM_SCHEMA_VERSION}, got ${metaRows[0]?.value}.`
      );
    }
    initialized = true;
  }

  function runTransactionSync<T>(closure: () => T): T {
    ensureSchemaSync();
    if (transactionSync) {
      return transactionSync(closure);
    }
    return closure();
  }

  function putBlockSync(value: unknown, opts: PactiumRecord = {}): PactiumRecord {
    ensureSchemaSync();
    const isRaw = value instanceof Uint8Array;
    const bytes = isRaw ? value : canonicalEncode(value);
    const cid = cidForBytes(bytes);
    const existing = sql
      .exec<{
        cid: string;
        kind: string;
        codec: string;
        refs_json: string;
        byte_length: number;
        created_at: string;
      }>(
        `SELECT cid, kind, codec, refs_json, byte_length, created_at FROM ${blocksTable} WHERE cid = ?`,
        cid
      )
      .toArray();
    if (existing.length > 0) {
      const row = existing[0]!;
      return {
        cid: row.cid,
        kind: row.kind,
        codec: row.codec,
        refs: parseBlockRefs(row.refs_json),
        byteLength: Number(row.byte_length),
        createdAt: row.created_at,
        existed: true
      };
    }
    const refs = [...new Set(asArray<string>(opts["refs"]).map(String).filter(Boolean))].sort();
    const kind = String(opts["kind"] || (isRaw ? "raw" : "canonical"));
    const codec = String(opts["codec"] || (isRaw ? "raw-bytes" : "pactium-jcs"));
    const createdAt = typeof opts["createdAt"] === "string" ? opts["createdAt"] : nowIso();
    const payloadBlob = bytes.slice();
    if (hasLegacyB64Col) {
      sql.exec(
        `INSERT INTO ${blocksTable} (cid, kind, codec, refs_json, byte_length, created_at, is_raw, payload, payload_b64)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        cid,
        kind,
        codec,
        JSON.stringify(refs),
        bytes.byteLength,
        createdAt,
        isRaw ? 1 : 0,
        payloadBlob,
        ""
      );
    } else {
      sql.exec(
        `INSERT INTO ${blocksTable} (cid, kind, codec, refs_json, byte_length, created_at, is_raw, payload)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        cid,
        kind,
        codec,
        JSON.stringify(refs),
        bytes.byteLength,
        createdAt,
        isRaw ? 1 : 0,
        payloadBlob
      );
    }
    return {
      cid,
      kind,
      codec,
      refs,
      byteLength: bytes.byteLength,
      createdAt,
      existed: false
    };
  }

  function putProtocolObjectSync(
    scope: string,
    key: string,
    value: unknown
  ): PactiumCanonicalValue {
    ensureSchemaSync();
    const normalized = normalizeCanonicalValue(value);
    const encoded = new TextDecoder().decode(canonicalEncode(normalized));
    sql.exec(
      `INSERT INTO ${objectsTable} (scope, key, value_json, updated_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(scope, key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`,
      scope,
      key,
      encoded,
      nowIso()
    );
    return canonicalDecode(encoded);
  }

  function getProtocolObjectSync(scope: string, key: string, fallback: unknown = null): unknown {
    ensureSchemaSync();
    const rows = sql
      .exec<{ value_json: string }>(
        `SELECT value_json FROM ${objectsTable} WHERE scope = ? AND key = ?`,
        scope,
        key
      )
      .toArray();
    if (rows.length === 0) return fallback;
    return canonicalDecode(rows[0]!.value_json);
  }

  return {
    protocol: PACTIUM_PROTOCOL,
    schema: PACTIUM_SCHEMA_VERSION,
    dataDir: options.dataDir ?? "do-sqlite://durable-object",
    inMemory: false,
    storageBackend: "do-sqlite",
    selectedStorageBackend: "do-sqlite",
    atomicTransactions: true,

    runTransactionSync,
    putBlockSync,
    putProtocolObjectSync,
    getProtocolObjectSync,

    async initialize(): Promise<void> {
      ensureSchemaSync();
    },

    async close(): Promise<void> {
      closed = true;
    },

    async putBlock(value: unknown, opts: PactiumRecord = {}): Promise<PactiumRecord> {
      return putBlockSync(value, opts);
    },

    async getBlock(cid: string): Promise<(PactiumRecord & { bytes?: Uint8Array }) | null> {
      ensureSchemaSync();
      const selectCols = hasLegacyB64Col
        ? "cid, kind, codec, refs_json, byte_length, created_at, is_raw, payload, payload_b64"
        : "cid, kind, codec, refs_json, byte_length, created_at, is_raw, payload";
      const rows = sql
        .exec<{
          cid: string;
          kind: string;
          codec: string;
          refs_json: string;
          byte_length: number;
          created_at: string;
          is_raw: number;
          payload: unknown;
          payload_b64?: string | null;
        }>(`SELECT ${selectCols} FROM ${blocksTable} WHERE cid = ?`, cid)
        .toArray();
      if (rows.length === 0) return null;
      const row = rows[0]!;
      const rawPayload =
        row.payload !== null && row.payload !== undefined ? row.payload : row.payload_b64;
      const bytes = toBytesFromSqlValue(rawPayload);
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
      ensureSchemaSync();
      const rows = sql
        .exec<{ cid: string }>(`SELECT cid FROM ${blocksTable} WHERE cid = ?`, cid)
        .toArray();
      return rows.length > 0;
    },

    async walk(rootCid: string): Promise<PactiumRecord> {
      ensureSchemaSync();
      const visited = new Set<string>();
      const missing: string[] = [];
      const order: string[] = [];
      const queue = [rootCid];
      while (queue.length > 0) {
        const current = queue.shift()!;
        if (!current || visited.has(current)) continue;
        visited.add(current);
        const rows = sql
          .exec<{ refs_json: string }>(`SELECT refs_json FROM ${blocksTable} WHERE cid = ?`, current)
          .toArray();
        if (rows.length === 0) {
          missing.push(current);
          continue;
        }
        order.push(current);
        const refs = parseBlockRefs(rows[0]!.refs_json);
        for (const ref of refs) {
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
      return putProtocolObjectSync(scope, key, value);
    },

    async getProtocolObject(scope: string, key: string, fallback: unknown = null): Promise<unknown> {
      return getProtocolObjectSync(scope, key, fallback);
    },

    async deleteProtocolObject(scope: string, key: string): Promise<void> {
      ensureSchemaSync();
      sql.exec(`DELETE FROM ${objectsTable} WHERE scope = ? AND key = ?`, scope, key);
    },

    async listProtocolObjectKeys(scope: string): Promise<string[]> {
      ensureSchemaSync();
      const rows = sql
        .exec<{ key: string }>(
          `SELECT key FROM ${objectsTable} WHERE scope = ? ORDER BY key ASC`,
          scope
        )
        .toArray();
      return rows.map((r) => r.key);
    },

    async scanBlocks(opts = {}): Promise<{
      supported: boolean;
      items: PactiumRecord[];
      nextCursor: string;
      done: boolean;
    }> {
      ensureSchemaSync();
      const afterCid = String(opts.afterCid || "");
      const limit = Math.max(1, Math.min(1000, Number(opts.limit ?? 200)));
      const kindFilter = opts.kinds && opts.kinds.length > 0 ? new Set(opts.kinds) : null;
      const rows = sql
        .exec<{
          cid: string;
          kind: string;
          codec: string;
          refs_json: string;
          byte_length: number;
          created_at: string;
        }>(
          `SELECT cid, kind, codec, refs_json, byte_length, created_at
           FROM ${blocksTable} WHERE cid > ? ORDER BY cid ASC`,
          afterCid
        )
        .toArray();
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
      ensureSchemaSync();
      const dryRun = opts.dryRun !== false;
      const allowUnrestricted = opts.allowUnrestrictedSweep === true;
      const hasExplicitSweepKinds = Array.isArray(opts.sweepKinds);
      const sweepKinds = hasExplicitSweepKinds ? new Set(opts.sweepKinds) : null;

      const executeSweep = (): PactiumRecord => {
        const roots = [...asArray<string>(opts.roots), ...asArray<string>(opts.retain)].filter(Boolean);
        const reachable = new Set<string>();
        const queue = [...roots];
        while (queue.length > 0) {
          const cid = queue.shift()!;
          if (reachable.has(cid)) continue;
          const rows = sql
            .exec<{ refs_json: string }>(`SELECT refs_json FROM ${blocksTable} WHERE cid = ?`, cid)
            .toArray();
          if (rows.length === 0) continue;
          reachable.add(cid);
          for (const ref of parseBlockRefs(rows[0]!.refs_json)) {
            if (!reachable.has(ref)) queue.push(ref);
          }
        }
        if ((!hasExplicitSweepKinds && !allowUnrestricted) || (hasExplicitSweepKinds && sweepKinds!.size === 0)) {
          return { dryRun, reachableCount: reachable.size, sweptCount: 0, sweptCids: [] };
        }
        const allRows = sql
          .exec<{ cid: string; kind: string; created_at: string; refs_json: string }>(
            `SELECT cid, kind, created_at, refs_json FROM ${blocksTable}`
          )
          .toArray();
        const swept: string[] = [];
        for (const row of allRows) parseBlockRefs(row.refs_json);
        for (const row of allRows) {
          if (reachable.has(row.cid)) continue;
          if (sweepKinds && !sweepKinds.has(row.kind)) continue;
          if (opts.createdBefore && row.created_at >= opts.createdBefore) continue;
          swept.push(row.cid);
          if (!dryRun) {
            sql.exec(`DELETE FROM ${blocksTable} WHERE cid = ?`, row.cid);
          }
        }
        return { dryRun, reachableCount: reachable.size, sweptCount: swept.length, sweptCids: swept };
      };

      return dryRun ? executeSweep() : runTransactionSync(executeSweep);
    },

    async reclaimDatabasePages(): Promise<PactiumRecord> {
      ensureSchemaSync();
      return { reclaimed: 0, supported: false };
    },

    async withWriteLock<T>(task: () => T | Promise<T>): Promise<T> {
      ensureSchemaSync();
      let release!: () => void;
      const next = new Promise<void>((resolve) => {
        release = resolve;
      });
      const prev = lockTail;
      lockTail = prev.then(() => next);
      await prev;
      try {
        return await task();
      } finally {
        release();
      }
    }
  };
}
