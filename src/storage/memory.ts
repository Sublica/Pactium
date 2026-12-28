import { canonicalDecode, canonicalEncode, normalizeCanonicalValue } from "../canonical/jcs.js";
import { PACTIUM_PROTOCOL, PACTIUM_SCHEMA_VERSION } from "../protocol/constants.js";
import { cidForBytes } from "../protocol/hashing.js";
import type {
  PactiumCanonicalValue,
  PactiumRecord,
  PactiumStoragePort
} from "../protocol/types.js";
import { asArray, asRecord, nowIso } from "../shared/records.js";

interface StoredBlockRecord {
  cid: string;
  kind: string;
  codec: string;
  refs: string[];
  createdAt: string;
  byteLength: number;
  bytes: Uint8Array;
  isRaw: boolean;
}

function cloneCanonical(value: unknown): unknown {
  if (value === null || value === undefined || typeof value !== "object") return value;
  if (value instanceof Uint8Array) return value.slice();
  return canonicalDecode(canonicalEncode(value));
}

/**
 * Pure TypeScript, zero-I/O in-memory `PactiumStoragePort`.
 * Works identically in Cloudflare Workers (`workerd`), browsers, Node, and containers.
 */
export function createMemoryStoragePort(options: { readonly dataDir?: string | undefined } = {}): PactiumStoragePort {
  const blocks = new Map<string, StoredBlockRecord>();
  const objects = new Map<string, Map<string, PactiumCanonicalValue>>();
  let closed = false;
  let lockTail: Promise<void> = Promise.resolve();

  function assertOpen(): void {
    if (closed) {
      const error = new Error("Pactium memory storage is closed.") as Error & { code?: string };
      error.code = "PACTIUM_STORAGE_CLOSED";
      throw error;
    }
  }

  function scopeMap(scope: string, create: boolean): Map<string, PactiumCanonicalValue> | null {
    let map = objects.get(scope);
    if (!map && create) {
      map = new Map<string, PactiumCanonicalValue>();
      objects.set(scope, map);
    }
    return map ?? null;
  }

  return {
    protocol: PACTIUM_PROTOCOL,
    schema: PACTIUM_SCHEMA_VERSION,
    dataDir: options.dataDir ?? ":memory:",
    inMemory: true,
    storageBackend: "memory",
    selectedStorageBackend: "memory",
    atomicTransactions: true,

    async initialize(): Promise<void> {
      assertOpen();
    },

    async close(): Promise<void> {
      closed = true;
    },

    async putBlock(value: unknown, opts: PactiumRecord = {}): Promise<PactiumRecord> {
      assertOpen();
      const isRaw = value instanceof Uint8Array;
      const bytes = isRaw ? value.slice() : canonicalEncode(value);
      const cid = cidForBytes(bytes);
      const refs = [...new Set(asArray<string>(opts["refs"]).map(String).filter(Boolean))].sort();
      const existing = blocks.get(cid);
      if (existing) {
        return {
          cid: existing.cid,
          kind: existing.kind,
          codec: existing.codec,
          refs: [...existing.refs],
          byteLength: existing.byteLength,
          createdAt: existing.createdAt,
          existed: true
        };
      }
      const record: StoredBlockRecord = {
        cid,
        kind: String(opts["kind"] || (isRaw ? "raw" : "canonical")),
        codec: String(opts["codec"] || (isRaw ? "raw-bytes" : "pactium-jcs")),
        refs,
        createdAt: typeof opts["createdAt"] === "string" ? opts["createdAt"] : nowIso(),
        byteLength: bytes.byteLength,
        bytes,
        isRaw
      };
      blocks.set(cid, record);
      return {
        cid: record.cid,
        kind: record.kind,
        codec: record.codec,
        refs: [...record.refs],
        byteLength: record.byteLength,
        createdAt: record.createdAt,
        existed: false
      };
    },

    async getBlock(cid: string): Promise<(PactiumRecord & { bytes?: Uint8Array }) | null> {
      assertOpen();
      const record = blocks.get(cid);
      if (!record) return null;
      return {
        cid: record.cid,
        kind: record.kind,
        codec: record.codec,
        refs: [...record.refs],
        byteLength: record.byteLength,
        createdAt: record.createdAt,
        bytes: record.bytes.slice(),
        value: record.isRaw ? undefined : canonicalDecode(record.bytes)
      };
    },

    async hasBlock(cid: string): Promise<boolean> {
      assertOpen();
      return blocks.has(cid);
    },

    async walk(rootCid: string): Promise<PactiumRecord> {
      assertOpen();
      const visited = new Set<string>();
      const missing: string[] = [];
      const order: string[] = [];
      const queue = [rootCid];
      while (queue.length > 0) {
        const current = queue.shift()!;
        if (!current || visited.has(current)) continue;
        visited.add(current);
        const block = blocks.get(current);
        if (!block) {
          missing.push(current);
          continue;
        }
        order.push(current);
        for (const ref of block.refs) {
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
      assertOpen();
      const normalized = normalizeCanonicalValue(value);
      scopeMap(scope, true)!.set(key, normalized);
      return normalizeCanonicalValue(normalized);
    },

    async getProtocolObject(scope: string, key: string, fallback: unknown = null): Promise<unknown> {
      assertOpen();
      const map = scopeMap(scope, false);
      if (!map || !map.has(key)) return fallback;
      return cloneCanonical(map.get(key));
    },

    async deleteProtocolObject(scope: string, key: string): Promise<void> {
      assertOpen();
      scopeMap(scope, false)?.delete(key);
    },

    async listProtocolObjectKeys(scope: string): Promise<string[]> {
      assertOpen();
      const map = scopeMap(scope, false);
      return map ? [...map.keys()].sort() : [];
    },

    async scanBlocks(opts = {}): Promise<{
      supported: boolean;
      items: PactiumRecord[];
      nextCursor: string;
      done: boolean;
    }> {
      assertOpen();
      const afterCid = String(opts.afterCid || "");
      const limit = Math.max(1, Math.min(1000, Number(opts.limit ?? 200)));
      const kindFilter = opts.kinds && opts.kinds.length > 0 ? new Set(opts.kinds) : null;
      const sortedCids = [...blocks.keys()].sort();
      const items: PactiumRecord[] = [];
      let lastCid = afterCid;
      let more = false;
      for (const cid of sortedCids) {
        if (afterCid && cid <= afterCid) continue;
        const rec = blocks.get(cid)!;
        if (kindFilter && !kindFilter.has(rec.kind)) continue;
        if (items.length >= limit) {
          more = true;
          break;
        }
        items.push({
          cid: rec.cid,
          kind: rec.kind,
          codec: rec.codec,
          refs: [...rec.refs],
          byteLength: rec.byteLength,
          createdAt: rec.createdAt
        });
        lastCid = cid;
      }
      return {
        supported: true,
        items,
        nextCursor: more ? lastCid : "",
        done: !more
      };
    },

    async collectGarbage(opts = {}): Promise<PactiumRecord> {
      assertOpen();
      const roots = [...asArray<string>(opts.roots), ...asArray<string>(opts.retain)].filter(Boolean);
      const reachable = new Set<string>();
      const queue = [...roots];
      while (queue.length > 0) {
        const cid = queue.shift()!;
        if (reachable.has(cid)) continue;
        const block = blocks.get(cid);
        if (!block) continue;
        reachable.add(cid);
        for (const ref of block.refs) {
          if (!reachable.has(ref)) queue.push(ref);
        }
      }
      const allowUnrestricted = opts.allowUnrestrictedSweep === true;
      const hasExplicitSweepKinds = Array.isArray(opts.sweepKinds);
      const sweepKinds = hasExplicitSweepKinds ? new Set(opts.sweepKinds) : null;
      const dryRun = opts.dryRun !== false;
      if ((!hasExplicitSweepKinds && !allowUnrestricted) || (hasExplicitSweepKinds && sweepKinds!.size === 0)) {
        return {
          dryRun,
          reachableCount: reachable.size,
          sweptCount: 0,
          sweptCids: []
        };
      }
      const swept: string[] = [];
      for (const [cid, rec] of blocks.entries()) {
        if (reachable.has(cid)) continue;
        if (sweepKinds && !sweepKinds.has(rec.kind)) continue;
        if (opts.createdBefore && rec.createdAt >= opts.createdBefore) continue;
        swept.push(cid);
        if (!dryRun) blocks.delete(cid);
      }
      return {
        dryRun,
        reachableCount: reachable.size,
        sweptCount: swept.length,
        sweptCids: swept
      };
    },

    async reclaimDatabasePages(): Promise<PactiumRecord> {
      assertOpen();
      return { reclaimed: 0, supported: false };
    },

    clearCache(): void {
      // No separate cache layer in memory storage.
    },

    async withWriteLock<T>(task: () => T | Promise<T>): Promise<T> {
      assertOpen();
      let release!: () => void;
      const next = new Promise<void>((resolve) => {
        release = resolve;
      });
      const prev = lockTail;
      lockTail = prev.then(() => next);
      await prev;
      // Snapshot state for atomic rollback on failure
      const blocksSnapshot = new Map(blocks);
      const objectsSnapshot = new Map<string, Map<string, PactiumCanonicalValue>>();
      for (const [scope, map] of objects.entries()) {
        objectsSnapshot.set(scope, new Map(map));
      }
      try {
        return await task();
      } catch (err) {
        blocks.clear();
        for (const [k, v] of blocksSnapshot.entries()) blocks.set(k, v);
        objects.clear();
        for (const [s, m] of objectsSnapshot.entries()) objects.set(s, m);
        throw err;
      } finally {
        release();
      }
    },

    pruneBlocks(predicate?: (record: PactiumRecord) => boolean): number {
      assertOpen();
      let removed = 0;
      for (const [cid, rec] of blocks.entries()) {
        const summary: PactiumRecord = {
          cid: rec.cid,
          kind: rec.kind,
          codec: rec.codec,
          refs: [...rec.refs],
          byteLength: rec.byteLength,
          createdAt: rec.createdAt
        };
        if (!predicate || predicate(summary)) {
          blocks.delete(cid);
          removed += 1;
        }
      }
      return removed;
    },

    pruneProtocolObjects(
      predicate?: (record: PactiumRecord & { scope: string; key: string; value: unknown }) => boolean
    ): number {
      assertOpen();
      let removed = 0;
      for (const [scope, map] of objects.entries()) {
        for (const [key, value] of map.entries()) {
          if (!predicate || predicate({ scope, key, value })) {
            map.delete(key);
            removed += 1;
          }
        }
      }
      return removed;
    }
  };
}

export { asRecord };
