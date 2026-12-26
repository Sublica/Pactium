import { normalizeCanonicalValue } from "../canonical/jcs.js";
import { PACTIUM_PROTOCOL } from "../protocol/constants.js";
import { protocolHash } from "../protocol/hashing.js";
import type { PactiumRecord, PactiumStoragePort } from "../protocol/types.js";
import { randomUuid } from "../shared/bytes.js";
import { asRecord, nowIso, safeText } from "../shared/records.js";

export function createAppendOnlyEventLog(options: {
  readonly storage: PactiumStoragePort;
  readonly protocolObjectScope?: string;
  readonly hashDomain?: string;
  readonly createEventId?: (input: PactiumRecord) => string;
  readonly withWriteLock?: <T>(task: () => T | Promise<T>) => Promise<T>;
}) {
  const storage = options.storage;
  const scope = options.protocolObjectScope ?? "event-log";
  const hashDomain = options.hashDomain ?? "ledger.event-id";
  const makeEventId = options.createEventId ?? (() => `evt_${randomUuid().replace(/-/gu, "")}`);
  const runLocked = <T>(task: () => T | Promise<T>): Promise<T> =>
    options.withWriteLock
      ? options.withWriteLock(task)
      : storage.withWriteLock
        ? storage.withWriteLock(task)
        : Promise.resolve().then(task);

  async function append(input: {
    readonly partition?: string;
    readonly type: string;
    readonly payload?: unknown;
    readonly eventId?: string;
    readonly createdAt?: string;
  }) {
    return runLocked(async () => {
      await storage.initialize();
      const partition = safeText(input.partition, "default");
      const metaKey = `partition:${partition}:meta`;
      const meta = asRecord(await storage.getProtocolObject(scope, metaKey, { count: 0, tailHash: "" }));
      const seq = Number(meta.count ?? 0);
      const prevHash = safeText(meta.tailHash);
      const eventId = input.eventId || makeEventId({ partition, seq, type: input.type });
      const createdAt = input.createdAt || nowIso();
      const normalizedPayload = normalizeCanonicalValue(input.payload ?? null);
      const hashBody = {
        createdAt,
        eventId,
        partition,
        payload: normalizedPayload,
        prevHash,
        seq,
        type: input.type
      };
      const eventHash = protocolHash(hashDomain, hashBody);
      const record = { ...hashBody, eventHash };

      await storage.putProtocolObject(scope, `partition:${partition}:seq:${seq}`, record);
      await storage.putProtocolObject(scope, `event:${eventId}`, { partition, seq, eventHash });
      await storage.putProtocolObject(scope, metaKey, { count: seq + 1, tailHash: eventHash });
      return record;
    });
  }

  async function getEvent(partition: string, seq: number): Promise<PactiumRecord | null> {
    const rec = await storage.getProtocolObject(scope, `partition:${partition}:seq:${seq}`, null);
    return rec ? asRecord(rec) : null;
  }

  async function getEventById(eventId: string): Promise<PactiumRecord | null> {
    const idx = await storage.getProtocolObject(scope, `event:${eventId}`, null);
    if (!idx) return null;
    const { partition, seq } = asRecord(idx);
    return getEvent(String(partition), Number(seq));
  }

  async function verifyPartition(partition = "default") {
    const meta = asRecord(
      await storage.getProtocolObject(scope, `partition:${partition}:meta`, { count: 0, tailHash: "" })
    );
    const count = Number(meta.count ?? 0);
    let prevHash = "";
    for (let seq = 0; seq < count; seq += 1) {
      const event = await getEvent(partition, seq);
      if (!event) {
        return { ok: false, partition, checked: seq, error: `missing_event_at_${seq}` };
      }
      if (event.prevHash !== prevHash) {
        return { ok: false, partition, checked: seq, error: `prev_hash_mismatch_at_${seq}` };
      }
      const expected = protocolHash(hashDomain, {
        createdAt: event.createdAt,
        eventId: event.eventId,
        partition: event.partition,
        payload: event.payload,
        prevHash: event.prevHash,
        seq: event.seq,
        type: event.type
      });
      if (event.eventHash !== expected) {
        return { ok: false, partition, checked: seq, error: `event_hash_mismatch_at_${seq}` };
      }
      prevHash = expected;
    }
    if (prevHash !== safeText(meta.tailHash)) {
      return { ok: false, partition, checked: count, error: "tail_hash_mismatch" };
    }
    return { ok: true, partition, checked: count, tailHash: prevHash };
  }

  return {
    protocol: PACTIUM_PROTOCOL,
    hashDomain,
    append,
    getEvent,
    getEventById,
    verifyPartition
  };
}
