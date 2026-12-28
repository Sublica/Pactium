import { normalizeCanonicalValue } from "../canonical/jcs.js";
import { PACTIUM_PROTOCOL } from "../protocol/constants.js";
import { protocolHash } from "../protocol/hashing.js";
import type {
  PactiumCore,
  PactiumIndexEngine,
  PactiumRecord,
  PactiumStoragePort
} from "../protocol/types.js";
import { randomUuid } from "../shared/bytes.js";
import { asArray, asRecord, nowIso, safeText } from "../shared/records.js";
import { createAppendOnlyEventLog } from "./append-only-event-log.js";

export interface PactiumCommitVerification {
  ok: boolean;
  commit?: PactiumRecord;
  error?: string;
  detailsAuthenticated?: boolean;
}

export function createStateCommitStore(options: {
  readonly storage: PactiumStoragePort;
  readonly core?: PactiumCore;
  readonly indexEngine: PactiumIndexEngine;
  readonly eventLog?: ReturnType<typeof createAppendOnlyEventLog>;
  readonly scopes?: {
    readonly stateRoot?: string;
    readonly stateCommit?: string;
    readonly stateCommitEventIndex?: string;
    readonly stateMutationIdempotency?: string;
    readonly eventLog?: string;
  };
  readonly hashDomainPrefix?: string;
  readonly eventHashDomain?: string;
  readonly createCommitId?: (input: PactiumRecord) => string;
  readonly createEventId?: (input: PactiumRecord) => string;
  readonly withTransaction?: <T>(task: () => T | Promise<T>) => Promise<T>;
}) {
  const storage = options.storage;
  const indexEngine = options.indexEngine;
  const scopes = {
    stateRoot: options.scopes?.stateRoot ?? "state-root",
    stateCommit: options.scopes?.stateCommit ?? "state-commit",
    stateCommitEventIndex: options.scopes?.stateCommitEventIndex ?? "state-commit-event-index",
    stateMutationIdempotency: options.scopes?.stateMutationIdempotency ?? "state-mutation-idempotency",
    eventLog: options.scopes?.eventLog ?? "state-event-log"
  };
  const eventHashDomain = options.eventHashDomain ?? "state.commit";
  const eventLog =
    options.eventLog ??
    createAppendOnlyEventLog({
      storage,
      protocolObjectScope: scopes.eventLog,
      hashDomain: eventHashDomain,
      createEventId: options.createEventId,
      // Outer commitMutations already serializes writes via runTx; avoid re-entering storage.withWriteLock.
      withWriteLock: (task) => Promise.resolve().then(task)
    });
  const makeCommitId = options.createCommitId ?? (() => `cmt_${randomUuid().replace(/-/gu, "")}`);
  const runTx = <T>(task: () => T | Promise<T>): Promise<T> =>
    options.withTransaction
      ? options.withTransaction(task)
      : storage.withWriteLock
        ? storage.withWriteLock(task)
        : Promise.resolve().then(task);

  async function commitMutations(input: {
    readonly namespace?: string;
    readonly mutations: readonly PactiumRecord[];
    readonly idempotencyKey?: string;
    readonly evidence?: PactiumRecord;
    readonly createdAt?: string;
  }) {
    return runTx(async () => {
      await storage.initialize();
      const namespace = safeText(input.namespace, "default");
      if (input.idempotencyKey) {
        const existingId = await storage.getProtocolObject(
          scopes.stateMutationIdempotency,
          `${namespace}:${input.idempotencyKey}`,
          null
        );
        if (typeof existingId === "string") {
          const existing = await storage.getProtocolObject(scopes.stateCommit, existingId, null);
          if (existing) return { ...asRecord(existing), replayed: true };
        }
      }

      const prevRootRecord = asRecord(await storage.getProtocolObject(scopes.stateRoot, namespace, null));
      const prevRoot = safeText(prevRootRecord["root"]);
      const nextIndex = await indexEngine.mutate(prevRoot, [...input.mutations], { domain: namespace });
      const createdAt = input.createdAt ?? nowIso();
      const commitId = makeCommitId({ namespace, prevRoot, nextRoot: nextIndex["root"] });
      const details = normalizeCanonicalValue({
        mutations: asArray(input.mutations),
        evidence: asRecord(input.evidence),
        createdAt
      });
      const commitDetailsHash = protocolHash("state.commit", details);
      const event = await eventLog.append({
        partition: namespace,
        type: "state.commit",
        payload: {
          commitId,
          namespace,
          prevRoot,
          nextRoot: String(nextIndex["root"]),
          nextRootHash: String(nextIndex["rootHash"]),
          commitDetailsHash
        },
        createdAt
      });

      const commitRecord: PactiumRecord = {
        protocol: PACTIUM_PROTOCOL,
        commitId,
        namespace,
        prevRoot,
        nextRoot: String(nextIndex["root"]),
        nextRootHash: String(nextIndex["rootHash"]),
        eventId: event.eventId,
        eventHash: event.eventHash,
        commitDetailsHash,
        mutations: asArray(input.mutations),
        evidence: asRecord(input.evidence),
        createdAt
      };

      await storage.putProtocolObject(scopes.stateCommit, commitId, commitRecord);
      await storage.putProtocolObject(scopes.stateCommitEventIndex, commitId, event.eventId);
      await storage.putProtocolObject(scopes.stateRoot, namespace, {
        root: String(nextIndex["root"]),
        rootHash: String(nextIndex["rootHash"]),
        commitId,
        updatedAt: createdAt
      });
      if (input.idempotencyKey) {
        await storage.putProtocolObject(
          scopes.stateMutationIdempotency,
          `${namespace}:${input.idempotencyKey}`,
          commitId
        );
      }
      return { ...commitRecord, replayed: false };
    });
  }

  async function verifyCommit(
    commitId: string,
    opts: { readonly fullPartitionAudit?: boolean } = {}
  ): Promise<PactiumCommitVerification> {
    const raw = await storage.getProtocolObject(scopes.stateCommit, commitId, null);
    if (!raw) return { ok: false, error: "commit_not_found" };
    const commit = asRecord(raw);
    if (
      typeof eventLog.getEventById !== "function" ||
      typeof eventLog.verifyPartition !== "function"
    ) {
      return { ok: false, error: "commit_event_unverifiable" };
    }
    const event = await eventLog.getEventById(safeText(commit["eventId"]));
    if (!event) return { ok: false, error: "commit_event_missing" };
    const payload = asRecord(event["payload"]);
    if (
      payload["commitId"] !== commit["commitId"] ||
      payload["nextRoot"] !== commit["nextRoot"] ||
      payload["prevRoot"] !== commit["prevRoot"]
    ) {
      return { ok: false, error: "commit_event_mismatch" };
    }
    const namespace = safeText(commit["namespace"], "default");
    const eventCheck =
      !opts.fullPartitionAudit && typeof eventLog.verifyEvent === "function"
        ? await eventLog.verifyEvent(namespace, Number(event["seq"]))
        : await eventLog.verifyPartition(namespace);
    if (!eventCheck.ok) {
      return { ok: false, error: eventCheck.error || "event_partition_invalid" };
    }
    const expectedDetailsHash = protocolHash("state.commit", {
      mutations: asArray(commit["mutations"]),
      evidence: asRecord(commit["evidence"]),
      createdAt: commit["createdAt"]
    });
    const detailsAuthenticated =
      typeof payload["commitDetailsHash"] === "string" && payload["commitDetailsHash"] === expectedDetailsHash;
    if (typeof payload["commitDetailsHash"] === "string" && !detailsAuthenticated) {
      return { ok: false, error: "commit_details_hash_mismatch", detailsAuthenticated: false };
    }
    return { ok: true, commit, detailsAuthenticated };
  }

  async function currentRoot(namespace = "default"): Promise<PactiumRecord | null> {
    const rec = await storage.getProtocolObject(scopes.stateRoot, namespace, null);
    return rec ? asRecord(rec) : null;
  }

  return {
    protocol: PACTIUM_PROTOCOL,
    commitMutations,
    verifyCommit,
    currentRoot
  };
}
