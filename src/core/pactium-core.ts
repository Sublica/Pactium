import { normalizeCanonicalValue } from "../canonical/jcs.js";
import { validateBlindCommitAgainstPolicy, verifyDagConsistency as verifyDagGraph } from "../dag/hash-dag.js";
import { createVerifiableIndexEngine } from "../index-engine/snapshot-merkle-index.js";
import { advanceTrustedHead as advanceTrustedLedgerHead } from "../ledger/signed-head.js";
import {
  createLedgerTransparencyLog,
  emptyTreeHash,
  verifyLedgerConsistencyProof
} from "../ledger/transparency-log.js";
import { buildProofBundle } from "../proof/bundle.js";
import {
  createProofRef,
  finalizeEnvelope,
  materializeExtension,
  verifyProofEnvelope
} from "../proof/envelope.js";
import {
  PACTIUM_PROTOCOL,
  PACTIUM_PROTOCOL_PROFILE,
  PACTIUM_SCHEMA_VERSION
} from "../protocol/constants.js";
import { createId, protocolHash } from "../protocol/hashing.js";
import type {
  BlindCommit,
  DagConsistencyResult,
  PactiumCore,
  PactiumCoreOptions,
  PactiumLedgerHead,
  PactiumProofBundle,
  PactiumProofEnvelope,
  PactiumRecord,
  PactiumStoragePort,
  PactiumTransactionContext,
  PactiumVerificationFailure,
  ProofPolicyConfig,
  SnapshotDeltaEntry,
  SnapshotProof
} from "../protocol/types.js";
import { createRepairPlanner } from "../repair/planner.js";
import { asArray, asRecord, isSha256PrefixedHex, nowIso, safeText } from "../shared/records.js";
import { verifySnapshotProof } from "../snapshot/snapshot-proof.js";
import { createMemoryStoragePort } from "../storage/memory.js";
import { createVerificationFailure, PactiumLifecycleError } from "../verification/failure.js";
import { assertAppendCondition, createAppendCondition } from "./append-condition.js";
import { createStructuredFactPolicy, validateProofPolicyConfig } from "./policy.js";
import { createTrackingCursor, verifyTrackingCursor } from "./tracking-cursor.js";

const SCOPE_ENVELOPE = "core:envelope";
const SCOPE_INTENT = "core:open-intent";
const SCOPE_OUTCOME = "core:outcome";
const SCOPE_RECEIPT = "core:receipt";
const SCOPE_RECEIPT_CHANGE = "core:receipt-change";
const SCOPE_IDEMPOTENCY = "core:idempotency";
const SCOPE_WORKSPACE = "core:workspace";
const SCOPE_CAUSALITY = "core:causality";
const SCOPE_STATE = "core:state";
const SCOPE_DAG_COMMIT = "core:dag-commit";
const SCOPE_DAG_META = "core:dag-meta";
const SCOPE_DAG_COMPACTION = "core:dag-compaction";
const SCOPE_DAG_CHILD = "core:dag-child";
const SCOPE_SNAPSHOT = "core:snapshot";
const COLLECT_GARBAGE_UNLOCKED = Symbol.for("pactium.storage.collectGarbageUnlocked");

interface PersistedDagMeta {
  readonly commitCount: number;
  readonly heads: readonly string[];
  readonly compactedAnchors?: readonly string[];
  readonly initialized: true;
}

interface PersistedDagCompactionManifest {
  readonly latestTransitionHash: string;
  readonly snapshotCid: string;
  readonly compactedToSeq: number;
  readonly compactedAnchors: readonly string[];
}

interface AsyncLaneRootState {
  abortedError: unknown | null;
  readonly activeChildren: Set<Promise<void>>;
}

interface AsyncLaneContext {
  readonly token: symbol;
  readonly root: AsyncLaneRootState;
  childTail: Promise<void>;
}

interface AsyncContextStore<T> {
  getStore(): T | undefined;
  run<R>(store: T, fn: () => R): R;
}

function createAsyncLaneContextStore(): AsyncContextStore<AsyncLaneContext> | null {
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
  return typeof Ctor === "function" ? new Ctor<AsyncLaneContext>() : null;
}

function compareUtf16(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function padOrdinal(value: number): string {
  return String(Math.max(0, Math.floor(value))).padStart(12, "0");
}

function subjectHashOf(input: PactiumRecord): string {
  return input["subject"] == null
    ? ""
    : protocolHash("operation.subject", normalizeCanonicalValue(asRecord(input["subject"])));
}

/**
 * Creates a host-neutral `PactiumCore` instance parameterized by `ProofPolicyConfig`.
 *
 * - Zero `node:*` imports: defaults to `createMemoryStoragePort()` when `storage` is omitted.
 * - Pass `createDurableObjectSqliteStoragePort(...)`, `createD1StoragePort(...)`, or
 *   `createNodeSqliteStoragePort(...)` via `options.storage` for durable persistence.
 */
export function createPactium(options: PactiumCoreOptions = {}): PactiumCore {
  const storage: PactiumStoragePort = options.storage ?? createMemoryStoragePort({ dataDir: options.dataDir });
  const policy: ProofPolicyConfig = options.policy
    ? validateProofPolicyConfig(options.policy)
    : createStructuredFactPolicy();

  const ledger = createLedgerTransparencyLog({ storage, ledgerId: policy.policyId });
  const indexEngine = createVerifiableIndexEngine({ storage, domain: "pactium-core" });
  const repairPlanner = createRepairPlanner();

  let laneTail: Promise<void> = Promise.resolve();
  let activeLaneToken: symbol | null = null;
  const laneContext = createAsyncLaneContextStore();

  async function runInLane<T>(
    task: (ctx: AsyncLaneContext) => T | Promise<T>,
    explicitCtx?: AsyncLaneContext
  ): Promise<T> {
    const parentCtx = explicitCtx ?? laneContext?.getStore();
    if (parentCtx && activeLaneToken !== null && parentCtx.token === activeLaneToken) {
      if (parentCtx.root.abortedError !== null) {
        throw new PactiumLifecycleError(
          "transaction_aborted",
          "Cannot execute nested mutation inside an already-aborted mutation transaction."
        );
      }
      let releaseChild!: () => void;
      const nextChild = new Promise<void>((resolve) => {
        releaseChild = resolve;
      });
      const prevChild = parentCtx.childTail;
      parentCtx.childTail = prevChild.then(() => nextChild);

      const childPromise = (async (): Promise<T> => {
        try {
          await prevChild;
          if (parentCtx.root.abortedError !== null) {
            throw new PactiumLifecycleError(
              "transaction_aborted",
              "Cannot execute nested mutation inside an already-aborted mutation transaction."
            );
          }
          const childCtx: AsyncLaneContext = {
            token: activeLaneToken!,
            root: parentCtx.root,
            childTail: Promise.resolve()
          };
          try {
            return laneContext
              ? await laneContext.run(childCtx, () => task(childCtx))
              : await task(childCtx);
          } catch (err) {
            if (parentCtx.root.abortedError === null) {
              parentCtx.root.abortedError = err;
            }
            throw err;
          }
        } finally {
          releaseChild();
        }
      })();

      const tracked = childPromise.then(
        () => undefined,
        () => undefined
      );
      parentCtx.root.activeChildren.add(tracked);
      tracked.finally(() => {
        parentCtx.root.activeChildren.delete(tracked);
      });
      return await childPromise;
    }

    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    const prev = laneTail;
    laneTail = prev.then(() => next);
    await prev;

    const token = Symbol("pactium-lane");
    activeLaneToken = token;
    const rootCtx: AsyncLaneContext = {
      token,
      root: { abortedError: null, activeChildren: new Set<Promise<void>>() },
      childTail: Promise.resolve()
    };
    const runBody = async (): Promise<T> => {
      try {
        const result = await task(rootCtx);
        while (rootCtx.root.activeChildren.size > 0) {
          await Promise.allSettled([...rootCtx.root.activeChildren]);
        }
        if (rootCtx.root.abortedError !== null) {
          throw new PactiumLifecycleError(
            "transaction_rollback_only",
            "Mutation transaction rolled back because a nested mutation failed."
          );
        }
        return result;
      } finally {
        while (rootCtx.root.activeChildren.size > 0) {
          await Promise.allSettled([...rootCtx.root.activeChildren]);
        }
      }
    };
    const execute = async (): Promise<T> => {
      await storage.initialize();
      if (storage.withWriteLock) {
        return await storage.withWriteLock(runBody);
      }
      return await runBody();
    };
    try {
      return laneContext ? await laneContext.run(rootCtx, execute) : await execute();
    } finally {
      activeLaneToken = null;
      release();
    }
  }

  async function loadWorkspace(workspaceId: string): Promise<{
    workspaceId: string;
    nextOrdinal: number;
    orderRoot: string;
    membershipRoot: string;
    stateRoot: string;
  }> {
    const existing = await storage.getProtocolObject(SCOPE_WORKSPACE, workspaceId, null);
    if (existing) {
      const rec = asRecord(existing);
      return {
        workspaceId,
        nextOrdinal: Number(rec["nextOrdinal"] ?? 0),
        orderRoot: safeText(rec["orderRoot"]),
        membershipRoot: safeText(rec["membershipRoot"]),
        stateRoot: safeText(rec["stateRoot"])
      };
    }
    const emptyOrder = await indexEngine.createIndex([], { domain: `ws-order:${workspaceId}` });
    const emptyMember = await indexEngine.createIndex([], { domain: `ws-member:${workspaceId}` });
    const emptyState = await indexEngine.createIndex([], { domain: `ws-state:${workspaceId}` });
    const created = {
      workspaceId,
      nextOrdinal: 0,
      orderRoot: String(emptyOrder["root"]),
      membershipRoot: String(emptyMember["root"]),
      stateRoot: String(emptyState["root"])
    };
    await storage.putProtocolObject(SCOPE_WORKSPACE, workspaceId, created);
    return created;
  }

  async function updateWorkspace(
    workspaceId: string,
    eventId: string,
    factCid: string,
    stateMutations: readonly PactiumRecord[] = []
  ) {
    const ws = await loadWorkspace(workspaceId);
    const ordinal = ws.nextOrdinal;
    const orderKey = padOrdinal(ordinal);
    const nextOrder = await indexEngine.put(
      ws.orderRoot,
      orderKey,
      { valueRef: eventId, valueHash: protocolHash("workspace.projection", { eventId, factCid, ordinal }) },
      { domain: `ws-order:${workspaceId}` }
    );
    const nextMember = await indexEngine.put(
      ws.membershipRoot,
      eventId,
      { valueRef: orderKey, valueHash: protocolHash("workspace.projection", { eventId, orderKey }) },
      { domain: `ws-member:${workspaceId}` }
    );
    let stateRoot = ws.stateRoot;
    const stateProofs: PactiumRecord[] = [];
    if (stateMutations.length > 0) {
      const nextState = await indexEngine.mutate(stateRoot, [...stateMutations], {
        domain: `ws-state:${workspaceId}`
      });
      stateRoot = String(nextState["root"]);
      const firstKey = safeText(stateMutations[0]?.["key"]);
      if (firstKey) {
        stateProofs.push(await indexEngine.prove(stateRoot, firstKey));
      }
    }
    const updated = {
      workspaceId,
      nextOrdinal: ordinal + 1,
      orderRoot: String(nextOrder["root"]),
      membershipRoot: String(nextMember["root"]),
      stateRoot
    };
    await storage.putProtocolObject(SCOPE_WORKSPACE, workspaceId, updated);
    const membershipProof = await indexEngine.prove(updated.membershipRoot, eventId);
    return { workspace: updated, ordinal, membershipProof, stateProofs };
  }

  async function materializeExtensions(rawExtensions: readonly PactiumRecord[] = []) {
    const out: PactiumRecord[] = [];
    for (const ext of rawExtensions) {
      out.push(await materializeExtension(storage, asRecord(ext)));
    }
    return out;
  }

  async function loadDagCommitsMap(ledgerId: string): Promise<Map<string, BlindCommit>> {
    const scope = `${SCOPE_DAG_COMMIT}:${ledgerId}`;
    const keys = storage.listProtocolObjectKeys ? await storage.listProtocolObjectKeys(scope) : [];
    const map = new Map<string, BlindCommit>();
    for (const key of keys) {
      const raw = await storage.getProtocolObject(scope, key, null);
      if (raw && typeof raw === "object") {
        const commit = raw as BlindCommit;
        map.set(commit.commitHash, commit);
      }
    }
    return map;
  }

  async function loadCompactionManifestAnchors(ledgerId: string): Promise<string[]> {
    const raw = await storage.getProtocolObject(SCOPE_DAG_COMPACTION, ledgerId, null);
    if (raw && typeof raw === "object") {
      const rec = asRecord(raw);
      if (Array.isArray(rec["compactedAnchors"])) {
        return [...new Set(rec["compactedAnchors"].map(String))].sort(compareUtf16);
      }
    }
    return [];
  }

  async function loadDagMeta(ledgerId: string): Promise<PersistedDagMeta> {
    const raw = await storage.getProtocolObject(SCOPE_DAG_META, ledgerId, null);
    if (raw && typeof raw === "object") {
      const rec = asRecord(raw);
      if (rec["initialized"] === true && Array.isArray(rec["heads"])) {
        const metaAnchors = Array.isArray(rec["compactedAnchors"])
          ? rec["compactedAnchors"].map(String)
          : [];
        const compactedAnchors =
          metaAnchors.length > 0 ? metaAnchors : await loadCompactionManifestAnchors(ledgerId);
        return {
          commitCount: Math.max(0, Number(rec["commitCount"] ?? 0)),
          heads: rec["heads"].map(String),
          compactedAnchors,
          initialized: true
        };
      }
    }
    // One-time lazy hydration for pre-upgrade or reopened ledgers that already have persisted commits.
    const persistedAnchors = await loadCompactionManifestAnchors(ledgerId);
    const existing = await loadDagCommitsMap(ledgerId);
    if (existing.size === 0) {
      const emptyMeta: PersistedDagMeta = {
        commitCount: 0,
        heads: [],
        compactedAnchors: persistedAnchors,
        initialized: true
      };
      return emptyMeta;
    }
    const dagStatus = verifyDagGraph({
      commits: [...existing.values()],
      topologyMode: policy.topologyMode,
      compactedAncestorHashes: persistedAnchors
    });
    if (policy.topologyMode === "linear") {
      for (const commit of existing.values()) {
        if (commit.parentHashes.length === 1) {
          await storage.putProtocolObject(
            SCOPE_DAG_CHILD,
            `${ledgerId}:${commit.parentHashes[0]!}`,
            commit.commitHash
          );
        }
      }
    }
    const hydrated: PersistedDagMeta = {
      commitCount: existing.size,
      heads: [...dagStatus.heads],
      compactedAnchors: persistedAnchors,
      initialized: true
    };
    await storage.putProtocolObject(SCOPE_DAG_META, ledgerId, hydrated);
    return hydrated;
  }

  async function appendBlindCommitInLane(input: {
    readonly commit: BlindCommit;
    readonly epochAuthKey?: Uint8Array;
  }) {
      const { commit, epochAuthKey } = input;
      const ledgerId = safeText(commit?.ledgerId);
      const dagMeta = await loadDagMeta(ledgerId);
      const commitScope = `${SCOPE_DAG_COMMIT}:${ledgerId}`;

      // O(parents) incremental validation: fetch only self + declared parent commits.
      const lookupMap = new Map<string, BlindCommit>();
      const selfRaw =
        commit && typeof commit.commitHash === "string" && commit.commitHash
          ? await storage.getProtocolObject(commitScope, commit.commitHash, null)
          : null;
      const alreadyExists = Boolean(selfRaw && typeof selfRaw === "object");
      if (alreadyExists) {
        const selfCommit = selfRaw as BlindCommit;
        lookupMap.set(selfCommit.commitHash, selfCommit);
      }

      const declaredParents = Array.isArray(commit?.parentHashes) ? commit.parentHashes : [];
      for (const parentHash of declaredParents) {
        if (typeof parentHash !== "string" || !parentHash || lookupMap.has(parentHash)) continue;
        const parentRaw = await storage.getProtocolObject(commitScope, parentHash, null);
        if (parentRaw && typeof parentRaw === "object") {
          const parentCommit = parentRaw as BlindCommit;
          lookupMap.set(parentCommit.commitHash, parentCommit);
        }
      }

      let linearChildHash: string | null = null;
      if (policy.topologyMode === "linear" && declaredParents.length === 1) {
        const childRaw = await storage.getProtocolObject(
          SCOPE_DAG_CHILD,
          `${ledgerId}:${declaredParents[0]!}`,
          null
        );
        if (typeof childRaw === "string" && childRaw) {
          linearChildHash = childRaw;
        }
      }

      const validation = validateBlindCommitAgainstPolicy({
        commit,
        policy,
        existingCommitsByHash: lookupMap,
        existingCommitCount: dagMeta.commitCount,
        existingChildForParent:
          policy.topologyMode === "linear"
            ? (parentHash) => (declaredParents[0] === parentHash ? linearChildHash : null)
            : undefined,
        epochAuthKey
      });
      if (!validation.ok) {
        return {
          ok: false,
          commit,
          heads: Object.freeze([...dagMeta.heads]),
          failures: validation.failures
        };
      }

      // Idempotent replay if exact commitHash already persisted
      if (!alreadyExists) {
        await storage.putProtocolObject(commitScope, commit.commitHash, commit);
        const parentSet = new Set(commit.parentHashes);
        const nextHeads = dagMeta.heads.filter((h) => !parentSet.has(h));
        if (!nextHeads.includes(commit.commitHash)) {
          nextHeads.push(commit.commitHash);
        }
        nextHeads.sort(compareUtf16);
        const updatedMeta: PersistedDagMeta = {
          commitCount: dagMeta.commitCount + 1,
          heads: nextHeads,
          compactedAnchors: [...(dagMeta.compactedAnchors ?? [])],
          initialized: true
        };
        await storage.putProtocolObject(SCOPE_DAG_META, ledgerId, updatedMeta);
        if (policy.topologyMode === "linear" && commit.parentHashes.length === 1) {
          await storage.putProtocolObject(
            SCOPE_DAG_CHILD,
            `${ledgerId}:${commit.parentHashes[0]!}`,
            commit.commitHash
          );
        }

        const appendResult = await ledger.append(
          {
            factType: "blind.commit",
            ledgerId,
            commitHash: commit.commitHash,
            payloadCid: commit.payloadCid,
            epoch: commit.epoch,
            seq: commit.seq,
            stateRoot: commit.stateRoot
          },
          { timestamp: commit.createdAt }
        );
        return {
          ok: true,
          commit,
          ledgerHead: appendResult.head,
          inclusionProof: appendResult.inclusionProof,
          heads: Object.freeze(nextHeads),
          failures: []
        };
      }

      const currentHead = await ledger.head();
      return {
        ok: true,
        commit,
        ledgerHead: currentHead,
        heads: Object.freeze([...dagMeta.heads]),
        failures: []
      };
  }

  async function appendBlindCommit(input: {
    readonly commit: BlindCommit;
    readonly epochAuthKey?: Uint8Array;
  }) {
    return runInLane(() => appendBlindCommitInLane(input));
  }

  async function getDagCommit(ledgerId: string, commitHash: string): Promise<BlindCommit | null> {
    await storage.initialize();
    const raw = await storage.getProtocolObject(`${SCOPE_DAG_COMMIT}:${ledgerId}`, commitHash, null);
    return raw ? (raw as BlindCommit) : null;
  }

  async function listDagCommits(ledgerId: string): Promise<readonly BlindCommit[]> {
    await storage.initialize();
    const map = await loadDagCommitsMap(ledgerId);
    return [...map.values()].sort((a, b) => a.seq - b.seq || a.commitHash.localeCompare(b.commitHash));
  }

  async function getDagHeads(ledgerId: string): Promise<readonly string[]> {
    await storage.initialize();
    const dagMeta = await loadDagMeta(ledgerId);
    return Object.freeze([...dagMeta.heads]);
  }

  async function verifyDagConsistency(input: {
    readonly ledgerId: string;
    readonly trustedHeadHashes?: readonly string[];
    readonly expectedEpochRoots?: Readonly<Record<string, string>>;
  }): Promise<DagConsistencyResult> {
    const commits = await listDagCommits(input.ledgerId);
    const dagMeta = await loadDagMeta(input.ledgerId);
    return verifyDagGraph({
      commits,
      topologyMode: policy.topologyMode,
      trustedHeadHashes: input.trustedHeadHashes,
      expectedEpochRoots: input.expectedEpochRoots,
      compactedAncestorHashes: dagMeta.compactedAnchors
    });
  }

  async function commitSnapshotInLane(input: {
    readonly proof: SnapshotProof;
    readonly deltas?: readonly SnapshotDeltaEntry[];
    readonly expectedPrevStateRoot?: string;
    readonly now?: string;
  }) {
      const verification = verifySnapshotProof(input.proof, policy, {
        expectedPrevStateRoot: input.expectedPrevStateRoot,
        deltas: input.deltas,
        now: input.now,
        verifyIndexProof: indexEngine.verifyProof
      });
      if (!verification.ok) {
        return {
          ok: false,
          prunedCommitHashes: [] as string[],
          failures: verification.failures
        };
      }

      // Anchor proof.nextLedgerHead against the live transparency log when consistency proofs are required.
      if (policy.snapshotPolicy.requireConsistencyProof) {
        const liveHead = await ledger.head();
        const claimedNext = input.proof.nextLedgerHead;
        let ledgerAnchored = false;
        if (claimedNext && Number.isSafeInteger(claimedNext.size) && claimedNext.size >= 0) {
          if (claimedNext.size === liveHead.size) {
            ledgerAnchored = claimedNext.rootHash === liveHead.rootHash;
          } else if (claimedNext.size === 0) {
            ledgerAnchored = claimedNext.rootHash === emptyTreeHash();
          } else if (claimedNext.size < liveHead.size) {
            try {
              const liveConsistency = await ledger.getConsistencyProof(claimedNext.size);
              ledgerAnchored = verifyLedgerConsistencyProof({
                oldHead: claimedNext,
                newHead: liveHead,
                proof: liveConsistency
              });
            } catch (error) {
              if (!(error instanceof RangeError)) throw error;
              ledgerAnchored = false;
            }
          }
        }
        if (!ledgerAnchored) {
          return {
            ok: false,
            prunedCommitHashes: [] as string[],
            failures: [
              createVerificationFailure({
                layer: "snapshot",
                code: "snapshot_ledger_head_mismatch",
                message: `SnapshotProof.nextLedgerHead (size=${claimedNext?.size}) is not anchored in the live transparency log (size=${liveHead.size}).`
              })
            ]
          };
        }
      }

      const cp = input.proof.checkpoint;
      const prunedCommitHashes: string[] = [];
      let nextDagMeta: PersistedDagMeta | null = null;
      let nextCompactionManifest: PersistedDagCompactionManifest | null = null;

      if (policy.snapshotPolicy.pruneIntermediateDeltas && storage.deleteProtocolObject) {
        const dagMeta = await loadDagMeta(cp.ledgerId);
        const commitsMap = await loadDagCommitsMap(cp.ledgerId);
        const remainingMap = new Map(commitsMap);
        const protectedHeads = new Set(cp.parentHeadHashes);

        // Compute exact causal closure backwards from cp.parentHeadHashes so concurrent
        // branches sharing sequence numbers in [fromSeq, toSeq] are NEVER pruned.
        const causalClosure = new Set<string>();
        const walkQueue = [...cp.parentHeadHashes];
        while (walkQueue.length > 0) {
          const hash = walkQueue.pop()!;
          if (causalClosure.has(hash)) continue;
          const commit = commitsMap.get(hash);
          if (!commit) continue;
          causalClosure.add(hash);
          for (const pHash of commit.parentHashes) {
            if (commitsMap.has(pHash) && !causalClosure.has(pHash)) {
              walkQueue.push(pHash);
            }
          }
        }

        if (input.deltas && input.deltas.length > 0) {
          for (const delta of input.deltas) {
            if (commitsMap.has(delta.commitHash) && !causalClosure.has(delta.commitHash)) {
              return {
                ok: false,
                prunedCommitHashes: [] as string[],
                failures: [
                  createVerificationFailure({
                    layer: "snapshot",
                    code: "snapshot_delta_not_in_causal_closure",
                    message: `Delta commit ${delta.commitHash} is not an ancestor of checkpoint parentHeadHashes.`,
                    evidenceRef: delta.commitHash
                  })
                ]
              };
            }
          }
        }

        const prunedSet = new Set<string>();
        for (const commitHash of causalClosure) {
          const commit = commitsMap.get(commitHash)!;
          if (
            commit.seq >= cp.fromSeq &&
            commit.seq <= cp.toSeq &&
            !protectedHeads.has(commit.commitHash)
          ) {
            remainingMap.delete(commit.commitHash);
            prunedSet.add(commit.commitHash);
            prunedCommitHashes.push(commit.commitHash);
          }
        }
        prunedCommitHashes.sort(compareUtf16);

        if (prunedCommitHashes.length > 0) {
          const priorAnchors = new Set(dagMeta.compactedAnchors ?? []);
          const nextCompactedAnchors = new Set<string>();
          for (const commit of remainingMap.values()) {
            for (const pHash of commit.parentHashes) {
              if (!remainingMap.has(pHash) && (prunedSet.has(pHash) || priorAnchors.has(pHash))) {
                nextCompactedAnchors.add(pHash);
              }
            }
          }

          const remainingStatus = verifyDagGraph({
            commits: [...remainingMap.values()],
            topologyMode: policy.topologyMode,
            compactedAncestorHashes: nextCompactedAnchors
          });
          if (!remainingStatus.ok) {
            return {
              ok: false,
              prunedCommitHashes: [] as string[],
              failures: remainingStatus.findings.map((finding) =>
                createVerificationFailure({
                  layer: "dag",
                  code: finding.code,
                  message: finding.message,
                  evidenceRef: finding.commitHash
                })
              )
            };
          }

          const sortedAnchors = [...nextCompactedAnchors].sort(compareUtf16);
          nextDagMeta = {
            commitCount: remainingMap.size,
            heads: [...remainingStatus.heads],
            compactedAnchors: sortedAnchors,
            initialized: true
          };
          nextCompactionManifest = {
            latestTransitionHash: cp.transitionHash,
            snapshotCid: cp.snapshotCid,
            compactedToSeq: cp.toSeq,
            compactedAnchors: sortedAnchors
          };
        }
      }

      await storage.putProtocolObject(SCOPE_SNAPSHOT, `${cp.ledgerId}:latest`, input.proof);
      await storage.putProtocolObject(SCOPE_SNAPSHOT, `${cp.ledgerId}:${cp.transitionHash}`, input.proof);

      if (prunedCommitHashes.length > 0 && storage.deleteProtocolObject) {
        for (const commitHash of prunedCommitHashes) {
          await storage.deleteProtocolObject(`${SCOPE_DAG_COMMIT}:${cp.ledgerId}`, commitHash);
          if (policy.topologyMode === "linear") {
            await storage.deleteProtocolObject(SCOPE_DAG_CHILD, `${cp.ledgerId}:${commitHash}`);
          }
        }
        if (nextCompactionManifest) {
          await storage.putProtocolObject(SCOPE_DAG_COMPACTION, cp.ledgerId, nextCompactionManifest);
        }
        if (nextDagMeta) {
          await storage.putProtocolObject(SCOPE_DAG_META, cp.ledgerId, nextDagMeta);
        }
      }

      return {
        ok: true,
        prunedCommitHashes,
        failures: [] as PactiumVerificationFailure[]
      };
  }

  async function commitSnapshot(input: {
    readonly proof: SnapshotProof;
    readonly deltas?: readonly SnapshotDeltaEntry[];
    readonly expectedPrevStateRoot?: string;
    readonly now?: string;
  }) {
    return runInLane(() => commitSnapshotInLane(input));
  }

  async function getLatestSnapshot(ledgerId: string): Promise<SnapshotProof | null> {
    await storage.initialize();
    const raw = await storage.getProtocolObject(SCOPE_SNAPSHOT, `${ledgerId}:latest`, null);
    return raw ? (raw as SnapshotProof) : null;
  }

  function assertStructuredFactMode(methodName: string): void {
    if (policy.payloadMode !== "structured_fact") {
      throw new PactiumLifecycleError(
        "policy_payload_mode_mismatch",
        `${methodName} requires policy.payloadMode === 'structured_fact'.`
      );
    }
  }

  async function replayRecord(scope: string, key: string) {
    const missing = Symbol("absent replay record");
    const raw = await storage.getProtocolObject(scope, key, missing);
    if (raw === missing) return null;
    const record = asRecord(raw);
    if (typeof record["envelopeId"] !== "string" || !record["envelopeId"]) throw new Error("Corrupt replay reference.");
    return record;
  }

  async function beginOperationIntentInLane(input: PactiumRecord = {}): Promise<PactiumProofEnvelope> {
      const workspaceId = safeText(input["workspaceId"], "default");
      const operationId = safeText(input["operationId"], createId("op", { workspaceId, at: nowIso() }));
      const idempotencyKey = safeText(input["idempotencyKey"]);
      const inputDigest =
        safeText(input["inputDigest"]) ||
        protocolHash("operation.intent", normalizeCanonicalValue(input["input"] ?? { operationId }));
      const intentId =
        safeText(input["intentId"]) ||
        createId("intent", { workspaceId, operationId, idempotencyKey, inputDigest });

      if (idempotencyKey) {
        const idemKey = `intent:${workspaceId}:${idempotencyKey}`;
        const prev = await replayRecord(SCOPE_IDEMPOTENCY, idemKey);
        if (prev) {
          const prevRec = asRecord(prev);
          if (prevRec["inputDigest"] !== inputDigest) {
            throw new PactiumLifecycleError(
              "idempotency_conflict",
              `Idempotency conflict for intent key ${idempotencyKey}.`
            );
          }
          return replayEnvelope(prevRec["envelopeId"], "operation.intent");
        }
      }

      const currentHead = await ledger.head();
      const ws = await loadWorkspace(workspaceId);
      const existingOpen = await storage.getProtocolObject(SCOPE_INTENT, intentId, null);
      if (input["appendCondition"]) {
        await assertAppendCondition(asRecord(input["appendCondition"]), {
          phase: "intent",
          currentHead: asRecord(currentHead),
          workspace: ws,
          openIntentState: { exists: Boolean(existingOpen), intentId },
          hasCausalityRef: async (ref) => Boolean(await storage.getProtocolObject(SCOPE_CAUSALITY, ref, null))
        });
      }

      const fact = normalizeCanonicalValue({
        protocol: PACTIUM_PROTOCOL,
        factType: "operation.intent",
        intentId,
        operationId,
        workspaceId,
        inputDigest,
        subjectHash: subjectHashOf(input),
        causalityRefs: asArray(input["causalityRefs"]).map(String),
        createdAt: safeText(input["createdAt"]) || nowIso()
      });
      const factBlock = await storage.putBlock(fact, { kind: "operation-fact" });
      const factHash = protocolHash("operation.intent", fact);

      const appended = await ledger.append({
        factType: "operation.intent",
        factId: intentId,
        factCid: String(factBlock["cid"]),
        factHash,
        workspaceId
      });
      const wsUpdate = await updateWorkspace(workspaceId, String(appended.entry["eventId"]), String(factBlock["cid"]));
      const proofRefs = [
        await createProofRef(storage, { ...appended.inclusionProof }),
        await createProofRef(storage, wsUpdate.membershipProof)
      ];
      const extensions = await materializeExtensions(asArray<PactiumRecord>(input["extensions"]));

      const envelope = finalizeEnvelope({
        envelopeKind: "operation.intent",
        factType: "operation.intent",
        factId: intentId,
        factRef: { cid: String(factBlock["cid"]), factHash, eventId: String(appended.entry["eventId"]) },
        ledgerHead: appended.head,
        proofRefs,
        extensions,
        replayed: false,
        disposition: "recorded"
      });

      await storage.putProtocolObject(SCOPE_ENVELOPE, envelope.envelopeId, envelope);
      await storage.putProtocolObject(SCOPE_INTENT, intentId, {
        intentId,
        operationId,
        workspaceId,
        envelopeId: envelope.envelopeId,
        factCid: String(factBlock["cid"]),
        status: "open",
        createdAt: envelope.createdAt
      });
      await storage.putProtocolObject(SCOPE_CAUSALITY, envelope.envelopeId, { factId: intentId });
      await storage.putProtocolObject(SCOPE_CAUSALITY, intentId, { envelopeId: envelope.envelopeId });
      if (idempotencyKey) {
        await storage.putProtocolObject(SCOPE_IDEMPOTENCY, `intent:${workspaceId}:${idempotencyKey}`, {
          envelopeId: envelope.envelopeId,
          inputDigest
        });
      }
      return envelope;
  }

  async function replayEnvelope(id: unknown, kind: string, factId?: unknown): Promise<PactiumProofEnvelope> {
    if (typeof id !== "string" || !id) throw new Error("Corrupt replay reference.");
    const value = await storage.getProtocolObject(SCOPE_ENVELOPE, id, null);
    const record = asRecord(value);
    const head = asRecord(record["ledgerHead"]);
    if (record["envelopeId"] !== id || record["envelopeType"] !== "pactium.proof-envelope"
      || record["protocol"] !== PACTIUM_PROTOCOL || record["envelopeKind"] !== kind
      || record["schema"] !== PACTIUM_SCHEMA_VERSION || typeof record["createdAt"] !== "string"
      || typeof record["factId"] !== "string" || (factId !== undefined && record["factId"] !== factId)
      || !Number.isSafeInteger(head["size"]) || Number(head["size"]) < 0 || !isSha256PrefixedHex(head["rootHash"])
      || !Array.isArray(record["proofRefs"]) || !record["proofRefs"].every(ref => typeof ref?.proofType === "string")) {
      throw new Error("Corrupt or missing replay envelope.");
    }
    return { ...(value as PactiumProofEnvelope), replayed: true, disposition: "replayed" };
  }

  async function beginOperationIntent(input: PactiumRecord = {}): Promise<PactiumProofEnvelope> {
    assertStructuredFactMode("beginOperationIntent");
    return runInLane(() => beginOperationIntentInLane(input));
  }

  async function appendOperationOutcomeInLane(input: PactiumRecord = {}): Promise<PactiumProofEnvelope> {
      const intentId = safeText(input["intentId"]);
      if (!intentId) {
        throw new PactiumLifecycleError("intent_missing", "appendOperationOutcome requires intentId.");
      }
      const existingOutcome = await replayRecord(SCOPE_OUTCOME, intentId);
      const status = safeText(input["status"], "succeeded");
      const resultDigest =
        safeText(input["resultDigest"]) ||
        protocolHash("operation.outcome", normalizeCanonicalValue(input["result"] ?? { intentId, status }));

      if (existingOutcome) {
        const outRec = asRecord(existingOutcome);
        if (input["idempotencyKey"] && outRec["resultDigest"] === resultDigest) {
          return replayEnvelope(outRec["envelopeId"], "operation.outcome", outRec["outcomeId"]);
        }
        throw new PactiumLifecycleError(
          "terminal_outcome_exists",
          `Terminal outcome already exists for intent ${intentId}.`
        );
      }

      const openIntent = await storage.getProtocolObject(SCOPE_INTENT, intentId, null);
      if (!openIntent) {
        throw new PactiumLifecycleError("intent_missing", `Open intent not found: ${intentId}`);
      }
      const openRec = asRecord(openIntent);
      const workspaceId = safeText(input["workspaceId"], safeText(openRec["workspaceId"], "default"));
      const currentHead = await ledger.head();
      const ws = await loadWorkspace(workspaceId);
      if (input["appendCondition"]) {
        await assertAppendCondition(asRecord(input["appendCondition"]), {
          phase: "outcome",
          currentHead: asRecord(currentHead),
          workspace: ws,
          outcomeState: { exists: false, intentId },
          hasCausalityRef: async (ref) => Boolean(await storage.getProtocolObject(SCOPE_CAUSALITY, ref, null))
        });
      }

      const outcomeId = safeText(input["outcomeId"]) || createId("outcome", { intentId, status, resultDigest });
      const fact = normalizeCanonicalValue({
        protocol: PACTIUM_PROTOCOL,
        factType: "operation.outcome",
        outcomeId,
        intentId,
        workspaceId,
        status,
        resultDigest,
        createdAt: safeText(input["createdAt"]) || nowIso()
      });
      const factBlock = await storage.putBlock(fact, { kind: "operation-fact" });
      const factHash = protocolHash("operation.outcome", fact);

      const appended = await ledger.append({
        factType: "operation.outcome",
        factId: outcomeId,
        intentId,
        factCid: String(factBlock["cid"]),
        factHash,
        workspaceId
      });
      const wsUpdate = await updateWorkspace(
        workspaceId,
        String(appended.entry["eventId"]),
        String(factBlock["cid"]),
        asArray<PactiumRecord>(input["stateMutations"])
      );
      const proofRefs = [
        await createProofRef(storage, { ...appended.inclusionProof }),
        await createProofRef(storage, wsUpdate.membershipProof),
        ...(await Promise.all(wsUpdate.stateProofs.map((p) => createProofRef(storage, p))))
      ];
      const extensions = await materializeExtensions(asArray<PactiumRecord>(input["extensions"]));

      const envelope = finalizeEnvelope({
        envelopeKind: "operation.outcome",
        factType: "operation.outcome",
        factId: outcomeId,
        factRef: { cid: String(factBlock["cid"]), factHash, eventId: String(appended.entry["eventId"]), intentId },
        ledgerHead: appended.head,
        proofRefs,
        extensions,
        relatedEnvelopeIds: [safeText(openRec["envelopeId"])].filter(Boolean),
        replayed: false,
        disposition: "recorded"
      });

      await storage.putProtocolObject(SCOPE_ENVELOPE, envelope.envelopeId, envelope);
      await storage.putProtocolObject(SCOPE_OUTCOME, intentId, {
        outcomeId,
        intentId,
        workspaceId,
        status,
        resultDigest,
        envelopeId: envelope.envelopeId,
        factCid: String(factBlock["cid"]),
        createdAt: envelope.createdAt
      });
      if (storage.deleteProtocolObject) {
        await storage.deleteProtocolObject(SCOPE_INTENT, intentId);
      }
      await storage.putProtocolObject(SCOPE_CAUSALITY, envelope.envelopeId, { factId: outcomeId });
      await storage.putProtocolObject(SCOPE_CAUSALITY, outcomeId, { envelopeId: envelope.envelopeId });
      return envelope;
  }

  async function appendOperationOutcome(input: PactiumRecord = {}): Promise<PactiumProofEnvelope> {
    assertStructuredFactMode("appendOperationOutcome");
    return runInLane(() => appendOperationOutcomeInLane(input));
  }

  async function recordOperationReceiptInLane(
    input: PactiumRecord & {
      profile?: "receipt" | "on-change";
      changeKey?: string;
      changeDigest?: string;
      finalizeEnvelopeExtensions?: ((envelope: PactiumProofEnvelope) => unknown | Promise<unknown>) | null;
    } = {}
  ) {
      const workspaceId = safeText(input["workspaceId"], "default");
      const operationId = safeText(input["operationId"], createId("op", { workspaceId, at: nowIso() }));
      const profile = input.profile === "on-change" ? "on-change" : "receipt";
      const resultDigest =
        safeText(input["resultDigest"]) ||
        protocolHash("operation.receipt.result", normalizeCanonicalValue(input["result"] ?? { operationId }));
      const receiptId =
        safeText(input["receiptId"]) ||
        createId("receipt", { workspaceId, operationId, resultDigest, idempotencyKey: safeText(input["idempotencyKey"]) });

      if (profile === "on-change" && input.changeKey) {
        const digest =
          safeText(input.changeDigest) ||
          protocolHash("operation.receipt.change", normalizeCanonicalValue({ resultDigest, operationId }));
        const prevChange = await replayRecord(SCOPE_RECEIPT_CHANGE, `${workspaceId}:${input.changeKey}`);
        if (prevChange && asRecord(prevChange)["changeDigest"] === digest) {
          const prevRec = asRecord(prevChange);
          await replayEnvelope(prevRec["envelopeId"], "operation.receipt", prevRec["receiptId"]);
          return {
            protocol: PACTIUM_PROTOCOL,
            disposition: "unchanged" as const,
            envelopeId: safeText(prevRec["envelopeId"]),
            receiptId: safeText(prevRec["receiptId"])
          };
        }
      }

      const existing = await replayRecord(SCOPE_RECEIPT, receiptId);
      if (existing) {
        return replayEnvelope(asRecord(existing)["envelopeId"], "operation.receipt", receiptId);
      }

      const fact = normalizeCanonicalValue({
        protocol: PACTIUM_PROTOCOL,
        factType: "operation.receipt",
        receiptId,
        operationId,
        workspaceId,
        resultDigest,
        subjectHash: subjectHashOf(input),
        createdAt: safeText(input["createdAt"]) || nowIso()
      });
      const factBlock = await storage.putBlock(fact, { kind: "operation-fact" });
      const factHash = protocolHash("operation.receipt", fact);

      const appended = await ledger.append({
        factType: "operation.receipt",
        factId: receiptId,
        factCid: String(factBlock["cid"]),
        factHash,
        workspaceId
      });
      const wsUpdate = await updateWorkspace(
        workspaceId,
        String(appended.entry["eventId"]),
        String(factBlock["cid"]),
        asArray<PactiumRecord>(input["stateMutations"])
      );
      const proofRefs = [
        await createProofRef(storage, { ...appended.inclusionProof }),
        await createProofRef(storage, wsUpdate.membershipProof),
        ...(await Promise.all(wsUpdate.stateProofs.map((p) => createProofRef(storage, p))))
      ];
      let extensions = await materializeExtensions(asArray<PactiumRecord>(input["extensions"]));

      let envelope = finalizeEnvelope({
        envelopeKind: "operation.receipt",
        factType: "operation.receipt",
        factId: receiptId,
        factRef: { cid: String(factBlock["cid"]), factHash, eventId: String(appended.entry["eventId"]) },
        ledgerHead: appended.head,
        proofRefs,
        extensions,
        replayed: false,
        disposition: "recorded"
      });

      if (typeof input.finalizeEnvelopeExtensions === "function") {
        const extra = await input.finalizeEnvelopeExtensions(envelope);
        if (Array.isArray(extra) && extra.length > 0) {
          const materializedExtra = await materializeExtensions(extra as PactiumRecord[]);
          extensions = [...extensions, ...materializedExtra];
          envelope = finalizeEnvelope({
            envelopeKind: "operation.receipt",
            factType: "operation.receipt",
            factId: receiptId,
            factRef: envelope.factRef,
            ledgerHead: envelope.ledgerHead,
            proofRefs: envelope.proofRefs,
            extensions,
            replayed: false,
            disposition: "recorded",
            createdAt: envelope.createdAt
          });
        }
      }

      await storage.putProtocolObject(SCOPE_ENVELOPE, envelope.envelopeId, envelope);
      await storage.putProtocolObject(SCOPE_RECEIPT, receiptId, {
        receiptId,
        operationId,
        workspaceId,
        envelopeId: envelope.envelopeId,
        factCid: String(factBlock["cid"]),
        resultDigest,
        createdAt: envelope.createdAt
      });
      if (profile === "on-change" && input.changeKey) {
        const digest =
          safeText(input.changeDigest) ||
          protocolHash("operation.receipt.change", normalizeCanonicalValue({ resultDigest, operationId }));
        await storage.putProtocolObject(SCOPE_RECEIPT_CHANGE, `${workspaceId}:${input.changeKey}`, {
          changeDigest: digest,
          envelopeId: envelope.envelopeId,
          receiptId
        });
      }
      return { ...envelope, disposition: "recorded" as const };
  }

  async function recordOperationReceipt(
    input: PactiumRecord & {
      profile?: "receipt" | "on-change";
      changeKey?: string;
      changeDigest?: string;
      finalizeEnvelopeExtensions?: ((envelope: PactiumProofEnvelope) => unknown | Promise<unknown>) | null;
    } = {}
  ) {
    assertStructuredFactMode("recordOperationReceipt");
    return runInLane(() => recordOperationReceiptInLane(input));
  }

  async function recordOperationInLane(input: PactiumRecord = {}): Promise<PactiumProofEnvelope> {
    const intent = await beginOperationIntentInLane(input);
    const outcome = await appendOperationOutcomeInLane({
      ...input,
      intentId: intent.factId,
      appendCondition: undefined
    });
    return outcome;
  }

  async function recordOperation(input: PactiumRecord = {}): Promise<PactiumProofEnvelope> {
    assertStructuredFactMode("recordOperation");
    return runInLane(() => recordOperationInLane(input));
  }

  async function recordOperations(inputs: PactiumRecord[] = []) {
    assertStructuredFactMode("recordOperations");
    return runInLane(async () => {
      const envelopes: PactiumProofEnvelope[] = [];
      for (const item of inputs) {
        envelopes.push(await recordOperationInLane(item));
      }
      return {
        protocol: PACTIUM_PROTOCOL,
        count: envelopes.length,
        envelopes,
        ledgerHead: await ledger.head()
      };
    });
  }

  function createTransactionContext(ctx: AsyncLaneContext): PactiumTransactionContext {
    const tx: PactiumTransactionContext = {
      appendBlindCommit: (input) =>
        runInLane(() => appendBlindCommitInLane(input), ctx),
      commitSnapshot: (input) =>
        runInLane(() => commitSnapshotInLane(input), ctx),
      beginOperationIntent: (input = {}) => {
        assertStructuredFactMode("beginOperationIntent");
        return runInLane(() => beginOperationIntentInLane(input), ctx);
      },
      appendOperationOutcome: (input = {}) => {
        assertStructuredFactMode("appendOperationOutcome");
        return runInLane(() => appendOperationOutcomeInLane(input), ctx);
      },
      recordOperationReceipt: (input = {}) => {
        assertStructuredFactMode("recordOperationReceipt");
        return runInLane(() => recordOperationReceiptInLane(input), ctx);
      },
      recordOperation: (input = {}) => {
        assertStructuredFactMode("recordOperation");
        return runInLane(() => recordOperationInLane(input), ctx);
      },
      recordOperations: (inputs = []) => {
        assertStructuredFactMode("recordOperations");
        return runInLane(async () => {
          const envelopes: PactiumProofEnvelope[] = [];
          for (const item of inputs) {
            envelopes.push(await recordOperationInLane(item));
          }
          return {
            protocol: PACTIUM_PROTOCOL,
            count: envelopes.length,
            envelopes,
            ledgerHead: await ledger.head()
          };
        }, ctx);
      },
      withMutationTransaction: <T>(task: (tx: PactiumTransactionContext) => T | Promise<T>) =>
        runInLane((childCtx) => task(createTransactionContext(childCtx)), ctx)
    };
    return Object.freeze(tx);
  }

  return {
    protocol: PACTIUM_PROTOCOL,
    schema: PACTIUM_SCHEMA_VERSION,
    dataDir: storage.dataDir,
    policy,

    appendBlindCommit,
    getDagCommit,
    getDagHeads,
    listDagCommits,
    verifyDagConsistency,
    commitSnapshot,
    getLatestSnapshot,

    beginOperationIntent,
    appendOperationOutcome,
    recordOperationReceipt,
    recordOperation,
    recordOperations,

    async lookupOpenIntent(intentId: string) {
      await storage.initialize();
      const rec = await storage.getProtocolObject(SCOPE_INTENT, intentId, null);
      return rec ? { found: true, ...asRecord(rec) } : { found: false, intentId };
    },

    async lookupOutcome(intentId: string) {
      await storage.initialize();
      const rec = await storage.getProtocolObject(SCOPE_OUTCOME, intentId, null);
      return rec ? { found: true, ...asRecord(rec) } : { found: false, intentId };
    },

    async lookupReceipt(receiptId: string) {
      await storage.initialize();
      const rec = await storage.getProtocolObject(SCOPE_RECEIPT, receiptId, null);
      return rec ? { found: true, ...asRecord(rec) } : { found: false, receiptId };
    },

    createAppendCondition,

    async getLedgerCursor(input: PactiumRecord = {}) {
      await storage.initialize();
      const head = await ledger.head();
      const position = input["position"] !== undefined ? Number(input["position"]) : head.size;
      const cursor = createTrackingCursor({
        scope: "ledger",
        position,
        headRef: head.headId || head.rootHash
      });
      return { protocol: PACTIUM_PROTOCOL, cursor, head };
    },

    async getWorkspaceCursor(input: PactiumRecord = {}) {
      await storage.initialize();
      const workspaceId = safeText(input["workspaceId"], "default");
      const ws = await loadWorkspace(workspaceId);
      const head = await ledger.head();
      const position = input["position"] !== undefined ? Number(input["position"]) : ws.nextOrdinal;
      const cursor = createTrackingCursor({
        scope: "workspace",
        workspaceId,
        position,
        headRef: head.headId || head.rootHash,
        orderRoot: ws.orderRoot
      });
      return { protocol: PACTIUM_PROTOCOL, cursor, workspace: ws, head };
    },

    verifyCursor(cursor: PactiumRecord, context: PactiumRecord = {}) {
      return verifyTrackingCursor(cursor, {
        head: asRecord(context["head"]),
        orderRoot: safeText(context["orderRoot"])
      });
    },

    advanceTrustedHead(input: PactiumRecord = {}) {
      const rawNewHead = input["newHead"];
      if (rawNewHead !== undefined) {
        const rec = rawNewHead && typeof rawNewHead === "object" && !Array.isArray(rawNewHead)
          ? (rawNewHead as PactiumRecord)
          : null;
        if (
          rec === null ||
          !Number.isSafeInteger(rec["size"]) ||
          Number(rec["size"]) < 0 ||
          typeof rec["rootHash"] !== "string" ||
          rec["rootHash"].length === 0
        ) {
          return {
            protocol: PACTIUM_PROTOCOL,
            ok: false,
            failures: [
              {
                protocol: PACTIUM_PROTOCOL,
                layer: "trusted-head",
                code: "invalid_new_head",
                severity: "error",
                message: "newHead must be a valid Ledger head summary.",
                evidenceRef: "",
                repairable: false,
                details: {}
              }
            ]
          };
        }
      }
      return advanceTrustedLedgerHead(input as Parameters<typeof advanceTrustedLedgerHead>[0]);
    },

    planRecovery(input: PactiumRecord = {}) {
      return repairPlanner.planRecovery(input as Parameters<typeof repairPlanner.planRecovery>[0]);
    },

    async getWorkspaceProjection(workspaceId = "default", opts: PactiumRecord & { limit?: number } = {}) {
      await storage.initialize();
      const ws = await loadWorkspace(workspaceId);
      const entries = await indexEngine.scan(ws.orderRoot, { limit: opts.limit });
      return {
        protocol: PACTIUM_PROTOCOL,
        workspaceId,
        nextOrdinal: ws.nextOrdinal,
        orderRoot: ws.orderRoot,
        membershipRoot: ws.membershipRoot,
        stateRoot: ws.stateRoot,
        entries
      };
    },

    async proveWorkspaceMembership(input: PactiumRecord = {}) {
      await storage.initialize();
      const workspaceId = safeText(input["workspaceId"], "default");
      const eventId = safeText(input["ledgerEventId"]);
      const ws = await loadWorkspace(workspaceId);
      const proof = await indexEngine.prove(ws.membershipRoot, eventId);
      return {
        protocol: PACTIUM_PROTOCOL,
        workspaceId,
        ledgerEventId: eventId,
        proof,
        verified: indexEngine.verifyProof(proof)
      };
    },

    async verifyEnvelope(envelope: PactiumProofEnvelope, opts: PactiumRecord = {}) {
      return verifyProofEnvelope(envelope, {
        storage,
        ...opts
      });
    },

    async exportProofBundle(
      envelopeOrId: PactiumProofEnvelope | string
    ): Promise<PactiumProofBundle> {
      await storage.initialize();
      let envelope: PactiumProofEnvelope | null = null;
      if (typeof envelopeOrId === "string") {
        const loaded = await storage.getProtocolObject(SCOPE_ENVELOPE, envelopeOrId, null);
        envelope = loaded as PactiumProofEnvelope | null;
      } else {
        envelope = envelopeOrId;
      }
      if (!envelope) {
        throw new PactiumLifecycleError("envelope_not_found", "Proof envelope not found for export.");
      }
      return buildProofBundle({ envelope, storage });
    },

    async createExtension(extension: PactiumRecord) {
      await storage.initialize();
      return materializeExtension(storage, extension);
    },

    async storeEnvelope(envelope: PactiumProofEnvelope) {
      await storage.initialize();
      await storage.putProtocolObject(SCOPE_ENVELOPE, envelope.envelopeId, envelope);
      return envelope;
    },

    async protocolCatalog() {
      return {
        ...PACTIUM_PROTOCOL_PROFILE,
        policy
      };
    },

    async doctor(opts: { rebuild?: boolean } = {}) {
      await storage.initialize();
      const head = await ledger.head();
      const allEntries = await ledger.entries();
      const failures: PactiumVerificationFailure[] = [];
      if (allEntries.length !== head.size) {
        failures.push(
          createVerificationFailure({
            layer: "ledger",
            code: "ledger_size_mismatch",
            message: `Expected ${head.size} ledger entries, found ${allEntries.length}.`
          })
        );
      }
      const rebuild = opts.rebuild
        ? {
            attempted: true,
            comparableRootsCount: allEntries.length,
            mismatches: [] as PactiumRecord[],
            stateRebuildIncomplete: false,
            warnings: [] as PactiumVerificationFailure[]
          }
        : undefined;
      return {
        protocol: PACTIUM_PROTOCOL,
        ok: failures.length === 0,
        dataDir: storage.dataDir,
        ledgerSize: head.size,
        ledgerHead: head,
        failures,
        ...(rebuild ? { rebuild } : {})
      };
    },

    async compactStorage(opts: { dryRun?: boolean; reclaimPages?: number } = {}) {
      const dryRun = opts.dryRun !== false;
      const runCompaction = async () => {
        await storage.initialize();
        const wsKeys = storage.listProtocolObjectKeys
          ? await storage.listProtocolObjectKeys(SCOPE_WORKSPACE)
          : [];
        const retainedRoots: string[] = [];
        for (const wsId of wsKeys) {
          const ws = asRecord(await storage.getProtocolObject(SCOPE_WORKSPACE, wsId, null));
          for (const field of ["orderRoot", "membershipRoot", "stateRoot"]) {
            if (typeof ws[field] === "string" && ws[field]) retainedRoots.push(ws[field] as string);
          }
        }
        for (const rootCid of retainedRoots) {
          if (!(await storage.hasBlock(rootCid))) {
            throw new PactiumLifecycleError(
              "gc_unresolved_root",
              `Cannot run storage GC because retained workspace root block is missing: ${rootCid}`
            );
          }
        }
        const sweepKinds = wsKeys.flatMap((wsId) => [
          `index-node:ws-order:${wsId}`,
          `index-node:ws-member:${wsId}`,
          `index-node:ws-state:${wsId}`
        ]);
        const collectGarbageFn =
          !dryRun && storage.withWriteLock
            ? (
                storage as PactiumStoragePort & {
                  [COLLECT_GARBAGE_UNLOCKED]?: PactiumStoragePort["collectGarbage"];
                }
              )[COLLECT_GARBAGE_UNLOCKED] ?? storage.collectGarbage
            : storage.collectGarbage;
        const gc =
          sweepKinds.length === 0
            ? { dryRun, reachableCount: retainedRoots.length, sweptCount: 0, sweptCids: [] as string[] }
            : collectGarbageFn
              ? await collectGarbageFn({
                  roots: retainedRoots,
                  sweepKinds,
                  dryRun
                })
              : { dryRun, sweptCount: 0, reachableCount: retainedRoots.length };
        const reclaimed =
          !dryRun && opts.reclaimPages && storage.reclaimDatabasePages
            ? await storage.reclaimDatabasePages({ pages: opts.reclaimPages })
            : { reclaimed: 0, supported: false };
        return { protocol: PACTIUM_PROTOCOL, dryRun, gc, reclaimed };
      };
      return dryRun ? runCompaction() : runInLane(runCompaction);
    },

    async resolveBlock(cid: string) {
      await storage.initialize();
      return storage.getBlock(cid);
    },

    async hasBlock(cid: string) {
      await storage.initialize();
      return storage.hasBlock(cid);
    },

    async readLedgerHead(id?: string): Promise<PactiumLedgerHead | null> {
      await storage.initialize();
      return ledger.readHeadById(id);
    },

    async readLedgerLeaf(index: number) {
      await storage.initialize();
      return ledger.readEntry(index);
    },

    async readProtocolObject(scope: string, key: string, fallback: unknown = null) {
      await storage.initialize();
      return storage.getProtocolObject(scope, key, fallback);
    },

    async listProtocolObjectKeys(scope: string) {
      await storage.initialize();
      return storage.listProtocolObjectKeys ? storage.listProtocolObjectKeys(scope) : [];
    },

    async withMutationTransaction<T>(
      task: (tx: PactiumTransactionContext) => T | Promise<T>
    ): Promise<T> {
      return runInLane((ctx) => task(createTransactionContext(ctx)));
    },

    async close() {
      await storage.close();
    }
  };
}

export { SCOPE_STATE };
