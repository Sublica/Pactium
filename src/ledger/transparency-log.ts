import { canonicalEncode, normalizeCanonicalValue } from "../canonical/jcs.js";
import { PACTIUM_PROOF_TYPES, PACTIUM_PROTOCOL, PACTIUM_SCHEMA_VERSION } from "../protocol/constants.js";
import { createId, hashBytes } from "../protocol/hashing.js";
import type {
  LedgerConsistencyProof,
  LedgerInclusionProof,
  PactiumLedgerHead,
  PactiumRecord,
  PactiumStoragePort
} from "../protocol/types.js";
import { concatBytes, hexToBytes } from "../shared/bytes.js";
import { asArray, asRecord, nowIso } from "../shared/records.js";

const LEAF_PREFIX = Uint8Array.of(0x00);
const NODE_PREFIX = Uint8Array.of(0x01);
const HEX_64 = /^[0-9a-f]{64}$/u;

function stripSha256Prefix(hash: string): string {
  return String(hash || "").replace(/^sha256:/u, "");
}

function isValidHexHash(hash: string): boolean {
  return HEX_64.test(stripSha256Prefix(hash));
}

export function emptyTreeHash(): string {
  return `sha256:${hashBytes(new Uint8Array(0))}`;
}

export function ledgerLeafHash(leaf: unknown): string {
  const bytes = leaf instanceof Uint8Array ? leaf : canonicalEncode(leaf);
  return `sha256:${hashBytes(concatBytes(LEAF_PREFIX, bytes))}`;
}

export function ledgerNodeHash(leftHash: string, rightHash: string): string {
  const left = hexToBytes(stripSha256Prefix(leftHash));
  const right = hexToBytes(stripSha256Prefix(rightHash));
  return `sha256:${hashBytes(concatBytes(NODE_PREFIX, left, right))}`;
}

function largestPowerOfTwoLessThan(value: number): number {
  let k = 1;
  while (k * 2 < value) k *= 2;
  return k;
}

export function computeMerkleTreeRoot(leafHashes: readonly string[]): string {
  if (leafHashes.length === 0) return emptyTreeHash();
  if (leafHashes.length === 1) return leafHashes[0]!;
  const k = largestPowerOfTwoLessThan(leafHashes.length);
  return ledgerNodeHash(
    computeMerkleTreeRoot(leafHashes.slice(0, k)),
    computeMerkleTreeRoot(leafHashes.slice(k))
  );
}

function inclusionPathForHashes(leafHashes: readonly string[], index: number): string[] {
  const size = leafHashes.length;
  if (size <= 1) return [];
  const k = largestPowerOfTwoLessThan(size);
  if (index < k) {
    return [
      ...inclusionPathForHashes(leafHashes.slice(0, k), index),
      computeMerkleTreeRoot(leafHashes.slice(k))
    ];
  }
  return [
    ...inclusionPathForHashes(leafHashes.slice(k), index - k),
    computeMerkleTreeRoot(leafHashes.slice(0, k))
  ];
}

function consistencyPathForHashes(
  leafHashes: readonly string[],
  firstSize: number,
  complete = true
): string[] {
  const secondSize = leafHashes.length;
  if (firstSize === secondSize) {
    return complete ? [] : [computeMerkleTreeRoot(leafHashes)];
  }
  const k = largestPowerOfTwoLessThan(secondSize);
  if (firstSize <= k) {
    return [
      ...consistencyPathForHashes(leafHashes.slice(0, k), firstSize, complete),
      computeMerkleTreeRoot(leafHashes.slice(k))
    ];
  }
  return [
    ...consistencyPathForHashes(leafHashes.slice(k), firstSize - k, false),
    computeMerkleTreeRoot(leafHashes.slice(0, k))
  ];
}

export function createCompactRange(input: {
  readonly size?: number;
  readonly hashes?: readonly string[];
} = {}): {
  readonly size: number;
  readonly hashes: string[];
  append(leafHash: string): void;
  rootHash(): string;
  snapshot(): { size: number; hashes: string[] };
} {
  let size = Number(input.size ?? 0);
  const hashes = [...asArray<string>(input.hashes)];

  function append(leafHash: string): void {
    let current = leafHash;
    let count = size;
    while ((count & 1) === 1) {
      const left = hashes.pop()!;
      current = ledgerNodeHash(left, current);
      count >>>= 1;
    }
    hashes.push(current);
    size += 1;
  }

  function rootHash(): string {
    if (size === 0 || hashes.length === 0) return emptyTreeHash();
    let acc = hashes[hashes.length - 1]!;
    for (let i = hashes.length - 2; i >= 0; i -= 1) {
      acc = ledgerNodeHash(hashes[i]!, acc);
    }
    return acc;
  }

  return {
    get size() {
      return size;
    },
    get hashes() {
      return [...hashes];
    },
    append,
    rootHash,
    snapshot() {
      return { size, hashes: [...hashes] };
    }
  };
}

export function createLedgerInclusionProof(input: {
  readonly leafHashes: readonly string[];
  readonly index: number;
  readonly leaf?: unknown;
}): LedgerInclusionProof {
  const leafHashes = input.leafHashes;
  const index = Number(input.index);
  if (!Number.isSafeInteger(index) || index < 0 || index >= leafHashes.length) {
    throw new RangeError(`Inclusion proof index ${index} out of bounds for size ${leafHashes.length}.`);
  }
  const leafHash = input.leaf !== undefined ? ledgerLeafHash(input.leaf) : leafHashes[index]!;
  return Object.freeze({
    protocol: PACTIUM_PROTOCOL,
    proofType: PACTIUM_PROOF_TYPES.ledgerInclusion,
    index,
    treeSize: leafHashes.length,
    leafHash,
    rootHash: computeMerkleTreeRoot(leafHashes),
    auditPath: Object.freeze(inclusionPathForHashes(leafHashes, index))
  });
}

export function verifyLedgerInclusionProof(input: {
  readonly head?: { readonly size?: number; readonly rootHash?: string };
  readonly proof: LedgerInclusionProof;
  readonly leaf?: unknown;
}): boolean {
  const proof = input?.proof;
  if (!proof || proof.proofType !== PACTIUM_PROOF_TYPES.ledgerInclusion) return false;
  const index = Number(proof.index);
  const treeSize = Number(proof.treeSize);
  if (!Number.isSafeInteger(index) || !Number.isSafeInteger(treeSize) || treeSize <= 0) return false;
  if (index < 0 || index >= treeSize) return false;

  const expectedRoot = input.head?.rootHash ?? proof.rootHash;
  if (input.head?.size !== undefined && Number(input.head.size) !== treeSize) return false;
  if (!isValidHexHash(expectedRoot) || !isValidHexHash(proof.leafHash)) return false;

  const computedLeafHash = input.leaf !== undefined ? ledgerLeafHash(input.leaf) : proof.leafHash;
  if (computedLeafHash !== proof.leafHash) return false;

  const auditPath = asArray<string>(proof.auditPath);
  for (const h of auditPath) {
    if (!isValidHexHash(h)) return false;
  }

  let fn = index;
  let sn = treeSize - 1;
  let r = computedLeafHash;
  let pathIndex = 0;

  while (sn !== 0) {
    if (pathIndex >= auditPath.length) return false;
    const sibling = auditPath[pathIndex]!;
    pathIndex += 1;
    if ((fn & 1) === 1 || fn === sn) {
      r = ledgerNodeHash(sibling, r);
      while (fn !== 0 && (fn & 1) === 0) {
        fn = Math.floor(fn / 2);
        sn = Math.floor(sn / 2);
      }
    } else {
      r = ledgerNodeHash(r, sibling);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }

  return pathIndex === auditPath.length && r === expectedRoot;
}

export function createLedgerConsistencyProof(input: {
  readonly oldHead: { readonly size: number; readonly rootHash: string };
  readonly newEntries?: readonly { readonly leafHash: string }[];
  readonly newLeafHashes?: readonly string[];
}): LedgerConsistencyProof {
  const firstSize = Number(input.oldHead?.size ?? 0);
  const leafHashes = input.newLeafHashes
    ? [...input.newLeafHashes]
    : asArray<{ leafHash: string }>(input.newEntries).map((entry) => entry.leafHash);
  const secondSize = leafHashes.length;
  if (!Number.isSafeInteger(firstSize) || firstSize < 0 || firstSize > secondSize) {
    throw new RangeError(`Invalid consistency sizes: firstSize=${firstSize}, secondSize=${secondSize}.`);
  }
  const firstRootHash = firstSize === 0 ? emptyTreeHash() : input.oldHead.rootHash;
  const secondRootHash = computeMerkleTreeRoot(leafHashes);
  const consistencyPath =
    firstSize === 0 || firstSize === secondSize
      ? []
      : consistencyPathForHashes(leafHashes, firstSize, true);

  return Object.freeze({
    protocol: PACTIUM_PROTOCOL,
    proofType: PACTIUM_PROOF_TYPES.ledgerConsistency,
    firstSize,
    secondSize,
    firstRootHash,
    secondRootHash,
    consistencyPath: Object.freeze(consistencyPath)
  });
}

export function verifyLedgerConsistencyProof(input: {
  readonly oldHead?: { readonly size: number; readonly rootHash: string };
  readonly newHead?: { readonly size: number; readonly rootHash: string };
  readonly proof: LedgerConsistencyProof;
}): boolean {
  const proof = input?.proof;
  if (!proof || proof.proofType !== PACTIUM_PROOF_TYPES.ledgerConsistency) return false;

  const firstSize = Number(input.oldHead?.size ?? proof.firstSize);
  const secondSize = Number(input.newHead?.size ?? proof.secondSize);
  const firstRoot = input.oldHead?.rootHash ?? proof.firstRootHash;
  const secondRoot = input.newHead?.rootHash ?? proof.secondRootHash;

  if (firstSize !== proof.firstSize || secondSize !== proof.secondSize) return false;
  if (firstRoot !== proof.firstRootHash || secondRoot !== proof.secondRootHash) return false;
  if (!Number.isSafeInteger(firstSize) || !Number.isSafeInteger(secondSize)) return false;
  if (firstSize < 0 || secondSize < 0 || firstSize > secondSize) return false;
  if (!isValidHexHash(firstRoot) || !isValidHexHash(secondRoot)) return false;

  const path = asArray<string>(proof.consistencyPath);
  for (const h of path) {
    if (!isValidHexHash(h)) return false;
  }

  if (firstSize === 0) {
    return firstRoot === emptyTreeHash() && path.length === 0;
  }
  if (firstSize === secondSize) {
    return firstRoot === secondRoot && path.length === 0;
  }
  if (path.length === 0) return false;

  const isPowerOfTwo = (firstSize & (firstSize - 1)) === 0;
  const nodes = isPowerOfTwo ? [firstRoot, ...path] : [...path];

  let fn = firstSize - 1;
  let sn = secondSize - 1;
  while ((fn & 1) === 1) {
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }

  let fr = nodes[0]!;
  let sr = nodes[0]!;
  for (let i = 1; i < nodes.length; i += 1) {
    const c = nodes[i]!;
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      fr = ledgerNodeHash(c, fr);
      sr = ledgerNodeHash(c, sr);
      while (fn !== 0 && (fn & 1) === 0) {
        fn = Math.floor(fn / 2);
        sn = Math.floor(sn / 2);
      }
    } else {
      sr = ledgerNodeHash(sr, c);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }

  return sn === 0 && fr === firstRoot && sr === secondRoot;
}

export function createLedgerTransparencyLog(options: {
  readonly storage: PactiumStoragePort;
  readonly ledgerId?: string;
}) {
  const storage = options.storage;
  const ledgerId = options.ledgerId || "pactium-operation-ledger";
  const SCOPE_META = `ledger:${ledgerId}:meta`;
  const SCOPE_ENTRY = `ledger:${ledgerId}:entry`;
  const SCOPE_HEAD = `ledger:${ledgerId}:head`;

  async function loadLeafHashes(): Promise<string[]> {
    const meta = asRecord(await storage.getProtocolObject(SCOPE_META, "state", null));
    const size = Number(meta.size ?? 0);
    const hashes: string[] = [];
    for (let i = 0; i < size; i += 1) {
      const entry = asRecord(await storage.getProtocolObject(SCOPE_ENTRY, String(i), null));
      hashes.push(String(entry.leafHash || ""));
    }
    return hashes;
  }

  async function head(): Promise<PactiumLedgerHead> {
    const meta = asRecord(await storage.getProtocolObject(SCOPE_META, "state", null));
    const size = Number(meta.size ?? 0);
    const rootHash = typeof meta.rootHash === "string" ? meta.rootHash : emptyTreeHash();
    return {
      protocol: PACTIUM_PROTOCOL,
      schema: PACTIUM_SCHEMA_VERSION,
      ledgerId,
      size,
      rootHash,
      root: rootHash,
      headId: typeof meta.headId === "string" ? meta.headId : "",
      previousHeadId: typeof meta.previousHeadId === "string" ? meta.previousHeadId : "",
      createdAt: typeof meta.createdAt === "string" ? meta.createdAt : ""
    };
  }

  async function appendBatch(
    entriesInput: readonly PactiumRecord[] = [],
    opts: { readonly timestamp?: string } = {}
  ): Promise<{
    readonly head: PactiumLedgerHead;
    readonly previousHead: PactiumLedgerHead;
    readonly items: readonly {
      readonly entry: PactiumRecord;
      readonly inclusionProof: LedgerInclusionProof;
    }[];
    readonly consistencyProof: LedgerConsistencyProof;
  }> {
    await storage.initialize();
    const previousHead = await head();
    const existingHashes = await loadLeafHashes();
    const createdAt = opts.timestamp || nowIso();

    const appendedEntries: PactiumRecord[] = [];
    for (let i = 0; i < entriesInput.length; i += 1) {
      const index = existingHashes.length;
      const raw = asRecord(entriesInput[i]);
      const leafPayload = normalizeCanonicalValue({
        protocol: PACTIUM_PROTOCOL,
        ledgerId,
        index,
        timestamp: typeof raw.timestamp === "string" ? raw.timestamp : createdAt,
        ...raw
      });
      const leafHash = ledgerLeafHash(leafPayload);
      const eventId =
        typeof raw.eventId === "string" && raw.eventId
          ? raw.eventId
          : createId("ledger_event", { ledgerId, index, leafHash });
      const record: PactiumRecord = {
        index,
        eventId,
        leafHash,
        leaf: leafPayload,
        createdAt: typeof raw.timestamp === "string" ? raw.timestamp : createdAt
      };
      await storage.putProtocolObject(SCOPE_ENTRY, String(index), record);
      existingHashes.push(leafHash);
      appendedEntries.push(record);
    }

    const nextRootHash = computeMerkleTreeRoot(existingHashes);
    const headId = createId("ledger_head", {
      ledgerId,
      size: existingHashes.length,
      rootHash: nextRootHash,
      previousHeadId: previousHead.headId || ""
    });
    const nextHead: PactiumLedgerHead = {
      protocol: PACTIUM_PROTOCOL,
      schema: PACTIUM_SCHEMA_VERSION,
      ledgerId,
      size: existingHashes.length,
      rootHash: nextRootHash,
      root: nextRootHash,
      headId,
      previousHeadId: previousHead.headId || "",
      createdAt
    };

    await storage.putProtocolObject(SCOPE_HEAD, headId, nextHead);
    await storage.putProtocolObject(SCOPE_META, "state", nextHead);

    const consistencyProof = createLedgerConsistencyProof({
      oldHead: previousHead,
      newLeafHashes: existingHashes
    });
    const items = appendedEntries.map((entry) => ({
      entry,
      inclusionProof: createLedgerInclusionProof({
        leafHashes: existingHashes,
        index: Number(entry.index)
      })
    }));

    return { head: nextHead, previousHead, items, consistencyProof };
  }

  async function append(
    entry: PactiumRecord = {},
    opts: { readonly timestamp?: string } = {}
  ) {
    const batch = await appendBatch([entry], opts);
    const item = batch.items[0]!;
    return {
      entry: item.entry,
      head: batch.head,
      previousHead: batch.previousHead,
      inclusionProof: item.inclusionProof,
      consistencyProof: batch.consistencyProof
    };
  }

  async function readEntry(index: number): Promise<PactiumRecord | null> {
    const record = await storage.getProtocolObject(SCOPE_ENTRY, String(index), null);
    return record ? asRecord(record) : null;
  }

  async function readHeadById(id?: string): Promise<PactiumLedgerHead | null> {
    if (!id) return head();
    const record = await storage.getProtocolObject(SCOPE_HEAD, id, null);
    return record ? (record as PactiumLedgerHead) : null;
  }

  async function entries(): Promise<PactiumRecord[]> {
    const current = await head();
    const out: PactiumRecord[] = [];
    for (let i = 0; i < current.size; i += 1) {
      const record = await readEntry(i);
      if (record) out.push(record);
    }
    return out;
  }

  async function pageEntries(options: { readonly start?: number; readonly limit?: number } = {}) {
    const current = await head();
    const start = Math.max(0, Number(options.start ?? 0));
    const limit = Math.max(1, Math.min(1000, Number(options.limit ?? 100)));
    const end = Math.min(current.size, start + limit);
    const page: PactiumRecord[] = [];
    for (let i = start; i < end; i += 1) {
      const record = await readEntry(i);
      if (record) page.push(record);
    }
    return {
      protocol: PACTIUM_PROTOCOL,
      start,
      limit,
      entries: page,
      nextPosition: end,
      head: current
    };
  }

  return {
    ledgerId,
    append,
    appendBatch,
    head,
    readEntry,
    readHeadById,
    entries,
    pageEntries
  };
}
