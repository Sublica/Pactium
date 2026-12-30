import { canonicalEncode } from "../canonical/jcs.js";
import { PACTIUM_PROOF_TYPES, PACTIUM_PROTOCOL } from "../protocol/constants.js";
import { hashBytes } from "../protocol/hashing.js";
import type {
  LedgerConsistencyProof,
  LedgerInclusionProof,
  MerkleSubtreeNode
} from "../protocol/types.js";
import { concatBytes, hexToBytes } from "../shared/bytes.js";
import { asArray } from "../shared/records.js";

const LEAF_PREFIX = Uint8Array.of(0x00);
const NODE_PREFIX = Uint8Array.of(0x01);
const HEX_64 = /^[0-9a-f]{64}$/u;

function stripSha256Prefix(hash: string): string {
  return String(hash || "").replace(/^sha256:/u, "");
}

function isValidHexHash(hash: unknown): hash is string {
  return typeof hash === "string" && HEX_64.test(stripSha256Prefix(hash));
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

function isPowerOfTwo(n: number): boolean {
  if (!Number.isSafeInteger(n) || n <= 0) return false;
  let v = n;
  while (v > 1) {
    if (v % 2 !== 0) return false;
    v /= 2;
  }
  return true;
}

function log2ExactPowerOfTwo(n: number): number {
  let level = 0;
  let v = n;
  while (v > 1) {
    v /= 2;
    level += 1;
  }
  return level;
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

/**
 * O(log N) incremental RFC 6962 Merkle frontier.
 *
 * `append(leafHash)` updates the compact frontier in O(log N) hashes and returns
 * the newly completed binary-subtree nodes `{ level, index, hash }` (if any) so
 * hosts can persist complete power-of-two subtree digests in O(1) amortized writes
 * for O(log N) historical proof generation via `createSubtreeInclusionProof` and
 * `createSubtreeConsistencyProof`.
 */
export function createCompactRange(input: {
  readonly size?: number;
  readonly hashes?: readonly string[];
} = {}): {
  readonly size: number;
  readonly hashes: string[];
  append(leafHash: string): readonly MerkleSubtreeNode[];
  rootHash(): string;
  snapshot(): { size: number; hashes: string[] };
} {
  const initialSize = Number(input.size ?? 0);
  if (!Number.isSafeInteger(initialSize) || initialSize < 0) {
    throw new RangeError(`Invalid compact range size: ${String(input.size)}`);
  }
  const initialHashes = [...asArray<string>(input.hashes)];
  if (initialSize > 0) {
    const expectedCount = initialSize.toString(2).replaceAll("0", "").length;
    if (initialHashes.length !== expectedCount || !initialHashes.every(isValidHexHash)) {
      throw new RangeError("Invalid compact range frontier hashes for size.");
    }
  } else if (initialHashes.length !== 0) {
    throw new RangeError("Empty compact range must have 0 frontier hashes.");
  }

  let size = initialSize;
  const hashes = initialHashes;

  function append(leafHash: string): readonly MerkleSubtreeNode[] {
    if (!isValidHexHash(leafHash)) {
      throw new TypeError("CompactRange.append requires a valid 64-hex sha256 leafHash.");
    }
    if (!Number.isSafeInteger(size + 1)) {
      throw new RangeError("CompactRange size exceeds Number.MAX_SAFE_INTEGER.");
    }
    const completed: MerkleSubtreeNode[] = [{ level: 0, index: size, hash: leafHash }];
    let current = leafHash;
    let count = size;
    let level = 0;
    while (count % 2 === 1) {
      const left = hashes.pop()!;
      current = ledgerNodeHash(left, current);
      count = Math.floor(count / 2);
      level += 1;
      completed.push({ level, index: count, hash: current });
    }
    hashes.push(current);
    size += 1;
    return Object.freeze(completed);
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

export type SubtreeHashLookup = (
  level: number,
  index: number
) => string | null | undefined | Promise<string | null | undefined>;

async function resolveCompleteSubtreeHash(
  level: number,
  index: number,
  getSubtreeHash: SubtreeHashLookup,
  cache: Map<string, string>
): Promise<string> {
  const key = `${level}:${index}`;
  const cached = cache.get(key);
  if (cached !== undefined) return cached;
  const lookedUp = await getSubtreeHash(level, index);
  if (lookedUp !== null && lookedUp !== undefined) {
    if (!isValidHexHash(lookedUp)) {
      throw new Error(`Corrupt Merkle subtree hash at (${level}, ${index}).`);
    }
    cache.set(key, lookedUp);
    return lookedUp;
  }
  if (level === 0) {
    throw new Error(`Missing Merkle leaf hash at index ${index}.`);
  }
  const left = await resolveCompleteSubtreeHash(level - 1, index * 2, getSubtreeHash, cache);
  const right = await resolveCompleteSubtreeHash(level - 1, index * 2 + 1, getSubtreeHash, cache);
  const combined = ledgerNodeHash(left, right);
  cache.set(key, combined);
  return combined;
}

async function computeSubtreeRootFromLookup(
  start: number,
  end: number,
  getSubtreeHash: SubtreeHashLookup,
  cache: Map<string, string>
): Promise<string> {
  const len = end - start;
  if (len <= 0) return emptyTreeHash();
  if (isPowerOfTwo(len)) {
    const level = log2ExactPowerOfTwo(len);
    return resolveCompleteSubtreeHash(level, Math.floor(start / len), getSubtreeHash, cache);
  }
  const parts: string[] = [];
  let cursor = start;
  let remaining = len;
  while (remaining > 0) {
    let step = 1;
    let level = 0;
    while (step * 2 <= remaining) {
      step *= 2;
      level += 1;
    }
    parts.push(await resolveCompleteSubtreeHash(level, Math.floor(cursor / step), getSubtreeHash, cache));
    cursor += step;
    remaining -= step;
  }
  let acc = parts[parts.length - 1]!;
  for (let i = parts.length - 2; i >= 0; i -= 1) {
    acc = ledgerNodeHash(parts[i]!, acc);
  }
  return acc;
}

async function buildSubtreeInclusionPath(
  start: number,
  end: number,
  index: number,
  getSubtreeHash: SubtreeHashLookup,
  cache: Map<string, string>
): Promise<string[]> {
  const size = end - start;
  if (size <= 1) return [];
  const k = largestPowerOfTwoLessThan(size);
  if (index < k) {
    const sub = await buildSubtreeInclusionPath(start, start + k, index, getSubtreeHash, cache);
    const rightRoot = await computeSubtreeRootFromLookup(start + k, end, getSubtreeHash, cache);
    return [...sub, rightRoot];
  }
  const sub = await buildSubtreeInclusionPath(start + k, end, index - k, getSubtreeHash, cache);
  const leftRoot = await computeSubtreeRootFromLookup(start, start + k, getSubtreeHash, cache);
  return [...sub, leftRoot];
}

async function buildSubtreeConsistencyPath(
  start: number,
  end: number,
  firstSize: number,
  complete: boolean,
  getSubtreeHash: SubtreeHashLookup,
  cache: Map<string, string>
): Promise<string[]> {
  const secondSize = end - start;
  if (firstSize === secondSize) {
    return complete ? [] : [await computeSubtreeRootFromLookup(start, end, getSubtreeHash, cache)];
  }
  const k = largestPowerOfTwoLessThan(secondSize);
  if (firstSize <= k) {
    const sub = await buildSubtreeConsistencyPath(start, start + k, firstSize, complete, getSubtreeHash, cache);
    const rightRoot = await computeSubtreeRootFromLookup(start + k, end, getSubtreeHash, cache);
    return [...sub, rightRoot];
  }
  const sub = await buildSubtreeConsistencyPath(start + k, end, firstSize - k, false, getSubtreeHash, cache);
  const leftRoot = await computeSubtreeRootFromLookup(start, start + k, getSubtreeHash, cache);
  return [...sub, leftRoot];
}

/**
 * Pure zero-I/O O(log N) RFC 6962 inclusion proof builder over complete binary subtree digests.
 */
export async function createSubtreeInclusionProof(input: {
  readonly treeSize: number;
  readonly index: number;
  readonly expectedRootHash?: string | undefined;
  readonly getSubtreeHash: SubtreeHashLookup;
}): Promise<LedgerInclusionProof> {
  const treeSize = Number(input.treeSize);
  const index = Number(input.index);
  if (
    !Number.isSafeInteger(index) ||
    !Number.isSafeInteger(treeSize) ||
    treeSize <= 0 ||
    index < 0 ||
    index >= treeSize
  ) {
    throw new RangeError(`Inclusion proof index ${index} out of bounds for size ${treeSize}.`);
  }
  const cache = new Map<string, string>();
  const leafHash = await resolveCompleteSubtreeHash(0, index, input.getSubtreeHash, cache);
  const rootHash =
    input.expectedRootHash ??
    (await computeSubtreeRootFromLookup(0, treeSize, input.getSubtreeHash, cache));
  const auditPath = await buildSubtreeInclusionPath(0, treeSize, index, input.getSubtreeHash, cache);
  return Object.freeze({
    protocol: PACTIUM_PROTOCOL,
    proofType: PACTIUM_PROOF_TYPES.ledgerInclusion,
    index,
    treeSize,
    leafHash,
    rootHash,
    auditPath: Object.freeze(auditPath)
  });
}

/**
 * Pure zero-I/O O(log N) RFC 6962 consistency proof builder over complete binary subtree digests.
 */
export async function createSubtreeConsistencyProof(input: {
  readonly firstSize: number;
  readonly secondSize: number;
  readonly expectedFirstRootHash?: string | undefined;
  readonly expectedSecondRootHash?: string | undefined;
  readonly getSubtreeHash: SubtreeHashLookup;
}): Promise<LedgerConsistencyProof> {
  const firstSize = Number(input.firstSize);
  const secondSize = Number(input.secondSize);
  if (
    !Number.isSafeInteger(firstSize) ||
    !Number.isSafeInteger(secondSize) ||
    firstSize < 0 ||
    secondSize < 0 ||
    firstSize > secondSize
  ) {
    throw new RangeError(`Invalid consistency sizes: firstSize=${firstSize}, secondSize=${secondSize}.`);
  }
  const cache = new Map<string, string>();
  const firstRootHash =
    firstSize === 0
      ? emptyTreeHash()
      : (input.expectedFirstRootHash ??
        (await computeSubtreeRootFromLookup(0, firstSize, input.getSubtreeHash, cache)));
  const secondRootHash =
    secondSize === 0
      ? emptyTreeHash()
      : (input.expectedSecondRootHash ??
        (await computeSubtreeRootFromLookup(0, secondSize, input.getSubtreeHash, cache)));
  const consistencyPath =
    firstSize === 0 || firstSize === secondSize
      ? []
      : await buildSubtreeConsistencyPath(0, secondSize, firstSize, true, input.getSubtreeHash, cache);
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

  if (!Array.isArray(proof.auditPath)) return false;
  const auditPath = proof.auditPath;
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
    if (fn % 2 === 1 || fn === sn) {
      r = ledgerNodeHash(sibling, r);
      while (fn !== 0 && fn % 2 === 0) {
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
  readonly oldHead?: { readonly size: number; readonly rootHash: string } | undefined;
  readonly newHead?: { readonly size: number; readonly rootHash: string } | undefined;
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

  if (!Array.isArray(proof.consistencyPath)) return false;
  const path = proof.consistencyPath;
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

  const powerOfTwo = isPowerOfTwo(firstSize);
  const nodes = powerOfTwo ? [firstRoot, ...path] : [...path];

  let fn = firstSize - 1;
  let sn = secondSize - 1;
  while (fn % 2 === 1) {
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }

  let fr = nodes[0]!;
  let sr = nodes[0]!;
  for (let i = 1; i < nodes.length; i += 1) {
    const c = nodes[i]!;
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      fr = ledgerNodeHash(c, fr);
      sr = ledgerNodeHash(c, sr);
      while (fn !== 0 && fn % 2 === 0) {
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
