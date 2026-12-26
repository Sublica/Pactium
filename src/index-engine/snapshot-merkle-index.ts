import { normalizeCanonicalValue } from "../canonical/jcs.js";
import {
  PACTIUM_INDEX_ENGINE,
  PACTIUM_INDEX_SPLITTER,
  PACTIUM_PROOF_TYPES,
  PACTIUM_PROTOCOL
} from "../protocol/constants.js";
import { protocolHash, protocolHashHex } from "../protocol/hashing.js";
import type {
  PactiumIndexEngine,
  PactiumIndexProofContext,
  PactiumIndexScanOptions,
  PactiumProofOptions,
  PactiumRecord,
  PactiumStoragePort
} from "../protocol/types.js";
import { asArray, asRecord, safeText } from "../shared/records.js";

const MIN_CHUNK_ENTRIES = 32;
const TARGET_CHUNK_ENTRIES = 64;
const MAX_CHUNK_ENTRIES = 128;
const BOUNDARY_MASK = 63;

interface IndexLeafEntry {
  readonly key: string;
  readonly valueRef: string;
  readonly valueHash: string;
}

interface ProllyChildRef {
  readonly startKey: string;
  readonly endKey: string;
  readonly count: number;
  readonly cid: string;
  readonly nodeHash: string;
}

interface ProllyNode {
  readonly protocol: string;
  readonly engine: string;
  readonly domain: string;
  readonly level: number;
  readonly entries?: readonly IndexLeafEntry[];
  readonly children?: readonly ProllyChildRef[];
  readonly startKey: string;
  readonly endKey: string;
  readonly count: number;
  readonly nodeHash: string;
  readonly cid?: string;
}

interface LevelFrame {
  readonly level: number;
  readonly children: readonly ProllyChildRef[];
  readonly idx: number;
}

interface NormalizedMutation {
  readonly op: "put" | "delete";
  readonly key: string;
  readonly entry?: IndexLeafEntry;
}

function compareKey(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function isChunkBoundary(domain: string, level: number, key: string): boolean {
  const hex = protocolHashHex("index.boundary", { domain, level, key });
  const tail = Number.parseInt(hex.slice(0, 8), 16);
  return (tail & BOUNDARY_MASK) === 0;
}

function chunkItems<T>(
  items: readonly T[],
  keyOf: (item: T) => string,
  domain: string,
  level: number
): T[][] {
  if (items.length === 0) return [];
  const chunks: T[][] = [];
  let current: T[] = [];
  for (let i = 0; i < items.length; i += 1) {
    const item = items[i]!;
    current.push(item);
    const shouldSplit =
      current.length >= MAX_CHUNK_ENTRIES ||
      (current.length >= MIN_CHUNK_ENTRIES && isChunkBoundary(domain, level, keyOf(item)));
    if (shouldSplit) {
      chunks.push(current);
      current = [];
    }
  }
  if (current.length > 0) chunks.push(current);
  return chunks;
}

function computeLeafNodeHash(domain: string, entries: readonly IndexLeafEntry[]): string {
  return protocolHash("index.leaf", { domain, level: 0, entries });
}

function computeInternalNodeHash(
  domain: string,
  level: number,
  children: readonly {
    readonly startKey: string;
    readonly endKey: string;
    readonly count: number;
    readonly nodeHash: string;
  }[]
): string {
  return protocolHash("index.node", {
    domain,
    level,
    children: children.map((c) => ({
      count: c.count,
      endKey: c.endKey,
      nodeHash: c.nodeHash,
      startKey: c.startKey
    }))
  });
}

function normalizeEntries(rawEntries: readonly PactiumRecord[]): IndexLeafEntry[] {
  const dedup = new Map<string, IndexLeafEntry>();
  for (const raw of rawEntries) {
    const key = safeText(raw.key);
    if (!key) continue;
    const valueRef = safeText(raw.valueRef);
    const valueHash = safeText(raw.valueHash) || protocolHash("block", normalizeCanonicalValue(raw.value ?? valueRef));
    dedup.set(key, { key, valueRef, valueHash });
  }
  return [...dedup.values()].sort((a, b) => compareKey(a.key, b.key));
}

function verifyProllyPath(
  pathNodes: readonly PactiumRecord[],
  expectedRootHash: string,
  domain: string
): boolean {
  if (pathNodes.length === 0) return false;
  let prevHash = "";
  for (let i = 0; i < pathNodes.length; i += 1) {
    const node = pathNodes[i]!;
    const level = Number(node.level);
    if (i === 0) {
      if (level !== 0) return false;
      const entries = asArray<IndexLeafEntry>(node.entries);
      const computed = computeLeafNodeHash(domain, entries);
      if (computed !== node.nodeHash) return false;
      prevHash = computed;
    } else {
      const children = asArray<{
        startKey: string;
        endKey: string;
        count: number;
        nodeHash: string;
      }>(node.children);
      if (!children.some((c) => c.nodeHash === prevHash)) return false;
      const computed = computeInternalNodeHash(domain, level, children);
      if (computed !== node.nodeHash) return false;
      prevHash = computed;
    }
  }
  return prevHash === expectedRootHash;
}

/**
 * Standalone verifier for Prolly tree membership, non-membership, multiproof, and range proofs.
 */
export function verifyIndexProof(
  proof: PactiumRecord,
  _context: PactiumIndexProofContext = {}
): boolean {
  if (!proof || proof.protocol !== PACTIUM_PROTOCOL || proof.engine !== PACTIUM_INDEX_ENGINE) {
    return false;
  }
  const domain = safeText(proof.domain);
  const rootHash = safeText(proof.rootHash);
  const proofType = safeText(proof.proofType);
  if (!domain || !rootHash) return false;

  if (proofType === PACTIUM_PROOF_TYPES.indexMembership) {
    const key = safeText(proof.key);
    const entry = asRecord(proof.entry);
    const pathNodes = asArray<PactiumRecord>(proof.path);
    if (!verifyProllyPath(pathNodes, rootHash, domain)) return false;
    const leaf = pathNodes[0]!;
    const entries = asArray<IndexLeafEntry>(leaf.entries);
    return entries.some(
      (e) => e.key === key && e.valueRef === entry.valueRef && e.valueHash === entry.valueHash
    );
  }

  if (proofType === PACTIUM_PROOF_TYPES.indexNonMembership) {
    const key = safeText(proof.key);
    if (proof.empty === true) {
      return rootHash === computeLeafNodeHash(domain, []);
    }
    const boundaryPaths = asArray<PactiumRecord[]>(proof.boundaryPaths);
    if (boundaryPaths.length === 0) return false;
    const allBoundaryKeys: string[] = [];
    for (const p of boundaryPaths) {
      if (!verifyProllyPath(p, rootHash, domain)) return false;
      const entries = asArray<IndexLeafEntry>(p[0]!.entries);
      if (entries.some((e) => e.key === key)) return false;
      for (const e of entries) allBoundaryKeys.push(e.key);
    }
    // Check that either key < min, key > max, or adjacent neighbors bracket key
    const leafMin = safeText(proof.leftKey);
    const leafMax = safeText(proof.rightKey);
    if (leafMin && compareKey(leafMin, key) >= 0) return false;
    if (leafMax && compareKey(key, leafMax) >= 0) return false;
    return !allBoundaryKeys.includes(key);
  }

  if (proofType === PACTIUM_PROOF_TYPES.indexMembershipMultiproof) {
    const proofs = asArray<PactiumRecord>(proof.proofs);
    return proofs.every(
      (p) => safeText(p.rootHash) === rootHash && safeText(p.domain) === domain && verifyIndexProof(p)
    );
  }

  if (proofType === PACTIUM_PROOF_TYPES.indexRange) {
    const paths = asArray<PactiumRecord[]>(proof.paths);
    if (proof.empty === true) return rootHash === computeLeafNodeHash(domain, []);
    return paths.length > 0 && paths.every((p) => verifyProllyPath(p, rootHash, domain));
  }

  return false;
}

export function createVerifiableIndexEngine(options: {
  readonly storage: PactiumStoragePort;
  readonly domain?: string;
}): PactiumIndexEngine {
  const storage = options.storage;
  const defaultDomain = options.domain ?? "default";

  async function persistNode(node: Omit<ProllyNode, "cid">): Promise<ProllyNode> {
    const refs = node.children ? node.children.map((c) => c.cid) : [];
    const block = await storage.putBlock(node, {
      kind: `index-node:${node.domain}`,
      refs
    });
    return { ...node, cid: String(block.cid) };
  }

  async function readNode(rootCid: string): Promise<PactiumRecord> {
    const block = await storage.getBlock(rootCid);
    if (!block || !block.value) {
      throw new Error(`Prolly index node not found: ${rootCid}`);
    }
    return { ...asRecord(block.value), cid: rootCid };
  }

  async function buildTree(
    entries: readonly IndexLeafEntry[],
    domain: string
  ): Promise<{
    root: string;
    rootHash: string;
    height: number;
    count: number;
    keyRange: { min: string; max: string } | null;
    chunkBoundaries: Array<{ startKey: string; endKey: string; count: number; rootHash: string; cid: string }>;
  }> {
    await storage.initialize();
    if (entries.length === 0) {
      const nodeHash = computeLeafNodeHash(domain, []);
      const emptyNode = await persistNode({
        protocol: PACTIUM_PROTOCOL,
        engine: PACTIUM_INDEX_ENGINE,
        domain,
        level: 0,
        entries: [],
        startKey: "",
        endKey: "",
        count: 0,
        nodeHash
      });
      return {
        root: emptyNode.cid!,
        rootHash: nodeHash,
        height: 1,
        count: 0,
        keyRange: null,
        chunkBoundaries: []
      };
    }

    const leafChunks = chunkItems(entries, (e) => e.key, domain, 0);
    let currentLevelNodes: ProllyNode[] = [];
    const chunkBoundaries: Array<{
      startKey: string;
      endKey: string;
      count: number;
      rootHash: string;
      cid: string;
    }> = [];

    for (const chunk of leafChunks) {
      const nodeHash = computeLeafNodeHash(domain, chunk);
      const startKey = chunk[0]!.key;
      const endKey = chunk[chunk.length - 1]!.key;
      const persisted = await persistNode({
        protocol: PACTIUM_PROTOCOL,
        engine: PACTIUM_INDEX_ENGINE,
        domain,
        level: 0,
        entries: chunk,
        startKey,
        endKey,
        count: chunk.length,
        nodeHash
      });
      currentLevelNodes.push(persisted);
      chunkBoundaries.push({
        startKey,
        endKey,
        count: chunk.length,
        rootHash: nodeHash,
        cid: persisted.cid!
      });
    }

    let level = 1;
    while (currentLevelNodes.length > 1) {
      const parentChunks = chunkItems(currentLevelNodes, (n) => n.endKey, domain, level);
      const nextLevelNodes: ProllyNode[] = [];
      for (const group of parentChunks) {
        const children = group.map((child) => ({
          startKey: child.startKey,
          endKey: child.endKey,
          count: child.count,
          cid: child.cid!,
          nodeHash: child.nodeHash
        }));
        const count = children.reduce((acc, c) => acc + c.count, 0);
        const startKey = children[0]!.startKey;
        const endKey = children[children.length - 1]!.endKey;
        const nodeHash = computeInternalNodeHash(domain, level, children);
        const persisted = await persistNode({
          protocol: PACTIUM_PROTOCOL,
          engine: PACTIUM_INDEX_ENGINE,
          domain,
          level,
          children,
          startKey,
          endKey,
          count,
          nodeHash
        });
        nextLevelNodes.push(persisted);
      }
      currentLevelNodes = nextLevelNodes;
      level += 1;
    }

    const rootNode = currentLevelNodes[0]!;
    return {
      root: rootNode.cid!,
      rootHash: rootNode.nodeHash,
      height: level,
      count: entries.length,
      keyRange: { min: entries[0]!.key, max: entries[entries.length - 1]!.key },
      chunkBoundaries
    };
  }

  async function collectAllEntries(rootCid: string): Promise<{ domain: string; entries: IndexLeafEntry[] }> {
    const rootNode = await readNode(rootCid);
    const domain = safeText(rootNode.domain, defaultDomain);
    const entries: IndexLeafEntry[] = [];
    async function walkNode(node: PactiumRecord): Promise<void> {
      if (Number(node.level) === 0) {
        for (const e of asArray<IndexLeafEntry>(node.entries)) entries.push(e);
        return;
      }
      for (const child of asArray<{ cid: string }>(node.children)) {
        await walkNode(await readNode(child.cid));
      }
    }
    await walkNode(rootNode);
    return { domain, entries };
  }

  async function collectPathToKey(
    rootCid: string,
    targetKey: string
  ): Promise<{ domain: string; rootHash: string; path: PactiumRecord[] }> {
    const chain: PactiumRecord[] = [];
    let current = await readNode(rootCid);
    const domain = safeText(current.domain, defaultDomain);
    const rootHash = safeText(current.nodeHash);

    while (true) {
      chain.push(current);
      if (Number(current.level) === 0) break;
      const children = asArray<{ startKey: string; endKey: string; cid: string }>(current.children);
      let chosen = children[children.length - 1]!;
      for (const child of children) {
        if (compareKey(targetKey, child.endKey) <= 0) {
          chosen = child;
          break;
        }
      }
      current = await readNode(chosen.cid);
    }
    // Reverse so leaf is at index 0 and root is at the end
    return { domain, rootHash, path: chain.reverse() };
  }

  async function readNodeTyped(cid: string): Promise<ProllyNode> {
    const raw = await readNode(cid);
    return {
      protocol: safeText(raw.protocol, PACTIUM_PROTOCOL),
      engine: safeText(raw.engine, PACTIUM_INDEX_ENGINE),
      domain: safeText(raw.domain, defaultDomain),
      level: Number(raw.level ?? 0),
      ...(raw.entries !== undefined ? { entries: asArray<IndexLeafEntry>(raw.entries) } : {}),
      ...(raw.children !== undefined ? { children: asArray<ProllyChildRef>(raw.children) } : {}),
      startKey: safeText(raw.startKey),
      endKey: safeText(raw.endKey),
      count: Number(raw.count ?? 0),
      nodeHash: safeText(raw.nodeHash),
      cid
    };
  }

  function toChildRef(node: ProllyNode): ProllyChildRef {
    return {
      startKey: node.startKey,
      endKey: node.endKey,
      count: node.count,
      cid: node.cid!,
      nodeHash: node.nodeHash
    };
  }

  async function persistLeafChunk(chunk: readonly IndexLeafEntry[], domain: string): Promise<ProllyNode> {
    const nodeHash = computeLeafNodeHash(domain, chunk);
    const startKey = chunk[0]!.key;
    const endKey = chunk[chunk.length - 1]!.key;
    return persistNode({
      protocol: PACTIUM_PROTOCOL,
      engine: PACTIUM_INDEX_ENGINE,
      domain,
      level: 0,
      entries: chunk,
      startKey,
      endKey,
      count: chunk.length,
      nodeHash
    });
  }

  async function persistInternalGroup(
    group: readonly ProllyChildRef[],
    domain: string,
    level: number
  ): Promise<ProllyNode> {
    const count = group.reduce((acc, c) => acc + c.count, 0);
    const startKey = group[0]!.startKey;
    const endKey = group[group.length - 1]!.endKey;
    const nodeHash = computeInternalNodeHash(domain, level, group);
    return persistNode({
      protocol: PACTIUM_PROTOCOL,
      engine: PACTIUM_INDEX_ENGINE,
      domain,
      level,
      children: group,
      startKey,
      endKey,
      count,
      nodeHash
    });
  }

  async function persistEmptyLeaf(domain: string): Promise<ProllyNode> {
    const nodeHash = computeLeafNodeHash(domain, []);
    return persistNode({
      protocol: PACTIUM_PROTOCOL,
      engine: PACTIUM_INDEX_ENGINE,
      domain,
      level: 0,
      entries: [],
      startKey: "",
      endKey: "",
      count: 0,
      nodeHash
    });
  }

  async function descendToLevel(
    rootNode: ProllyNode,
    targetLevel: number,
    targetKey: string
  ): Promise<LevelFrame[]> {
    const frames: LevelFrame[] = [];
    let current = rootNode;
    while (current.level > targetLevel) {
      const children = current.children ?? [];
      let chosenIdx = children.length - 1;
      for (let i = 0; i < children.length; i += 1) {
        if (compareKey(targetKey, children[i]!.endKey) <= 0) {
          chosenIdx = i;
          break;
        }
      }
      frames.push({ level: current.level, children, idx: chosenIdx });
      if (current.level - 1 > targetLevel) {
        current = await readNodeTyped(children[chosenIdx]!.cid);
      } else {
        break;
      }
    }
    return frames;
  }

  async function nextSiblingPath(frames: readonly LevelFrame[]): Promise<LevelFrame[] | null> {
    let pivot = -1;
    for (let i = frames.length - 1; i >= 0; i -= 1) {
      if (frames[i]!.idx + 1 < frames[i]!.children.length) {
        pivot = i;
        break;
      }
    }
    if (pivot < 0) return null;
    const next: LevelFrame[] = [];
    for (let i = 0; i < pivot; i += 1) {
      next.push(frames[i]!);
    }
    const pivotFrame = frames[pivot]!;
    const bumpedIdx = pivotFrame.idx + 1;
    next.push({ level: pivotFrame.level, children: pivotFrame.children, idx: bumpedIdx });
    let currentCid = pivotFrame.children[bumpedIdx]!.cid;
    for (let i = pivot + 1; i < frames.length; i += 1) {
      const childNode = await readNodeTyped(currentCid);
      const children = childNode.children ?? [];
      next.push({ level: childNode.level, children, idx: 0 });
      currentCid = children[0]!.cid;
    }
    return next;
  }

  function frameTargetRef(frames: readonly LevelFrame[]): ProllyChildRef {
    const last = frames[frames.length - 1]!;
    return last.children[last.idx]!;
  }

  function feedIntoChunkStream<T>(
    items: readonly T[],
    keyOf: (item: T) => string,
    domain: string,
    level: number,
    current: T[],
    emitted: T[][]
  ): void {
    for (let i = 0; i < items.length; i += 1) {
      const item = items[i]!;
      current.push(item);
      const shouldSplit =
        current.length >= MAX_CHUNK_ENTRIES ||
        (current.length >= MIN_CHUNK_ENTRIES && isChunkBoundary(domain, level, keyOf(item)));
      if (shouldSplit) {
        emitted.push(current.slice());
        current.length = 0;
      }
    }
  }

  function applyEntryMutation(
    entries: readonly IndexLeafEntry[],
    mutation: NormalizedMutation
  ): { readonly changed: boolean; readonly next: IndexLeafEntry[] } {
    // Binary search for exact key or insertion point.
    let lo = 0;
    let hi = entries.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      const cmp = compareKey(entries[mid]!.key, mutation.key);
      if (cmp < 0) lo = mid + 1;
      else hi = mid;
    }
    const exists = lo < entries.length && entries[lo]!.key === mutation.key;
    if (mutation.op === "delete") {
      if (!exists) return { changed: false, next: entries as IndexLeafEntry[] };
      const next = entries.slice();
      next.splice(lo, 1);
      return { changed: true, next };
    }
    const entry = mutation.entry!;
    if (exists) {
      const prev = entries[lo]!;
      if (prev.valueRef === entry.valueRef && prev.valueHash === entry.valueHash) {
        return { changed: false, next: entries as IndexLeafEntry[] };
      }
      const next = entries.slice();
      next[lo] = entry;
      return { changed: true, next };
    }
    const next = entries.slice();
    next.splice(lo, 0, entry);
    return { changed: true, next };
  }

  /**
   * Incremental Prolly single-key mutation: updates ONLY the affected leaf window and
   * its ancestor path until chunk boundaries resynchronize (O(log N) expected I/O),
   * producing the exact same content-defined tree as a full `buildTree`.
   */
  async function mutateOneIncremental(
    rootNode: ProllyNode,
    mutation: NormalizedMutation,
    domain: string
  ): Promise<ProllyNode> {
    if (rootNode.level === 0) {
      const { changed, next } = applyEntryMutation(rootNode.entries ?? [], mutation);
      if (!changed) return rootNode;
      if (next.length === 0) return persistEmptyLeaf(domain);
      const leafChunks = chunkItems(next, (e) => e.key, domain, 0);
      const leafNodes: ProllyNode[] = [];
      for (const chunk of leafChunks) {
        leafNodes.push(await persistLeafChunk(chunk, domain));
      }
      if (leafNodes.length === 1) return leafNodes[0]!;
      let level = 1;
      let levelRefs = leafNodes.map(toChildRef);
      let topNode: ProllyNode | null = null;
      while (levelRefs.length > 1) {
        const groups = chunkItems(levelRefs, (r) => r.endKey, domain, level);
        const nextLevelNodes: ProllyNode[] = [];
        for (const group of groups) {
          nextLevelNodes.push(await persistInternalGroup(group, domain, level));
        }
        levelRefs = nextLevelNodes.map(toChildRef);
        topNode = nextLevelNodes[0]!;
        level += 1;
      }
      return topNode!;
    }

    const startFrames = await descendToLevel(rootNode, 0, mutation.key);
    const firstLeaf = await readNodeTyped(frameTargetRef(startFrames).cid);
    const { changed, next: mutatedEntries } = applyEntryMutation(firstLeaf.entries ?? [], mutation);
    if (!changed) return rootNode;

    const leafCurrent: IndexLeafEntry[] = [];
    const emittedLeafChunks: IndexLeafEntry[][] = [];
    feedIntoChunkStream(mutatedEntries, (e) => e.key, domain, 0, leafCurrent, emittedLeafChunks);

    let cursorFrames = startFrames;
    let endFrames = startFrames;
    while (leafCurrent.length > 0) {
      const nextFrames = await nextSiblingPath(cursorFrames);
      if (nextFrames === null) break;
      cursorFrames = nextFrames;
      endFrames = nextFrames;
      const nextLeaf = await readNodeTyped(frameTargetRef(nextFrames).cid);
      feedIntoChunkStream(nextLeaf.entries ?? [], (e) => e.key, domain, 0, leafCurrent, emittedLeafChunks);
    }
    if (leafCurrent.length > 0) {
      emittedLeafChunks.push(leafCurrent);
    }

    let replacementRefs: ProllyChildRef[] = [];
    for (const chunk of emittedLeafChunks) {
      const persisted = await persistLeafChunk(chunk, domain);
      replacementRefs.push(toChildRef(persisted));
    }

    // Propagate changed child refs upward level-by-level until the existing root level.
    let rangeStartFrames = startFrames;
    let rangeEndFrames = endFrames;
    const rootLevel = rootNode.level;

    for (let parentLevel = 1; parentLevel <= rootLevel; parentLevel += 1) {
      const startBottom = rangeStartFrames[rangeStartFrames.length - 1]!;
      const endBottom = rangeEndFrames[rangeEndFrames.length - 1]!;
      const startParentFrames = rangeStartFrames.slice(0, -1);
      const endParentFrames = rangeEndFrames.slice(0, -1);

      const prefixChildren = startBottom.children.slice(0, startBottom.idx);
      const suffixChildren = endBottom.children.slice(endBottom.idx + 1);
      const combined = [...prefixChildren, ...replacementRefs, ...suffixChildren];

      // At the root level, if deletions reduced this level to 0 or 1 child, avoid writing a redundant wrapper.
      if (parentLevel === rootLevel) {
        if (combined.length === 0) {
          return persistEmptyLeaf(domain);
        }
        if (combined.length === 1) {
          let top = await readNodeTyped(combined[0]!.cid);
          while (top.level > 0 && (top.children?.length ?? 0) === 1) {
            top = await readNodeTyped(top.children![0]!.cid);
          }
          return top;
        }
      }

      const parentCurrent: ProllyChildRef[] = [];
      const emittedParentGroups: ProllyChildRef[][] = [];
      feedIntoChunkStream(
        combined,
        (c) => c.endKey,
        domain,
        parentLevel,
        parentCurrent,
        emittedParentGroups
      );

      let pCursor = endParentFrames;
      let pEnd = endParentFrames;
      if (parentLevel < rootLevel) {
        while (parentCurrent.length > 0) {
          const nextP = await nextSiblingPath(pCursor);
          if (nextP === null) break;
          pCursor = nextP;
          pEnd = nextP;
          const nextParentNode = await readNodeTyped(frameTargetRef(nextP).cid);
          feedIntoChunkStream(
            nextParentNode.children ?? [],
            (c) => c.endKey,
            domain,
            parentLevel,
            parentCurrent,
            emittedParentGroups
          );
        }
      }
      if (parentCurrent.length > 0) {
        emittedParentGroups.push(parentCurrent);
      }

      const nextNodes: ProllyNode[] = [];
      for (const group of emittedParentGroups) {
        nextNodes.push(await persistInternalGroup(group, domain, parentLevel));
      }
      replacementRefs = nextNodes.map(toChildRef);
      rangeStartFrames = startParentFrames;
      rangeEndFrames = pEnd;

      if (parentLevel === rootLevel) {
        if (nextNodes.length === 0) {
          return persistEmptyLeaf(domain);
        }
        if (nextNodes.length === 1) {
          return nextNodes[0]!;
        }
        // Tree grew taller: wrap multiple root-level nodes in new parent levels.
        let growLevel = rootLevel + 1;
        let growRefs = replacementRefs;
        let grownRoot: ProllyNode = nextNodes[0]!;
        while (growRefs.length > 1) {
          const groups = chunkItems(growRefs, (r) => r.endKey, domain, growLevel);
          const wrapped: ProllyNode[] = [];
          for (const group of groups) {
            wrapped.push(await persistInternalGroup(group, domain, growLevel));
          }
          growRefs = wrapped.map(toChildRef);
          grownRoot = wrapped[0]!;
          growLevel += 1;
        }
        return grownRoot;
      }
    }

    return rootNode;
  }

  function snapshotSummaryFromRoot(rootNode: ProllyNode, domain: string): PactiumRecord {
    return {
      protocol: PACTIUM_PROTOCOL,
      engine: PACTIUM_INDEX_ENGINE,
      splitter: PACTIUM_INDEX_SPLITTER,
      domain,
      root: rootNode.cid!,
      rootHash: rootNode.nodeHash,
      height: rootNode.level + 1,
      count: rootNode.count,
      keyRange: rootNode.count > 0 ? { min: rootNode.startKey, max: rootNode.endKey } : null
    };
  }

  async function collectLeafBoundaries(
    rootNode: ProllyNode
  ): Promise<Array<{ startKey: string; endKey: string; count: number; rootHash: string; cid: string }>> {
    if (rootNode.count === 0) return [];
    const out: Array<{ startKey: string; endKey: string; count: number; rootHash: string; cid: string }> = [];
    async function walk(node: ProllyNode): Promise<void> {
      if (node.level === 0) {
        out.push({
          startKey: node.startKey,
          endKey: node.endKey,
          count: node.count,
          rootHash: node.nodeHash,
          cid: node.cid!
        });
        return;
      }
      for (const child of node.children ?? []) {
        if (node.level === 1) {
          out.push({
            startKey: child.startKey,
            endKey: child.endKey,
            count: child.count,
            rootHash: child.nodeHash,
            cid: child.cid
          });
        } else {
          await walk(await readNodeTyped(child.cid));
        }
      }
    }
    await walk(rootNode);
    return out;
  }

  async function createIndex(entriesInput: PactiumRecord[] = [], opts: PactiumRecord = {}) {
    const domain = safeText(opts.domain, defaultDomain);
    const entries = normalizeEntries(entriesInput);
    const built = await buildTree(entries, domain);
    return {
      protocol: PACTIUM_PROTOCOL,
      engine: PACTIUM_INDEX_ENGINE,
      splitter: PACTIUM_INDEX_SPLITTER,
      domain,
      root: built.root,
      rootHash: built.rootHash,
      height: built.height,
      count: built.count,
      keyRange: built.keyRange,
      chunkBoundaries: built.chunkBoundaries
    };
  }

  async function mutate(rootCid: string, mutations: PactiumRecord[] = [], opts: PactiumRecord = {}) {
    await storage.initialize();
    const dedup = new Map<string, NormalizedMutation>();
    for (const m of mutations) {
      const key = safeText(m.key);
      if (!key) continue;
      if (m.op === "delete" || m.deleted === true) {
        dedup.set(key, { op: "delete", key });
      } else {
        const valueRef = safeText(m.valueRef);
        const valueHash =
          safeText(m.valueHash) || protocolHash("block", normalizeCanonicalValue(m.value ?? valueRef));
        dedup.set(key, { op: "put", key, entry: { key, valueRef, valueHash } });
      }
    }

    if (!rootCid) {
      const entries = [...dedup.values()]
        .filter((m): m is NormalizedMutation & { entry: IndexLeafEntry } => m.op === "put" && Boolean(m.entry))
        .map((m) => m.entry);
      return createIndex(entries as unknown as PactiumRecord[], { domain: safeText(opts.domain, defaultDomain) });
    }

    let currentRoot = await readNodeTyped(rootCid);
    const domain = safeText(opts.domain, currentRoot.domain || defaultDomain);
    if (dedup.size === 0) {
      return snapshotSummaryFromRoot(currentRoot, domain);
    }

    // Use incremental path-only Prolly updates when mutating a bounded set of keys against an
    // existing tree; fall back to bulk rebuild only if the domain changed or a bulk batch
    // touches a large fraction of the tree.
    const sameDomain = domain === currentRoot.domain;
    const bulkRebuildThreshold = Math.max(64, Math.floor(currentRoot.count / 4));
    if (sameDomain && currentRoot.count > 0 && dedup.size <= bulkRebuildThreshold) {
      const orderedMutations = [...dedup.values()].sort((a, b) => compareKey(a.key, b.key));
      for (const m of orderedMutations) {
        currentRoot = await mutateOneIncremental(currentRoot, m, domain);
      }
      return snapshotSummaryFromRoot(currentRoot, domain);
    }

    const existing = await collectAllEntries(rootCid);
    const map = new Map<string, IndexLeafEntry>();
    for (const e of existing.entries) map.set(e.key, e);
    for (const m of dedup.values()) {
      if (m.op === "delete") map.delete(m.key);
      else if (m.entry) map.set(m.key, m.entry);
    }
    const sorted = [...map.values()].sort((a, b) => compareKey(a.key, b.key));
    return createIndex(sorted as unknown as PactiumRecord[], { domain });
  }

  async function put(rootCid: string, key: string, value: unknown, opts: PactiumRecord = {}) {
    const rec = asRecord(value);
    return mutate(
      rootCid,
      [
        {
          op: "put",
          key,
          valueRef: safeText(rec.valueRef, typeof value === "string" ? value : ""),
          valueHash: safeText(rec.valueHash),
          value
        }
      ],
      opts
    );
  }

  async function del(rootCid: string, key: string, opts: PactiumRecord = {}) {
    return mutate(rootCid, [{ op: "delete", key }], opts);
  }

  async function get(rootCid: string, key: string): Promise<PactiumRecord | null> {
    if (!rootCid) return null;
    const { path } = await collectPathToKey(rootCid, key);
    const entries = asArray<IndexLeafEntry>(path[0]!.entries);
    const found = entries.find((e) => e.key === key);
    return found ? { ...found } : null;
  }

  async function prove(rootCid: string, key: string, _opts: PactiumProofOptions = {}) {
    const { domain, rootHash, path } = await collectPathToKey(rootCid, key);
    const entries = asArray<IndexLeafEntry>(path[0]!.entries);
    const found = entries.find((e) => e.key === key);
    if (found) {
      return {
        protocol: PACTIUM_PROTOCOL,
        engine: PACTIUM_INDEX_ENGINE,
        proofType: PACTIUM_PROOF_TYPES.indexMembership,
        domain,
        root: rootCid,
        rootHash,
        key,
        entry: found,
        path
      };
    }
    if (entries.length === 0) {
      return {
        protocol: PACTIUM_PROTOCOL,
        engine: PACTIUM_INDEX_ENGINE,
        proofType: PACTIUM_PROOF_TYPES.indexNonMembership,
        domain,
        root: rootCid,
        rootHash,
        key,
        empty: true,
        leftKey: "",
        rightKey: "",
        boundaryPaths: []
      };
    }
    let leftKey = "";
    let rightKey = "";
    for (const e of entries) {
      if (compareKey(e.key, key) < 0) leftKey = e.key;
      else if (!rightKey && compareKey(e.key, key) > 0) rightKey = e.key;
    }
    return {
      protocol: PACTIUM_PROTOCOL,
      engine: PACTIUM_INDEX_ENGINE,
      proofType: PACTIUM_PROOF_TYPES.indexNonMembership,
      domain,
      root: rootCid,
      rootHash,
      key,
      empty: false,
      leftKey,
      rightKey,
      boundaryPaths: [path]
    };
  }

  async function proveMembershipMultiproof(
    rootCid: string,
    keys: string[] = [],
    opts: PactiumProofOptions = {}
  ) {
    const rootNode = await readNode(rootCid);
    const domain = safeText(rootNode.domain, defaultDomain);
    const rootHash = safeText(rootNode.nodeHash);
    const proofs = await Promise.all(keys.map((k) => prove(rootCid, k, opts)));
    return {
      protocol: PACTIUM_PROTOCOL,
      engine: PACTIUM_INDEX_ENGINE,
      proofType: PACTIUM_PROOF_TYPES.indexMembershipMultiproof,
      domain,
      root: rootCid,
      rootHash,
      keys: [...keys],
      proofs
    };
  }

  async function scan(rootCid: string, opts: PactiumIndexScanOptions = {}): Promise<PactiumRecord[]> {
    if (!rootCid) return [];
    const { entries } = await collectAllEntries(rootCid);
    const min = opts.min ? String(opts.min) : "";
    const max = opts.max ? String(opts.max) : "";
    const after = opts.after ? String(opts.after) : "";
    const limit = opts.limit !== undefined ? Number(opts.limit) : entries.length;
    const filtered = entries.filter((e) => {
      if (min && compareKey(e.key, min) < 0) return false;
      if (max && compareKey(e.key, max) > 0) return false;
      if (after && compareKey(e.key, after) <= 0) return false;
      return true;
    });
    return filtered.slice(0, Math.max(0, limit)).map((e) => ({ ...e }));
  }

  async function prefix(
    rootCid: string,
    keyPrefix = "",
    opts: PactiumIndexScanOptions = {}
  ): Promise<PactiumRecord[]> {
    const all = await scan(rootCid, { after: opts.after, limit: Number.MAX_SAFE_INTEGER });
    const matched = all.filter((e) => String(e.key).startsWith(keyPrefix));
    return opts.limit !== undefined ? matched.slice(0, Number(opts.limit)) : matched;
  }

  async function proveRange(rootCid: string, opts: PactiumIndexScanOptions = {}) {
    const rootNode = await readNode(rootCid);
    const domain = safeText(rootNode.domain, defaultDomain);
    const rootHash = safeText(rootNode.nodeHash);
    const items = await scan(rootCid, opts);
    if (items.length === 0) {
      return {
        protocol: PACTIUM_PROTOCOL,
        engine: PACTIUM_INDEX_ENGINE,
        proofType: PACTIUM_PROOF_TYPES.indexRange,
        domain,
        root: rootCid,
        rootHash,
        empty: Number(rootNode.count) === 0,
        items: [],
        paths: Number(rootNode.count) === 0 ? [] : [(await collectPathToKey(rootCid, safeText(opts.min))).path]
      };
    }
    const seenLeaves = new Set<string>();
    const paths: PactiumRecord[][] = [];
    for (const item of items) {
      const { path } = await collectPathToKey(rootCid, String(item.key));
      const leafCid = String(path[0]!.cid);
      if (!seenLeaves.has(leafCid)) {
        seenLeaves.add(leafCid);
        paths.push(path);
      }
    }
    return {
      protocol: PACTIUM_PROTOCOL,
      engine: PACTIUM_INDEX_ENGINE,
      proofType: PACTIUM_PROOF_TYPES.indexRange,
      domain,
      root: rootCid,
      rootHash,
      empty: false,
      items,
      paths
    };
  }

  async function diff(leftRoot: string, rightRoot: string): Promise<PactiumRecord[]> {
    const left = leftRoot ? (await collectAllEntries(leftRoot)).entries : [];
    const right = rightRoot ? (await collectAllEntries(rightRoot)).entries : [];
    const leftMap = new Map(left.map((e) => [e.key, e]));
    const rightMap = new Map(right.map((e) => [e.key, e]));
    const allKeys = [...new Set([...leftMap.keys(), ...rightMap.keys()])].sort(compareKey);
    const changes: PactiumRecord[] = [];
    for (const key of allKeys) {
      const l = leftMap.get(key);
      const r = rightMap.get(key);
      if (!l && r) changes.push({ op: "put", key, after: r });
      else if (l && !r) changes.push({ op: "delete", key, before: l });
      else if (l && r && (l.valueRef !== r.valueRef || l.valueHash !== r.valueHash)) {
        changes.push({ op: "update", key, before: l, after: r });
      }
    }
    return changes;
  }

  async function readSnapshot(rootCid: string): Promise<PactiumRecord> {
    const node = await readNodeTyped(rootCid);
    const domain = safeText(node.domain, defaultDomain);
    const cached = await storage.getProtocolObject(`index-snapshot:${domain}`, rootCid, null);
    if (cached) return asRecord(cached);
    const chunkBoundaries = await collectLeafBoundaries(node);
    return {
      ...snapshotSummaryFromRoot(node, domain),
      chunkBoundaries
    };
  }

  return {
    protocol: PACTIUM_PROTOCOL,
    engine: PACTIUM_INDEX_ENGINE,
    domain: defaultDomain,
    createIndex,
    put,
    delete: del,
    mutate,
    get,
    prove,
    proveMembershipMultiproof,
    proveRange,
    verifyProof: verifyIndexProof,
    scan,
    prefix,
    diff,
    readSnapshot,
    readIndexRoot: readSnapshot,
    readNode
  };
}
