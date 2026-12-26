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

interface ProllyNode {
  readonly protocol: string;
  readonly engine: string;
  readonly domain: string;
  readonly level: number;
  readonly entries?: readonly IndexLeafEntry[];
  readonly children?: readonly {
    readonly startKey: string;
    readonly endKey: string;
    readonly count: number;
    readonly cid: string;
    readonly nodeHash: string;
  }[];
  readonly startKey: string;
  readonly endKey: string;
  readonly count: number;
  readonly nodeHash: string;
  readonly cid?: string;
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

  async function createIndex(entriesInput: PactiumRecord[] = [], opts: PactiumRecord = {}) {
    const domain = safeText(opts.domain, defaultDomain);
    const entries = normalizeEntries(entriesInput);
    const built = await buildTree(entries, domain);
    const snapshot = {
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
    await storage.putProtocolObject(`index-snapshot:${domain}`, built.root, snapshot);
    return snapshot;
  }

  async function mutate(rootCid: string, mutations: PactiumRecord[] = [], opts: PactiumRecord = {}) {
    const existing = rootCid ? await collectAllEntries(rootCid) : { domain: defaultDomain, entries: [] };
    const domain = safeText(opts.domain, existing.domain);
    const map = new Map<string, IndexLeafEntry>();
    for (const e of existing.entries) map.set(e.key, e);
    for (const m of mutations) {
      const key = safeText(m.key);
      if (!key) continue;
      if (m.op === "delete" || m.deleted === true) {
        map.delete(key);
      } else {
        const valueRef = safeText(m.valueRef);
        const valueHash =
          safeText(m.valueHash) || protocolHash("block", normalizeCanonicalValue(m.value ?? valueRef));
        map.set(key, { key, valueRef, valueHash });
      }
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
    const node = await readNode(rootCid);
    const domain = safeText(node.domain, defaultDomain);
    const cached = await storage.getProtocolObject(`index-snapshot:${domain}`, rootCid, null);
    if (cached) return asRecord(cached);
    const { entries } = await collectAllEntries(rootCid);
    const rebuilt = await buildTree(entries, domain);
    return {
      protocol: PACTIUM_PROTOCOL,
      engine: PACTIUM_INDEX_ENGINE,
      splitter: PACTIUM_INDEX_SPLITTER,
      domain,
      ...rebuilt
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
