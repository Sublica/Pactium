#!/usr/bin/env node
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { parseArgs } from "node:util";
import {
  PACTIUM_PROTOCOL,
  PACTIUM_PROTOCOL_PROFILE,
  PACTIUM_SCHEMA_VERSION,
  buildProofBundle,
  canonicalString,
  createCompactRange,
  createLedgerConsistencyProof,
  createLedgerInclusionProof,
  createMemoryBlockStore,
  createProofRef,
  createSubtreeConsistencyProof,
  createSubtreeInclusionProof,
  createVerifiableIndexEngine,
  createVerificationFailure,
  emptyTreeHash,
  finalizeEnvelope,
  ledgerLeafHash,
  ledgerNodeHash,
  materializeExtension,
  protocolHash,
  utf8Encode,
  verifyLedgerConsistencyProof,
  verifyLedgerInclusionProof,
  verifyProofBundle
} from "../dist/index.js";
import packageJson from "../package.json" with { type: "json" };

const root = process.cwd();
const fixturesDir = path.join(root, "tests", "fixtures");
const vectorPath = path.join(fixturesDir, "proof-vectors.json");
const snapshotPath = path.join(fixturesDir, "regression-snapshots.json");

function stable(value) {
  return `${JSON.stringify(value, null, 2)}\n`;
}

function sha256Text(text) {
  return crypto.createHash("sha256").update(text).digest("hex");
}

async function readFixture(filePath) {
  return JSON.parse(await fs.readFile(filePath, "utf8"));
}

function assertDeepEqual(actual, expected, label) {
  if (stable(actual) !== stable(expected)) {
    throw new Error(`${label} fixture mismatch. Run an explicit protocol review before updating ${label}.`);
  }
}

async function buildProofVectors() {
  const canonicalA = {
    z: true,
    a: [1, null, "value"],
    bytes: utf8Encode("pactium-proof-vector")
  };
  const canonicalB = {
    bytes: new Uint8Array(utf8Encode("pactium-proof-vector")),
    a: [1, null, "value"],
    z: true
  };
  const leafA = {
    protocol: PACTIUM_PROTOCOL,
    index: 0,
    factType: "operation.intent",
    factCid: "cid:sha256:1111",
    factHash: "sha256:1111",
    timestamp: "2026-01-01T00:00:00.000Z"
  };
  const leafB = {
    protocol: PACTIUM_PROTOCOL,
    index: 1,
    factType: "operation.outcome",
    factCid: "cid:sha256:2222",
    factHash: "sha256:2222",
    timestamp: "2026-01-01T00:00:01.000Z"
  };
  const leafHashes = [ledgerLeafHash(leafA), ledgerLeafHash(leafB)];
  const head = {
    protocol: PACTIUM_PROTOCOL,
    size: 2,
    rootHash: ledgerNodeHash(leafHashes[0], leafHashes[1])
  };
  const indexEngine = createVerifiableIndexEngine({ domain: "vector" });
  const index = await indexEngine.createIndex([
    { key: "alpha", valueRef: "ref:alpha", valueHash: protocolHash("block", "alpha") },
    { key: "omega", valueRef: "ref:omega", valueHash: protocolHash("block", "omega") }
  ]);
  const membership = await indexEngine.prove(index.root, "alpha");
  const nonMembership = await indexEngine.prove(index.root, "middle");
  const chunkFixture = await indexEngine.createIndex(
    Array.from({ length: 384 }, (_, entryIndex) => ({
      key: `fixture:${String(entryIndex).padStart(4, "0")}`,
      valueRef: `ref:fixture:${entryIndex}`,
      valueHash: protocolHash("block", { fixture: "chunk-boundary", entryIndex })
    })),
    { domain: "vector-chunk-boundary" }
  );
  const chunkFixtureSnapshot = await indexEngine.readSnapshot(chunkFixture.root);

  const frontier = createCompactRange();
  const subtrees = new Map();
  for (const node of frontier.append(leafHashes[0])) {
    subtrees.set(`${node.level}:${node.index}`, node.hash);
  }
  const firstHead = { protocol: PACTIUM_PROTOCOL, size: frontier.size, rootHash: frontier.rootHash() };
  for (const node of frontier.append(leafHashes[1])) {
    subtrees.set(`${node.level}:${node.index}`, node.hash);
  }
  const secondHead = { protocol: PACTIUM_PROTOCOL, size: frontier.size, rootHash: frontier.rootHash() };
  const getSubtreeHash = (level, idx) => subtrees.get(`${level}:${idx}`) ?? null;
  const runtimeInc = await createSubtreeInclusionProof({
    treeSize: secondHead.size,
    index: 1,
    expectedRootHash: secondHead.rootHash,
    getSubtreeHash
  });
  const runtimeCons = await createSubtreeConsistencyProof({
    firstSize: firstHead.size,
    secondSize: secondHead.size,
    expectedFirstRootHash: firstHead.rootHash,
    expectedSecondRootHash: secondHead.rootHash,
    getSubtreeHash
  });

  return {
    protocol: PACTIUM_PROTOCOL,
    canonical: {
      stableA: canonicalString(canonicalA),
      stableB: canonicalString(canonicalB),
      equal: canonicalString(canonicalA) === canonicalString(canonicalB)
    },
    hashDomains: {
      intent: protocolHash("operation.intent", { same: true }),
      outcome: protocolHash("operation.outcome", { same: true }),
      separated: protocolHash("operation.intent", { same: true }) !== protocolHash("operation.outcome", { same: true })
    },
    ledger: {
      emptyTreeHash: emptyTreeHash(),
      leafHashes,
      head,
      inclusion: createLedgerInclusionProof({ leafHashes, index: 1, leaf: leafB }),
      consistency: createLedgerConsistencyProof({
        oldHead: { protocol: PACTIUM_PROTOCOL, size: 1, rootHash: leafHashes[0] },
        newEntries: [{ leafHash: leafHashes[0] }, { leafHash: leafHashes[1] }]
      }),
      runtimeInclusionOk: verifyLedgerInclusionProof({ head: secondHead, proof: runtimeInc }),
      runtimeConsistencyOk: verifyLedgerConsistencyProof({ oldHead: firstHead, newHead: secondHead, proof: runtimeCons })
    },
    index: {
      root: index.root,
      chunkBoundaries: index.chunkBoundaries,
      membership,
      nonMembership,
      membershipOk: indexEngine.verifyProof(membership, { expectedDomain: indexEngine.domain, expectedRootHash: index.rootHash }),
      nonMembershipOk: indexEngine.verifyProof(nonMembership, { expectedDomain: indexEngine.domain, expectedRootHash: index.rootHash }),
      deterministicChunkFixture: {
        root: chunkFixture.root,
        rootHash: chunkFixture.rootHash,
        height: chunkFixture.height,
        count: chunkFixture.count,
        keyRange: chunkFixture.keyRange,
        chunkBoundaries: chunkFixtureSnapshot.chunkBoundaries.map((boundary) => ({
          startKey: boundary.startKey,
          endKey: boundary.endKey,
          count: boundary.count,
          rootHash: boundary.rootHash
        }))
      }
    }
  };
}

async function buildRegressionSnapshots() {
  const rootExports = Object.keys(await import("../dist/index.js")).sort();
  const declarationFiles = ["dist/index.d.ts"];
  const declarations = Object.fromEntries(
    await Promise.all(
      declarationFiles.map(async (file) => {
        const text = await fs.readFile(path.join(root, file), "utf8");
        return [
          file,
          {
            sha256: sha256Text(text),
            byteLength: Buffer.byteLength(text)
          }
        ];
      })
    )
  );
  const blocks = createMemoryBlockStore();
  const factBlock = await blocks.putBlock({ factType: "operation.receipt", operationId: "snapshot" });
  const leafHash = ledgerLeafHash({ factCid: factBlock.cid });
  const incProof = createLedgerInclusionProof({ leafHashes: [leafHash], index: 0 });
  const proofRef = await createProofRef(blocks, incProof);
  const ext = await materializeExtension(blocks, {
    name: "host.snapshot",
    critical: false,
    value: { copyType: "synthetic", value: "snapshot" }
  });
  const envelope = finalizeEnvelope({
    envelopeKind: "receipt",
    factType: "operation.receipt",
    factId: "rcpt_snapshot",
    factRef: { cid: factBlock.cid },
    ledgerHead: {
      protocol: PACTIUM_PROTOCOL,
      schema: PACTIUM_SCHEMA_VERSION,
      size: 1,
      rootHash: leafHash,
      root: leafHash
    },
    proofRefs: [proofRef],
    extensions: [ext],
    createdAt: "2026-01-01T00:00:00.000Z"
  });
  const bundle = await buildProofBundle({ envelope, blocks });
  const bundleResult = await verifyProofBundle(bundle);
  const failure = createVerificationFailure({
    layer: "index",
    code: "derived_index_missing",
    repairable: true
  });
  return {
    protocol: PACTIUM_PROTOCOL,
    packageExports: packageJson.exports,
    rootExports,
    declarations,
    profile: PACTIUM_PROTOCOL_PROFILE,
    proofBundle: {
      ok: bundleResult.ok,
      bundleType: bundle.bundleType,
      blockCount: (bundle.index || []).length,
      criticalExtensions: bundle.manifest.criticalExtensions
    },
    failureCodes: [failure.code]
  };
}

function makePrng(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

async function runPropertyGates(seed) {
  const random = makePrng(seed);
  for (let run = 0; run < 50; run += 1) {
    const entries = Array.from({ length: 32 }, (_, index) => ({
      key: `k-${index}`,
      valueRef: `ref-${Math.floor(random() * 100000)}`,
      valueHash: protocolHash("block", { run, index })
    }));
    const shuffled = [...entries].sort(() => random() - 0.5);
    const engine = createVerifiableIndexEngine({ domain: `property-${run}` });
    const left = await engine.createIndex(entries);
    const right = await engine.createIndex(shuffled);
    if (left.root !== right.root) {
      throw new Error(`Prolly insertion-order property failed with seed ${seed}.`);
    }
    for (const key of ["k-0", "k-31", "missing"]) {
      const proof = await engine.prove(left.root, key);
      if (!engine.verifyProof(proof, { expectedDomain: engine.domain, expectedRootHash: left.rootHash })) {
        throw new Error(`Index proof property failed with seed ${seed}.`);
      }
    }
  }
  return { seed, runs: 50 };
}

async function runPressureGates(full) {
  const count = full ? 2500 : 256;
  const startedAt = Date.now();
  const engine = createVerifiableIndexEngine({ domain: "pressure-index" });
  const entries = Array.from({ length: count }, (_, i) => ({
    key: `k:${String(i).padStart(6, "0")}`,
    valueRef: `ref:${i}`,
    valueHash: protocolHash("block", { i })
  }));
  const idx = await engine.createIndex(entries);
  const sampleCount = Math.min(count, full ? 500 : 50);
  for (let i = 0; i < sampleCount; i += 1) {
    const mp = await engine.prove(idx.root, entries[i].key);
    if (!engine.verifyProof(mp, { expectedDomain: engine.domain, expectedRootHash: idx.rootHash })) throw new Error(`Membership proof failed at ${i}`);
    const nmp = await engine.prove(idx.root, `missing:${String(i).padStart(6, "0")}`);
    if (!engine.verifyProof(nmp, { expectedDomain: engine.domain, expectedRootHash: idx.rootHash })) throw new Error(`Non-membership proof failed at ${i}`);
  }
  const updated = await engine.put(idx.root, "k:diff-added", { valueRef: "ref:diff" });
  const diff = await engine.diff(idx.root, updated.root);
  if (diff.length !== 1) throw new Error("Index diff failed.");
  return {
    full,
    results: [
      {
        protocol: PACTIUM_PROTOCOL,
        profile: "api:index-engine",
        ok: true,
        operations: count,
        elapsedMs: Date.now() - startedAt
      }
    ]
  };
}

async function assertGoldenVectorsPresent() {
  const required = [
    "CONTRACT.md",
    "canonical-jcs.json",
    "canonical-cbor.json",
    "signed-envelope.json",
    "mpc-shamir-and-blind-token.json",
    "hash-dag-and-blind-commit.json",
    "snapshot-proof.json",
    "snapshot-proof-ledger-anchored.json"
  ];
  for (const file of required) {
    await fs.access(path.join(root, "vectors", "v1", file));
  }
}

async function main() {
  const { values } = parseArgs({
    options: {
      "property-seed": { type: "string", default: "20260619" },
      "full-pressure": { type: "boolean", default: false },
      "update-fixtures": { type: "boolean" }
    }
  });
  const seed = Number(values["property-seed"]);
  if (!values["property-seed"].trim() || !Number.isSafeInteger(seed)) {
    throw new Error("--property-seed requires an integer.");
  }
  if (
    values["update-fixtures"] &&
    [process.env.CI, process.env.GITHUB_ACTIONS].some((v) => /^(?:true|1|yes|on)$/iu.test(v?.trim() || ""))
  ) {
    throw new Error("--update-fixtures is not allowed in CI.");
  }

  await assertGoldenVectorsPresent();
  const allowedExports = Object.keys(packageJson.exports).sort();
  assertDeepEqual(allowedExports, [".", "./package.json"], "package exports");

  const vectors = await buildProofVectors();
  const snapshots = await buildRegressionSnapshots();
  if (values["update-fixtures"]) {
    await fs.mkdir(fixturesDir, { recursive: true });
    await fs.writeFile(vectorPath, stable(vectors));
    await fs.writeFile(snapshotPath, stable(snapshots));
    process.stdout.write(
      stable({
        ok: true,
        updated: [path.relative(root, vectorPath), path.relative(root, snapshotPath)]
      })
    );
    return;
  }
  assertDeepEqual(vectors, await readFixture(vectorPath), "proof vectors");
  assertDeepEqual(snapshots, await readFixture(snapshotPath), "regression snapshots");
  const properties = await runPropertyGates(seed);
  const pressure = await runPressureGates(values["full-pressure"]);
  process.stdout.write(
    stable({
      ok: true,
      gate: "pactium-protocol",
      protocol: PACTIUM_PROTOCOL,
      properties,
      pressure
    })
  );
}

main().catch((error) => {
  process.stderr.write(`${error instanceof Error ? error.stack || error.message : String(error)}\n`);
  process.exit(1);
});
