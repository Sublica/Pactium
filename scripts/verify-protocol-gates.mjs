#!/usr/bin/env node
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { parseArgs } from "node:util";
import {
  PACTIUM_PROTOCOL,
  PACTIUM_PROTOCOL_PROFILE,
  canonicalString,
  createLedgerConsistencyProof,
  createLedgerInclusionProof,
  createLedgerTransparencyLog,
  createMemoryStoragePort,
  createPactium,
  createRepairPlanner,
  createVerifiableIndexEngine,
  createVerificationFailure,
  emptyTreeHash,
  ledgerLeafHash,
  ledgerNodeHash,
  protocolHash,
  runPactiumQualityGateProfile,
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

const oldRootExports = [
  "createOperationLedger",
  "createCheckpointTreeStore",
  "createMerkleStateSubstrate",
  "checkpointTreeId",
  "startCheckpointTree",
  "createPactiumKernel"
];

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
  const indexEngine = createVerifiableIndexEngine({ storage: createMemoryStoragePort(), domain: "vector" });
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
  const ledger = createLedgerTransparencyLog({ storage: createMemoryStoragePort() });
  const first = await ledger.append({ factType: "operation.intent", deterministic: true }, { timestamp: "2026-01-01T00:00:00.000Z" });
  const second = await ledger.append({ factType: "operation.outcome", deterministic: true }, { timestamp: "2026-01-01T00:00:01.000Z" });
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
      runtimeInclusionOk: verifyLedgerInclusionProof({ head: second.head, proof: second.inclusionProof }),
      runtimeConsistencyOk: verifyLedgerConsistencyProof({ oldHead: first.head, newHead: second.head, proof: second.consistencyProof })
    },
    index: {
      root: index.root,
      chunkBoundaries: index.chunkBoundaries,
      membership,
      nonMembership,
      membershipOk: indexEngine.verifyProof(membership),
      nonMembershipOk: indexEngine.verifyProof(nonMembership),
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
  const declarationFiles = [
    "dist/index.d.ts",
    "dist/http.d.ts",
    "dist/storage/memory.d.ts",
    "dist/storage/do-sqlite.d.ts",
    "dist/storage/d1.d.ts",
    "dist/storage/node-sqlite.d.ts"
  ];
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
  const pactium = createPactium({ storage: createMemoryStoragePort() });
  const envelope = await pactium.recordOperation({
    operationId: "snapshot",
    workspaceId: "snap",
    extensions: [
      {
        name: "host.snapshot",
        critical: false,
        value: { copyType: "synthetic", value: "snapshot" }
      }
    ]
  });
  const bundle = await pactium.exportProofBundle(envelope);
  const bundleResult = await verifyProofBundle(bundle);
  const failure = createVerificationFailure({
    layer: "workspace-projection",
    code: "derived_index_missing",
    repairable: true
  });
  return {
    protocol: PACTIUM_PROTOCOL,
    packageExports: packageJson.exports,
    rootExports,
    declarations,
    oldRootExportsAbsent: oldRootExports.every((name) => !rootExports.includes(name)),
    profile: PACTIUM_PROTOCOL_PROFILE,
    proofBundle: {
      ok: bundleResult.ok,
      bundleType: bundle.bundleType,
      blockCount: (bundle.index || []).length,
      criticalExtensions: bundle.manifest.criticalExtensions
    },
    failureCodes: [
      failure.code,
      ...createRepairPlanner().plan([failure]).tasks.map((task) => task.action)
    ]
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
    const engine = createVerifiableIndexEngine({ storage: createMemoryStoragePort(), domain: `property-${run}` });
    const left = await engine.createIndex(entries);
    const right = await engine.createIndex(shuffled);
    if (left.root !== right.root) {
      throw new Error(`Prolly insertion-order property failed with seed ${seed}.`);
    }
    for (const key of ["k-0", "k-31", "missing"]) {
      const proof = await engine.prove(left.root, key);
      if (!engine.verifyProof(proof)) {
        throw new Error(`Index proof property failed with seed ${seed}.`);
      }
    }
  }
  return { seed, runs: 50 };
}

async function runPressureGates(full, progress) {
  const profiles = full
    ? {
        "api:operation-lifecycle": { operations: 2000 },
        "api:index-engine": {
          operations: 10000,
          membershipProofs: 1000,
          nonMembershipProofs: 1000,
          requireDiff: true
        },
        "api:proof-bundle": { operations: 500 },
        "api:recovery": { operations: 500 }
      }
    : {
        "api:operation-lifecycle": { operations: 20 },
        "api:index-engine": {
          operations: 256,
          membershipProofs: 50,
          nonMembershipProofs: 50,
          requireDiff: true
        },
        "api:proof-bundle": { operations: 10 },
        "api:recovery": { operations: 20 }
      };
  const results = [];
  const progressInterval = full ? 500 : 0;
  const onProgress =
    full || progress ? (event) => process.stderr.write(`${stable({ event: "pressure-progress", ...event })}`) : null;
  for (const [profile, options] of Object.entries(profiles)) {
    results.push(
      await runPactiumQualityGateProfile({
        profile,
        ...options,
        progressInterval,
        onProgress
      })
    );
  }
  return { full, results };
}

async function assertGoldenVectorsPresent() {
  const required = [
    "CONTRACT.md",
    "canonical-jcs.json",
    "canonical-cbor.json",
    "signed-envelope.json",
    "mpc-shamir-and-blind-token.json",
    "hash-dag-and-blind-commit.json",
    "snapshot-proof.json"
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
      "pressure-progress": { type: "boolean" },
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
  const rootExports = Object.keys(await import("../dist/index.js"));
  for (const name of oldRootExports) {
    if (rootExports.includes(name)) {
      throw new Error(`Old storage-first root export remains: ${name}`);
    }
  }
  const allowedExports = Object.keys(packageJson.exports).sort();
  assertDeepEqual(
    allowedExports,
    [
      ".",
      "./http",
      "./package.json",
      "./storage/d1",
      "./storage/do-sqlite",
      "./storage/memory",
      "./storage/node-sqlite"
    ],
    "package exports"
  );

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
  const pressure = await runPressureGates(values["full-pressure"], values["pressure-progress"]);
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
