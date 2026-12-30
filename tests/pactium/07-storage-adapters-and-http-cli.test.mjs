import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import {
  PACTIUM_PACKAGE_VERSION,
  PACTIUM_PROTOCOL,
  PACTIUM_SCHEMA_VERSION,
  buildProofBundle,
  createLedgerInclusionProof,
  createMemoryBlockStore,
  createProofRef,
  finalizeEnvelope,
  ledgerLeafHash
} from "../../dist/index.js";

const execFileAsync = promisify(execFile);
const REPO_ROOT = path.resolve(fileURLToPath(new URL("../..", import.meta.url)));
const CLI_PATH = path.join(REPO_ROOT, "bin", "pactium.mjs");

test("bin/pactium.mjs offline zero-DB proof envelope & bundle verifier CLI", async () => {
  const { stdout: verOut } = await execFileAsync(process.execPath, [CLI_PATH, "--version"]);
  assert.equal(verOut.trim(), PACTIUM_PACKAGE_VERSION);

  const { stdout: helpOut } = await execFileAsync(process.execPath, [CLI_PATH, "--help"]);
  assert.ok(helpOut.includes("verify-envelope"));
  assert.ok(helpOut.includes("verify-bundle"));

  const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "pactium-cli-verify-"));
  try {
    const blocks = createMemoryBlockStore();
    const fact = { factType: "operation.receipt", id: "cli-1" };
    const factBlock = await blocks.putBlock(fact);
    const leaf = ledgerLeafHash(fact);
    const inc = createLedgerInclusionProof({ leafHashes: [leaf], index: 0 });
    const ref = await createProofRef(blocks, inc);
    const envelope = finalizeEnvelope({
      envelopeKind: "receipt",
      factType: "operation.receipt",
      factId: "cli-1",
      factRef: { cid: factBlock.cid },
      ledgerHead: {
        protocol: PACTIUM_PROTOCOL,
        schema: PACTIUM_SCHEMA_VERSION,
        size: 1,
        rootHash: leaf,
        root: leaf
      },
      proofRefs: [ref]
    });
    const bundle = await buildProofBundle({ envelope, blocks });

    const envFile = path.join(tempDir, "envelope.json");
    const bundleFile = path.join(tempDir, "bundle.json");
    await fs.writeFile(envFile, JSON.stringify(envelope, null, 2));
    await fs.writeFile(bundleFile, JSON.stringify(bundle, null, 2));

    const { stdout: envOut } = await execFileAsync(process.execPath, [CLI_PATH, "verify-envelope", envFile]);
    assert.equal(JSON.parse(envOut).ok, true);

    const { stdout: bunOut } = await execFileAsync(process.execPath, [CLI_PATH, "verify-bundle", bundleFile]);
    assert.equal(JSON.parse(bunOut).ok, true);

    await assert.rejects(execFileAsync(process.execPath, [CLI_PATH, "unknown-cmd"]));
  } finally {
    await fs.rm(tempDir, { recursive: true, force: true });
  }
});
