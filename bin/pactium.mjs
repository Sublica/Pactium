#!/usr/bin/env node
import fs from "node:fs/promises";
import path from "node:path";

import {
  PACTIUM_PACKAGE_VERSION,
  PACTIUM_PROTOCOL,
  verifyProofBundle,
  verifyProofEnvelope
} from "../dist/index.js";

function usage() {
  return [
    `pactium ${PACTIUM_PACKAGE_VERSION} (${PACTIUM_PROTOCOL})`,
    "",
    "Offline zero-DB proof verifier commands:",
    "  pactium verify-envelope <file.json>",
    "  pactium verify-bundle <file.json>"
  ].join("\n");
}

async function main() {
  const [command, target] = process.argv.slice(2);
  if (!command || command === "--help" || command === "-h") {
    process.stdout.write(`${usage()}\n`);
    return;
  }
  if (command === "--version" || command === "-v") {
    process.stdout.write(`${PACTIUM_PACKAGE_VERSION}\n`);
    return;
  }

  if (command === "verify-envelope") {
    if (!target) throw new Error("verify-envelope requires a JSON file path.");
    const parsed = JSON.parse(await fs.readFile(path.resolve(target), "utf8"));
    const result = await verifyProofEnvelope(parsed);
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    if (!result.ok) process.exitCode = 1;
    return;
  }

  if (command === "verify-bundle") {
    if (!target) throw new Error("verify-bundle requires a JSON file path.");
    const parsed = JSON.parse(await fs.readFile(path.resolve(target), "utf8"));
    const result = await verifyProofBundle(parsed);
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    if (!result.ok) process.exitCode = 1;
    return;
  }

  throw new Error(`Unknown pactium command: ${command}`);
}

main().catch((error) => {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
});
