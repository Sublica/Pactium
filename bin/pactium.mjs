#!/usr/bin/env node
import fs from "node:fs/promises";
import path from "node:path";
import { parseArgs } from "node:util";

import {
  PACTIUM_PACKAGE_VERSION,
  PACTIUM_PROTOCOL,
  createPactium,
  verifyProofBundle,
  verifyProofEnvelope
} from "../dist/index.js";
import { startPactiumHttpServer } from "../dist/http.js";
import { createNodeSqliteStoragePort } from "../dist/storage/node-sqlite.js";

function usage() {
  return [
    `pactium ${PACTIUM_PACKAGE_VERSION} (${PACTIUM_PROTOCOL})`,
    "",
    "Commands:",
    "  pactium catalog [--data-dir <dir>]",
    "  pactium doctor [--data-dir <dir>] [--rebuild]",
    "  pactium verify-envelope <file.json>",
    "  pactium verify-bundle <file.json>",
    "  pactium serve [--host 127.0.0.1] [--port 8787] [--data-dir <dir>] [--in-memory]"
  ].join("\n");
}

async function main() {
  const [command, ...rest] = process.argv.slice(2);
  if (!command || command === "--help" || command === "-h") {
    process.stdout.write(`${usage()}\n`);
    return;
  }
  if (command === "--version" || command === "-v") {
    process.stdout.write(`${PACTIUM_PACKAGE_VERSION}\n`);
    return;
  }

  const { values, positionals } = parseArgs({
    args: rest,
    allowPositionals: true,
    options: {
      "data-dir": { type: "string" },
      "in-memory": { type: "boolean", default: false },
      rebuild: { type: "boolean", default: false },
      host: { type: "string", default: "127.0.0.1" },
      port: { type: "string", default: "8787" }
    }
  });

  if (command === "verify-envelope") {
    const target = positionals[0];
    if (!target) throw new Error("verify-envelope requires a JSON file path.");
    const parsed = JSON.parse(await fs.readFile(path.resolve(target), "utf8"));
    const result = await verifyProofEnvelope(parsed);
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    if (!result.ok) process.exitCode = 1;
    return;
  }

  if (command === "verify-bundle") {
    const target = positionals[0];
    if (!target) throw new Error("verify-bundle requires a JSON file path.");
    const parsed = JSON.parse(await fs.readFile(path.resolve(target), "utf8"));
    const result = await verifyProofBundle(parsed);
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    if (!result.ok) process.exitCode = 1;
    return;
  }

  if (command === "serve") {
    const started = await startPactiumHttpServer({
      host: values.host,
      port: Number(values.port),
      dataDir: values["data-dir"],
      inMemory: values["in-memory"]
    });
    process.stdout.write(`${JSON.stringify({ ok: true, protocol: started.protocol, url: started.url })}\n`);
    return;
  }

  const storage = values["in-memory"]
    ? undefined
    : createNodeSqliteStoragePort({ dataDir: values["data-dir"] || path.resolve(".pactium-data") });
  const pactium = createPactium({ storage });
  try {
    if (command === "catalog") {
      process.stdout.write(`${JSON.stringify(await pactium.protocolCatalog(), null, 2)}\n`);
      return;
    }
    if (command === "doctor") {
      const result = await pactium.doctor({ rebuild: values.rebuild });
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
      if (!result.ok) process.exitCode = 1;
      return;
    }
    throw new Error(`Unknown pactium command: ${command}`);
  } finally {
    await pactium.close();
  }
}

main().catch((error) => {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
});
