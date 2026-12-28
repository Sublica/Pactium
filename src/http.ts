import http from "node:http";

import { createPactium } from "./core/pactium-core.js";
import { verifyProofBundle } from "./proof/bundle.js";
import { verifyProofEnvelope } from "./proof/envelope.js";
import { PACTIUM_HTTP_MAX_BODY_BYTES, PACTIUM_HTTP_PROTOCOL } from "./protocol/constants.js";
import type {
  PactiumCore,
  PactiumProofBundle,
  PactiumProofEnvelope,
  PactiumRecord,
  ProofPolicyConfig
} from "./protocol/types.js";
import { createMemoryStoragePort } from "./storage/memory.js";
import { createNodeSqliteStoragePort } from "./storage/node-sqlite.js";

export { PACTIUM_HTTP_MAX_BODY_BYTES, PACTIUM_HTTP_PROTOCOL };

export interface PactiumHttpAuthorizeContext {
  readonly method: string;
  readonly pathname: string;
  readonly capability: string;
  readonly headers: http.IncomingHttpHeaders;
}

export type PactiumHttpAuthorizer = (
  ctx: PactiumHttpAuthorizeContext
) =>
  | boolean
  | { readonly allowed: boolean; readonly reason?: string; readonly statusCode?: number }
  | Promise<boolean | { readonly allowed: boolean; readonly reason?: string; readonly statusCode?: number }>;

export interface PactiumHttpServerOptions {
  readonly pactium?: PactiumCore | null;
  readonly policy?: ProofPolicyConfig;
  readonly dataDir?: string;
  readonly databasePath?: string;
  readonly inMemory?: boolean;
  readonly maxBodyBytes?: number;
  readonly enableMutations?: boolean;
  readonly authorize?: PactiumHttpAuthorizer | null;
}

export interface PactiumHttpServerStartOptions extends PactiumHttpServerOptions {
  readonly host?: string;
  readonly port?: number | string;
}

export interface PactiumHttpServerStartResult {
  readonly protocol: typeof PACTIUM_HTTP_PROTOCOL;
  readonly server: http.Server;
  close(): Promise<void>;
  readonly host: string;
  readonly port: number;
  readonly maxBodyBytes: number;
  readonly url: string;
}

async function readJsonBody(req: http.IncomingMessage, maxBytes: number): Promise<PactiumRecord> {
  const chunks: Uint8Array[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = typeof chunk === "string" ? new TextEncoder().encode(chunk) : new Uint8Array(chunk);
    total += buf.byteLength;
    if (total > maxBytes) {
      const err = new Error("Request body exceeds maxBodyBytes.") as Error & { statusCode?: number };
      err.statusCode = 413;
      throw err;
    }
    chunks.push(buf);
  }
  if (total === 0) return {};
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(merged)) as PactiumRecord;
}

function sendJson(res: http.ServerResponse, statusCode: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(payload)
  });
  res.end(payload);
}

const shutdown = new WeakMap<http.Server, Promise<void>>();

export function createPactiumHttpServer(options: PactiumHttpServerOptions = {}): http.Server {
  const ownedPactium = !options.pactium;
  const pactium =
    options.pactium ??
    createPactium({
      policy: options.policy,
      storage: options.inMemory
        ? createMemoryStoragePort()
        : createNodeSqliteStoragePort({
            dataDir: options.dataDir,
            databasePath: options.databasePath
          })
    });
  const maxBodyBytes = Math.max(1024, Number(options.maxBodyBytes ?? PACTIUM_HTTP_MAX_BODY_BYTES));
  const enableMutations = options.enableMutations === true;

  const server = http.createServer(async (req, res) => {
    try {
      const method = req.method || "GET";
      const parsedUrl = new URL(req.url || "/", "http://127.0.0.1");
      const pathname = parsedUrl.pathname;

      if (method === "GET" && pathname === "/health") {
        sendJson(res, 200, { ok: true, protocol: PACTIUM_HTTP_PROTOCOL });
        return;
      }
      if (method === "GET" && pathname === "/catalog") {
        sendJson(res, 200, await pactium.protocolCatalog());
        return;
      }
      if (method === "GET" && pathname === "/doctor") {
        sendJson(res, 200, await pactium.doctor());
        return;
      }
      if (method === "POST" && pathname === "/verify/envelope") {
        const body = await readJsonBody(req, maxBodyBytes);
        const result = await verifyProofEnvelope(body["envelope"] as PactiumProofEnvelope, body["options"] as PactiumRecord);
        sendJson(res, result.ok ? 200 : 422, result);
        return;
      }
      if (method === "POST" && pathname === "/verify/bundle") {
        const body = await readJsonBody(req, maxBodyBytes);
        const result = await verifyProofBundle(body["bundle"] as PactiumProofBundle, body["options"] as PactiumRecord);
        sendJson(res, result.ok ? 200 : 422, result);
        return;
      }

      if (method === "POST" && pathname === "/operations") {
        if (!enableMutations) {
          sendJson(res, 403, { ok: false, error: "mutations_disabled" });
          return;
        }
        if (typeof options.authorize === "function") {
          const decision = await options.authorize({
            method,
            pathname,
            capability: "operations.write",
            headers: req.headers
          });
          const allowed = typeof decision === "boolean" ? decision : decision?.allowed === true;
          if (!allowed) {
            const status = typeof decision === "object" && decision?.statusCode ? decision.statusCode : 403;
            sendJson(res, status, {
              ok: false,
              error: (typeof decision === "object" && decision?.reason) || "unauthorized"
            });
            return;
          }
        }
        const body = await readJsonBody(req, maxBodyBytes);
        const envelope = await pactium.recordOperation(body);
        sendJson(res, 200, { ok: true, envelope });
        return;
      }

      sendJson(res, 404, { ok: false, error: "not_found" });
    } catch (error) {
      const status =
        error && typeof error === "object" && "statusCode" in error
          ? Number((error as { statusCode: number }).statusCode)
          : 500;
      sendJson(res, status, {
        ok: false,
        error: error instanceof Error ? error.message : String(error)
      });
    }
  });

  if (ownedPactium) {
    server.on("close", () => {
      const closing = Promise.resolve().then(() => pactium.close());
      shutdown.set(server, closing);
      void closing.catch(() => process.emitWarning("Pactium storage shutdown failed"));
    });
  }

  return server;
}

export async function startPactiumHttpServer(
  options: PactiumHttpServerStartOptions = {}
): Promise<PactiumHttpServerStartResult> {
  const host = options.host ?? "127.0.0.1";
  const port = Number(options.port ?? 0);
  const maxBodyBytes = Math.max(1024, Number(options.maxBodyBytes ?? PACTIUM_HTTP_MAX_BODY_BYTES));
  const server = createPactiumHttpServer(options);

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      server.off("error", reject);
      resolve();
    });
  });

  let closing: Promise<void> | undefined;
  function close(): Promise<void> {
    closing ??= new Promise<void>((resolve, reject) => {
      server.close(error => error ? reject(error) : resolve());
    }).then(() => shutdown.get(server));
    return closing;
  }

  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  return {
    protocol: PACTIUM_HTTP_PROTOCOL,
    server,
    close,
    host,
    port: actualPort,
    maxBodyBytes,
    url: `http://${host}:${actualPort}`
  };
}
