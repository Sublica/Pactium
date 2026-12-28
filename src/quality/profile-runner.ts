import { createVerifiableIndexEngine } from "../index-engine/snapshot-merkle-index.js";
import { verifyProofBundle } from "../proof/bundle.js";
import { PACTIUM_PROTOCOL } from "../protocol/constants.js";
import { protocolHash } from "../protocol/hashing.js";
import type { PactiumCore, PactiumRecord } from "../protocol/types.js";
import { createMemoryStoragePort } from "../storage/memory.js";
import { createPactium } from "../core/pactium-core.js";

export async function runPactiumQualityGateProfile(options: {
  readonly profile: string;
  readonly operations?: number;
  readonly membershipProofs?: number;
  readonly nonMembershipProofs?: number;
  readonly requireDiff?: boolean;
  readonly progressInterval?: number;
  readonly onProgress?: ((event: PactiumRecord) => void) | null;
}) {
  const profile = String(options.profile || "api:operation-lifecycle");
  const operations = Math.max(1, Number(options.operations ?? 20));
  const startedAt = Date.now();
  const report = (completed: number) => {
    if (
      options.onProgress &&
      options.progressInterval &&
      completed % options.progressInterval === 0
    ) {
      options.onProgress({ profile, completed, total: operations });
    }
  };

  if (profile === "api:index-engine") {
    const storage = createMemoryStoragePort();
    const engine = createVerifiableIndexEngine({ storage, domain: "quality-index" });
    const entries = Array.from({ length: operations }, (_, i) => ({
      key: `k:${String(i).padStart(6, "0")}`,
      valueRef: `ref:${i}`,
      valueHash: protocolHash("block", { i })
    }));
    const idx = await engine.createIndex(entries);
    const memberCount = Math.min(operations, Number(options.membershipProofs ?? 20));
    for (let i = 0; i < memberCount; i += 1) {
      const p = await engine.prove(String(idx["root"]), entries[i]!.key);
      if (!engine.verifyProof(p)) throw new Error(`Membership proof failed at ${i}`);
    }
    const nonMemberCount = Number(options.nonMembershipProofs ?? 20);
    for (let i = 0; i < nonMemberCount; i += 1) {
      const p = await engine.prove(String(idx["root"]), `missing:${String(i).padStart(6, "0")}`);
      if (!engine.verifyProof(p)) throw new Error(`Non-membership proof failed at ${i}`);
    }
    if (options.requireDiff) {
      const updated = await engine.put(String(idx["root"]), "k:diff-added", { valueRef: "ref:diff" });
      const diff = await engine.diff(String(idx["root"]), String(updated["root"]));
      if (diff.length !== 1) throw new Error("Index diff failed.");
    }
    return { protocol: PACTIUM_PROTOCOL, profile, ok: true, operations, elapsedMs: Date.now() - startedAt };
  }

  const pactium: PactiumCore = createPactium({ storage: createMemoryStoragePort() });
  try {
    if (profile === "api:proof-bundle") {
      for (let i = 0; i < operations; i += 1) {
        const env = await pactium.recordOperation({
          operationId: `bundle-op-${i}`,
          workspaceId: "ws-bundle"
        });
        const bundle = await pactium.exportProofBundle(env);
        const res = await verifyProofBundle(bundle);
        if (!res.ok) throw new Error(`Bundle verification failed at ${i}`);
        report(i + 1);
      }
    } else if (profile === "api:recovery") {
      for (let i = 0; i < operations; i += 1) {
        const intent = await pactium.beginOperationIntent({
          operationId: `rec-op-${i}`,
          workspaceId: "ws-rec"
        });
        if (i % 2 === 0) {
          await pactium.appendOperationOutcome({
            intentId: intent.factId,
            status: "succeeded",
            workspaceId: "ws-rec"
          });
        }
        report(i + 1);
      }
      const doctor = await pactium.doctor({ rebuild: true });
      if (!doctor["ok"]) throw new Error("Recovery doctor check failed.");
    } else {
      for (let i = 0; i < operations; i += 1) {
        await pactium.recordOperation({
          operationId: `op-${i}`,
          workspaceId: "ws-lifecycle",
          stateMutations: [{ key: `item:${i}`, value: { seq: i } }]
        });
        report(i + 1);
      }
    }
    return { protocol: PACTIUM_PROTOCOL, profile, ok: true, operations, elapsedMs: Date.now() - startedAt };
  } finally {
    await pactium.close();
  }
}
