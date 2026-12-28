import { normalizeCanonicalValue } from "../canonical/jcs.js";
import { PACTIUM_PROTOCOL } from "../protocol/constants.js";
import { createId } from "../protocol/hashing.js";
import type { PactiumCore, PactiumRecord } from "../protocol/types.js";
import { asRecord } from "../shared/records.js";

export function createMaintenanceTaskEngine(options: { readonly pactium?: PactiumCore | null } = {}) {
  const pactium = options.pactium ?? null;

  function planTask(taskType: string, input: PactiumRecord = {}) {
    return {
      protocol: PACTIUM_PROTOCOL,
      taskId: createId("maintenance_task", { taskType, input }),
      taskType,
      input: normalizeCanonicalValue(input),
      scheduler: "host-owned",
      deterministic: true
    };
  }

  async function runTask(task: { readonly taskId: string; readonly taskType: string; readonly input?: unknown }) {
    if (task.taskType === "doctor" && pactium) {
      return {
        protocol: PACTIUM_PROTOCOL,
        taskId: task.taskId,
        ok: true,
        result: await pactium.doctor()
      };
    }
    if (task.taskType === "storage-gc" && pactium) {
      const input = asRecord(task.input);
      const pages = Number(input["reclaimPages"]);
      return {
        protocol: PACTIUM_PROTOCOL,
        taskId: task.taskId,
        ok: true,
        result: await pactium.compactStorage({
          dryRun: input["dryRun"] !== false,
          reclaimPages: Number.isSafeInteger(pages) ? Math.max(0, pages) : 0
        })
      };
    }
    return {
      protocol: PACTIUM_PROTOCOL,
      taskId: task.taskId,
      ok: true,
      result: {
        plannedOnly: !["doctor", "storage-gc"].includes(task.taskType),
        daemon: false
      }
    };
  }

  return Object.freeze({ protocol: PACTIUM_PROTOCOL, planTask, runTask });
}
