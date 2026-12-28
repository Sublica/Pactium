import { PACTIUM_PROTOCOL } from "../protocol/constants.js";
import { createId } from "../protocol/hashing.js";
import type { PactiumRecord } from "../protocol/types.js";
import { asArray, asRecord } from "../shared/records.js";

const RESUME_OPEN_INTENT_CODES = new Set(["intent_missing", "open_intent_abandoned"]);

const PROOF_MATERIAL_CODES = new Set([
  "missing_bundle_block",
  "missing_extension_material",
  "missing_ledger_fact_material",
  "missing_ledger_proof",
  "missing_proof_material",
  "missing_proof_verifier",
  "missing_required_proof",
  "critical_extension_not_found",
  "dag_missing_parent",
  "snapshot_delta_inclusion_missing"
]);

const HOST_EVIDENCE_CODES = new Set([
  "bad_evidence_hash",
  "bad_signature",
  "signature_invalid",
  "quorum_threshold_not_met",
  "quorum_required_role_missing",
  "blind_token_invalid",
  "blind_token_missing",
  "signer_revoked",
  "signer_unpinned",
  "evidence_missing",
  "host_evidence_missing",
  "untrusted_verification"
]);

const CONFLICT_CODES = new Set([
  "idempotency_conflict",
  "ledger_head_conflict",
  "terminal_outcome_exists",
  "dag_linear_fork_detected",
  "dag_split_view_detected",
  "dag_equivocation_detected"
]);

const DERIVED_INDEX_CODES = new Set([
  "bad_index",
  "bad_ledger_consistency",
  "commit_check_failed",
  "derived_index_missing",
  "derived_root_mismatch",
  "head_compact_range_mismatch",
  "incomplete_commit",
  "ledger_consistency_check_failed",
  "ledger_leaf_check_failed",
  "ledger_replay_failed",
  "missing_index_root",
  "snapshot_consistency_proof_invalid",
  "snapshot_transition_hash_mismatch",
  "state_rebuild_incomplete"
]);

const DERIVED_INDEX_LAYERS = new Set([
  "checkpoint",
  "ledger",
  "proof-registry",
  "rebuild",
  "snapshot",
  "workspace-projection"
]);

export function createRepairPlanner() {
  function actionForFailure(failure: PactiumRecord): string {
    const code = String(failure["code"] || "");
    const layer = String(failure["layer"] || "");
    if (RESUME_OPEN_INTENT_CODES.has(code)) return "resume-open-intent";
    if (PROOF_MATERIAL_CODES.has(code)) return "restore-missing-proof-material";
    if (HOST_EVIDENCE_CODES.has(code)) return "request-host-evidence";
    if (CONFLICT_CODES.has(code)) return "manual-conflict-resolution";
    if (DERIVED_INDEX_CODES.has(code) || DERIVED_INDEX_LAYERS.has(layer)) return "rebuild-derived-index";
    if (code === "unsupported_critical_extension") return "install-verifier-support";
    return "manual-investigation";
  }

  function plan(failures: readonly PactiumRecord[] = []) {
    return {
      protocol: PACTIUM_PROTOCOL,
      planner: "pactium.v1.repair-planner",
      tasks: asArray<PactiumRecord>(failures).map((failure, index) => ({
        taskId: createId("repair_task", { index, failure }),
        action: actionForFailure(asRecord(failure)),
        layer: String(failure["layer"] || "unknown"),
        evidenceRef: String(failure["evidenceRef"] || ""),
        deterministic: true,
        inventsFacts: false,
        recordsRepairFact: false
      }))
    };
  }

  function planRecovery(input: {
    readonly cursor?: PactiumRecord | null;
    readonly failures?: readonly PactiumRecord[];
    readonly lifecycleState?: PactiumRecord;
  } = {}) {
    const cursor = input.cursor ?? null;
    const lifecycleState = asRecord(input.lifecycleState);
    const base = plan(input.failures ?? []);
    const tasks: PactiumRecord[] = [...base.tasks];
    if (cursor && cursor["scope"]) {
      tasks.push({
        taskId: createId("repair_task", { cursor, lifecycleState, kind: "cursor-recovery" }),
        action: "resume-open-intent",
        layer: "recovery",
        evidenceRef: String(cursor["cursorId"] || ""),
        deterministic: true,
        inventsFacts: false,
        recordsRepairFact: false,
        cursor
      });
    }
    return {
      ...base,
      recoveryPlanType: "pactium.recovery-plan",
      cursor,
      lifecycleState,
      tasks
    };
  }

  return Object.freeze({ protocol: PACTIUM_PROTOCOL, plan, planRecovery });
}
