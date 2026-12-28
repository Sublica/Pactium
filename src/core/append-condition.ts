import { normalizeCanonicalValue } from "../canonical/jcs.js";
import { PACTIUM_PROTOCOL, PACTIUM_SCHEMA_VERSION } from "../protocol/constants.js";
import { createId, protocolHash } from "../protocol/hashing.js";
import type { PactiumRecord } from "../protocol/types.js";
import { asArray, asRecord, nowIso, safeText } from "../shared/records.js";
import { PactiumLifecycleError } from "../verification/failure.js";

export function createAppendCondition(input: PactiumRecord = {}) {
  const payload = {
    protocol: PACTIUM_PROTOCOL,
    schema: PACTIUM_SCHEMA_VERSION,
    conditionType: "pactium.append-condition",
    workspaceId: safeText(input["workspaceId"], "default"),
    requiredLedgerHead: safeText(input["requiredLedgerHead"] || input["ledgerHead"]),
    requiredWorkspaceOrderRoot: safeText(input["requiredWorkspaceOrderRoot"] || input["workspaceOrderRoot"]),
    requiredWorkspaceMembershipRoot: safeText(
      input["requiredWorkspaceMembershipRoot"] || input["workspaceMembershipRoot"]
    ),
    requiredOpenIntentState: normalizeCanonicalValue(asRecord(input["requiredOpenIntentState"])),
    requiredOutcomeState: normalizeCanonicalValue(asRecord(input["requiredOutcomeState"])),
    expectedCausalityRefs: asArray(input["expectedCausalityRefs"]).map(String),
    allowMissingCausalityRefs: input["allowMissingCausalityRefs"] === true,
    createdAt: safeText(input["createdAt"]) || nowIso()
  };
  return {
    ...payload,
    conditionId: createId("append_condition", payload),
    conditionHash: protocolHash("append.condition", payload)
  };
}

function requiredStateMatches(required: unknown, actual: PactiumRecord): boolean {
  const state = asRecord(required);
  if (Object.keys(state).length === 0) return true;
  if (typeof state["exists"] === "boolean" && actual["exists"] !== state["exists"]) return false;
  if (state["intentId"] && actual["intentId"] !== state["intentId"]) return false;
  if (state["outcomeId"] && actual["outcomeId"] !== state["outcomeId"]) return false;
  return true;
}

export async function assertAppendCondition(
  condition: PactiumRecord | null | undefined,
  context: {
    readonly phase?: "intent" | "outcome" | string;
    readonly currentHead?: PactiumRecord;
    readonly workspace?: PactiumRecord;
    readonly openIntentState?: PactiumRecord | null;
    readonly outcomeState?: PactiumRecord | null;
    readonly knownCausalityRefs?: ReadonlySet<string>;
    readonly hasCausalityRef?: ((ref: string) => boolean | Promise<boolean>) | null;
  } = {}
): Promise<boolean> {
  if (!condition) return true;
  const phase = context.phase ?? "intent";
  const currentHead = asRecord(context.currentHead);
  const workspace = asRecord(context.workspace);
  const knownCausalityRefs = context.knownCausalityRefs ?? new Set<string>();

  if (
    condition["requiredLedgerHead"] &&
    condition["requiredLedgerHead"] !== currentHead["headId"] &&
    condition["requiredLedgerHead"] !== currentHead["root"] &&
    condition["requiredLedgerHead"] !== currentHead["rootHash"]
  ) {
    throw new PactiumLifecycleError("ledger_head_conflict", "Append condition required a different Ledger head.", {
      requiredLedgerHead: condition["requiredLedgerHead"],
      currentHeadId: currentHead["headId"] || "",
      currentRoot: currentHead["root"] || "",
      currentRootHash: currentHead["rootHash"] || ""
    });
  }
  if (condition["requiredWorkspaceOrderRoot"] && condition["requiredWorkspaceOrderRoot"] !== workspace["orderRoot"]) {
    throw new PactiumLifecycleError(
      "workspace_order_root_conflict",
      "Append condition required a different workspace order root.",
      {
        requiredWorkspaceOrderRoot: condition["requiredWorkspaceOrderRoot"],
        currentWorkspaceOrderRoot: workspace["orderRoot"] || ""
      }
    );
  }
  if (
    condition["requiredWorkspaceMembershipRoot"] &&
    condition["requiredWorkspaceMembershipRoot"] !== workspace["membershipRoot"]
  ) {
    throw new PactiumLifecycleError(
      "workspace_membership_root_conflict",
      "Append condition required a different workspace membership root.",
      {
        requiredWorkspaceMembershipRoot: condition["requiredWorkspaceMembershipRoot"],
        currentWorkspaceMembershipRoot: workspace["membershipRoot"] || ""
      }
    );
  }
  if (
    phase === "intent" &&
    context.openIntentState &&
    !requiredStateMatches(condition["requiredOpenIntentState"], context.openIntentState)
  ) {
    throw new PactiumLifecycleError(
      "open_intent_state_conflict",
      "Append condition required a different open-intent state.",
      { requiredOpenIntentState: condition["requiredOpenIntentState"], actual: context.openIntentState }
    );
  }
  if (
    phase === "outcome" &&
    context.outcomeState &&
    !requiredStateMatches(condition["requiredOutcomeState"], context.outcomeState)
  ) {
    throw new PactiumLifecycleError(
      "outcome_state_conflict",
      "Append condition required a different outcome state.",
      { requiredOutcomeState: condition["requiredOutcomeState"], actual: context.outcomeState }
    );
  }
  if (!condition["allowMissingCausalityRefs"]) {
    for (const ref of asArray<string>(condition["expectedCausalityRefs"])) {
      const known =
        knownCausalityRefs.has(ref) ||
        (typeof context.hasCausalityRef === "function" && (await context.hasCausalityRef(ref)));
      if (!known) {
        throw new PactiumLifecycleError(
          "unknown_causality_ref",
          "Append condition referenced unknown causality material.",
          { causalityRef: ref }
        );
      }
    }
  }
  return true;
}
