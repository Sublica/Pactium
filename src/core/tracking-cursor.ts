import { PACTIUM_PROTOCOL, PACTIUM_SCHEMA_VERSION } from "../protocol/constants.js";
import { createId } from "../protocol/hashing.js";
import type { PactiumRecord } from "../protocol/types.js";
import { asArray, asRecord, safeText } from "../shared/records.js";

const CURSOR_SCOPES = new Set(["ledger", "workspace"]);

function normalizedScope(scope: unknown): "ledger" | "workspace" {
  return CURSOR_SCOPES.has(String(scope)) ? (String(scope) as "ledger" | "workspace") : "ledger";
}

function normalizedPosition(position: unknown): number {
  const value = Number(position || 0);
  return Number.isInteger(value) && value >= 0 ? value : 0;
}

export function createTrackingCursor(input: PactiumRecord = {}) {
  const cursorScope = normalizedScope(input["scope"]);
  const cursorPosition = normalizedPosition(input["position"]);
  const payload = {
    protocol: PACTIUM_PROTOCOL,
    schema: PACTIUM_SCHEMA_VERSION,
    cursorType: "pactium.tracking-cursor",
    scope: cursorScope,
    workspaceId: cursorScope === "workspace" ? safeText(input["workspaceId"], "default") : "",
    position: cursorPosition,
    gaps: [
      ...new Set(
        asArray(input["gaps"])
          .map(Number)
          .filter((gap) => Number.isInteger(gap) && gap >= 0 && gap < cursorPosition)
      )
    ].sort((left, right) => left - right),
    headRef: safeText(input["headRef"]),
    orderRoot: safeText(input["orderRoot"])
  };
  return {
    ...payload,
    cursorId: createId("tracking_cursor", payload)
  };
}

export function samePositionAs(left: PactiumRecord, right: PactiumRecord): boolean {
  return (
    left?.["scope"] === right?.["scope"] &&
    safeText(left?.["workspaceId"]) === safeText(right?.["workspaceId"]) &&
    Number(left?.["position"] || 0) === Number(right?.["position"] || 0)
  );
}

export function covers(cursor: PactiumRecord, position: number): boolean {
  const target = Number(position || 0);
  const gaps = asArray(cursor?.["gaps"]).map(Number);
  let low = 0;
  let high = gaps.length - 1;
  while (low <= high) {
    const middle = (low + high) >>> 1;
    if (gaps[middle] === target) return false;
    if (gaps[middle]! < target) low = middle + 1;
    else high = middle - 1;
  }
  return Number.isInteger(target) && target >= 0 && Number(cursor?.["position"] || 0) > target;
}

export function advanceTo(
  cursor: PactiumRecord,
  position: number,
  options: { readonly gaps?: readonly number[]; readonly headRef?: string; readonly orderRoot?: string } = {}
) {
  const target = Number(position || 0);
  const current = Number(cursor?.["position"] || 0);
  const gaps = new Set(asArray(cursor?.["gaps"]).map(Number));
  for (let index = current; index < target; index += 1) {
    if (options.gaps?.includes(index)) gaps.add(index);
  }
  gaps.delete(target);
  return createTrackingCursor({
    scope: cursor?.["scope"] || "ledger",
    workspaceId: cursor?.["workspaceId"] || "",
    position: Math.max(current, target),
    gaps: [...gaps],
    headRef: options.headRef || cursor?.["headRef"] || "",
    orderRoot: options.orderRoot || cursor?.["orderRoot"] || ""
  });
}

export function verifyTrackingCursor(
  cursor: PactiumRecord,
  context: { readonly head?: PactiumRecord; readonly orderRoot?: string } = {}
): boolean {
  const rawCursor: unknown = cursor;
  if (!rawCursor || typeof rawCursor !== "object" || Array.isArray(rawCursor)) {
    return false;
  }
  const head = asRecord(context.head);
  const orderRoot = safeText(context.orderRoot);
  if (cursor["protocol"] !== PACTIUM_PROTOCOL || cursor["cursorType"] !== "pactium.tracking-cursor") {
    return false;
  }
  if (!CURSOR_SCOPES.has(String(cursor["scope"]))) return false;
  if (!Number.isInteger(Number(cursor["position"])) || Number(cursor["position"]) < 0) return false;
  if (
    cursor["headRef"] &&
    cursor["headRef"] !== head["headId"] &&
    cursor["headRef"] !== head["root"] &&
    cursor["headRef"] !== head["rootHash"]
  ) {
    return false;
  }
  if (cursor["scope"] === "workspace" && cursor["orderRoot"] && orderRoot && cursor["orderRoot"] !== orderRoot) {
    return false;
  }
  const normalized = createTrackingCursor(cursor);
  return (
    normalized.cursorId === cursor["cursorId"] &&
    normalized.scope === cursor["scope"] &&
    normalized.workspaceId === (cursor["workspaceId"] || "") &&
    normalized.position === Number(cursor["position"]) &&
    JSON.stringify(normalized.gaps) === JSON.stringify(asArray(cursor["gaps"]))
  );
}
