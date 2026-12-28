import { PACTIUM_PROTOCOL } from "../protocol/constants.js";
import type { PactiumRecord, PactiumVerificationFailure } from "../protocol/types.js";
import { asRecord, safeText } from "../shared/records.js";

export class PactiumLifecycleError extends Error {
  readonly code: string;
  readonly details: PactiumRecord;

  constructor(code: string, message: string, details: PactiumRecord = {}) {
    super(message);
    this.name = "PactiumLifecycleError";
    this.code = code;
    this.details = details;
  }
}

export function createVerificationFailure(input: PactiumRecord = {}): PactiumVerificationFailure {
  const record = asRecord(input);
  const failure: PactiumVerificationFailure = {
    protocol: PACTIUM_PROTOCOL,
    layer: safeText(record["layer"], "verification"),
    code: safeText(record["code"], "verification_failed"),
    severity: safeText(record["severity"], "error"),
    message: safeText(record["message"]),
    evidenceRef: safeText(record["evidenceRef"]),
    repairable: Boolean(record["repairable"]),
    details: asRecord(record["details"])
  };
  return failure;
}
