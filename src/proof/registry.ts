import { verifyIndexProof } from "../index-engine/snapshot-merkle-index.js";
import { verifyLedgerConsistencyProof, verifyLedgerInclusionProof } from "../ledger/transparency-log.js";
import { PACTIUM_PROTOCOL, PACTIUM_PROOF_TYPES } from "../protocol/constants.js";
import type { LedgerConsistencyProof, LedgerInclusionProof, PactiumRecord } from "../protocol/types.js";
import { asRecord } from "../shared/records.js";

export type ProofVerifierFn = (proof: PactiumRecord, context?: PactiumRecord) => boolean;

function isInclusion(value: PactiumRecord): value is PactiumRecord & LedgerInclusionProof {
  return value?.["protocol"] === PACTIUM_PROTOCOL && value["proofType"] === PACTIUM_PROOF_TYPES.ledgerInclusion
    && Number.isSafeInteger(value["index"]) && Number.isSafeInteger(value["treeSize"])
    && typeof value["leafHash"] === "string" && typeof value["rootHash"] === "string"
    && Array.isArray(value["auditPath"]);
}

function isConsistency(value: PactiumRecord): value is PactiumRecord & LedgerConsistencyProof {
  return value?.["protocol"] === PACTIUM_PROTOCOL && value["proofType"] === PACTIUM_PROOF_TYPES.ledgerConsistency
    && Number.isSafeInteger(value["firstSize"]) && Number.isSafeInteger(value["secondSize"])
    && typeof value["firstRootHash"] === "string" && typeof value["secondRootHash"] === "string"
    && Array.isArray(value["consistencyPath"]);
}

export function createDefaultProofVerifierRegistry(
  extraVerifiers: Record<string, ProofVerifierFn> = {}
): Map<string, ProofVerifierFn> {
  const entries: Array<[string, ProofVerifierFn]> = [
    [
      PACTIUM_PROOF_TYPES.ledgerInclusion,
      (proof, context = {}) =>
        isInclusion(proof) && verifyLedgerInclusionProof({ head: asRecord(context["head"]), proof })
    ],
    [
      PACTIUM_PROOF_TYPES.ledgerConsistency,
      (proof, context = {}) =>
        isConsistency(proof) && verifyLedgerConsistencyProof({
          oldHead: asRecord(context["oldHead"]) as { size: number; rootHash: string },
          newHead: asRecord(context["newHead"]) as { size: number; rootHash: string },
          proof
        })
    ],
    [PACTIUM_PROOF_TYPES.indexMembership, (proof, context) =>
      proof?.["proofType"] === PACTIUM_PROOF_TYPES.indexMembership && verifyIndexProof(proof, context)],
    [PACTIUM_PROOF_TYPES.indexMembershipMultiproof, (proof, context) =>
      proof?.["proofType"] === PACTIUM_PROOF_TYPES.indexMembershipMultiproof && verifyIndexProof(proof, context)],
    [PACTIUM_PROOF_TYPES.indexRange, (proof, context) =>
      proof?.["proofType"] === PACTIUM_PROOF_TYPES.indexRange && verifyIndexProof(proof, context)],
    [PACTIUM_PROOF_TYPES.indexNonMembership, (proof, context) =>
      proof?.["proofType"] === PACTIUM_PROOF_TYPES.indexNonMembership && verifyIndexProof(proof, context)],
    ...Object.entries(extraVerifiers)
  ];
  return new Map(entries);
}
