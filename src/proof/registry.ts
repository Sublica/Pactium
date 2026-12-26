import { verifyIndexProof } from "../index-engine/snapshot-merkle-index.js";
import { verifyLedgerConsistencyProof, verifyLedgerInclusionProof } from "../ledger/transparency-log.js";
import { PACTIUM_PROOF_TYPES } from "../protocol/constants.js";
import type { LedgerConsistencyProof, LedgerInclusionProof, PactiumRecord } from "../protocol/types.js";
import { asRecord } from "../shared/records.js";

export type ProofVerifierFn = (proof: PactiumRecord, context?: PactiumRecord) => boolean;

export function createDefaultProofVerifierRegistry(
  extraVerifiers: Record<string, ProofVerifierFn> = {}
): Map<string, ProofVerifierFn> {
  const entries: Array<[string, ProofVerifierFn]> = [
    [
      PACTIUM_PROOF_TYPES.ledgerInclusion,
      (proof, context = {}) =>
        verifyLedgerInclusionProof({
          head: asRecord(context.head),
          proof: proof as unknown as LedgerInclusionProof
        })
    ],
    [
      PACTIUM_PROOF_TYPES.ledgerConsistency,
      (proof, context = {}) =>
        verifyLedgerConsistencyProof({
          oldHead: asRecord(context.oldHead) as { size: number; rootHash: string },
          newHead: asRecord(context.newHead) as { size: number; rootHash: string },
          proof: proof as unknown as LedgerConsistencyProof
        })
    ],
    [PACTIUM_PROOF_TYPES.indexMembership, verifyIndexProof],
    [PACTIUM_PROOF_TYPES.indexMembershipMultiproof, verifyIndexProof],
    [PACTIUM_PROOF_TYPES.indexRange, verifyIndexProof],
    [PACTIUM_PROOF_TYPES.indexNonMembership, verifyIndexProof],
    ...Object.entries(extraVerifiers)
  ];
  return new Map(entries);
}
