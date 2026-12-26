import { MAX_ENVELOPE_SIGNATURES } from "../protocol/constants.js";
import type {
  BlindCommitmentPolicyConfig,
  EligibleSigner,
  ProofPolicyConfig,
  QuorumPolicyConfig,
  SnapshotPolicyConfig
} from "../protocol/types.js";

export class ProofPolicyError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "ProofPolicyError";
    this.code = code;
  }
}

export function validateProofPolicyConfig(policy: ProofPolicyConfig): ProofPolicyConfig {
  if (!policy || typeof policy !== "object") {
    throw new ProofPolicyError("policy_missing", "ProofPolicyConfig must be an object.");
  }
  if (typeof policy.policyId !== "string" || policy.policyId.trim().length === 0) {
    throw new ProofPolicyError("policy_id_invalid", "ProofPolicyConfig.policyId must be a non-empty string.");
  }
  if (policy.payloadMode !== "blind_commitment" && policy.payloadMode !== "structured_fact") {
    throw new ProofPolicyError(
      "policy_payload_mode_invalid",
      `Unsupported payloadMode: ${String(policy.payloadMode)}`
    );
  }
  if (policy.topologyMode !== "hash_dag" && policy.topologyMode !== "linear") {
    throw new ProofPolicyError(
      "policy_topology_mode_invalid",
      `Unsupported topologyMode: ${String(policy.topologyMode)}`
    );
  }

  const qp = policy.quorumPolicy;
  if (!qp || typeof qp !== "object") {
    throw new ProofPolicyError("policy_quorum_missing", "ProofPolicyConfig.quorumPolicy is required.");
  }
  if (qp.mode !== "single" && qp.mode !== "roles" && qp.mode !== "threshold") {
    throw new ProofPolicyError("policy_quorum_mode_invalid", `Unsupported quorumPolicy.mode: ${String(qp.mode)}`);
  }
  if (!Number.isSafeInteger(qp.minSigners) || qp.minSigners < 1) {
    throw new ProofPolicyError("policy_quorum_min_signers_invalid", "quorumPolicy.minSigners must be >= 1.");
  }
  if (!Array.isArray(qp.eligibleSigners)) {
    throw new ProofPolicyError("policy_eligible_signers_invalid", "quorumPolicy.eligibleSigners must be an array.");
  }
  if (qp.maxSignatures !== undefined) {
    if (!Number.isSafeInteger(qp.maxSignatures) || qp.maxSignatures < 1 || qp.maxSignatures > MAX_ENVELOPE_SIGNATURES) {
      throw new ProofPolicyError(
        "policy_max_signatures_invalid",
        `quorumPolicy.maxSignatures must be between 1 and ${MAX_ENVELOPE_SIGNATURES}.`
      );
    }
  }
  if (qp.mode === "roles" && (!Array.isArray(qp.requiredRoles) || qp.requiredRoles.length === 0)) {
    throw new ProofPolicyError(
      "policy_required_roles_missing",
      "quorumPolicy.requiredRoles must be non-empty when mode is 'roles'."
    );
  }

  if (policy.payloadMode === "blind_commitment") {
    const bc = policy.blindCommitment;
    if (!bc || !Number.isSafeInteger(bc.maxPayloadBytes) || bc.maxPayloadBytes < 1) {
      throw new ProofPolicyError(
        "policy_blind_bounds_invalid",
        "blindCommitment.maxPayloadBytes must be a positive integer when payloadMode is 'blind_commitment'."
      );
    }
    const minBytes = bc.minPayloadBytes ?? 0;
    if (!Number.isSafeInteger(minBytes) || minBytes < 0 || minBytes > bc.maxPayloadBytes) {
      throw new ProofPolicyError(
        "policy_blind_bounds_invalid",
        "blindCommitment.minPayloadBytes must be in [0, maxPayloadBytes]."
      );
    }
  }

  const sp = policy.snapshotPolicy;
  if (!sp || typeof sp !== "object" || typeof sp.enabled !== "boolean") {
    throw new ProofPolicyError("policy_snapshot_invalid", "ProofPolicyConfig.snapshotPolicy is required.");
  }
  return policy;
}

export function createStructuredFactPolicy(options: {
  readonly policyId?: string;
  readonly topologyMode?: "hash_dag" | "linear";
  readonly quorumPolicy?: Partial<QuorumPolicyConfig> & {
    readonly eligibleSigners?: readonly EligibleSigner[];
  };
  readonly snapshotPolicy?: Partial<SnapshotPolicyConfig>;
} = {}): ProofPolicyConfig {
  return validateProofPolicyConfig({
    policyId: options.policyId ?? "pactium.policy.structured-fact.default",
    payloadMode: "structured_fact",
    topologyMode: options.topologyMode ?? "linear",
    quorumPolicy: {
      mode: options.quorumPolicy?.mode ?? "single",
      minSigners: options.quorumPolicy?.minSigners ?? 1,
      requiredRoles: options.quorumPolicy?.requiredRoles,
      eligibleSigners: options.quorumPolicy?.eligibleSigners ?? [],
      maxSignatures: options.quorumPolicy?.maxSignatures ?? MAX_ENVELOPE_SIGNATURES,
      requireAllEntriesPinned: options.quorumPolicy?.requireAllEntriesPinned ?? true
    },
    snapshotPolicy: {
      enabled: options.snapshotPolicy?.enabled ?? true,
      maxDeltasBeforeCompaction: options.snapshotPolicy?.maxDeltasBeforeCompaction ?? 1024,
      requireConsistencyProof: options.snapshotPolicy?.requireConsistencyProof ?? true,
      requireQuorumSignature: options.snapshotPolicy?.requireQuorumSignature ?? false,
      pruneIntermediateDeltas: options.snapshotPolicy?.pruneIntermediateDeltas ?? false
    }
  });
}

export function createBlindCommitmentPolicy(options: {
  readonly policyId?: string;
  readonly topologyMode?: "hash_dag" | "linear";
  readonly quorumPolicy: QuorumPolicyConfig;
  readonly blindCommitment?: Partial<BlindCommitmentPolicyConfig>;
  readonly snapshotPolicy?: Partial<SnapshotPolicyConfig>;
}): ProofPolicyConfig {
  return validateProofPolicyConfig({
    policyId: options.policyId ?? "pactium.policy.blind-commitment.default",
    payloadMode: "blind_commitment",
    topologyMode: options.topologyMode ?? "hash_dag",
    quorumPolicy: options.quorumPolicy,
    blindCommitment: {
      maxPayloadBytes: options.blindCommitment?.maxPayloadBytes ?? 1_048_576,
      minPayloadBytes: options.blindCommitment?.minPayloadBytes ?? 1,
      requireEpochBlindToken: options.blindCommitment?.requireEpochBlindToken ?? true,
      requireQuorumOnEpochAdvance: options.blindCommitment?.requireQuorumOnEpochAdvance ?? true
    },
    snapshotPolicy: {
      enabled: options.snapshotPolicy?.enabled ?? true,
      maxDeltasBeforeCompaction: options.snapshotPolicy?.maxDeltasBeforeCompaction ?? 512,
      requireConsistencyProof: options.snapshotPolicy?.requireConsistencyProof ?? true,
      requireQuorumSignature: options.snapshotPolicy?.requireQuorumSignature ?? true,
      pruneIntermediateDeltas: options.snapshotPolicy?.pruneIntermediateDeltas ?? true
    }
  });
}
