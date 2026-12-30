import type {
  ENVELOPE_VERSION_V1,
  PACTIUM_CRYPTO_SUITE,
  PACTIUM_PROTOCOL,
  PACTIUM_SIGNATURE_ALGORITHM
} from "./constants.js";

export type PactiumCanonicalValue =
  | null
  | boolean
  | number
  | string
  | PactiumCanonicalValue[]
  | { [key: string]: PactiumCanonicalValue };

export type PactiumCborValue =
  | null
  | boolean
  | number
  | string
  | Uint8Array
  | PactiumCborValue[]
  | { [key: string]: PactiumCborValue };

export type PactiumRecord = Record<string, unknown>;

/* -------------------------------------------------------------------------- */
/* Parameterized ProofPolicyConfig Engine (100% Host-Neutral, Zero-I/O)       */
/* -------------------------------------------------------------------------- */

export type PayloadMode = "blind_commitment" | "structured_fact";
export type TopologyMode = "hash_dag" | "linear";
export type QuorumMode = "single" | "roles" | "threshold";

export interface EligibleSigner {
  readonly keyId: string;
  readonly alg: typeof PACTIUM_SIGNATURE_ALGORITHM;
  /** Strict RFC 4648 standard Base64 encoding of the 2,592-byte raw ML-DSA-87 public key. */
  readonly pubkey: string;
  readonly roles?: readonly string[];
  /** Optional ISO-8601 UTC start of validity window. */
  readonly validFrom?: string;
  /** Optional ISO-8601 UTC end of validity window. */
  readonly validTo?: string;
  /** Optional ISO-8601 UTC revocation timestamp (if present and at >= revokedAt, rejected). */
  readonly revokedAt?: string;
}

export interface QuorumPolicyConfig {
  readonly mode: QuorumMode;
  /** Minimum distinct valid pinned signers required (>= 1). */
  readonly minSigners: number;
  /** For "roles" (or combined with "threshold"), every listed role must be covered by a valid signer. */
  readonly requiredRoles?: readonly string[] | undefined;
  readonly eligibleSigners: readonly EligibleSigner[];
  /** Upper bound on signatures accepted in one envelope (default 64, range 1..64). */
  readonly maxSignatures?: number;
  /** When true (default), every signature entry in the envelope must resolve to an eligible signer. */
  readonly requireAllEntriesPinned?: boolean;
}

export interface BlindCommitmentPolicyConfig {
  /** Maximum allowed opaque payload byte length (>= 1). */
  readonly maxPayloadBytes: number;
  /** Minimum allowed opaque payload byte length (default 0). */
  readonly minPayloadBytes?: number;
  /** Require a valid epoch-derived blind membership write token on every blind commit (default true). */
  readonly requireEpochBlindToken?: boolean;
  /** Require quorum-signed SignedEnvelope on commits that advance the epoch (default true). */
  readonly requireQuorumOnEpochAdvance?: boolean;
}

export interface SnapshotPolicyConfig {
  readonly enabled: boolean;
  /** Advisory delta threshold before host triggers snapshot compaction. */
  readonly maxDeltasBeforeCompaction?: number;
  /** Verify RFC 6962 ledger consistency and delta Merkle proofs before accepting a snapshot. */
  readonly requireConsistencyProof: boolean;
  /** Verify quorumPolicy signatures on the SnapshotProof checkpoint envelope. */
  readonly requireQuorumSignature: boolean;
  /** When true, historical intermediate deltas may be pruned ONLY after snapshot proof verification succeeds. */
  readonly pruneIntermediateDeltas?: boolean;
}

export interface ProofPolicyConfig {
  readonly policyId: string;
  readonly payloadMode: PayloadMode;
  readonly topologyMode: TopologyMode;
  readonly quorumPolicy: QuorumPolicyConfig;
  readonly blindCommitment?: BlindCommitmentPolicyConfig;
  readonly snapshotPolicy: SnapshotPolicyConfig;
}

/* -------------------------------------------------------------------------- */
/* Post-Quantum SignedEnvelope & SignedReceipt (ML-DSA-87, pq-mldsa87-v1)     */
/* -------------------------------------------------------------------------- */

export interface EnvelopeSignatureEntry {
  readonly alg: typeof PACTIUM_SIGNATURE_ALGORITHM;
  readonly keyId: string;
  /** Strict RFC 4648 Base64 raw ML-DSA-87 public key (2,592 bytes). */
  readonly pubkey: string;
  /** Strict RFC 4648 Base64 raw ML-DSA-87 signature (4,627 bytes). */
  readonly sig: string;
}

export interface SignedEnvelopeBase {
  readonly v: typeof ENVELOPE_VERSION_V1;
  readonly cryptoSuite: typeof PACTIUM_CRYPTO_SUITE;
}

export type SignedEnvelope<TCore extends object = Record<string, unknown>> =
  Readonly<TCore> &
  SignedEnvelopeBase & {
    readonly signatures: readonly EnvelopeSignatureEntry[];
  };

export interface SignedReceiptCore extends SignedEnvelopeBase {
  readonly kind: string;
  readonly receiptId: string;
  readonly issuedAt: string;
  readonly expiresAt?: string;
  readonly subject: PactiumCanonicalValue;
  readonly claims: Readonly<Record<string, PactiumCanonicalValue>>;
}

export type SignedReceipt = SignedEnvelope<SignedReceiptCore>;

export interface VerifiedSignatureMatch {
  readonly alg: typeof PACTIUM_SIGNATURE_ALGORITHM;
  readonly keyId: string;
  readonly publicKeyBytes: Uint8Array;
  readonly roles: readonly string[];
}

export type SignedEnvelopeVerificationResult =
  | {
      readonly ok: true;
      readonly cryptoSuite: typeof PACTIUM_CRYPTO_SUITE;
      readonly core: Readonly<Record<string, PactiumCanonicalValue>>;
      readonly canonicalCoreJson: string;
      readonly signingInput: Uint8Array;
      readonly verifiedSignatures: readonly VerifiedSignatureMatch[];
    }
  | {
      readonly ok: false;
      readonly code: string;
      readonly reason: string;
    };

export type QuorumVerificationResult =
  | {
      readonly ok: true;
      readonly mode: QuorumMode;
      readonly satisfiedSigners: readonly VerifiedSignatureMatch[];
      readonly satisfiedRoles: readonly string[];
      readonly core: Readonly<Record<string, PactiumCanonicalValue>>;
      readonly canonicalCoreJson: string;
    }
  | {
      readonly ok: false;
      readonly code: string;
      readonly reason: string;
    };

export interface MlDsa87KeyPair {
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
}

/* -------------------------------------------------------------------------- */
/* MPC Shamir GF(256) Secret-Sharing & Epoch Blind Write Tokens               */
/* -------------------------------------------------------------------------- */

export interface ShamirShare {
  /** 1-based share evaluation coordinate in 1..255. */
  readonly index: number;
  readonly threshold: number;
  readonly totalShares: number;
  /** Strict RFC 4648 Base64 encoded share bytes (same length as secret). */
  readonly valueBase64: string;
  /** Strict RFC 4648 Base64 encoded 32-byte commitment salt. */
  readonly saltBase64: string;
  /** Domain-separated commitment digest: protocolHash("mpc.shamir.share", ...). */
  readonly commitment: string;
  /** RFC 6962 inclusion proof binding this share's commitment into commitmentRoot. */
  readonly inclusionProof: LedgerInclusionProof;
}

export interface ShamirSplitResult {
  readonly protocol: typeof PACTIUM_PROTOCOL;
  readonly field: "gf256-0x11b";
  readonly threshold: number;
  readonly totalShares: number;
  readonly secretLength: number;
  /** RFC 6962 Merkle root over the ordered share commitment digests. */
  readonly commitmentRoot: string;
  /** Salted secret commitment digest binding the reconstructed secret without revealing it. */
  readonly secretCommitment: string;
  readonly secretSaltBase64: string;
  readonly shares: readonly ShamirShare[];
}

export interface BlindWriteToken {
  readonly v: typeof ENVELOPE_VERSION_V1;
  readonly ledgerId: string;
  readonly epoch: number;
  readonly stateRoot: string;
  readonly payloadCid: string;
  readonly nonce: string;
  /** Lowercase 64-char hex HMAC-SHA256 tag. */
  readonly mac: string;
}

export type BlindTokenVerificationResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly code: string; readonly reason: string };

/* -------------------------------------------------------------------------- */
/* Hash-DAG & Blind Commitments                                               */
/* -------------------------------------------------------------------------- */

export interface BlindCommitCore {
  readonly protocol: typeof PACTIUM_PROTOCOL;
  readonly kind: "pactium.blind-commit";
  readonly ledgerId: string;
  readonly epoch: number;
  readonly seq: number;
  /** Sorted unique parent commitHashes ("sha256:<hex>"). Empty ONLY for genesis (epoch=0, seq=0). */
  readonly parentHashes: readonly string[];
  /** Content identifier of opaque encrypted payload ("cid:sha256:<hex>"). */
  readonly payloadCid: string;
  /** Byte length of opaque encrypted payload, validated against policy bounds. */
  readonly payloadBytes: number;
  /** Client-computed opaque state root commitment ("sha256:<hex>"). */
  readonly stateRoot: string;
  readonly createdAt: string;
}

export interface BlindCommit extends BlindCommitCore {
  readonly commitId: string;
  readonly commitHash: string;
  readonly blindToken?: BlindWriteToken;
  readonly envelope?: SignedEnvelope<Record<string, PactiumCanonicalValue>>;
}

export interface DagEquivocationFinding {
  readonly code:
    | "dag_commit_hash_mismatch"
    | "dag_missing_parent"
    | "dag_cycle_detected"
    | "dag_unsorted_or_duplicate_parents"
    | "dag_epoch_regression"
    | "dag_seq_regression"
    | "dag_linear_fork_detected"
    | "dag_linear_parent_count_invalid"
    | "dag_split_view_detected"
    | "dag_missing_trusted_ancestor"
    | "dag_equivocation_detected";
  readonly message: string;
  readonly commitHash?: string | undefined;
  readonly relatedCommitHash?: string;
}

export interface DagConsistencyResult {
  readonly ok: boolean;
  readonly topologyMode: TopologyMode;
  readonly heads: readonly string[];
  readonly findings: readonly DagEquivocationFinding[];
}

export interface DagCompactionPlanResult {
  readonly ok: boolean;
  readonly prunedCommitHashes: readonly string[];
  readonly remainingCommitCount: number;
  readonly heads: readonly string[];
  readonly compactedAnchors: readonly string[];
  readonly failures: readonly PactiumVerificationFailure[];
}

/* -------------------------------------------------------------------------- */
/* Verifiable Snapshot Compaction                                             */
/* -------------------------------------------------------------------------- */

export interface SnapshotDeltaEntry {
  readonly commitHash: string;
  readonly payloadCid: string;
  readonly seq: number;
  readonly epoch: number;
}

export interface SnapshotTransitionCore extends SignedEnvelopeBase {
  readonly protocol: typeof PACTIUM_PROTOCOL;
  readonly kind: "pactium.snapshot-checkpoint";
  readonly ledgerId: string;
  readonly epoch: number;
  readonly fromSeq: number;
  readonly toSeq: number;
  readonly prevStateRoot: string;
  readonly deltaMerkleRoot: string;
  readonly deltaCount: number;
  readonly nextStateRoot: string;
  readonly snapshotCid: string;
  readonly snapshotBytes: number;
  readonly parentHeadHashes: readonly string[];
  readonly transitionHash: string;
  readonly prevLedgerSize?: number;
  readonly prevLedgerRootHash?: string;
  readonly nextLedgerSize?: number;
  readonly nextLedgerRootHash?: string;
  readonly createdAt: string;
}

export interface SnapshotProof {
  readonly protocol: typeof PACTIUM_PROTOCOL;
  readonly kind: "pactium.snapshot-proof";
  readonly checkpoint: SignedEnvelope<SnapshotTransitionCore>;
  readonly prevLedgerHead: { readonly size: number; readonly rootHash: string };
  readonly nextLedgerHead: { readonly size: number; readonly rootHash: string };
  readonly ledgerConsistencyProof: LedgerConsistencyProof;
  readonly deltaInclusionProofs: readonly LedgerInclusionProof[];
  readonly indexTransitionProof?: PactiumRecord;
}

export interface SnapshotVerificationResult {
  readonly ok: boolean;
  readonly transitionHash?: string;
  readonly failures: readonly PactiumVerificationFailure[];
}

/* -------------------------------------------------------------------------- */
/* Merkle Frontier, Prolly Index Engine & Proof Envelopes (Zero-I/O)          */
/* -------------------------------------------------------------------------- */

export interface MerkleSubtreeNode {
  readonly level: number;
  readonly index: number;
  readonly hash: string;
}

export interface LedgerInclusionProof {
  readonly protocol: typeof PACTIUM_PROTOCOL;
  readonly proofType: "ledger.inclusion.audit-path";
  readonly index: number;
  readonly treeSize: number;
  readonly leafHash: string;
  readonly rootHash: string;
  readonly auditPath: readonly string[];
}

export interface LedgerConsistencyProof {
  readonly protocol: typeof PACTIUM_PROTOCOL;
  readonly proofType: "ledger.consistency.audit-path";
  readonly firstSize: number;
  readonly secondSize: number;
  readonly firstRootHash: string;
  readonly secondRootHash: string;
  readonly consistencyPath: readonly string[];
}

export interface PactiumLedgerHead {
  protocol: string;
  schema: string;
  ledgerId?: string;
  size: number;
  rootHash: string;
  root: string;
  headId?: string;
  previousHeadId?: string;
  createdAt?: string;
  signatureRef?: string;
  signatureHash?: string;
  verifierManifest?: PactiumRecord;
  verifierManifestRef?: string;
  signatures?: PactiumRecord[];
}

export interface PactiumProofEnvelope {
  protocol: string;
  schema: string;
  envelopeType: "pactium.proof-envelope";
  envelopeKind: string;
  envelopeId: string;
  factType: string;
  factId: string;
  factRef: PactiumRecord;
  ledgerHead: PactiumLedgerHead;
  proofRefs: PactiumRecord[];
  extensions: PactiumRecord[];
  criticalExtensions: string[];
  relatedEnvelopeIds: string[];
  replayed: boolean;
  disposition?: "recorded" | "replayed";
  createdAt: string;
}

export interface PactiumVerificationFailure {
  protocol: string;
  layer: string;
  code: string;
  severity: string;
  message?: string;
  evidenceRef?: string;
  repairable?: boolean;
  details?: PactiumRecord;
}

export interface PactiumVerificationResult {
  protocol: string;
  ok: boolean;
  envelopeId?: string;
  proofStructurallyValid?: boolean;
  ledgerHeadSignatureValid?: boolean;
  ledgerHeadTrusted?: boolean;
  trustedSignatureValid?: boolean;
  trustPolicy?: string;
  failures: PactiumVerificationFailure[];
  warnings?: PactiumVerificationFailure[];
  checked?: string[];
}

export interface PactiumProofBundle {
  protocol: string;
  schema: string;
  bundleType: "pactium.proof-bundle.indexed";
  manifest: PactiumRecord;
  envelope: PactiumProofEnvelope;
  index?: PactiumRecord[];
  blocksEncoding?: string;
  binaryBase64?: string;
  byteLength?: number;
  bundleHash: string;
}

export interface PactiumBlockRecord {
  readonly cid: string;
  readonly bytes: Uint8Array;
  readonly byteLength: number;
  readonly value?: unknown;
  readonly refs?: readonly string[] | undefined;
}

export interface PactiumBlockReader {
  getBlock(cid: string): PactiumBlockRecord | null | Promise<PactiumBlockRecord | null>;
}

export interface PactiumBlockStore extends PactiumBlockReader {
  putBlock(
    value: unknown,
    options?: { readonly refs?: readonly string[] | undefined }
  ):
    | { readonly cid: string; readonly byteLength: number }
    | Promise<{ readonly cid: string; readonly byteLength: number }>;
  hasBlock?(cid: string): boolean | Promise<boolean>;
}

export interface PactiumProofOptions {
  maxProofLeafEntries?: number;
  maxProofBytes?: number;
  failOnProofSizeWarning?: boolean;
  stateMutationProofMode?: "sampled" | "full";
}

export interface PactiumIndexScanOptions extends PactiumRecord {
  min?: string;
  max?: string;
  limit?: number | undefined;
  after?: string | undefined;
}

export interface PactiumIndexProofContext extends PactiumRecord {
  readonly domain?: string | undefined;
  readonly expectedDomain?: string | undefined;
  readonly root?: string | undefined;
  readonly expectedRoot?: string | undefined;
  readonly rootHash?: string | undefined;
  readonly expectedRootHash?: string | undefined;
  readonly proofMaterial?: PactiumRecord | undefined;
}

export interface PactiumIndexEngine {
  protocol: string;
  engine: string;
  domain: string;
  createIndex(entries?: PactiumRecord[], options?: PactiumRecord): Promise<PactiumRecord>;
  put(root: string, key: string, value: unknown, options?: PactiumRecord): Promise<PactiumRecord>;
  delete(root: string, key: string, options?: PactiumRecord): Promise<PactiumRecord>;
  mutate(root: string, mutations?: PactiumRecord[], options?: PactiumRecord): Promise<PactiumRecord>;
  get(root: string, key: string): Promise<PactiumRecord | null>;
  prove(root: string, key: string, options?: PactiumProofOptions): Promise<PactiumRecord>;
  proveMembershipMultiproof(root: string, keys?: string[], options?: PactiumProofOptions): Promise<PactiumRecord>;
  proveRange(root: string, options?: PactiumIndexScanOptions): Promise<PactiumRecord>;
  verifyProof(proof: PactiumRecord, context?: PactiumIndexProofContext): boolean;
  scan(root: string, options?: PactiumIndexScanOptions): Promise<PactiumRecord[]>;
  prefix(root: string, keyPrefix?: string, options?: PactiumIndexScanOptions): Promise<PactiumRecord[]>;
  diff(leftRoot: string, rightRoot: string): Promise<PactiumRecord[]>;
  readSnapshot(root: string): Promise<PactiumRecord>;
  readIndexRoot(root: string): Promise<PactiumRecord>;
  readNode(root: string): Promise<PactiumRecord>;
}
