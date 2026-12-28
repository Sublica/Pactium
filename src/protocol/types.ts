import type {
  ENVELOPE_VERSION_V1,
  PACTIUM_CRYPTO_SUITE,
  PACTIUM_PROTOCOL,
  PACTIUM_SCHEMA_VERSION,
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
/* Parameterized ProofPolicyConfig Engine (100% Host-Neutral)                 */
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
/* Transparency Log, Index Engine, Proof Envelopes & StoragePort              */
/* -------------------------------------------------------------------------- */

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

export interface PactiumStoragePort {
  protocol: string;
  schema: string;
  dataDir: string;
  inMemory: boolean;
  storageBackend: string;
  selectedStorageBackend?: string;
  atomicTransactions?: boolean;
  initialize(): Promise<void>;
  close(): Promise<void>;
  putBlock(value: unknown, options?: PactiumRecord): Promise<PactiumRecord>;
  getBlock(cid: string): Promise<(PactiumRecord & { bytes?: Uint8Array }) | null>;
  hasBlock(cid: string): Promise<boolean>;
  walk(rootCid: string): Promise<PactiumRecord>;
  putProtocolObject(scope: string, key: string, value: unknown): Promise<PactiumCanonicalValue>;
  getProtocolObject(scope: string, key: string, fallback?: unknown): Promise<unknown>;
  deleteProtocolObject?(scope: string, key: string): Promise<void>;
  listProtocolObjectKeys?(scope: string): Promise<string[]>;
  scanBlocks?(options?: {
    afterCid?: string;
    limit?: number;
    kinds?: string[];
  }): Promise<{ supported: boolean; items: PactiumRecord[]; nextCursor: string; done: boolean }>;
  collectGarbage?(options?: {
    roots?: string[];
    retain?: string[];
    sweepKinds?: string[];
    allowUnrestrictedSweep?: boolean;
    createdBefore?: string;
    dryRun?: boolean;
  }): Promise<PactiumRecord>;
  reclaimDatabasePages?(options?: { pages?: number }): Promise<PactiumRecord>;
  clearCache?(): void;
  withWriteLock?<T>(
    task: (scopedStorage?: PactiumStoragePort) => T | Promise<T>,
    options?: { name?: string; timeoutMs?: number; retryMs?: number; staleMs?: number }
  ): Promise<T>;
  pruneBlocks?(predicate?: (record: PactiumRecord) => boolean): number;
  pruneProtocolObjects?(
    predicate?: (record: PactiumRecord & { scope: string; key: string; value: unknown }) => boolean
  ): number;
}

/* -------------------------------------------------------------------------- */
/* Thin Edge Runtime Interfaces (Cloudflare Durable Objects SQLite & D1)      */
/* -------------------------------------------------------------------------- */

export interface DurableObjectSqlCursor<T = Record<string, unknown>> extends Iterable<T> {
  toArray(): T[];
  one?(): T;
}

export interface DurableObjectSqlStorageLike {
  exec<T = Record<string, unknown>>(query: string, ...bindings: unknown[]): DurableObjectSqlCursor<T>;
}

export interface DurableObjectStorageLike {
  sql: DurableObjectSqlStorageLike;
  transactionSync?<T>(closure: () => T): T;
}

export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results?: T[] }>;
  run(): Promise<{ success?: boolean; meta?: Record<string, unknown> }>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatementLike;
  batch<T = unknown>(statements: readonly D1PreparedStatementLike[]): Promise<readonly T[]>;
  exec?(query: string): Promise<unknown>;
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
  proofMaterial?: PactiumRecord;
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

export interface PactiumCoreOptions {
  storage?: PactiumStoragePort | null;
  policy?: ProofPolicyConfig | undefined;
  dataDir?: string;
  inMemory?: boolean;
}

export interface PactiumTransactionContext {
  readonly appendBlindCommit: PactiumCore["appendBlindCommit"];
  readonly commitSnapshot: PactiumCore["commitSnapshot"];
  readonly beginOperationIntent: PactiumCore["beginOperationIntent"];
  readonly appendOperationOutcome: PactiumCore["appendOperationOutcome"];
  readonly recordOperationReceipt: PactiumCore["recordOperationReceipt"];
  readonly recordOperation: PactiumCore["recordOperation"];
  readonly recordOperations: PactiumCore["recordOperations"];
  readonly withMutationTransaction: PactiumCore["withMutationTransaction"];
}

export interface PactiumCore {
  readonly protocol: typeof PACTIUM_PROTOCOL;
  readonly schema: typeof PACTIUM_SCHEMA_VERSION;
  readonly dataDir: string;
  readonly policy: ProofPolicyConfig;
  // Blind-commitment + Hash-DAG + Snapshot operations
  appendBlindCommit(input: {
    commit: BlindCommit;
    epochAuthKey?: Uint8Array;
  }): Promise<{
    ok: boolean;
    commit: BlindCommit;
    ledgerHead?: PactiumLedgerHead;
    inclusionProof?: LedgerInclusionProof;
    heads: readonly string[];
    failures: readonly PactiumVerificationFailure[];
  }>;
  getDagCommit(ledgerId: string, commitHash: string): Promise<BlindCommit | null>;
  getDagHeads(ledgerId: string): Promise<readonly string[]>;
  listDagCommits(ledgerId: string): Promise<readonly BlindCommit[]>;
  verifyDagConsistency(input: {
    ledgerId: string;
    trustedHeadHashes?: readonly string[];
    expectedEpochRoots?: Readonly<Record<string, string>>;
  }): Promise<DagConsistencyResult>;
  commitSnapshot(input: {
    proof: SnapshotProof;
    deltas?: readonly SnapshotDeltaEntry[];
    expectedPrevStateRoot?: string;
    now?: string;
  }): Promise<{
    ok: boolean;
    prunedCommitHashes: readonly string[];
    failures: readonly PactiumVerificationFailure[];
  }>;
  getLatestSnapshot(ledgerId: string): Promise<SnapshotProof | null>;
  // Structured-fact operation lifecycle
  beginOperationIntent(input?: PactiumRecord): Promise<PactiumProofEnvelope>;
  appendOperationOutcome(input?: PactiumRecord): Promise<PactiumProofEnvelope>;
  recordOperationReceipt(input?: PactiumRecord & {
    profile?: "receipt" | "on-change";
    changeKey?: string;
    changeDigest?: string;
    finalizeEnvelopeExtensions?: ((envelope: PactiumProofEnvelope) => unknown | Promise<unknown>) | null;
  }): Promise<
    | (PactiumProofEnvelope & { disposition: "recorded" | "replayed" })
    | (PactiumRecord & { disposition: "unchanged"; envelopeId: string; receiptId: string })
  >;
  recordOperation(input?: PactiumRecord): Promise<PactiumProofEnvelope>;
  recordOperations(inputs?: PactiumRecord[]): Promise<PactiumRecord & { envelopes: PactiumProofEnvelope[] }>;
  lookupOpenIntent(intentId: string): Promise<PactiumRecord>;
  lookupOutcome(intentId: string): Promise<PactiumRecord>;
  lookupReceipt(receiptId: string): Promise<PactiumRecord>;
  createAppendCondition(input?: PactiumRecord): PactiumRecord;
  getLedgerCursor(input?: PactiumRecord): Promise<PactiumRecord>;
  getWorkspaceCursor(input?: PactiumRecord): Promise<PactiumRecord>;
  verifyCursor(cursor: PactiumRecord, context?: PactiumRecord): boolean;
  advanceTrustedHead(input?: PactiumRecord): PactiumRecord;
  planRecovery(input?: PactiumRecord): PactiumRecord;
  getWorkspaceProjection(workspaceId?: string, options?: PactiumRecord & { limit?: number }): Promise<PactiumRecord>;
  proveWorkspaceMembership(input?: PactiumRecord): Promise<PactiumRecord>;
  verifyEnvelope(envelope: PactiumProofEnvelope, options?: PactiumRecord): Promise<PactiumVerificationResult>;
  exportProofBundle(envelopeOrId: PactiumProofEnvelope | string, options?: PactiumRecord): Promise<PactiumProofBundle>;
  createExtension(extension: PactiumRecord): Promise<PactiumRecord>;
  storeEnvelope(envelope: PactiumProofEnvelope): Promise<PactiumProofEnvelope>;
  protocolCatalog(): Promise<PactiumRecord>;
  doctor(options?: { rebuild?: boolean }): Promise<PactiumRecord>;
  compactStorage(options?: { dryRun?: boolean; reclaimPages?: number }): Promise<PactiumRecord>;
  resolveBlock(cid: string): Promise<(PactiumRecord & { bytes?: Uint8Array }) | null>;
  hasBlock(cid: string): Promise<boolean>;
  readLedgerHead(id?: string): Promise<PactiumLedgerHead | null>;
  readLedgerLeaf(index: number): Promise<PactiumRecord | null>;
  readProtocolObject(scope: string, key: string, fallback?: unknown): Promise<unknown>;
  listProtocolObjectKeys(scope: string): Promise<string[]>;
  withMutationTransaction<T>(task: (tx: PactiumTransactionContext) => T | Promise<T>): Promise<T>;
  close(): Promise<void>;
}
