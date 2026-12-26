// Pure TypeScript, zero-I/O Pactium v1 core entrypoint.
// Runs identically on Cloudflare Workers (workerd), Node 22/24/26, and containers.

export {
  ENVELOPE_DOMAINS,
  ENVELOPE_MAX_SERIALIZED_BYTES,
  ENVELOPE_VERSION_V1,
  HASH_DOMAINS,
  MAX_ENVELOPE_SIGNATURES,
  MIN_ENVELOPE_SIGNATURES,
  ML_DSA_87_MAX_MESSAGE_BYTES,
  ML_DSA_87_PKCS8_SEED_DER_BYTES,
  ML_DSA_87_PKCS8_SEED_HEADER_HEX,
  ML_DSA_87_PUBLIC_KEY_BASE64_CHARS,
  ML_DSA_87_PUBLIC_KEY_BYTES,
  ML_DSA_87_SECRET_KEY_BYTES,
  ML_DSA_87_SEED_BYTES,
  ML_DSA_87_SIGNATURE_BASE64_CHARS,
  ML_DSA_87_SIGNATURE_BYTES,
  ML_DSA_87_SPKI_DER_BYTES,
  ML_DSA_87_SPKI_HEADER_HEX,
  PACTIUM_BUNDLE_ENCODING,
  PACTIUM_CRYPTO_SUITE,
  PACTIUM_HTTP_MAX_BODY_BYTES,
  PACTIUM_HTTP_PROTOCOL,
  PACTIUM_INDEX_ENGINE,
  PACTIUM_INDEX_SPLITTER,
  PACTIUM_PACKAGE_VERSION,
  PACTIUM_PROOF_BUNDLE_TYPE,
  PACTIUM_PROOF_TYPES,
  PACTIUM_PROTOCOL,
  PACTIUM_PROTOCOL_PROFILE,
  PACTIUM_SCHEMA_VERSION,
  PACTIUM_SIGNATURE_ALGORITHM,
  PACTIUM_TRUST_POLICIES
} from "./protocol/constants.js";

export type {
  BlindCommit,
  BlindCommitCore,
  BlindCommitmentPolicyConfig,
  BlindTokenVerificationResult,
  BlindWriteToken,
  D1DatabaseLike,
  D1PreparedStatementLike,
  DagConsistencyResult,
  DagEquivocationFinding,
  DurableObjectSqlCursor,
  DurableObjectSqlStorageLike,
  DurableObjectStorageLike,
  EligibleSigner,
  EnvelopeSignatureEntry,
  LedgerConsistencyProof,
  LedgerInclusionProof,
  MlDsa87KeyPair,
  PactiumCanonicalValue,
  PactiumCborValue,
  PactiumCore,
  PactiumCoreOptions,
  PactiumIndexEngine,
  PactiumIndexProofContext,
  PactiumIndexScanOptions,
  PactiumLedgerHead,
  PactiumProofBundle,
  PactiumProofEnvelope,
  PactiumProofOptions,
  PactiumRecord,
  PactiumStoragePort,
  PactiumVerificationFailure,
  PactiumVerificationResult,
  PayloadMode,
  ProofPolicyConfig,
  QuorumMode,
  QuorumPolicyConfig,
  QuorumVerificationResult,
  ShamirShare,
  ShamirSplitResult,
  SignedEnvelope,
  SignedEnvelopeBase,
  SignedEnvelopeVerificationResult,
  SignedReceipt,
  SignedReceiptCore,
  SnapshotDeltaEntry,
  SnapshotPolicyConfig,
  SnapshotProof,
  SnapshotTransitionCore,
  SnapshotVerificationResult,
  TopologyMode,
  VerifiedSignatureMatch
} from "./protocol/types.js";

export {
  PactiumCanonicalError,
  canonicalDecode,
  canonicalEncode,
  canonicalString,
  normalizeCanonicalValue,
  parseStrictCanonicalJson
} from "./canonical/jcs.js";

export {
  PactiumCborError,
  cborDecode,
  cborEncode
} from "./canonical/cbor.js";

export { toCanonicalSafeValue, type CanonicalSafeValueOptions } from "./canonical/safe-value.js";

export {
  bytesToHex,
  concatBytes,
  constantTimeBytesEqual,
  decodeStrictStandardBase64,
  encodeStandardBase64,
  hexToBytes,
  randomBytes,
  randomUuid,
  utf8Decode,
  utf8Encode
} from "./shared/bytes.js";

export {
  createWeightedLruCache,
  type PactiumWeightedLruCache
} from "./shared/lru-cache.js";

export {
  cidForBytes,
  cidForCanonical,
  cidFromHex,
  createId,
  hashBytes,
  hexFromCid,
  hkdfSha256Async,
  hkdfSha256Bytes,
  hmacSha256Async,
  hmacSha256Bytes,
  protocolHash,
  protocolHashHex,
  sha256Async,
  sha256Bytes
} from "./protocol/hashing.js";

export {
  EnvelopeCryptoError,
  encodeMlDsa87PublicKeyToSpki,
  encodeMlDsa87SeedToPkcs8,
  extractRawMlDsa87PublicKeyFromSpki,
  generateMlDsa87KeyPair,
  signMlDsa87,
  verifyMlDsa87
} from "./crypto/mldsa87.js";

export {
  createSignedReceipt,
  encodeEnvelopeSigningInput,
  extractEnvelopeCore,
  normalizeEnvelopeDomain,
  signEnvelope,
  verifyQuorumEnvelope,
  verifySignedEnvelope,
  verifySignedEnvelopeSync,
  verifySignedReceipt,
  type SignerCredential,
  type VerifySignedEnvelopeAsyncOptions,
  type VerifySignedEnvelopeOptions
} from "./crypto/envelope.js";

export {
  combineShares,
  computeSecretCommitment,
  computeShareCommitment,
  gf256Add,
  gf256Div,
  gf256Inv,
  gf256Mul,
  splitSecret,
  verifyShareCommitment
} from "./mpc/shamir.js";

export {
  deriveEpochAuthKey,
  deriveEpochAuthKeyAsync,
  deriveEpochBlindToken,
  deriveEpochBlindTokenAsync,
  verifyEpochBlindToken,
  verifyEpochBlindTokenAsync
} from "./mpc/blind-token.js";

export {
  ProofPolicyError,
  createBlindCommitmentPolicy,
  createStructuredFactPolicy,
  validateProofPolicyConfig
} from "./core/policy.js";

export {
  computeBlindCommitHash,
  computeBlindCommitId,
  computeDagMergeStateRoot,
  createBlindCommit,
  isSortedUniqueHashes,
  validateBlindCommitAgainstPolicy,
  verifyDagConsistency
} from "./dag/hash-dag.js";

export {
  computeDeltaMerkleRoot,
  computeSnapshotTransitionHash,
  createSnapshotProof,
  snapshotDeltaLeafHash,
  verifySnapshotProof
} from "./snapshot/snapshot-proof.js";

export { createMemoryStoragePort } from "./storage/memory.js";

export {
  PactiumLifecycleError,
  createVerificationFailure
} from "./verification/failure.js";

export {
  computeMerkleTreeRoot,
  createCompactRange,
  createLedgerConsistencyProof,
  createLedgerInclusionProof,
  createLedgerTransparencyLog,
  emptyTreeHash,
  ledgerLeafHash,
  ledgerNodeHash,
  verifyLedgerConsistencyProof,
  verifyLedgerInclusionProof
} from "./ledger/transparency-log.js";

export {
  advanceTrustedHead,
  createVerifierManifest,
  ledgerHeadSigningPayload,
  signLedgerHead,
  verifyLedgerHeadSignature
} from "./ledger/signed-head.js";

export {
  createVerifiableIndexEngine,
  verifyIndexProof
} from "./index-engine/snapshot-merkle-index.js";

export { createAppendCondition, assertAppendCondition } from "./core/append-condition.js";
export {
  advanceTo,
  covers,
  createTrackingCursor,
  samePositionAs,
  verifyTrackingCursor
} from "./core/tracking-cursor.js";
export { createContentAddressedStore } from "./core/content-addressed-store.js";
export { createAppendOnlyEventLog } from "./core/append-only-event-log.js";
export {
  createStateCommitStore,
  type PactiumCommitVerification
} from "./core/state-commit-store.js";
export { createPactium } from "./core/pactium-core.js";
export { verifyProofEnvelope } from "./proof/envelope.js";
export { createDefaultProofVerifierRegistry, type ProofVerifierFn } from "./proof/registry.js";
export { buildProofBundle, verifyProofBundle } from "./proof/bundle.js";
export { createRepairPlanner } from "./repair/planner.js";
export { createMaintenanceTaskEngine } from "./maintenance/task-engine.js";
export { runPactiumQualityGateProfile } from "./quality/profile-runner.js";
