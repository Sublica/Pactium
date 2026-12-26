export const PACTIUM_PROTOCOL = "pactium.v1" as const;
export const PACTIUM_SCHEMA_VERSION = "pactium.v1.schema.latest" as const;
export const PACTIUM_PACKAGE_VERSION = "1.0.0" as const;
export const PACTIUM_HTTP_PROTOCOL = "pactium.v1.http" as const;
export const PACTIUM_HTTP_MAX_BODY_BYTES = 1_048_576 as const;

export const PACTIUM_CRYPTO_SUITE = "pq-mldsa87-v1" as const;
export const PACTIUM_SIGNATURE_ALGORITHM = "ml-dsa-87" as const;

export const ML_DSA_87_PUBLIC_KEY_BYTES = 2_592 as const;
export const ML_DSA_87_PUBLIC_KEY_BASE64_CHARS = 3_456 as const;
export const ML_DSA_87_SECRET_KEY_BYTES = 4_896 as const;
export const ML_DSA_87_SIGNATURE_BYTES = 4_627 as const;
export const ML_DSA_87_SIGNATURE_BASE64_CHARS = 6_172 as const;
export const ML_DSA_87_SEED_BYTES = 32 as const;
export const ML_DSA_87_MAX_MESSAGE_BYTES = 262_144 as const;

/** ASN.1 NIST FIPS 204 ML-DSA-87 SubjectPublicKeyInfo DER header preceding the 2,592-byte raw key. */
export const ML_DSA_87_SPKI_HEADER_HEX = "30820a32300b060960864801650304031303820a2100" as const;
export const ML_DSA_87_SPKI_DER_BYTES = 2_614 as const;

/** ASN.1 NIST FIPS 204 ML-DSA-87 PKCS#8 v1 seed-form DER header preceding a 32-byte private seed. */
export const ML_DSA_87_PKCS8_SEED_HEADER_HEX = "3034020100300b060960864801650304031304228020" as const;
export const ML_DSA_87_PKCS8_SEED_DER_BYTES = 54 as const;

export const ENVELOPE_VERSION_V1 = 1 as const;
export const MIN_ENVELOPE_SIGNATURES = 1 as const;
export const MAX_ENVELOPE_SIGNATURES = 64 as const;
export const ENVELOPE_MAX_SERIALIZED_BYTES = 1024 * 1024;

export const PACTIUM_INDEX_ENGINE = "pactium.verifiable-index-engine" as const;
export const PACTIUM_INDEX_SPLITTER = "pactium-cdc-boundary" as const;
export const PACTIUM_PROOF_BUNDLE_TYPE = "pactium.proof-bundle.indexed" as const;
export const PACTIUM_BUNDLE_ENCODING = "pactium.bundle.indexed-record-stream" as const;

export const PACTIUM_TRUST_POLICIES = Object.freeze({
  structural: "structural",
  selfCarriedManifest: "self-carried-manifest",
  trustedManifestRequired: "trusted-manifest-required"
} as const);

export const PACTIUM_PROOF_TYPES = Object.freeze({
  ledgerInclusion: "ledger.inclusion.audit-path",
  ledgerConsistency: "ledger.consistency.audit-path",
  indexMembership: "index.membership.prolly-path",
  indexMembershipMultiproof: "index.membership-multiproof.prolly-paths",
  indexRange: "index.range.prolly-paths",
  indexNonMembership: "index.non-membership.compact-prolly-boundary",
  dagCommitment: "dag.commitment.causal-parents",
  snapshotConsistency: "snapshot.consistency.state-transition"
} as const);

export const ENVELOPE_DOMAINS = Object.freeze({
  envelope: "pactium.v1.envelope",
  receipt: "pactium.v1.receipt",
  blindCommit: "pactium.v1.blind-commit",
  snapshot: "pactium.v1.snapshot",
  ledgerHead: "pactium.v1.ledger-head"
} as const);

export const HASH_DOMAINS = Object.freeze({
  block: "pactium.v1.block",
  "append.condition": "pactium.v1.append.condition",
  "blind.commit": "pactium.v1.blind.commit",
  "blind.token": "pactium.v1.blind.token",
  "checkpoint.node": "pactium.v1.checkpoint.node",
  "dag.merge": "pactium.v1.dag.merge",
  "index.boundary": "pactium.v1.index.boundary",
  "index.leaf": "pactium.v1.index.leaf",
  "index.node": "pactium.v1.index.node",
  "ledger.consistency": "pactium.v1.ledger.consistency",
  "ledger.event-id": "pactium.v1.ledger.event-id",
  "ledger.head.signing": "pactium.v1.ledger.head.signing",
  "mpc.shamir.secret": "pactium.v1.mpc.shamir.secret",
  "mpc.shamir.share": "pactium.v1.mpc.shamir.share",
  "operation.intent": "pactium.v1.operation.intent",
  "operation.outcome": "pactium.v1.operation.outcome",
  "operation.receipt": "pactium.v1.operation.receipt",
  "operation.receipt.change": "pactium.v1.operation.receipt.change",
  "operation.receipt.result": "pactium.v1.operation.receipt.result",
  "operation.subject": "pactium.v1.operation.subject",
  "proof.bundle": "pactium.v1.proof.bundle",
  "proof.envelope": "pactium.v1.proof.envelope",
  "proof.extension": "pactium.v1.proof.extension",
  "snapshot.delta": "pactium.v1.snapshot.delta",
  "snapshot.transition": "pactium.v1.snapshot.transition",
  "state.commit": "pactium.v1.state.commit",
  "verifier.manifest": "pactium.v1.verifier.manifest",
  "workspace.projection": "pactium.v1.workspace.projection"
} as const);

export const PACTIUM_PROTOCOL_PROFILE = Object.freeze({
  protocol: PACTIUM_PROTOCOL,
  schema: PACTIUM_SCHEMA_VERSION,
  hash: "sha256",
  cid: "cid:sha256:<hex>",
  cryptoSuite: PACTIUM_CRYPTO_SUITE,
  signatureAlgorithm: PACTIUM_SIGNATURE_ALGORITHM,
  canonicalValue: "rfc8785-jcs-nfc-safe-integers",
  binaryEncoding: "rfc8949-deterministic-cbor",
  orderingAuthority: "operation-ledger",
  payloadModes: Object.freeze(["blind_commitment", "structured_fact"] as const),
  topologyModes: Object.freeze(["hash_dag", "linear"] as const),
  quorumModes: Object.freeze(["single", "roles", "threshold"] as const),
  ledger: Object.freeze({
    model: "rfc6962-transparency-log",
    leafHash: "H(0x00 || canonical(leaf))",
    nodeHash: "H(0x01 || leftHash || rightHash)",
    emptyTreeHash: "H(\"\")",
    appendLane: "single-ledger-append-lane"
  }),
  indexEngine: Object.freeze({
    structure: "canonical-prolly-tree",
    chunking: Object.freeze({
      minEntries: 32,
      targetEntries: 64,
      maxEntries: 128,
      boundaryMask: 63
    })
  })
});
