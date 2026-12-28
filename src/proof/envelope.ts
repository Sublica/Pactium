import { canonicalEncode, normalizeCanonicalValue } from "../canonical/jcs.js";
import { verifyLedgerHeadSignature } from "../ledger/signed-head.js";
import {
  PACTIUM_PROOF_TYPES,
  PACTIUM_PROTOCOL,
  PACTIUM_SCHEMA_VERSION,
  PACTIUM_TRUST_POLICIES
} from "../protocol/constants.js";
import { cidForCanonical, createId, protocolHash } from "../protocol/hashing.js";
import type {
  PactiumLedgerHead,
  PactiumProofEnvelope,
  PactiumRecord,
  PactiumStoragePort,
  PactiumVerificationFailure,
  PactiumVerificationResult
} from "../protocol/types.js";
import { asArray, asRecord, nowIso, safeText } from "../shared/records.js";
import { createVerificationFailure } from "../verification/failure.js";
import { createDefaultProofVerifierRegistry, type ProofVerifierFn } from "./registry.js";

export async function createProofRef(
  storage: PactiumStoragePort,
  proof: PactiumRecord
): Promise<PactiumRecord> {
  const normalized = normalizeCanonicalValue(proof);
  const block = await storage.putBlock(normalized, { kind: "proof-material" });
  return {
    proofType: safeText(proof["proofType"]),
    cid: String(block["cid"]),
    proofHash: protocolHash("proof.envelope", normalized),
    proof: normalized
  };
}

export async function materializeExtension(
  storage: PactiumStoragePort,
  extension: PactiumRecord
): Promise<PactiumRecord> {
  const name = safeText(extension["name"]);
  if (!name) throw new TypeError("Proof extension requires a non-empty name.");
  const critical = extension["critical"] === true;
  const value = normalizeCanonicalValue(extension["value"] ?? null);
  const block = await storage.putBlock({ name, critical, value }, { kind: "proof-extension" });
  return {
    name,
    critical,
    cid: String(block["cid"]),
    extensionHash: protocolHash("proof.extension", { name, critical, value }),
    value
  };
}

export function finalizeEnvelope(input: {
  readonly envelopeKind: string;
  readonly factType: string;
  readonly factId: string;
  readonly factRef: PactiumRecord;
  readonly ledgerHead: PactiumLedgerHead;
  readonly proofRefs?: readonly PactiumRecord[];
  readonly extensions?: readonly PactiumRecord[];
  readonly relatedEnvelopeIds?: readonly string[];
  readonly replayed?: boolean;
  readonly disposition?: "recorded" | "replayed";
  readonly createdAt?: string;
}): PactiumProofEnvelope {
  const extensions = asArray<PactiumRecord>(input.extensions);
  const criticalExtensions = extensions
    .filter((ext) => ext["critical"] === true && typeof ext["name"] === "string")
    .map((ext) => String(ext["name"]))
    .sort();
  const createdAt = input.createdAt || nowIso();
  const body = {
    protocol: PACTIUM_PROTOCOL,
    schema: PACTIUM_SCHEMA_VERSION,
    envelopeType: "pactium.proof-envelope" as const,
    envelopeKind: input.envelopeKind,
    factType: input.factType,
    factId: input.factId,
    factRef: input.factRef,
    ledgerHead: input.ledgerHead,
    proofRefs: asArray<PactiumRecord>(input.proofRefs),
    extensions,
    criticalExtensions,
    relatedEnvelopeIds: asArray<string>(input.relatedEnvelopeIds),
    replayed: Boolean(input.replayed),
    ...(input.disposition ? { disposition: input.disposition } : {}),
    createdAt
  };
  const envelopeId = createId("proof_envelope", {
    envelopeKind: body.envelopeKind,
    factId: body.factId,
    factRef: body.factRef,
    ledgerHead: body.ledgerHead
  });
  return {
    ...body,
    envelopeId
  };
}

export async function verifyProofEnvelope(
  envelope: PactiumProofEnvelope,
  options: {
    readonly storage?: Pick<PactiumStoragePort, "getBlock"> | null;
    readonly supportedCriticalExtensions?: readonly string[] | undefined;
    readonly proofVerifiers?: Record<string, ProofVerifierFn>;
    readonly requireAllProofs?: boolean;
    readonly verifierManifest?: PactiumRecord | null;
    readonly trustedManifest?: PactiumRecord | null | undefined;
    readonly ledgerHeadSignatures?: readonly PactiumRecord[];
    readonly trustPolicy?: string | undefined;
    readonly maxProofBytes?: number;
    readonly failOnProofSizeWarning?: boolean;
  } = {}
): Promise<PactiumVerificationResult> {
  const failures: PactiumVerificationFailure[] = [];
  const warnings: PactiumVerificationFailure[] = [];
  const checked: string[] = [];

  if (!envelope || typeof envelope !== "object" || envelope.envelopeType !== "pactium.proof-envelope") {
    failures.push(
      createVerificationFailure({
        layer: "envelope",
        code: "invalid_envelope_type",
        message: "Expected pactium.proof-envelope."
      })
    );
    return { protocol: PACTIUM_PROTOCOL, ok: false, failures, warnings, checked };
  }

  if (envelope.protocol !== PACTIUM_PROTOCOL) {
    failures.push(
      createVerificationFailure({
        layer: "envelope",
        code: "protocol_version_mismatch",
        message: `Expected protocol ${PACTIUM_PROTOCOL}, got ${envelope.protocol}.`
      })
    );
  }

  // Check critical extensions
  const supported = new Set(asArray<string>(options.supportedCriticalExtensions));
  for (const extName of asArray<string>(envelope.criticalExtensions)) {
    if (!supported.has(extName)) {
      failures.push(
        createVerificationFailure({
          layer: "extension",
          code: "unsupported_critical_extension",
          evidenceRef: extName,
          message: `Unsupported critical extension: ${extName}`
        })
      );
    }
  }

  // Verify extension material hashes
  for (const ext of asArray<PactiumRecord>(envelope.extensions)) {
    const expectedHash = protocolHash("proof.extension", {
      name: safeText(ext["name"]),
      critical: ext["critical"] === true,
      value: normalizeCanonicalValue(ext["value"] ?? null)
    });
    if (ext["extensionHash"] && ext["extensionHash"] !== expectedHash) {
      failures.push(
        createVerificationFailure({
          layer: "extension",
          code: "bad_extension_hash",
          evidenceRef: safeText(ext["name"])
        })
      );
    }
  }

  // Verify embedded / stored proofRefs
  const registry = createDefaultProofVerifierRegistry(options.proofVerifiers ?? {});
  const maxProofBytes = Number(options.maxProofBytes ?? 0);
  if (envelope.proofRefs !== undefined && !Array.isArray(envelope.proofRefs)) {
    failures.push(createVerificationFailure({ layer: "proof", code: "missing_proof_material" }));
  }
  const rawProofRefs: readonly unknown[] = Array.isArray(envelope.proofRefs) ? envelope.proofRefs : [];

  for (const rawRef of rawProofRefs) {
    if (!rawRef || typeof rawRef !== "object" || Array.isArray(rawRef)) {
      failures.push(
        createVerificationFailure({
          layer: "proof",
          code: "missing_proof_material",
          evidenceRef: ""
        })
      );
      continue;
    }
    const ref = rawRef as PactiumRecord;
    const proofType = safeText(ref["proofType"]);
    let material = ref["proof"] ? asRecord(ref["proof"]) : null;
    if (!material && options.storage && typeof ref["cid"] === "string") {
      const block = await options.storage.getBlock(ref["cid"]);
      if (block?.["value"]) material = asRecord(block["value"]);
    }
    if (!material) {
      failures.push(
        createVerificationFailure({
          layer: "proof",
          code: "missing_proof_material",
          evidenceRef: safeText(ref["cid"] || proofType)
        })
      );
      continue;
    }
    if (ref["cid"] && cidForCanonical(material) !== ref["cid"]) {
      failures.push(
        createVerificationFailure({
          layer: "proof",
          code: "proof_cid_mismatch",
          evidenceRef: safeText(ref["cid"])
        })
      );
      continue;
    }
    if (maxProofBytes > 0) {
      const size = canonicalEncode(material).byteLength;
      if (size > maxProofBytes) {
        const w = createVerificationFailure({
          layer: "proof",
          code: "proof_size_warning",
          severity: options.failOnProofSizeWarning ? "error" : "warning",
          evidenceRef: safeText(ref["cid"] || proofType),
          details: { size, maxProofBytes }
        });
        if (options.failOnProofSizeWarning) failures.push(w);
        else warnings.push(w);
      }
    }
    const verifier = registry.get(proofType);
    if (!verifier) {
      if (options.requireAllProofs) {
        failures.push(
          createVerificationFailure({
            layer: "proof",
            code: "missing_proof_verifier",
            evidenceRef: proofType
          })
        );
      }
      continue;
    }
    checked.push(proofType);
    const ok = verifier(material, {
      head: asRecord(envelope.ledgerHead),
      oldHead: asRecord(material["oldHead"]),
      newHead: asRecord(envelope.ledgerHead)
    });
    if (!ok) {
      failures.push(
        createVerificationFailure({
          layer: "proof",
          code:
            proofType === PACTIUM_PROOF_TYPES.ledgerInclusion
              ? "bad_ledger_inclusion_proof"
              : proofType === PACTIUM_PROOF_TYPES.ledgerConsistency
                ? "bad_ledger_consistency"
                : "bad_index_proof",
          evidenceRef: safeText(ref["cid"] || proofType)
        })
      );
    }
  }

  const proofStructurallyValid = failures.length === 0;

  // Verify ledger head trust policy
  const trustPolicy = options.trustPolicy ?? PACTIUM_TRUST_POLICIES.structural;
  let ledgerHeadSignatureValid = false;
  let ledgerHeadTrusted = false;

  if (trustPolicy === PACTIUM_TRUST_POLICIES.trustedManifestRequired) {
    if (!options.trustedManifest) {
      failures.push(
        createVerificationFailure({
          layer: "trust",
          code: "missing_trusted_manifest",
          message: "trustPolicy=trusted-manifest-required requires an explicit trustedManifest."
        })
      );
    } else {
      const sigRes = verifyLedgerHeadSignature(
        asRecord(envelope.ledgerHead),
        options.trustedManifest,
        { signatures: options.ledgerHeadSignatures }
      );
      ledgerHeadSignatureValid = sigRes.ok;
      ledgerHeadTrusted = sigRes.ok;
      failures.push(...sigRes.failures);
    }
  } else if (trustPolicy === PACTIUM_TRUST_POLICIES.selfCarriedManifest) {
    const manifest = options.verifierManifest ?? asRecord(envelope.ledgerHead?.verifierManifest);
    if (!manifest || Object.keys(manifest).length === 0) {
      failures.push(
        createVerificationFailure({
          layer: "trust",
          code: "missing_verifier_manifest",
          message: "trustPolicy=self-carried-manifest requires a manifest."
        })
      );
    } else {
      const sigRes = verifyLedgerHeadSignature(asRecord(envelope.ledgerHead), manifest, {
        signatures: options.ledgerHeadSignatures
      });
      ledgerHeadSignatureValid = sigRes.ok;
      failures.push(...sigRes.failures);
    }
  }

  return {
    protocol: PACTIUM_PROTOCOL,
    ok: failures.length === 0,
    envelopeId: envelope.envelopeId,
    proofStructurallyValid,
    ledgerHeadSignatureValid,
    ledgerHeadTrusted,
    trustedSignatureValid: ledgerHeadTrusted,
    trustPolicy,
    failures,
    warnings,
    checked
  };
}
