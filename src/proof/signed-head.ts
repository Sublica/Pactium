import { normalizeCanonicalValue } from "../canonical/jcs.js";
import { encodeEnvelopeSigningInput } from "../crypto/envelope.js";
import { signMlDsa87, verifyMlDsa87 } from "../crypto/mldsa87.js";
import {
  ENVELOPE_DOMAINS,
  ML_DSA_87_PUBLIC_KEY_BYTES,
  ML_DSA_87_SIGNATURE_BYTES,
  PACTIUM_CRYPTO_SUITE,
  PACTIUM_PROTOCOL,
  PACTIUM_SCHEMA_VERSION,
  PACTIUM_SIGNATURE_ALGORITHM
} from "../protocol/constants.js";
import { createId, protocolHash } from "../protocol/hashing.js";
import type {
  LedgerConsistencyProof,
  PactiumRecord,
  PactiumVerificationFailure
} from "../protocol/types.js";
import { decodeStrictStandardBase64, encodeStandardBase64 } from "../shared/bytes.js";
import { asArray, asRecord, nowIso, safeText } from "../shared/records.js";
import { createVerificationFailure } from "../verification/failure.js";
import { verifyLedgerConsistencyProof } from "./merkle.js";

function positiveQuorum(value: unknown): number {
  const normalized = Number(value ?? 1);
  return Number.isSafeInteger(normalized) && normalized > 0 ? normalized : 1;
}

export function createVerifierManifest(input: PactiumRecord = {}) {
  const qp = asRecord(input["quorumPolicy"]);
  const payload = {
    protocol: PACTIUM_PROTOCOL,
    schema: PACTIUM_SCHEMA_VERSION,
    cryptoSuite: PACTIUM_CRYPTO_SUITE,
    manifestType: "pactium.verifier-manifest",
    signers: asArray<PactiumRecord>(input["signers"])
      .map((signer) => ({
        signerId: safeText(signer["signerId"] ?? signer["keyId"]),
        algorithm: safeText(signer["algorithm"] ?? signer["alg"], PACTIUM_SIGNATURE_ALGORITHM),
        publicKey: safeText(signer["publicKey"] ?? signer["pubkey"]),
        validFrom: safeText(signer["validFrom"]),
        validTo: safeText(signer["validTo"]),
        revokedAt: safeText(signer["revokedAt"]),
        revocationReason: safeText(signer["revocationReason"]),
        roles: asArray(signer["roles"]).map(String)
      }))
      .filter((signer) => signer.signerId && signer.publicKey),
    revokedSigners: asArray<unknown>(input["revokedSigners"])
      .map((revocation) => {
        const rec = typeof revocation === "string" ? { signerId: revocation } : asRecord(revocation);
        return {
          signerId: safeText(rec["signerId"]),
          revokedAt: safeText(rec["revokedAt"]),
          reason: safeText(rec["reason"] ?? rec["revocationReason"])
        };
      })
      .filter((revocation) => revocation.signerId),
    quorum: positiveQuorum(input["quorum"] ?? qp["ledgerHead"] ?? qp["minSigners"]),
    quorumPolicy: normalizeCanonicalValue(qp),
    witnesses: asArray<PactiumRecord>(input["witnesses"])
      .map((witness) => ({
        witnessId: safeText(witness["witnessId"] ?? witness["signerId"]),
        algorithm: safeText(witness["algorithm"] ?? witness["alg"], PACTIUM_SIGNATURE_ALGORITHM),
        publicKey: safeText(witness["publicKey"] ?? witness["pubkey"]),
        roles: asArray(witness["roles"]).map(String)
      }))
      .filter((witness) => witness.witnessId && witness.publicKey),
    publicCheckpoint: normalizeCanonicalValue(asRecord(input["publicCheckpoint"])),
    gossip: normalizeCanonicalValue(asRecord(input["gossip"]))
  };
  return {
    ...payload,
    manifestId: safeText(input["manifestId"]) || createId("verifier_manifest", payload),
    manifestHash: protocolHash("verifier.manifest", payload)
  };
}

export function ledgerHeadSigningPayload(head: PactiumRecord = {}) {
  return normalizeCanonicalValue({
    protocol: PACTIUM_PROTOCOL,
    schema: PACTIUM_SCHEMA_VERSION,
    ledgerId: safeText(head["ledgerId"], "pactium-operation-ledger"),
    size: Number(head["size"] || 0),
    rootHash: safeText(head["rootHash"]),
    root: safeText(head["root"]),
    headId: safeText(head["headId"]),
    previousHeadId: safeText(head["previousHeadId"]),
    createdAt: safeText(head["createdAt"])
  });
}

export function signLedgerHead(
  head: PactiumRecord = {},
  options: {
    readonly secretKey: Uint8Array;
    readonly signerId: string;
    readonly manifest?: PactiumRecord | null;
    readonly createdAt?: string;
    readonly deterministic?: boolean;
  }
) {
  const resolvedManifest = options.manifest ? createVerifierManifest(options.manifest) : null;
  const payload = ledgerHeadSigningPayload(head);
  const { signingInput } = encodeEnvelopeSigningInput(ENVELOPE_DOMAINS.ledgerHead, payload, {
    stripSignatures: false
  });
  const sigBytes = signMlDsa87(signingInput, options.secretKey, {
    deterministic: options.deterministic
  });
  return {
    protocol: PACTIUM_PROTOCOL,
    schema: PACTIUM_SCHEMA_VERSION,
    cryptoSuite: PACTIUM_CRYPTO_SUITE,
    signatureType: "pactium.ledger-head-signature",
    signerId: safeText(options.signerId),
    algorithm: PACTIUM_SIGNATURE_ALGORITHM,
    manifestId: resolvedManifest ? resolvedManifest.manifestId : safeText(options.manifest?.["manifestId"]),
    manifestHash: resolvedManifest ? resolvedManifest.manifestHash : safeText(options.manifest?.["manifestHash"]),
    headId: safeText(head["headId"]),
    signedPayloadHash: protocolHash("ledger.head.signing", payload),
    signature: encodeStandardBase64(sigBytes),
    createdAt: options.createdAt ?? nowIso()
  };
}

export function verifyLedgerHeadSignature(
  head: PactiumRecord = {},
  manifest: PactiumRecord = {},
  options: { readonly signatures?: readonly PactiumRecord[] | undefined } = {}
) {
  const verifierManifest = createVerifierManifest(manifest);
  const signatures = asArray<PactiumRecord>(
    options.signatures ?? head["signatures"] ?? (head["signature"] ? [head["signature"]] : [])
  );
  const failures: PactiumVerificationFailure[] = [];
  let accepted = 0;
  const acceptedSigners = new Set<string>();
  const payload = ledgerHeadSigningPayload(head);
  const { signingInput } = encodeEnvelopeSigningInput(ENVELOPE_DOMAINS.ledgerHead, payload, {
    stripSignatures: false
  });
  const signedPayloadHash = protocolHash("ledger.head.signing", payload);

  const signersById = new Map<string, (typeof verifierManifest.signers)[number]>();
  for (const signer of verifierManifest.signers) {
    if (signer.signerId && !signersById.has(signer.signerId)) {
      signersById.set(signer.signerId, signer);
    }
  }
  const revokedSignersById = new Map<string, (typeof verifierManifest.revokedSigners)[number]>();
  for (const revocation of verifierManifest.revokedSigners) {
    if (revocation.signerId && !revokedSignersById.has(revocation.signerId)) {
      revokedSignersById.set(revocation.signerId, revocation);
    }
  }

  for (const signature of signatures) {
    const record = asRecord(signature);
    const signerId = safeText(record["signerId"]);
    const signer = signersById.get(signerId);
    if (!signer) {
      failures.push(
        createVerificationFailure({
          layer: "ledger-head-signature",
          code: "unknown_signer",
          evidenceRef: signerId
        })
      );
      continue;
    }
    if (record["manifestId"] && record["manifestId"] !== verifierManifest.manifestId) {
      failures.push(
        createVerificationFailure({
          layer: "ledger-head-signature",
          code: "signature_manifest_mismatch",
          evidenceRef: signerId
        })
      );
      continue;
    }
    if (record["manifestHash"] && record["manifestHash"] !== verifierManifest.manifestHash) {
      failures.push(
        createVerificationFailure({
          layer: "ledger-head-signature",
          code: "signature_manifest_mismatch",
          evidenceRef: signerId
        })
      );
      continue;
    }
    if (acceptedSigners.has(signerId)) {
      failures.push(
        createVerificationFailure({
          layer: "ledger-head-signature",
          code: "duplicate_signature_signer",
          evidenceRef: signerId
        })
      );
      continue;
    }
    if (signer.algorithm !== PACTIUM_SIGNATURE_ALGORITHM || record["algorithm"] !== PACTIUM_SIGNATURE_ALGORITHM) {
      failures.push(
        createVerificationFailure({
          layer: "ledger-head-signature",
          code: "unsupported_signature_algorithm",
          evidenceRef: signerId
        })
      );
      continue;
    }
    if (!signer.roles.includes("ledger-head")) {
      failures.push(
        createVerificationFailure({
          layer: "ledger-head-signature",
          code: "signer_role_missing",
          evidenceRef: signerId
        })
      );
      continue;
    }
    if (record["signedPayloadHash"] !== signedPayloadHash) {
      failures.push(
        createVerificationFailure({
          layer: "ledger-head-signature",
          code: "bad_signed_head_payload",
          evidenceRef: signerId
        })
      );
      continue;
    }
    const sigTime = safeText(head["createdAt"]);
    const revokedRecord = revokedSignersById.get(signerId);
    if (signer.revokedAt || revokedRecord) {
      const revokedAt = safeText(signer.revokedAt || revokedRecord?.revokedAt);
      if (!revokedAt || !sigTime || sigTime >= revokedAt) {
        failures.push(
          createVerificationFailure({
            layer: "ledger-head-signature",
            code: "signer_revoked",
            message: `Signer ${signerId} is revoked.`,
            evidenceRef: signerId,
            details: { revokedAt, reason: signer.revocationReason || revokedRecord?.reason || "" }
          })
        );
        continue;
      }
    }
    if (signer.validFrom && (!sigTime || sigTime < signer.validFrom)) {
      failures.push(
        createVerificationFailure({
          layer: "ledger-head-signature",
          code: "signer_not_yet_valid",
          evidenceRef: signerId
        })
      );
      continue;
    }
    if (signer.validTo && (!sigTime || sigTime > signer.validTo)) {
      failures.push(
        createVerificationFailure({
          layer: "ledger-head-signature",
          code: "signer_expired",
          evidenceRef: signerId
        })
      );
      continue;
    }
    const pubkeyBytes = decodeStrictStandardBase64(signer.publicKey, ML_DSA_87_PUBLIC_KEY_BYTES);
    const sigBytes = decodeStrictStandardBase64(safeText(record["signature"]), ML_DSA_87_SIGNATURE_BYTES);
    if (!pubkeyBytes) {
      failures.push(
        createVerificationFailure({
          layer: "ledger-head-signature",
          code: "bad_signer_public_key",
          evidenceRef: signerId
        })
      );
      continue;
    }
    if (!sigBytes || !verifyMlDsa87(pubkeyBytes, signingInput, sigBytes)) {
      failures.push(
        createVerificationFailure({
          layer: "ledger-head-signature",
          code: "bad_head_signature",
          evidenceRef: signerId
        })
      );
      continue;
    }
    accepted += 1;
    acceptedSigners.add(signerId);
  }

  if (accepted < verifierManifest.quorum) {
    failures.push(
      createVerificationFailure({
        layer: "ledger-head-signature",
        code: "manifest_quorum_not_met",
        details: { accepted, quorum: verifierManifest.quorum }
      })
    );
  }
  return {
    protocol: PACTIUM_PROTOCOL,
    ok: failures.length === 0,
    accepted,
    failures
  };
}

export function advanceTrustedHead(input: {
  readonly oldHead?: { readonly size: number; readonly rootHash: string; readonly ledgerId?: string };
  readonly newHead?: { readonly size: number; readonly rootHash: string; readonly ledgerId?: string } & PactiumRecord;
  readonly proof?: LedgerConsistencyProof | null;
  readonly manifest?: PactiumRecord | null;
  readonly trustedManifest?: PactiumRecord | null;
  readonly signatures?: readonly PactiumRecord[];
} = {}) {
  const failures: PactiumVerificationFailure[] = [];
  if (
    !input.newHead ||
    typeof input.newHead !== "object" ||
    !Number.isSafeInteger(input.newHead.size) ||
    input.newHead.size < 0 ||
    typeof input.newHead.rootHash !== "string" ||
    !input.newHead.rootHash
  ) {
    failures.push(
      createVerificationFailure({
        layer: "trusted-head",
        code: "invalid_new_head",
        message: "New Ledger head requires a non-negative integer size and non-empty rootHash."
      })
    );
    return { protocol: PACTIUM_PROTOCOL, ok: false, failures };
  }
  if (
    !input.proof ||
    !verifyLedgerConsistencyProof({
      oldHead: input.oldHead,
      newHead: input.newHead,
      proof: input.proof
    })
  ) {
    failures.push(
      createVerificationFailure({
        layer: "trusted-head",
        code: "bad_trusted_head_consistency",
        message: "New Ledger head does not extend the old trusted head."
      })
    );
  }
  const verificationManifest = input.trustedManifest || input.manifest || null;
  if (verificationManifest && input.newHead) {
    const signatureResult = verifyLedgerHeadSignature(input.newHead, verificationManifest, {
      signatures: input.signatures
    });
    failures.push(...signatureResult.failures);
  }
  if (failures.length > 0) {
    return { protocol: PACTIUM_PROTOCOL, ok: false, failures };
  }
  const ledgerId = input.newHead?.ledgerId || input.oldHead?.ledgerId || "pactium-operation-ledger";
  if (!verificationManifest) {
    return {
      protocol: PACTIUM_PROTOCOL,
      ok: true,
      consistencyOnly: true,
      trusted: false,
      ledgerId,
      verifiedHead: input.newHead,
      updatedAt: nowIso(),
      failures: []
    };
  }
  return {
    protocol: PACTIUM_PROTOCOL,
    ok: true,
    trustStoreType: "pactium.trusted-head-store",
    ledgerId,
    lastTrustedHead: input.newHead,
    verifierManifestRef: safeText(verificationManifest["manifestId"]),
    updatedAt: nowIso(),
    failures: []
  };
}
