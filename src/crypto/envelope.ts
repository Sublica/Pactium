import { canonicalString, normalizeCanonicalValue } from "../canonical/jcs.js";
import {
  ENVELOPE_DOMAINS,
  ENVELOPE_MAX_SERIALIZED_BYTES,
  ENVELOPE_VERSION_V1,
  MAX_ENVELOPE_SIGNATURES,
  MIN_ENVELOPE_SIGNATURES,
  ML_DSA_87_PUBLIC_KEY_BYTES,
  ML_DSA_87_SIGNATURE_BYTES,
  PACTIUM_CRYPTO_SUITE,
  PACTIUM_SIGNATURE_ALGORITHM
} from "../protocol/constants.js";
import type {
  EligibleSigner,
  EnvelopeSignatureEntry,
  PactiumCanonicalValue,
  QuorumPolicyConfig,
  QuorumVerificationResult,
  SignedEnvelope,
  SignedReceipt,
  SignedReceiptCore,
  SignedEnvelopeVerificationResult,
  VerifiedSignatureMatch
} from "../protocol/types.js";
import {
  constantTimeBytesEqual,
  decodeStrictStandardBase64,
  encodeStandardBase64,
  utf8Encode
} from "../shared/bytes.js";
import { isPlainObject } from "../shared/records.js";
import { EnvelopeCryptoError, signMlDsa87, verifyMlDsa87 } from "./mldsa87.js";

const SIGNATURE_KEY_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,159}$/u;
const DOMAIN_BASE_PATTERN = /^[a-z0-9][a-z0-9.:/_-]{1,126}$/u;
const SIGNATURE_ENTRY_KEYS = new Set(["alg", "keyId", "pubkey", "sig"]);

export interface SignerCredential {
  readonly keyId: string;
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
}

export interface VerifySignedEnvelopeOptions {
  readonly domain: string;
  readonly resolvePinnedSigner: (lookup: {
    readonly alg: typeof PACTIUM_SIGNATURE_ALGORITHM;
    readonly keyId: string;
  }) => EligibleSigner | null | undefined;
  readonly expectedVersion?: number | null | undefined;
  readonly allowedCoreKeys?: readonly string[] | undefined;
  readonly requireAllEntriesPinned?: boolean;
  readonly maxSignatures?: number;
  readonly maxSerializedBytes?: number | undefined;
  /** Optional ISO-8601 UTC timestamp against which signer validity/revocation is checked. */
  readonly at?: string | undefined;
}

export interface VerifySignedEnvelopeAsyncOptions {
  readonly domain: string;
  readonly resolvePinnedSigner: (lookup: {
    readonly alg: typeof PACTIUM_SIGNATURE_ALGORITHM;
    readonly keyId: string;
  }) => EligibleSigner | null | undefined | Promise<EligibleSigner | null | undefined>;
  readonly expectedVersion?: number | null;
  readonly allowedCoreKeys?: readonly string[];
  readonly requireAllEntriesPinned?: boolean;
  readonly maxSignatures?: number;
  readonly maxSerializedBytes?: number;
  readonly at?: string;
}

/**
 * Normalizes a domain separator: accepts either `"pactium.v1.envelope"` or
 * `"pactium.v1.envelope\0"` and returns the canonical NUL-terminated form
 * `"<domain>\0"`. Rejects empty domains, non-ASCII, or embedded NUL bytes.
 */
export function normalizeEnvelopeDomain(domain: string): string {
  if (typeof domain !== "string" || domain.length === 0) {
    throw new EnvelopeCryptoError(
      "envelope_domain_invalid",
      "Domain separator must be a non-empty ASCII string."
    );
  }
  const stripped = domain.endsWith("\0") ? domain.slice(0, -1) : domain;
  if (!DOMAIN_BASE_PATTERN.test(stripped)) {
    throw new EnvelopeCryptoError(
      "envelope_domain_invalid",
      `Invalid domain separator: ${JSON.stringify(domain)}`
    );
  }
  return `${stripped}\0`;
}

/** Extracts `envelope_core` (every defined own property except `signatures`). */
export function extractEnvelopeCore(envelope: unknown): Readonly<Record<string, PactiumCanonicalValue>> {
  if (!isPlainObject(envelope)) {
    throw new EnvelopeCryptoError("envelope_not_object", "Signed envelope must be a plain object.");
  }
  const rawCore: Record<string, unknown> = {};
  for (const key of Object.keys(envelope)) {
    if (key === "signatures") continue;
    const val = envelope[key];
    if (val !== undefined) rawCore[key] = val;
  }
  const normalized = normalizeCanonicalValue(rawCore);
  return Object.freeze(normalized as Record<string, PactiumCanonicalValue>);
}

/**
 * Encodes canonical domain-separated signing input:
 * `UTF-8("<domain>\0" + RFC8785_NFC_JCS(envelope_core))`.
 */
export function encodeEnvelopeSigningInput(
  domain: string,
  envelopeOrCore: unknown,
  options: { readonly stripSignatures?: boolean } = {}
): {
  readonly domain: string;
  readonly core: Readonly<Record<string, PactiumCanonicalValue>>;
  readonly canonicalCoreJson: string;
  readonly signingInput: Uint8Array;
} {
  const normalizedDomain = normalizeEnvelopeDomain(domain);
  if (!isPlainObject(envelopeOrCore)) {
    throw new EnvelopeCryptoError("envelope_not_object", "Envelope core must be a plain object.");
  }
  const stripSignatures = options.stripSignatures !== false;
  const core = stripSignatures
    ? extractEnvelopeCore(envelopeOrCore)
    : Object.freeze(normalizeCanonicalValue(envelopeOrCore) as Record<string, PactiumCanonicalValue>);
  const canonicalCoreJson = canonicalString(core);
  const signingInput = utf8Encode(`${normalizedDomain}${canonicalCoreJson}`);
  return { domain: normalizedDomain, core, canonicalCoreJson, signingInput };
}

/**
 * Signs an envelope core with 1..64 ML-DSA-87 signers, producing a canonical `SignedEnvelope`.
 */
export function signEnvelope<TCore extends object>(input: {
  readonly domain: string;
  readonly core: TCore;
  readonly signers: readonly SignerCredential[];
  readonly deterministic?: boolean | undefined;
}): SignedEnvelope<TCore> {
  if (!isPlainObject(input.core)) {
    throw new EnvelopeCryptoError("envelope_not_object", "Envelope core must be a plain object.");
  }
  if (!Array.isArray(input.signers) || input.signers.length < MIN_ENVELOPE_SIGNATURES) {
    throw new EnvelopeCryptoError(
      "signature_count_invalid",
      `At least ${MIN_ENVELOPE_SIGNATURES} signer is required.`
    );
  }
  if (input.signers.length > MAX_ENVELOPE_SIGNATURES) {
    throw new EnvelopeCryptoError(
      "signature_count_invalid",
      `At most ${MAX_ENVELOPE_SIGNATURES} signers are permitted per envelope.`
    );
  }

  const coreWithHeader: Record<string, unknown> = {
    ...input.core,
    v: ENVELOPE_VERSION_V1,
    cryptoSuite: PACTIUM_CRYPTO_SUITE
  };
  delete coreWithHeader["signatures"];

  const { core, signingInput } = encodeEnvelopeSigningInput(input.domain, coreWithHeader, {
    stripSignatures: false
  });

  const seenKeyIds = new Set<string>();
  const signatures: EnvelopeSignatureEntry[] = [];

  for (const signer of input.signers) {
    if (!SIGNATURE_KEY_ID_PATTERN.test(signer.keyId)) {
      throw new EnvelopeCryptoError("signature_key_id_invalid", `Invalid keyId: ${signer.keyId}`);
    }
    if (seenKeyIds.has(signer.keyId)) {
      throw new EnvelopeCryptoError(
        "duplicate_signature_key",
        `Duplicate signer keyId in envelope: ${signer.keyId}`
      );
    }
    seenKeyIds.add(signer.keyId);
    if (signer.publicKey.byteLength !== ML_DSA_87_PUBLIC_KEY_BYTES) {
      throw new EnvelopeCryptoError(
        "mldsa87_public_key_length_invalid",
        `Public key for ${signer.keyId} must be ${ML_DSA_87_PUBLIC_KEY_BYTES} bytes.`
      );
    }
    const sigBytes = signMlDsa87(signingInput, signer.secretKey, {
      deterministic: input.deterministic
    });
    signatures.push(
      Object.freeze({
        alg: PACTIUM_SIGNATURE_ALGORITHM,
        keyId: signer.keyId,
        pubkey: encodeStandardBase64(signer.publicKey),
        sig: encodeStandardBase64(sigBytes)
      })
    );
  }

  const sealed: Record<string, unknown> = {
    ...core,
    v: ENVELOPE_VERSION_V1,
    cryptoSuite: PACTIUM_CRYPTO_SUITE,
    signatures: Object.freeze(signatures)
  };
  for (const key of Object.keys(sealed)) {
    if (key.normalize("NFC") !== key) {
      Reflect.deleteProperty(sealed, key);
    }
  }
  return Object.freeze(sealed) as SignedEnvelope<TCore>;
}

function validateSignatureEntry(value: unknown): {
  ok: true;
  entry: EnvelopeSignatureEntry;
  pubkeyBytes: Uint8Array;
  sigBytes: Uint8Array;
} | { ok: false; code: string; reason: string } {
  if (!isPlainObject(value)) {
    return { ok: false, code: "signature_entry_not_object", reason: "Signature entry must be an object." };
  }
  for (const key of Object.keys(value)) {
    if (!SIGNATURE_ENTRY_KEYS.has(key)) {
      return {
        ok: false,
        code: "signature_entry_unknown_field",
        reason: `Unknown signature entry field: ${key}`
      };
    }
  }
  if (value["alg"] !== PACTIUM_SIGNATURE_ALGORITHM) {
    return {
      ok: false,
      code: "signature_alg_unsupported",
      reason: `Unsupported signature algorithm: ${String(value["alg"])}`
    };
  }
  if (typeof value["keyId"] !== "string" || !SIGNATURE_KEY_ID_PATTERN.test(value["keyId"])) {
    return { ok: false, code: "signature_key_id_invalid", reason: "Invalid signature keyId." };
  }
  if (typeof value["pubkey"] !== "string") {
    return { ok: false, code: "signature_pubkey_invalid", reason: "Signature pubkey must be Base64." };
  }
  if (typeof value["sig"] !== "string") {
    return { ok: false, code: "signature_value_invalid", reason: "Signature sig must be Base64." };
  }
  const pubkeyBytes = decodeStrictStandardBase64(value["pubkey"], ML_DSA_87_PUBLIC_KEY_BYTES);
  if (!pubkeyBytes) {
    return {
      ok: false,
      code: "signature_pubkey_invalid",
      reason: `Signature pubkey must decode to ${ML_DSA_87_PUBLIC_KEY_BYTES} bytes of strict Base64.`
    };
  }
  const sigBytes = decodeStrictStandardBase64(value["sig"], ML_DSA_87_SIGNATURE_BYTES);
  if (!sigBytes) {
    return {
      ok: false,
      code: "signature_value_invalid",
      reason: `Signature sig must decode to ${ML_DSA_87_SIGNATURE_BYTES} bytes of strict Base64.`
    };
  }
  return {
    ok: true,
    entry: {
      alg: PACTIUM_SIGNATURE_ALGORITHM,
      keyId: value["keyId"],
      pubkey: value["pubkey"],
      sig: value["sig"]
    },
    pubkeyBytes,
    sigBytes
  };
}

const STRICT_RFC3339_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|([+-])(\d{2}):(\d{2}))$/u;

function parseStrictRfc3339Nanos(raw: unknown): bigint | null {
  if (typeof raw !== "string") return null;
  const m = STRICT_RFC3339_RE.exec(raw);
  if (m === null) return null;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  const fracRaw = m[7] ?? "";
  if (fracRaw.length > 9) return null;
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
    return null;
  }
  const utcMs = Date.UTC(year, month - 1, day, hour, minute, second);
  const check = new Date(utcMs);
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month - 1 ||
    check.getUTCDate() !== day
  ) {
    return null;
  }
  let offsetMs = 0;
  if (m[8] !== "Z") {
    const sign = m[9] === "-" ? -1 : 1;
    const offH = Number(m[10]);
    const offM = Number(m[11]);
    if (offH > 23 || offM > 59) return null;
    offsetMs = sign * (offH * 60 + offM) * 60_000;
  }
  const nanosPart = BigInt(fracRaw.padEnd(9, "0"));
  return BigInt(utcMs - offsetMs) * 1_000_000n + nanosPart;
}

function checkSignerWindow(
  signer: EligibleSigner,
  at?: string
): { ok: true } | { ok: false; code: string; reason: string } {
  const hasWindow = Boolean(signer.revokedAt || signer.validFrom || signer.validTo);
  if (!hasWindow) return { ok: true };
  const atNanos = at ? parseStrictRfc3339Nanos(at) : null;
  if (at && atNanos === null) {
    return {
      ok: false,
      code: "invalid_timestamp",
      reason: "Signing timestamp is not a valid strict RFC3339 timestamp."
    };
  }
  if (signer.revokedAt) {
    const revokedNanos = parseStrictRfc3339Nanos(signer.revokedAt);
    if (revokedNanos === null || atNanos === null || atNanos >= revokedNanos) {
      return {
        ok: false,
        code: "signer_revoked",
        reason: `Signer ${signer.keyId} is revoked (revokedAt=${signer.revokedAt}).`
      };
    }
  }
  if (signer.validFrom) {
    const validFromNanos = parseStrictRfc3339Nanos(signer.validFrom);
    if (validFromNanos === null || atNanos === null || atNanos < validFromNanos) {
      return {
        ok: false,
        code: "signer_not_yet_valid",
        reason: `Signer ${signer.keyId} is not valid before ${signer.validFrom}.`
      };
    }
  }
  if (signer.validTo) {
    const validToNanos = parseStrictRfc3339Nanos(signer.validTo);
    if (validToNanos === null || atNanos === null || atNanos > validToNanos) {
      return {
        ok: false,
        code: "signer_expired",
        reason: `Signer ${signer.keyId} expired at ${signer.validTo}.`
      };
    }
  }
  return { ok: true };
}

interface EnvelopePrecheck {
  readonly core: Readonly<Record<string, PactiumCanonicalValue>>;
  readonly canonicalCoreJson: string;
  readonly signingInput: Uint8Array;
  readonly entries: readonly {
    readonly alg: typeof PACTIUM_SIGNATURE_ALGORITHM;
    readonly keyId: string;
    readonly pubkeyBytes: Uint8Array;
    readonly sigBytes: Uint8Array;
  }[];
  readonly requireAllEntriesPinned: boolean;
  readonly at?: string | undefined;
}

function precheckSignedEnvelope(
  envelope: unknown,
  options: {
    readonly domain: string;
    readonly expectedVersion?: number | null | undefined;
    readonly allowedCoreKeys?: readonly string[] | undefined;
    readonly requireAllEntriesPinned?: boolean;
    readonly maxSignatures?: number;
    readonly maxSerializedBytes?: number | undefined;
    readonly at?: string | undefined;
  }
): { ok: true; precheck: EnvelopePrecheck } | { ok: false; code: string; reason: string } {
  if (!isPlainObject(envelope)) {
    return { ok: false, code: "envelope_not_object", reason: "Envelope must be a plain object." };
  }
  const maxBytes = options.maxSerializedBytes ?? ENVELOPE_MAX_SERIALIZED_BYTES;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 256) {
    return { ok: false, code: "verifier_budget_invalid", reason: "Invalid maxSerializedBytes." };
  }
  if (envelope["cryptoSuite"] !== PACTIUM_CRYPTO_SUITE) {
    return {
      ok: false,
      code: "crypto_suite_disallowed",
      reason: `Expected cryptoSuite=${PACTIUM_CRYPTO_SUITE}.`
    };
  }
  const expectedVersion =
    options.expectedVersion === undefined ? ENVELOPE_VERSION_V1 : options.expectedVersion;
  if (expectedVersion !== null && envelope["v"] !== expectedVersion) {
    return {
      ok: false,
      code: "envelope_version_mismatch",
      reason: `Expected envelope version v=${expectedVersion}.`
    };
  }

  let encoded: ReturnType<typeof encodeEnvelopeSigningInput>;
  try {
    encoded = encodeEnvelopeSigningInput(options.domain, envelope, { stripSignatures: true });
  } catch (error) {
    const code =
      error && typeof error === "object" && "code" in error
        ? String((error as { code: unknown }).code)
        : "envelope_canonicalization_failed";
    return {
      ok: false,
      code,
      reason: error instanceof Error ? error.message : "Failed to canonicalize envelope core."
    };
  }

  if (options.allowedCoreKeys) {
    const allowed = new Set(options.allowedCoreKeys);
    for (const key of Object.keys(encoded.core)) {
      if (!allowed.has(key)) {
        return {
          ok: false,
          code: "envelope_unknown_core_field",
          reason: `Unknown field in envelope core: ${key}`
        };
      }
    }
  }

  const rawSigs = envelope["signatures"];
  const maxSigs = options.maxSignatures ?? MAX_ENVELOPE_SIGNATURES;
  if (
    !Array.isArray(rawSigs) ||
    rawSigs.length < MIN_ENVELOPE_SIGNATURES ||
    rawSigs.length > maxSigs
  ) {
    return {
      ok: false,
      code: "signature_count_invalid",
      reason: `Envelope must carry between ${MIN_ENVELOPE_SIGNATURES} and ${maxSigs} signatures.`
    };
  }

  let totalSerializedBytes: number;
  try {
    totalSerializedBytes = utf8Encode(canonicalString(envelope)).byteLength;
  } catch (error) {
    const code =
      error && typeof error === "object" && "code" in error
        ? String((error as { code: unknown }).code)
        : "envelope_canonicalization_failed";
    return {
      ok: false,
      code,
      reason: error instanceof Error ? error.message : "Envelope cannot be canonicalized."
    };
  }
  if (totalSerializedBytes > maxBytes) {
    return {
      ok: false,
      code: "envelope_byte_budget_exceeded",
      reason: `Envelope size (${totalSerializedBytes}B) exceeds budget (${maxBytes}B).`
    };
  }

  const seenPairs = new Set<string>();
  const entries: EnvelopePrecheck["entries"][number][] = [];
  for (const rawEntry of rawSigs) {
    const validated = validateSignatureEntry(rawEntry);
    if (!validated.ok) return validated;
    const pairKey = `${validated.entry.alg}:${validated.entry.keyId}`;
    if (seenPairs.has(pairKey)) {
      return {
        ok: false,
        code: "duplicate_signature_key",
        reason: `Duplicate (alg, keyId) signature entry: ${pairKey}`
      };
    }
    seenPairs.add(pairKey);
    entries.push({
      alg: validated.entry.alg,
      keyId: validated.entry.keyId,
      pubkeyBytes: validated.pubkeyBytes,
      sigBytes: validated.sigBytes
    });
  }

  const effectiveAt =
    options.at ??
    (typeof encoded.core["issuedAt"] === "string"
      ? encoded.core["issuedAt"]
      : typeof encoded.core["createdAt"] === "string"
        ? encoded.core["createdAt"]
        : undefined);

  return {
    ok: true,
    precheck: {
      core: encoded.core,
      canonicalCoreJson: encoded.canonicalCoreJson,
      signingInput: encoded.signingInput,
      entries,
      requireAllEntriesPinned: options.requireAllEntriesPinned !== false,
      at: effectiveAt
    }
  };
}

function verifySinglePinnedEntry(
  entry: EnvelopePrecheck["entries"][number],
  pinned: EligibleSigner | null | undefined,
  precheck: EnvelopePrecheck
):
  | { ok: true; match: VerifiedSignatureMatch | null }
  | { ok: false; code: string; reason: string } {
  if (!pinned) {
    if (precheck.requireAllEntriesPinned) {
      return {
        ok: false,
        code: "signer_unpinned",
        reason: `Signer ${entry.keyId} is not in the pinned eligible signer set.`
      };
    }
    return { ok: true, match: null };
  }
  if (pinned.alg !== PACTIUM_SIGNATURE_ALGORITHM) {
    return {
      ok: false,
      code: "signature_alg_unsupported",
      reason: `Pinned signer ${pinned.keyId} has unsupported alg ${pinned.alg}.`
    };
  }
  const pinnedKeyBytes = decodeStrictStandardBase64(pinned.pubkey, ML_DSA_87_PUBLIC_KEY_BYTES);
  if (!pinnedKeyBytes) {
    return {
      ok: false,
      code: "pinned_key_malformed",
      reason: `Pinned public key for ${pinned.keyId} is malformed.`
    };
  }
  if (!constantTimeBytesEqual(entry.pubkeyBytes, pinnedKeyBytes)) {
    return {
      ok: false,
      code: "pinned_key_mismatch",
      reason: `Presented public key for ${entry.keyId} does not match pinned key.`
    };
  }
  const windowCheck = checkSignerWindow(pinned, precheck.at);
  if (!windowCheck.ok) return windowCheck;

  if (!verifyMlDsa87(pinnedKeyBytes, precheck.signingInput, entry.sigBytes)) {
    return {
      ok: false,
      code: "signature_invalid",
      reason: `ML-DSA-87 signature verification failed for ${entry.keyId}.`
    };
  }
  return {
    ok: true,
    match: Object.freeze({
      alg: entry.alg,
      keyId: entry.keyId,
      publicKeyBytes: pinnedKeyBytes,
      roles: Object.freeze([...(pinned.roles ?? [])])
    })
  };
}

/** Synchronously verifies a `SignedEnvelope` against pinned ML-DSA-87 keys. */
export function verifySignedEnvelopeSync(
  envelope: unknown,
  options: VerifySignedEnvelopeOptions
): SignedEnvelopeVerificationResult {
  const pre = precheckSignedEnvelope(envelope, options);
  if (!pre.ok) return pre;

  const verifiedSignatures: VerifiedSignatureMatch[] = [];
  for (const entry of pre.precheck.entries) {
    const pinned = options.resolvePinnedSigner({ alg: entry.alg, keyId: entry.keyId });
    const checked = verifySinglePinnedEntry(entry, pinned, pre.precheck);
    if (!checked.ok) return checked;
    if (checked.match) verifiedSignatures.push(checked.match);
  }
  if (verifiedSignatures.length === 0) {
    return {
      ok: false,
      code: "no_verified_pinned_signatures",
      reason: "No pinned signature satisfied verification."
    };
  }
  return {
    ok: true,
    cryptoSuite: PACTIUM_CRYPTO_SUITE,
    core: pre.precheck.core,
    canonicalCoreJson: pre.precheck.canonicalCoreJson,
    signingInput: pre.precheck.signingInput,
    verifiedSignatures: Object.freeze(verifiedSignatures)
  };
}

/** Asynchronously verifies a `SignedEnvelope` against pinned ML-DSA-87 keys. */
export async function verifySignedEnvelope(
  envelope: unknown,
  options: VerifySignedEnvelopeAsyncOptions
): Promise<SignedEnvelopeVerificationResult> {
  const pre = precheckSignedEnvelope(envelope, options);
  if (!pre.ok) return pre;

  const verifiedSignatures: VerifiedSignatureMatch[] = [];
  for (const entry of pre.precheck.entries) {
    const pinned = await options.resolvePinnedSigner({ alg: entry.alg, keyId: entry.keyId });
    const checked = verifySinglePinnedEntry(entry, pinned, pre.precheck);
    if (!checked.ok) return checked;
    if (checked.match) verifiedSignatures.push(checked.match);
  }
  if (verifiedSignatures.length === 0) {
    return {
      ok: false,
      code: "no_verified_pinned_signatures",
      reason: "No pinned signature satisfied verification."
    };
  }
  return {
    ok: true,
    cryptoSuite: PACTIUM_CRYPTO_SUITE,
    core: pre.precheck.core,
    canonicalCoreJson: pre.precheck.canonicalCoreJson,
    signingInput: pre.precheck.signingInput,
    verifiedSignatures: Object.freeze(verifiedSignatures)
  };
}

/**
 * Verifies a `SignedEnvelope` against a `QuorumPolicyConfig`:
 * - `"single"`: 1-of-1 valid eligible signer
 * - `"roles"`: multi-role conjunction covering every role in `requiredRoles`
 * - `"threshold"`: t-of-n distinct eligible signers (`minSigners >= t`)
 */
export function verifyQuorumEnvelope(
  envelope: unknown,
  quorumPolicy: QuorumPolicyConfig,
  options: {
    readonly domain: string;
    readonly expectedVersion?: number | null;
    readonly allowedCoreKeys?: readonly string[];
    readonly maxSerializedBytes?: number;
    readonly at?: string | undefined;
  }
): QuorumVerificationResult {
  if (!quorumPolicy || !Array.isArray(quorumPolicy.eligibleSigners)) {
    return { ok: false, code: "quorum_policy_invalid", reason: "Quorum policy is missing eligibleSigners." };
  }
  const minSigners = Number(quorumPolicy.minSigners);
  if (!Number.isSafeInteger(minSigners) || minSigners < 1) {
    return { ok: false, code: "quorum_policy_invalid", reason: "minSigners must be a positive integer." };
  }
  if (quorumPolicy.mode === "threshold" && minSigners > quorumPolicy.eligibleSigners.length) {
    return {
      ok: false,
      code: "quorum_policy_invalid",
      reason: "Threshold minSigners exceeds eligibleSigners count."
    };
  }

  const signerMap = new Map<string, EligibleSigner>();
  for (const signer of quorumPolicy.eligibleSigners) {
    if (!signerMap.has(signer.keyId)) {
      signerMap.set(signer.keyId, signer);
    }
  }

  const sigResult = verifySignedEnvelopeSync(envelope, {
    domain: options.domain,
    resolvePinnedSigner: ({ keyId }) => signerMap.get(keyId),
    expectedVersion: options.expectedVersion,
    allowedCoreKeys: options.allowedCoreKeys,
    requireAllEntriesPinned: quorumPolicy.requireAllEntriesPinned !== false,
    maxSignatures: quorumPolicy.maxSignatures ?? MAX_ENVELOPE_SIGNATURES,
    maxSerializedBytes: options.maxSerializedBytes,
    at: options.at
  });
  if (!sigResult.ok) return sigResult;

  const satisfiedRoles = new Set<string>();
  for (const match of sigResult.verifiedSignatures) {
    for (const role of match.roles) satisfiedRoles.add(role);
  }

  const requiredRoles = quorumPolicy.requiredRoles ?? [];
  if (quorumPolicy.mode === "roles" && requiredRoles.length === 0) {
    return {
      ok: false,
      code: "quorum_policy_invalid",
      reason: "Quorum mode 'roles' requires at least one entry in requiredRoles."
    };
  }

  for (const role of requiredRoles) {
    if (!satisfiedRoles.has(role)) {
      return {
        ok: false,
        code: "quorum_required_role_missing",
        reason: `Required signer role missing from quorum: ${role}`
      };
    }
  }

  const requiredCount = quorumPolicy.mode === "single" ? Math.max(1, minSigners) : minSigners;
  if (sigResult.verifiedSignatures.length < requiredCount) {
    return {
      ok: false,
      code: "quorum_threshold_not_met",
      reason: `Verified ${sigResult.verifiedSignatures.length} distinct signer(s), need at least ${requiredCount}.`
    };
  }

  return {
    ok: true,
    mode: quorumPolicy.mode,
    satisfiedSigners: sigResult.verifiedSignatures,
    satisfiedRoles: Object.freeze([...satisfiedRoles].sort()),
    core: sigResult.core,
    canonicalCoreJson: sigResult.canonicalCoreJson
  };
}

/** Creates and signs a `SignedReceipt` under domain `"pactium.v1.receipt"`. */
export function createSignedReceipt(input: {
  readonly kind: string;
  readonly receiptId: string;
  readonly issuedAt: string;
  readonly expiresAt?: string;
  readonly subject: PactiumCanonicalValue;
  readonly claims: Readonly<Record<string, PactiumCanonicalValue>>;
  readonly signers: readonly SignerCredential[];
  readonly domain?: string;
  readonly deterministic?: boolean;
}): SignedReceipt {
  const core: SignedReceiptCore = {
    v: ENVELOPE_VERSION_V1,
    cryptoSuite: PACTIUM_CRYPTO_SUITE,
    kind: input.kind,
    receiptId: input.receiptId,
    issuedAt: input.issuedAt,
    ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
    subject: normalizeCanonicalValue(input.subject),
    claims: normalizeCanonicalValue(input.claims) as Record<string, PactiumCanonicalValue>
  };
  return signEnvelope({
    domain: input.domain ?? ENVELOPE_DOMAINS.receipt,
    core,
    signers: input.signers,
    deterministic: input.deterministic
  });
}

/** Verifies a `SignedReceipt` against `quorumPolicy` plus optional expiry check against `now`. */
export function verifySignedReceipt(
  receipt: unknown,
  quorumPolicy: QuorumPolicyConfig,
  options: {
    readonly domain?: string;
    readonly expectedKind?: string;
    readonly now?: string;
  } = {}
): QuorumVerificationResult {
  const result = verifyQuorumEnvelope(receipt, quorumPolicy, {
    domain: options.domain ?? ENVELOPE_DOMAINS.receipt,
    allowedCoreKeys: [
      "v",
      "cryptoSuite",
      "kind",
      "receiptId",
      "issuedAt",
      "expiresAt",
      "subject",
      "claims"
    ],
    at: options.now
  });
  if (!result.ok) return result;
  if (typeof result.core["kind"] !== "string" || result.core["kind"].length === 0) {
    return { ok: false, code: "receipt_kind_invalid", reason: "Receipt kind must be a non-empty string." };
  }
  if (options.expectedKind && result.core["kind"] !== options.expectedKind) {
    return {
      ok: false,
      code: "receipt_kind_mismatch",
      reason: `Expected receipt kind ${options.expectedKind}, got ${result.core["kind"]}.`
    };
  }
  if (typeof result.core["receiptId"] !== "string" || result.core["receiptId"].length === 0) {
    return { ok: false, code: "receipt_id_invalid", reason: "Receipt receiptId must be a non-empty string." };
  }
  if (typeof result.core["issuedAt"] !== "string" || result.core["issuedAt"].length === 0) {
    return { ok: false, code: "receipt_issued_at_invalid", reason: "Receipt issuedAt is required." };
  }
  if (result.core["expiresAt"] !== undefined) {
    if (typeof result.core["expiresAt"] !== "string" || result.core["expiresAt"].length === 0) {
      return { ok: false, code: "receipt_expires_at_invalid", reason: "Receipt expiresAt must be an ISO string." };
    }
    if (options.now) {
      const nowNanos = parseStrictRfc3339Nanos(options.now);
      const expNanos = parseStrictRfc3339Nanos(result.core["expiresAt"]);
      if (
        (nowNanos !== null && expNanos !== null && nowNanos > expNanos) ||
        (nowNanos === null || expNanos === null ? options.now > result.core["expiresAt"] : false)
      ) {
        return {
          ok: false,
          code: "receipt_expired",
          reason: `Receipt expired at ${result.core["expiresAt"]}.`
        };
      }
    }
  }
  if (!isPlainObject(result.core["claims"])) {
    return { ok: false, code: "receipt_claims_invalid", reason: "Receipt claims must be a plain object." };
  }
  return result;
}
