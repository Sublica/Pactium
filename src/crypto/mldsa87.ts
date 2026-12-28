import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

import {
  ML_DSA_87_MAX_MESSAGE_BYTES,
  ML_DSA_87_PKCS8_SEED_DER_BYTES,
  ML_DSA_87_PKCS8_SEED_HEADER_HEX,
  ML_DSA_87_PUBLIC_KEY_BYTES,
  ML_DSA_87_SECRET_KEY_BYTES,
  ML_DSA_87_SEED_BYTES,
  ML_DSA_87_SIGNATURE_BYTES,
  ML_DSA_87_SPKI_DER_BYTES,
  ML_DSA_87_SPKI_HEADER_HEX
} from "../protocol/constants.js";
import type { MlDsa87KeyPair } from "../protocol/types.js";
import { constantTimeBytesEqual, hexToBytes } from "../shared/bytes.js";

const ML_DSA_87_SPKI_HEADER = hexToBytes(ML_DSA_87_SPKI_HEADER_HEX);
const ML_DSA_87_PKCS8_SEED_HEADER = hexToBytes(ML_DSA_87_PKCS8_SEED_HEADER_HEX);

export class EnvelopeCryptoError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "EnvelopeCryptoError";
    this.code = code;
  }
}

/**
 * Generates an ML-DSA-87 (FIPS 204 Security Category 5) key pair.
 * Pass a 32-byte `seed` for deterministic derivation; omit for CSPRNG generation.
 */
export function generateMlDsa87KeyPair(seed?: Uint8Array): MlDsa87KeyPair {
  if (seed !== undefined) {
    if (!(seed instanceof Uint8Array) || seed.byteLength !== ML_DSA_87_SEED_BYTES) {
      throw new EnvelopeCryptoError(
        "mldsa87_seed_length_invalid",
        `Expected a ${ML_DSA_87_SEED_BYTES}-byte ML-DSA-87 seed.`
      );
    }
    const { publicKey, secretKey } = ml_dsa87.keygen(seed);
    return { publicKey, secretKey };
  }
  const { publicKey, secretKey } = ml_dsa87.keygen();
  return { publicKey, secretKey };
}

/**
 * Signs `message` with a 4,896-byte ML-DSA-87 secret key (FIPS 204, empty context).
 * Set `deterministic: true` for hedged-free deterministic FIPS 204 signing (useful for reproducible vectors).
 */
export function signMlDsa87(
  message: Uint8Array,
  secretKey: Uint8Array,
  options: { readonly deterministic?: boolean | undefined } = {}
): Uint8Array {
  if (!(message instanceof Uint8Array)) {
    throw new EnvelopeCryptoError("mldsa87_message_invalid", "Message must be a Uint8Array.");
  }
  if (message.byteLength > ML_DSA_87_MAX_MESSAGE_BYTES) {
    throw new EnvelopeCryptoError(
      "mldsa87_message_too_large",
      `Message exceeds maximum ${ML_DSA_87_MAX_MESSAGE_BYTES} bytes.`
    );
  }
  if (!(secretKey instanceof Uint8Array) || secretKey.byteLength !== ML_DSA_87_SECRET_KEY_BYTES) {
    throw new EnvelopeCryptoError(
      "mldsa87_secret_key_length_invalid",
      `Expected a ${ML_DSA_87_SECRET_KEY_BYTES}-byte ML-DSA-87 secret key.`
    );
  }
  return options.deterministic
    ? ml_dsa87.sign(message, secretKey, { extraEntropy: false })
    : ml_dsa87.sign(message, secretKey);
}

/**
 * Verifies a 4,627-byte ML-DSA-87 signature against a 2,592-byte raw public key and `message`.
 * Never throws on malformed inputs; returns `false` on any length or cryptographic mismatch.
 */
export function verifyMlDsa87(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array
): boolean {
  if (
    !(publicKey instanceof Uint8Array) ||
    !(message instanceof Uint8Array) ||
    !(signature instanceof Uint8Array)
  ) {
    return false;
  }
  if (
    publicKey.byteLength !== ML_DSA_87_PUBLIC_KEY_BYTES ||
    signature.byteLength !== ML_DSA_87_SIGNATURE_BYTES ||
    message.byteLength > ML_DSA_87_MAX_MESSAGE_BYTES
  ) {
    return false;
  }
  try {
    return ml_dsa87.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

/** Strips the 22-byte ASN.1 SPKI DER prefix from a 2,614-byte ML-DSA-87 SPKI public key. */
export function extractRawMlDsa87PublicKeyFromSpki(spkiDer: Uint8Array): Uint8Array {
  if (
    !(spkiDer instanceof Uint8Array) ||
    spkiDer.byteLength !== ML_DSA_87_SPKI_DER_BYTES ||
    !constantTimeBytesEqual(
      spkiDer.subarray(0, ML_DSA_87_SPKI_HEADER.byteLength),
      ML_DSA_87_SPKI_HEADER
    )
  ) {
    throw new EnvelopeCryptoError(
      "mldsa87_spki_invalid",
      `Expected a ${ML_DSA_87_SPKI_DER_BYTES}-byte ML-DSA-87 SubjectPublicKeyInfo DER payload.`
    );
  }
  return spkiDer.slice(ML_DSA_87_SPKI_HEADER.byteLength);
}

/** Wraps a raw 2,592-byte ML-DSA-87 public key into a 2,614-byte ASN.1 SPKI DER structure. */
export function encodeMlDsa87PublicKeyToSpki(rawPublicKey: Uint8Array): Uint8Array {
  if (!(rawPublicKey instanceof Uint8Array) || rawPublicKey.byteLength !== ML_DSA_87_PUBLIC_KEY_BYTES) {
    throw new EnvelopeCryptoError(
      "mldsa87_public_key_length_invalid",
      `Expected a raw ${ML_DSA_87_PUBLIC_KEY_BYTES}-byte ML-DSA-87 public key.`
    );
  }
  const spki = new Uint8Array(ML_DSA_87_SPKI_DER_BYTES);
  spki.set(ML_DSA_87_SPKI_HEADER, 0);
  spki.set(rawPublicKey, ML_DSA_87_SPKI_HEADER.byteLength);
  return spki;
}

/** Wraps a 32-byte ML-DSA-87 seed into a 54-byte ASN.1 PKCS#8 seed-form DER structure. */
export function encodeMlDsa87SeedToPkcs8(seed: Uint8Array): Uint8Array {
  if (!(seed instanceof Uint8Array) || seed.byteLength !== ML_DSA_87_SEED_BYTES) {
    throw new EnvelopeCryptoError(
      "mldsa87_seed_length_invalid",
      `Expected a ${ML_DSA_87_SEED_BYTES}-byte ML-DSA-87 private seed.`
    );
  }
  const pkcs8 = new Uint8Array(ML_DSA_87_PKCS8_SEED_DER_BYTES);
  pkcs8.set(ML_DSA_87_PKCS8_SEED_HEADER, 0);
  pkcs8.set(seed, ML_DSA_87_PKCS8_SEED_HEADER.byteLength);
  return pkcs8;
}
