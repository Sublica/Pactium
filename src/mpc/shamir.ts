import {
  computeMerkleTreeRoot,
  createLedgerInclusionProof,
  ledgerLeafHash,
  verifyLedgerInclusionProof
} from "../ledger/transparency-log.js";
import { PACTIUM_PROTOCOL } from "../protocol/constants.js";
import { hkdfSha256Bytes, protocolHash } from "../protocol/hashing.js";
import type { ShamirShare, ShamirSplitResult } from "../protocol/types.js";
import {
  decodeStrictStandardBase64,
  encodeStandardBase64,
  randomBytes,
  utf8Encode
} from "../shared/bytes.js";

/**
 * GF(256) arithmetic with the standard AES/Rijndael irreducible polynomial
 * x^8 + x^4 + x^3 + x + 1 (0x11b).
 */
const GF256_EXP = new Uint8Array(512);
const GF256_LOG = new Uint8Array(256);

(() => {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF256_EXP[i] = x;
    GF256_EXP[i + 255] = x;
    GF256_LOG[x] = i;
    // Generator 0x03 in GF(2^8) mod 0x11b: x * 3 = (x << 1) ^ x ^ (x & 0x80 ? 0x1b : 0)
    const x2 = ((x << 1) ^ (x & 0x80 ? 0x1b : 0)) & 0xff;
    x = x2 ^ x;
  }
})();

export function gf256Add(a: number, b: number): number {
  return (a ^ b) & 0xff;
}

export function gf256Mul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF256_EXP[GF256_LOG[a]! + GF256_LOG[b]!]!;
}

export function gf256Inv(a: number): number {
  if (a === 0) throw new RangeError("Division by zero in GF(256).");
  return GF256_EXP[255 - GF256_LOG[a]!]!;
}

export function gf256Div(a: number, b: number): number {
  if (b === 0) throw new RangeError("Division by zero in GF(256).");
  if (a === 0) return 0;
  return GF256_EXP[(GF256_LOG[a]! - GF256_LOG[b]! + 255) % 255]!;
}

function evalPolynomial(coeffs: Uint8Array, x: number): number {
  // Horner's method from highest degree down to degree 0
  let result = 0;
  for (let i = coeffs.byteLength - 1; i >= 0; i -= 1) {
    result = gf256Add(gf256Mul(result, x), coeffs[i]!);
  }
  return result;
}

function expandEntropy(seed: Uint8Array, label: string, length: number): Uint8Array {
  if (length === 0) return new Uint8Array(0);
  const salt = utf8Encode("pactium.v1.mpc.shamir.entropy");
  const out = new Uint8Array(length);
  let offset = 0;
  let block = 0;
  while (offset < length) {
    const chunkLen = Math.min(32, length - offset);
    const derived = hkdfSha256Bytes(seed, salt, utf8Encode(`${label}:${block}`), chunkLen);
    out.set(derived, offset);
    offset += chunkLen;
    block += 1;
  }
  return out;
}

export function computeShareCommitment(input: {
  readonly index: number;
  readonly threshold: number;
  readonly totalShares: number;
  readonly valueBase64: string;
  readonly saltBase64: string;
}): string {
  return protocolHash("mpc.shamir.share", {
    index: input.index,
    saltBase64: input.saltBase64,
    threshold: input.threshold,
    totalShares: input.totalShares,
    valueBase64: input.valueBase64
  });
}

export function computeSecretCommitment(secret: Uint8Array, secretSaltBase64: string): string {
  return protocolHash("mpc.shamir.secret", {
    secretBase64: encodeStandardBase64(secret),
    secretSaltBase64
  });
}

/**
 * Splits `secret` into `totalShares` Shamir GF(256) shares with threshold `threshold`,
 * producing verifiable Merkle share commitments so each holder can prove share integrity
 * against `commitmentRoot` without revealing other shares.
 */
export function splitSecret(
  secret: Uint8Array,
  options: {
    readonly threshold: number;
    readonly totalShares: number;
    /** Optional deterministic 32-byte seed (for reproducible test vectors only). */
    readonly deterministicEntropy?: Uint8Array;
  }
): ShamirSplitResult {
  if (!(secret instanceof Uint8Array) || secret.byteLength === 0) {
    throw new TypeError("Secret must be a non-empty Uint8Array.");
  }
  const threshold = Number(options.threshold);
  const totalShares = Number(options.totalShares);
  if (
    !Number.isSafeInteger(threshold) ||
    !Number.isSafeInteger(totalShares) ||
    threshold < 1 ||
    threshold > totalShares ||
    totalShares > 255
  ) {
    throw new RangeError("Shamir parameters must satisfy 1 <= threshold <= totalShares <= 255.");
  }

  const seed = options.deterministicEntropy;
  if (seed !== undefined && (!(seed instanceof Uint8Array) || seed.byteLength < 16)) {
    throw new TypeError("deterministicEntropy must be a Uint8Array of at least 16 bytes.");
  }

  const coeffCount = secret.byteLength * (threshold - 1);
  const randomCoeffs = seed
    ? expandEntropy(seed, "coeffs", coeffCount)
    : randomBytes(coeffCount);

  const shareBuffers: Uint8Array[] = Array.from(
    { length: totalShares },
    () => new Uint8Array(secret.byteLength)
  );
  const coeffs = new Uint8Array(threshold);

  for (let byteIdx = 0; byteIdx < secret.byteLength; byteIdx += 1) {
    coeffs[0] = secret[byteIdx]!;
    for (let deg = 1; deg < threshold; deg += 1) {
      coeffs[deg] = randomCoeffs[byteIdx * (threshold - 1) + (deg - 1)]!;
    }
    for (let shareIdx = 0; shareIdx < totalShares; shareIdx += 1) {
      shareBuffers[shareIdx]![byteIdx] = evalPolynomial(coeffs, shareIdx + 1);
    }
  }

  const salts: Uint8Array[] = Array.from({ length: totalShares }, (_, i) =>
    seed ? expandEntropy(seed, `share-salt-${i + 1}`, 32) : randomBytes(32)
  );
  const secretSalt = seed ? expandEntropy(seed, "secret-salt", 32) : randomBytes(32);
  const secretSaltBase64 = encodeStandardBase64(secretSalt);
  const secretCommitment = computeSecretCommitment(secret, secretSaltBase64);

  const preliminary = shareBuffers.map((buf, i) => {
    const index = i + 1;
    const valueBase64 = encodeStandardBase64(buf);
    const saltBase64 = encodeStandardBase64(salts[i]!);
    const commitment = computeShareCommitment({
      index,
      threshold,
      totalShares,
      valueBase64,
      saltBase64
    });
    return { index, valueBase64, saltBase64, commitment };
  });

  const leafHashes = preliminary.map((item) =>
    ledgerLeafHash({ index: item.index, commitment: item.commitment })
  );
  const commitmentRoot = computeMerkleTreeRoot(leafHashes);

  const shares: ShamirShare[] = preliminary.map((item, i) =>
    Object.freeze({
      index: item.index,
      threshold,
      totalShares,
      valueBase64: item.valueBase64,
      saltBase64: item.saltBase64,
      commitment: item.commitment,
      inclusionProof: createLedgerInclusionProof({
        leafHashes,
        index: i,
        leaf: { index: item.index, commitment: item.commitment }
      })
    })
  );

  return Object.freeze({
    protocol: PACTIUM_PROTOCOL,
    field: "gf256-0x11b",
    threshold,
    totalShares,
    secretLength: secret.byteLength,
    commitmentRoot,
    secretCommitment,
    secretSaltBase64,
    shares: Object.freeze(shares)
  });
}

/** Verifies a single Shamir share's digest and Merkle inclusion against `commitmentRoot`. */
export function verifyShareCommitment(share: ShamirShare, commitmentRoot: string): boolean {
  if (!share || typeof share !== "object") return false;
  if (!Number.isSafeInteger(share.index) || share.index < 1 || share.index > 255) return false;
  if (!decodeStrictStandardBase64(share.valueBase64)) return false;
  if (!decodeStrictStandardBase64(share.saltBase64, 32)) return false;

  const expectedCommitment = computeShareCommitment({
    index: share.index,
    threshold: share.threshold,
    totalShares: share.totalShares,
    valueBase64: share.valueBase64,
    saltBase64: share.saltBase64
  });
  if (expectedCommitment !== share.commitment) return false;

  return verifyLedgerInclusionProof({
    head: { size: share.totalShares, rootHash: commitmentRoot },
    proof: share.inclusionProof,
    leaf: { index: share.index, commitment: share.commitment }
  });
}

/**
 * Reconstructs a secret from `>= threshold` Shamir GF(256) shares via Lagrange interpolation at x=0.
 * Optionally enforces Merkle share-commitment verification and reconstructed secret commitment verification.
 */
export function combineShares(
  shares: readonly ShamirShare[],
  options: {
    readonly expectedCommitmentRoot?: string;
    readonly expectedSecretCommitment?: string;
    readonly secretSaltBase64?: string;
  } = {}
): Uint8Array {
  if (!Array.isArray(shares) || shares.length === 0) {
    throw new TypeError("At least one Shamir share is required.");
  }
  const threshold = shares[0]!.threshold;
  const totalShares = shares[0]!.totalShares;
  if (shares.length < threshold) {
    throw new RangeError(`Need at least ${threshold} shares to combine, received ${shares.length}.`);
  }

  const seenIndices = new Set<number>();
  const decoded: Array<{ index: number; bytes: Uint8Array }> = [];
  let expectedLength = -1;

  for (const share of shares) {
    if (share.threshold !== threshold || share.totalShares !== totalShares) {
      throw new TypeError("All combined shares must belong to the same threshold scheme.");
    }
    if (!Number.isSafeInteger(share.index) || share.index < 1 || share.index > 255) {
      throw new RangeError(`Invalid share index: ${share.index}`);
    }
    if (seenIndices.has(share.index)) {
      throw new TypeError(`Duplicate share index: ${share.index}`);
    }
    seenIndices.add(share.index);

    if (options.expectedCommitmentRoot !== undefined) {
      if (!verifyShareCommitment(share, options.expectedCommitmentRoot)) {
        throw new Error(`Share commitment verification failed for share index ${share.index}.`);
      }
    }

    const bytes = decodeStrictStandardBase64(share.valueBase64);
    if (!bytes || bytes.byteLength === 0) {
      throw new TypeError(`Malformed share bytes for share index ${share.index}.`);
    }
    if (expectedLength === -1) expectedLength = bytes.byteLength;
    else if (bytes.byteLength !== expectedLength) {
      throw new TypeError("All combined shares must have identical byte length.");
    }
    decoded.push({ index: share.index, bytes });
  }

  const subset = decoded.slice(0, threshold);
  const out = new Uint8Array(expectedLength);

  // Precompute Lagrange basis coefficients L_i(0) = prod_{j != i} x_j / (x_j ^ x_i)
  const lagrange = new Uint8Array(subset.length);
  for (let i = 0; i < subset.length; i += 1) {
    const xi = subset[i]!.index;
    let num = 1;
    let den = 1;
    for (let j = 0; j < subset.length; j += 1) {
      if (i === j) continue;
      const xj = subset[j]!.index;
      num = gf256Mul(num, xj);
      den = gf256Mul(den, gf256Add(xj, xi));
    }
    lagrange[i] = gf256Div(num, den);
  }

  for (let byteIdx = 0; byteIdx < expectedLength; byteIdx += 1) {
    let acc = 0;
    for (let i = 0; i < subset.length; i += 1) {
      acc = gf256Add(acc, gf256Mul(subset[i]!.bytes[byteIdx]!, lagrange[i]!));
    }
    out[byteIdx] = acc;
  }

  if (options.expectedSecretCommitment !== undefined) {
    if (!options.secretSaltBase64) {
      throw new TypeError("secretSaltBase64 is required when verifying expectedSecretCommitment.");
    }
    const actual = computeSecretCommitment(out, options.secretSaltBase64);
    if (actual !== options.expectedSecretCommitment) {
      throw new Error("Reconstructed secret failed secretCommitment verification.");
    }
  }

  return out;
}
