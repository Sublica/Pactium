import { canonicalDecode, canonicalEncode, normalizeCanonicalValue } from "../canonical/jcs.js";
import {
  PACTIUM_BUNDLE_ENCODING,
  PACTIUM_PROOF_BUNDLE_TYPE,
  PACTIUM_PROTOCOL,
  PACTIUM_SCHEMA_VERSION
} from "../protocol/constants.js";
import { cidForBytes, protocolHash } from "../protocol/hashing.js";
import type {
  PactiumBlockReader,
  PactiumIndexProofContext,
  PactiumProofBundle,
  PactiumProofEnvelope,
  PactiumRecord,
  PactiumVerificationFailure
} from "../protocol/types.js";
import {
  concatBytes,
  decodeStrictStandardBase64,
  encodeStandardBase64,
  utf8Decode,
  utf8Encode
} from "../shared/bytes.js";
import { asArray, asRecord } from "../shared/records.js";
import { createVerificationFailure } from "../verification/failure.js";
import { verifyProofEnvelope } from "./envelope.js";

const BUNDLE_MAGIC = "PACTIUM1";
const MAGIC_BYTES = utf8Encode(BUNDLE_MAGIC);

function writeU32BE(value: number): Uint8Array {
  return Uint8Array.of(
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff
  );
}

function readU32BE(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset]! << 24) |
      (bytes[offset + 1]! << 16) |
      (bytes[offset + 2]! << 8) |
      bytes[offset + 3]!) >>>
    0
  );
}

export async function buildProofBundle(input: {
  readonly envelope: PactiumProofEnvelope;
  readonly blocks: PactiumBlockReader;
}): Promise<PactiumProofBundle> {
  const { envelope, blocks } = input;
  const blockCids = new Set<string>();
  if (typeof envelope.factRef?.["cid"] === "string") blockCids.add(envelope.factRef["cid"]);
  for (const ref of asArray<PactiumRecord>(envelope.proofRefs)) {
    if (typeof ref["cid"] === "string") blockCids.add(ref["cid"]);
  }
  for (const ext of asArray<PactiumRecord>(envelope.extensions)) {
    if (typeof ext["cid"] === "string") blockCids.add(ext["cid"]);
  }

  const index: PactiumRecord[] = [];
  const chunks: Uint8Array[] = [MAGIC_BYTES];
  let offset = MAGIC_BYTES.byteLength;

  const sortedCids = [...blockCids].sort();
  for (const cid of sortedCids) {
    const block = await blocks.getBlock(cid);
    if (!block?.bytes) continue;
    const cidBytes = utf8Encode(cid);
    const recordHeader = concatBytes(writeU32BE(cidBytes.byteLength), cidBytes, writeU32BE(block.bytes.byteLength));
    chunks.push(recordHeader, block.bytes);
    index.push({
      cid,
      offset,
      byteLength: block.bytes.byteLength
    });
    offset += recordHeader.byteLength + block.bytes.byteLength;
  }

  const binary = concatBytes(...chunks);
  const binaryBase64 = encodeStandardBase64(binary);
  const manifest = normalizeCanonicalValue({
    protocol: PACTIUM_PROTOCOL,
    schema: PACTIUM_SCHEMA_VERSION,
    bundleType: PACTIUM_PROOF_BUNDLE_TYPE,
    blocksEncoding: PACTIUM_BUNDLE_ENCODING,
    envelopeId: envelope.envelopeId,
    blockCount: index.length,
    byteLength: binary.byteLength,
    criticalExtensions: asArray<string>(envelope.criticalExtensions)
  }) as PactiumRecord;

  const bundleHash = protocolHash("proof.bundle", {
    manifest,
    envelope,
    index,
    binaryCid: cidForBytes(binary)
  });

  return {
    protocol: PACTIUM_PROTOCOL,
    schema: PACTIUM_SCHEMA_VERSION,
    bundleType: PACTIUM_PROOF_BUNDLE_TYPE,
    manifest,
    envelope,
    index,
    blocksEncoding: PACTIUM_BUNDLE_ENCODING,
    binaryBase64,
    byteLength: binary.byteLength,
    bundleHash
  };
}

export async function verifyProofBundle(
  bundle: PactiumProofBundle,
  options: {
    readonly verifyAllBlocks?: boolean;
    readonly maxBundleBytes?: number;
    readonly trustPolicy?: string;
    readonly trustedManifest?: PactiumRecord | null;
    readonly supportedCriticalExtensions?: readonly string[];
    readonly indexContext?: PactiumIndexProofContext | undefined;
  } = {}
) {
  const failures: PactiumVerificationFailure[] = [];

  if (!bundle || typeof bundle !== "object" || bundle.bundleType !== PACTIUM_PROOF_BUNDLE_TYPE) {
    failures.push(
      createVerificationFailure({
        layer: "bundle",
        code: "invalid_bundle_type",
        message: `Expected bundleType=${PACTIUM_PROOF_BUNDLE_TYPE}.`
      })
    );
    return { protocol: PACTIUM_PROTOCOL, ok: false, failures };
  }

  const binary = decodeStrictStandardBase64(String(bundle.binaryBase64 || ""));
  if (!binary || binary.byteLength < MAGIC_BYTES.byteLength) {
    failures.push(
      createVerificationFailure({
        layer: "bundle",
        code: "corrupt_bundle_binary",
        message: "Bundle binaryBase64 is malformed or truncated."
      })
    );
    return { protocol: PACTIUM_PROTOCOL, ok: false, failures };
  }

  const maxBytes = Number(options.maxBundleBytes ?? 16 * 1024 * 1024);
  if (binary.byteLength > maxBytes) {
    failures.push(
      createVerificationFailure({
        layer: "bundle",
        code: "bundle_byte_budget_exceeded",
        message: `Bundle size ${binary.byteLength} exceeds maxBundleBytes ${maxBytes}.`
      })
    );
    return { protocol: PACTIUM_PROTOCOL, ok: false, failures };
  }

  if (utf8Decode(binary.subarray(0, MAGIC_BYTES.byteLength)) !== BUNDLE_MAGIC) {
    failures.push(
      createVerificationFailure({
        layer: "bundle",
        code: "invalid_bundle_magic",
        message: "Bundle binary header magic mismatch."
      })
    );
    return { protocol: PACTIUM_PROTOCOL, ok: false, failures };
  }

  const blocksByCid = new Map<string, Uint8Array>();
  let cursor = MAGIC_BYTES.byteLength;
  while (cursor < binary.byteLength) {
    if (cursor + 4 > binary.byteLength) {
      failures.push(createVerificationFailure({ layer: "bundle", code: "truncated_bundle_record" }));
      break;
    }
    const offset = cursor;
    const cidLen = readU32BE(binary, cursor);
    cursor += 4;
    if (cursor + cidLen + 4 > binary.byteLength) {
      failures.push(createVerificationFailure({ layer: "bundle", code: "truncated_bundle_record" }));
      break;
    }
    const cid = utf8Decode(binary.subarray(cursor, cursor + cidLen));
    cursor += cidLen;
    const dataLen = readU32BE(binary, cursor);
    cursor += 4;
    if (cursor + dataLen > binary.byteLength) {
      failures.push(createVerificationFailure({ layer: "bundle", code: "truncated_bundle_record" }));
      break;
    }
    const payload = binary.slice(cursor, cursor + dataLen);
    cursor += dataLen;
    if (cidForBytes(payload) !== cid) {
      failures.push(
        createVerificationFailure({
          layer: "bundle",
          code: "bundle_block_cid_mismatch",
          evidenceRef: cid
        })
      );
      break;
    }
    const entry = Array.isArray(bundle.index) ? bundle.index[blocksByCid.size] : undefined;
    if (entry?.["cid"] !== cid || entry["offset"] !== offset || entry["byteLength"] !== dataLen || blocksByCid.has(cid)) {
      failures.push(createVerificationFailure({ layer: "bundle", code: "invalid_bundle_index" }));
      break;
    }
    blocksByCid.set(cid, payload);
  }

  if (!Array.isArray(bundle.index) || bundle.index.length !== blocksByCid.size) {
    failures.push(createVerificationFailure({ layer: "bundle", code: "invalid_bundle_index" }));
  }
  const expectedBundleHash = protocolHash("proof.bundle", {
    manifest: bundle.manifest,
    envelope: bundle.envelope,
    index: asArray(bundle.index),
    binaryCid: cidForBytes(binary)
  });
  if (bundle.bundleHash !== expectedBundleHash) {
    failures.push(
      createVerificationFailure({
        layer: "bundle",
        code: "bundle_hash_mismatch",
        message: "Bundle hash does not match manifest + envelope + binary contents."
      })
    );
  }

  const bundleBlockView: PactiumBlockReader = {
    getBlock(cid: string) {
      const raw = blocksByCid.get(cid);
      if (!raw) return null;
      return { cid, bytes: raw, byteLength: raw.byteLength, value: canonicalDecode(raw) };
    }
  };

  const envelopeResult = await verifyProofEnvelope(bundle.envelope, {
    blocks: bundleBlockView,
    trustPolicy: options.trustPolicy,
    trustedManifest: options.trustedManifest,
    supportedCriticalExtensions: options.supportedCriticalExtensions,
    indexContext: options.indexContext
  });
  failures.push(...envelopeResult.failures);

  return {
    protocol: PACTIUM_PROTOCOL,
    ok: failures.length === 0,
    bundleHash: expectedBundleHash,
    envelope: envelopeResult,
    failures,
    warnings: envelopeResult.warnings ?? []
  };
}

export { canonicalEncode, asRecord };
