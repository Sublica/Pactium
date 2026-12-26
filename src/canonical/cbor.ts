import type { PactiumCborValue } from "../protocol/types.js";
import { concatBytes, utf8Decode, utf8Encode } from "../shared/bytes.js";

const MAX_DEPTH = 128;
const MAX_ITEMS = 100_000;
const DEFAULT_MAX_CBOR_BYTES = 4 * 1024 * 1024;

export class PactiumCborError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "PactiumCborError";
    this.code = code;
  }
}

function isWellFormedUnicode(value: string): boolean {
  const candidate = value as unknown as { isWellFormed?: () => boolean };
  if (typeof candidate.isWellFormed === "function") {
    return candidate.isWellFormed();
  }
  return !/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/u.test(value);
}

function normalizeNfc(value: string): string {
  if (!isWellFormedUnicode(value)) {
    throw new PactiumCborError("cbor_ill_formed_string", "CBOR text string contains unpaired surrogate.");
  }
  return value.normalize("NFC");
}

function encodeHeader(major: number, argument: number): Uint8Array {
  const mt = (major & 0x07) << 5;
  if (argument < 24) {
    return Uint8Array.of(mt | argument);
  }
  if (argument <= 0xff) {
    return Uint8Array.of(mt | 24, argument);
  }
  if (argument <= 0xffff) {
    return Uint8Array.of(mt | 25, (argument >>> 8) & 0xff, argument & 0xff);
  }
  if (argument <= 0xffffffff) {
    return Uint8Array.of(
      mt | 26,
      (argument >>> 24) & 0xff,
      (argument >>> 16) & 0xff,
      (argument >>> 8) & 0xff,
      argument & 0xff
    );
  }
  // Safe integer > 2^32 - 1 (up to Number.MAX_SAFE_INTEGER = 2^53 - 1)
  const big = BigInt(argument);
  const out = new Uint8Array(9);
  out[0] = mt | 27;
  for (let i = 7; i >= 0; i -= 1) {
    out[1 + i] = Number((big >> BigInt((7 - i) * 8)) & 0xffn);
  }
  return out;
}

/**
 * RFC 8949 §4.2.1 canonical map key order:
 * shorter encoded byte string first, then lexicographical unsigned byte order.
 */
function compareCborEncodedKeys(left: Uint8Array, right: Uint8Array): number {
  if (left.byteLength !== right.byteLength) {
    return left.byteLength - right.byteLength;
  }
  for (let i = 0; i < left.byteLength; i += 1) {
    const diff = left[i]! - right[i]!;
    if (diff !== 0) return diff;
  }
  return 0;
}

function encodeValue(
  value: unknown,
  depth: number,
  active: WeakSet<object>,
  counter: { items: number }
): Uint8Array {
  if (depth > MAX_DEPTH) {
    throw new PactiumCborError("cbor_max_depth_exceeded", "CBOR value exceeded maximum nesting depth.");
  }
  counter.items += 1;
  if (counter.items > MAX_ITEMS) {
    throw new PactiumCborError("cbor_max_items_exceeded", "CBOR value exceeded maximum item count.");
  }
  if (value === null || value === undefined) {
    return Uint8Array.of(0xf6);
  }
  if (typeof value === "boolean") {
    return Uint8Array.of(value ? 0xf5 : 0xf4);
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new PactiumCborError(
        "cbor_unsafe_number",
        "Pactium deterministic CBOR permits IEEE-754 safe integers only; floats are forbidden."
      );
    }
    if (value >= 0) {
      return encodeHeader(0, value === 0 ? 0 : value);
    }
    return encodeHeader(1, -1 - value);
  }
  if (typeof value === "string") {
    const bytes = utf8Encode(normalizeNfc(value));
    return concatBytes(encodeHeader(3, bytes.byteLength), bytes);
  }
  if (value instanceof Uint8Array) {
    return concatBytes(encodeHeader(2, value.byteLength), value);
  }
  if (Array.isArray(value)) {
    if (active.has(value)) {
      throw new PactiumCborError("cbor_cyclic_value", "Cyclic array cannot be CBOR-encoded.");
    }
    active.add(value);
    try {
      const chunks: Uint8Array[] = [encodeHeader(4, value.length)];
      for (let i = 0; i < value.length; i += 1) {
        chunks.push(encodeValue(value[i], depth + 1, active, counter));
      }
      return concatBytes(...chunks);
    } finally {
      active.delete(value);
    }
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const proto = Object.getPrototypeOf(obj);
    if (proto !== Object.prototype && proto !== null) {
      throw new PactiumCborError("cbor_unsupported_type", "CBOR only supports plain objects and Uint8Array.");
    }
    if (active.has(obj)) {
      throw new PactiumCborError("cbor_cyclic_value", "Cyclic object cannot be CBOR-encoded.");
    }
    active.add(obj);
    try {
      const seenKeys = new Set<string>();
      const encodedEntries: Array<{ keyBytes: Uint8Array; valBytes: Uint8Array }> = [];
      for (const rawKey of Object.keys(obj)) {
        const member = obj[rawKey];
        if (member === undefined) continue;
        const normalizedKey = normalizeNfc(rawKey);
        if (seenKeys.has(normalizedKey)) {
          throw new PactiumCborError(
            "cbor_duplicate_key",
            `Duplicate CBOR map key after NFC normalization: ${normalizedKey}`
          );
        }
        seenKeys.add(normalizedKey);
        const rawKeyUtf8 = utf8Encode(normalizedKey);
        const keyBytes = concatBytes(encodeHeader(3, rawKeyUtf8.byteLength), rawKeyUtf8);
        const valBytes = encodeValue(member, depth + 1, active, counter);
        encodedEntries.push({ keyBytes, valBytes });
      }
      encodedEntries.sort((left, right) => compareCborEncodedKeys(left.keyBytes, right.keyBytes));
      const chunks: Uint8Array[] = [encodeHeader(5, encodedEntries.length)];
      for (const entry of encodedEntries) {
        chunks.push(entry.keyBytes, entry.valBytes);
      }
      return concatBytes(...chunks);
    } finally {
      active.delete(obj);
    }
  }
  throw new PactiumCborError("cbor_unsupported_type", `Unsupported CBOR value type: ${typeof value}`);
}

/** Encodes a value into RFC 8949 §4.2 deterministic CBOR bytes. */
export function cborEncode(value: unknown): Uint8Array {
  return encodeValue(value, 0, new WeakSet<object>(), { items: 0 });
}

/**
 * Decodes RFC 8949 §4.2 deterministic CBOR bytes, strictly rejecting:
 * - Non-minimal integer/length encodings
 * - Indefinite-length containers
 * - Floats / NaN / Infinity / tags / undefined
 * - Non-canonical map key ordering or duplicate keys
 * - Non-NFC text strings or invalid UTF-8
 * - Trailing bytes
 */
export function cborDecode(
  bytes: Uint8Array,
  options: { readonly maxBytes?: number; readonly maxDepth?: number } = {}
): PactiumCborValue {
  if (!(bytes instanceof Uint8Array)) {
    throw new PactiumCborError("cbor_invalid_input", "CBOR input must be a Uint8Array.");
  }
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_CBOR_BYTES;
  const maxDepth = options.maxDepth ?? MAX_DEPTH;
  if (bytes.byteLength === 0 || bytes.byteLength > maxBytes) {
    throw new PactiumCborError("cbor_byte_budget_exceeded", "CBOR input is empty or exceeds maxBytes.");
  }

  let offset = 0;
  let itemCount = 0;

  function ensureAvailable(count: number): void {
    if (offset + count > bytes.byteLength) {
      throw new PactiumCborError("cbor_truncated", "Unexpected end of CBOR byte stream.");
    }
  }

  function readArgument(ai: number): number {
    if (ai < 24) return ai;
    if (ai === 24) {
      ensureAvailable(1);
      const v = bytes[offset]!;
      offset += 1;
      if (v < 24) {
        throw new PactiumCborError("cbor_non_canonical_integer", "Non-minimal 1-byte CBOR argument.");
      }
      return v;
    }
    if (ai === 25) {
      ensureAvailable(2);
      const v = (bytes[offset]! << 8) | bytes[offset + 1]!;
      offset += 2;
      if (v <= 0xff) {
        throw new PactiumCborError("cbor_non_canonical_integer", "Non-minimal 2-byte CBOR argument.");
      }
      return v;
    }
    if (ai === 26) {
      ensureAvailable(4);
      const v =
        ((bytes[offset]! << 24) |
          (bytes[offset + 1]! << 16) |
          (bytes[offset + 2]! << 8) |
          bytes[offset + 3]!) >>>
        0;
      offset += 4;
      if (v <= 0xffff) {
        throw new PactiumCborError("cbor_non_canonical_integer", "Non-minimal 4-byte CBOR argument.");
      }
      return v;
    }
    if (ai === 27) {
      ensureAvailable(8);
      let big = 0n;
      for (let i = 0; i < 8; i += 1) {
        big = (big << 8n) | BigInt(bytes[offset + i]!);
      }
      offset += 8;
      if (big <= 0xffffffffn) {
        throw new PactiumCborError("cbor_non_canonical_integer", "Non-minimal 8-byte CBOR argument.");
      }
      if (big > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw new PactiumCborError("cbor_unsafe_number", "CBOR integer exceeds IEEE-754 safe integer range.");
      }
      return Number(big);
    }
    throw new PactiumCborError("cbor_invalid_additional_info", `Unsupported CBOR additional info: ${ai}`);
  }

  function decodeItem(depth: number): PactiumCborValue {
    if (depth > maxDepth) {
      throw new PactiumCborError("cbor_max_depth_exceeded", "CBOR exceeded maximum nesting depth.");
    }
    itemCount += 1;
    if (itemCount > MAX_ITEMS) {
      throw new PactiumCborError("cbor_max_items_exceeded", "CBOR exceeded maximum item count.");
    }
    ensureAvailable(1);
    const initial = bytes[offset]!;
    offset += 1;
    const major = initial >>> 5;
    const ai = initial & 0x1f;

    if (major === 0) {
      return readArgument(ai);
    }
    if (major === 1) {
      const arg = readArgument(ai);
      const val = -1 - arg;
      if (!Number.isSafeInteger(val)) {
        throw new PactiumCborError("cbor_unsafe_number", "CBOR negative integer exceeds safe integer range.");
      }
      return val;
    }
    if (major === 2) {
      if (ai === 31) {
        throw new PactiumCborError("cbor_indefinite_length", "Indefinite-length byte strings are forbidden.");
      }
      const len = readArgument(ai);
      ensureAvailable(len);
      const out = bytes.slice(offset, offset + len);
      offset += len;
      return out;
    }
    if (major === 3) {
      if (ai === 31) {
        throw new PactiumCborError("cbor_indefinite_length", "Indefinite-length text strings are forbidden.");
      }
      const len = readArgument(ai);
      ensureAvailable(len);
      const slice = bytes.subarray(offset, offset + len);
      offset += len;
      let text: string;
      try {
        text = utf8Decode(slice);
      } catch {
        throw new PactiumCborError("cbor_invalid_utf8", "CBOR text string is not valid UTF-8.");
      }
      if (text !== text.normalize("NFC")) {
        throw new PactiumCborError("cbor_non_nfc_string", "CBOR text string must be Unicode NFC normalized.");
      }
      return text;
    }
    if (major === 4) {
      if (ai === 31) {
        throw new PactiumCborError("cbor_indefinite_length", "Indefinite-length arrays are forbidden.");
      }
      const len = readArgument(ai);
      const arr: PactiumCborValue[] = [];
      for (let i = 0; i < len; i += 1) {
        arr.push(decodeItem(depth + 1));
      }
      return arr;
    }
    if (major === 5) {
      if (ai === 31) {
        throw new PactiumCborError("cbor_indefinite_length", "Indefinite-length maps are forbidden.");
      }
      const len = readArgument(ai);
      const obj: { [key: string]: PactiumCborValue } = {};
      let prevKeyBytes: Uint8Array | null = null;
      for (let i = 0; i < len; i += 1) {
        const keyStart = offset;
        const key = decodeItem(depth + 1);
        const keyEnd = offset;
        if (typeof key !== "string") {
          throw new PactiumCborError("cbor_non_string_map_key", "Pactium deterministic CBOR maps require string keys.");
        }
        const keyBytes = bytes.subarray(keyStart, keyEnd);
        if (prevKeyBytes !== null) {
          const cmp = compareCborEncodedKeys(prevKeyBytes, keyBytes);
          if (cmp === 0) {
            throw new PactiumCborError("cbor_duplicate_key", `Duplicate CBOR map key: ${key}`);
          }
          if (cmp > 0) {
            throw new PactiumCborError(
              "cbor_non_canonical_map_order",
              "CBOR map keys are not in RFC 8949 §4.2.1 canonical order."
            );
          }
        }
        prevKeyBytes = keyBytes;
        const val = decodeItem(depth + 1);
        Object.defineProperty(obj, key, {
          value: val,
          enumerable: true,
          configurable: true,
          writable: true
        });
      }
      return obj;
    }
    if (major === 7) {
      if (ai === 20) return false;
      if (ai === 21) return true;
      if (ai === 22) return null;
      throw new PactiumCborError(
        "cbor_unsupported_simple_or_float",
        `CBOR floats, undefined, and non-boolean simple values are forbidden (ai=${ai}).`
      );
    }
    throw new PactiumCborError("cbor_unsupported_major_type", `Unsupported CBOR major type: ${major}`);
  }

  const result = decodeItem(0);
  if (offset !== bytes.byteLength) {
    throw new PactiumCborError("cbor_trailing_bytes", "Trailing bytes after CBOR document.");
  }
  return result;
}
