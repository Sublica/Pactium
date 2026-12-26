import type { PactiumCanonicalValue } from "../protocol/types.js";
import { encodeStandardBase64, toBytes, utf8Decode, utf8Encode } from "../shared/bytes.js";

const MAX_DEPTH = 256;
const MAX_NODES = 100_000;
const DEFAULT_MAX_JSON_BYTES = 1_048_576;

// Printable ASCII excluding `"` (0x22), `\` (0x5c), and control chars (< 0x20).
// NFC-invariant and requires no JSON escaping.
const JSON_SAFE_ASCII = /^[\x20\x21\x23-\x5b\x5d-\x7e]*$/;

export class PactiumCanonicalError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "PactiumCanonicalError";
    this.code = code;
  }
}

interface CanonicalContext {
  nodeCount: number;
  active: WeakSet<object>;
}

function createCanonicalContext(): CanonicalContext {
  return { nodeCount: 0, active: new WeakSet<object>() };
}

function guardNode(depth: number, ctx: CanonicalContext): void {
  if (depth > MAX_DEPTH) {
    throw new PactiumCanonicalError(
      "jcs_max_depth_exceeded",
      "Pactium Canonical Value exceeded maximum nesting depth."
    );
  }
  ctx.nodeCount += 1;
  if (ctx.nodeCount > MAX_NODES) {
    throw new PactiumCanonicalError(
      "jcs_max_nodes_exceeded",
      "Pactium Canonical Value exceeded maximum node count."
    );
  }
}

function isWellFormedUnicode(value: string): boolean {
  const candidate = value as unknown as { isWellFormed?: () => boolean };
  if (typeof candidate.isWellFormed === "function") {
    return candidate.isWellFormed();
  }
  return !/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/u.test(value);
}

function normalizeNfcString(value: string): string {
  if (JSON_SAFE_ASCII.test(value)) return value;
  if (!isWellFormedUnicode(value)) {
    throw new PactiumCanonicalError(
      "jcs_ill_formed_string",
      "Pactium Canonical Value strings must be well-formed UTF-16 without unpaired surrogates."
    );
  }
  return value.normalize("NFC");
}

function canonicalNumber(value: number): number {
  if (!Number.isSafeInteger(value)) {
    if (!Number.isFinite(value)) {
      throw new PactiumCanonicalError(
        "jcs_unsafe_number",
        "Pactium Canonical Value only supports finite safe integers."
      );
    }
    throw new PactiumCanonicalError(
      "jcs_unsafe_number",
      "Pactium Canonical Value only supports safe integers (IEEE 754 53-bit); floats are forbidden."
    );
  }
  return value === 0 ? 0 : value;
}

function compareUtf16CodeUnits(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function normalizeObjectEntries(
  obj: Record<string, unknown>
): Array<[string, unknown]> {
  const seen = new Set<string>();
  const entries: Array<[string, unknown]> = [];
  for (const rawKey of Object.keys(obj)) {
    const member = obj[rawKey];
    if (member === undefined) continue;
    const normalizedKey = normalizeNfcString(rawKey);
    if (seen.has(normalizedKey)) {
      throw new PactiumCanonicalError(
        "jcs_duplicate_key",
        `Duplicate object key after Unicode NFC normalization: ${normalizedKey}`
      );
    }
    seen.add(normalizedKey);
    entries.push([normalizedKey, member]);
  }
  entries.sort((left, right) => compareUtf16CodeUnits(left[0], right[0]));
  return entries;
}

function normalizeWithContext(
  value: unknown,
  depth: number,
  ctx: CanonicalContext
): PactiumCanonicalValue {
  guardNode(depth, ctx);
  if (value === null || value === undefined) return null;
  const type = typeof value;
  if (type === "string") return normalizeNfcString(value as string);
  if (type === "number") return canonicalNumber(value as number);
  if (type === "boolean") return value as boolean;
  if (type === "object") {
    const obj = value as object;
    if (ctx.active.has(obj)) {
      throw new PactiumCanonicalError("jcs_cyclic_value", "Cyclic structure cannot be canonicalized.");
    }
    if (Array.isArray(obj)) {
      ctx.active.add(obj);
      try {
        const output = new Array<PactiumCanonicalValue>(obj.length);
        for (let i = 0; i < obj.length; i += 1) {
          output[i] = normalizeWithContext(obj[i], depth + 1, ctx);
        }
        return output;
      } finally {
        ctx.active.delete(obj);
      }
    }
    if (obj instanceof Uint8Array) {
      return { $bytes: encodeStandardBase64(obj) };
    }
    if (Object.hasOwn(obj, "$bytes")) {
      throw new PactiumCanonicalError(
        "jcs_reserved_bytes_key",
        "Pactium Canonical Value reserves $bytes for binary data."
      );
    }
    const proto = Object.getPrototypeOf(obj);
    if (proto !== Object.prototype && proto !== null) {
      throw new PactiumCanonicalError(
        "jcs_unsupported_type",
        "Pactium Canonical Value only supports plain objects."
      );
    }
    ctx.active.add(obj);
    try {
      const entries = normalizeObjectEntries(obj as Record<string, unknown>);
      const output: { [key: string]: PactiumCanonicalValue } = {};
      for (const [key, nested] of entries) {
        const normalized = normalizeWithContext(nested, depth + 1, ctx);
        if (key === "__proto__") {
          Object.defineProperty(output, key, {
            value: normalized,
            enumerable: true,
            writable: true,
            configurable: true
          });
        } else {
          output[key] = normalized;
        }
      }
      return output;
    } finally {
      ctx.active.delete(obj);
    }
  }
  throw new PactiumCanonicalError(
    "jcs_unsupported_type",
    `Unsupported Pactium Canonical Value type: ${type}`
  );
}

function encodeStringToken(value: string): string {
  const nfc = normalizeNfcString(value);
  return JSON_SAFE_ASCII.test(nfc) ? `"${nfc}"` : JSON.stringify(nfc);
}

function writeCanonical(value: unknown, depth: number, ctx: CanonicalContext): string {
  guardNode(depth, ctx);
  if (value === null || value === undefined) return "null";
  const type = typeof value;
  if (type === "string") return encodeStringToken(value as string);
  if (type === "number") {
    const num = canonicalNumber(value as number);
    return num === 0 ? "0" : String(num);
  }
  if (type === "boolean") return value ? "true" : "false";
  if (type === "object") {
    const obj = value as object;
    if (ctx.active.has(obj)) {
      throw new PactiumCanonicalError("jcs_cyclic_value", "Cyclic structure cannot be canonicalized.");
    }
    if (Array.isArray(obj)) {
      ctx.active.add(obj);
      try {
        let out = "[";
        for (let i = 0; i < obj.length; i += 1) {
          if (i > 0) out += ",";
          out += writeCanonical(obj[i], depth + 1, ctx);
        }
        return `${out}]`;
      } finally {
        ctx.active.delete(obj);
      }
    }
    if (obj instanceof Uint8Array) {
      return `{"$bytes":"${encodeStandardBase64(obj)}"}`;
    }
    if (Object.hasOwn(obj, "$bytes")) {
      throw new PactiumCanonicalError(
        "jcs_reserved_bytes_key",
        "Pactium Canonical Value reserves $bytes for binary data."
      );
    }
    const proto = Object.getPrototypeOf(obj);
    if (proto !== Object.prototype && proto !== null) {
      throw new PactiumCanonicalError(
        "jcs_unsupported_type",
        "Pactium Canonical Value only supports plain objects."
      );
    }
    ctx.active.add(obj);
    try {
      const entries = normalizeObjectEntries(obj as Record<string, unknown>);
      let out = "{";
      for (let i = 0; i < entries.length; i += 1) {
        const [key, nested] = entries[i]!;
        if (i > 0) out += ",";
        const encodedKey = JSON_SAFE_ASCII.test(key) ? `"${key}"` : JSON.stringify(key);
        out += `${encodedKey}:${writeCanonical(nested, depth + 1, ctx)}`;
      }
      return `${out}}`;
    } finally {
      ctx.active.delete(obj);
    }
  }
  throw new PactiumCanonicalError(
    "jcs_unsupported_type",
    `Unsupported Pactium Canonical Value type: ${type}`
  );
}

/**
 * Normalizes a value according to strict Pactium v1 RFC 8785 JCS rules:
 * Unicode NFC on both object keys and string values, safe integers only,
 * duplicate key & NFC collision rejection, UTF-16 code-unit key order.
 */
export function normalizeCanonicalValue(value: unknown): PactiumCanonicalValue {
  return normalizeWithContext(value, 0, createCanonicalContext());
}

/** Single-pass strict RFC 8785 JCS serializer with Unicode NFC on keys and strings. */
export function canonicalString(value: unknown): string {
  return writeCanonical(value, 0, createCanonicalContext());
}

/** Encodes a value into UTF-8 bytes of its strict RFC 8785 JCS representation. */
export function canonicalEncode(value: unknown): Uint8Array {
  return utf8Encode(canonicalString(value));
}

/**
 * Strictly parses JSON text enforcing:
 * - No duplicate keys (neither verbatim nor after Unicode NFC normalization)
 * - Safe integers only (rejects fractions, exponents, and out-of-range integers)
 * - Well-formed UTF-16 strings (rejects lone surrogates), normalized to NFC
 * - Byte budget & nesting depth guards
 */
export function parseStrictCanonicalJson(
  jsonText: string,
  options: { readonly maxBytes?: number; readonly maxDepth?: number } = {}
): PactiumCanonicalValue {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_JSON_BYTES;
  const maxDepth = options.maxDepth ?? MAX_DEPTH;
  if (typeof jsonText !== "string" || !isWellFormedUnicode(jsonText)) {
    throw new PactiumCanonicalError("json_invalid_text", "JSON input must be a well-formed string.");
  }
  const encodedBytes = utf8Encode(jsonText);
  if (encodedBytes.byteLength === 0 || encodedBytes.byteLength > maxBytes) {
    throw new PactiumCanonicalError("json_byte_budget_exceeded", "JSON input is empty or exceeds maxBytes.");
  }

  let cursor = 0;
  const length = jsonText.length;
  let nodeCount = 0;

  function skipWhitespace(): void {
    while (cursor < length) {
      const ch = jsonText.charCodeAt(cursor);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        cursor += 1;
      } else {
        break;
      }
    }
  }

  function parseStringToken(): string {
    const start = cursor;
    if (jsonText.charCodeAt(cursor) !== 0x22) {
      throw new PactiumCanonicalError("json_syntax_error", "Expected JSON string.");
    }
    cursor += 1;
    while (cursor < length) {
      const ch = jsonText.charCodeAt(cursor);
      if (ch === 0x22) {
        cursor += 1;
        let parsed: unknown;
        try {
          parsed = JSON.parse(jsonText.slice(start, cursor));
        } catch {
          throw new PactiumCanonicalError("json_syntax_error", "Malformed JSON string token.");
        }
        if (typeof parsed !== "string" || !isWellFormedUnicode(parsed)) {
          throw new PactiumCanonicalError(
            "jcs_ill_formed_string",
            "JSON string contains unpaired surrogate."
          );
        }
        return normalizeNfcString(parsed);
      }
      if (ch === 0x5c) {
        cursor += 2;
        continue;
      }
      if (ch < 0x20) {
        throw new PactiumCanonicalError("json_syntax_error", "Unescaped control character in JSON string.");
      }
      cursor += 1;
    }
    throw new PactiumCanonicalError("json_syntax_error", "Unterminated JSON string.");
  }

  function parseValue(depth: number): PactiumCanonicalValue {
    if (depth > maxDepth) {
      throw new PactiumCanonicalError("jcs_max_depth_exceeded", "JSON exceeded maximum nesting depth.");
    }
    nodeCount += 1;
    if (nodeCount > MAX_NODES) {
      throw new PactiumCanonicalError("jcs_max_nodes_exceeded", "JSON exceeded maximum node count.");
    }
    skipWhitespace();
    if (cursor >= length) {
      throw new PactiumCanonicalError("json_syntax_error", "Unexpected end of JSON input.");
    }
    const ch = jsonText.charCodeAt(cursor);
    if (ch === 0x7b) {
      cursor += 1;
      skipWhitespace();
      const obj: { [key: string]: PactiumCanonicalValue } = {};
      const seenKeys = new Set<string>();
      if (cursor < length && jsonText.charCodeAt(cursor) === 0x7d) {
        cursor += 1;
        return obj;
      }
      while (cursor < length) {
        skipWhitespace();
        const key = parseStringToken();
        if (seenKeys.has(key)) {
          throw new PactiumCanonicalError("jcs_duplicate_key", `Duplicate JSON key rejected: ${key}`);
        }
        seenKeys.add(key);
        skipWhitespace();
        if (jsonText.charCodeAt(cursor) !== 0x3a) {
          throw new PactiumCanonicalError("json_syntax_error", "Expected ':' after JSON key.");
        }
        cursor += 1;
        const val = parseValue(depth + 1);
        Object.defineProperty(obj, key, {
          value: val,
          enumerable: true,
          configurable: true,
          writable: true
        });
        skipWhitespace();
        const sep = jsonText.charCodeAt(cursor);
        if (sep === 0x7d) {
          cursor += 1;
          return obj;
        }
        if (sep !== 0x2c) {
          throw new PactiumCanonicalError("json_syntax_error", "Expected ',' or '}' in JSON object.");
        }
        cursor += 1;
      }
      throw new PactiumCanonicalError("json_syntax_error", "Unterminated JSON object.");
    }
    if (ch === 0x5b) {
      cursor += 1;
      skipWhitespace();
      const arr: PactiumCanonicalValue[] = [];
      if (cursor < length && jsonText.charCodeAt(cursor) === 0x5d) {
        cursor += 1;
        return arr;
      }
      while (cursor < length) {
        arr.push(parseValue(depth + 1));
        skipWhitespace();
        const sep = jsonText.charCodeAt(cursor);
        if (sep === 0x5d) {
          cursor += 1;
          return arr;
        }
        if (sep !== 0x2c) {
          throw new PactiumCanonicalError("json_syntax_error", "Expected ',' or ']' in JSON array.");
        }
        cursor += 1;
      }
      throw new PactiumCanonicalError("json_syntax_error", "Unterminated JSON array.");
    }
    if (ch === 0x22) {
      return parseStringToken();
    }
    if (jsonText.startsWith("true", cursor)) {
      cursor += 4;
      return true;
    }
    if (jsonText.startsWith("false", cursor)) {
      cursor += 5;
      return false;
    }
    if (jsonText.startsWith("null", cursor)) {
      cursor += 4;
      return null;
    }
    const numMatch = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/u.exec(jsonText.slice(cursor));
    if (!numMatch) {
      throw new PactiumCanonicalError("json_syntax_error", "Unexpected token in JSON.");
    }
    const rawNumber = numMatch[0];
    cursor += rawNumber.length;
    if (/[.eE]/u.test(rawNumber)) {
      throw new PactiumCanonicalError(
        "jcs_unsafe_number",
        "Floating-point or exponential numbers are forbidden in Pactium canonical JSON."
      );
    }
    const parsedNum = Number(rawNumber);
    if (!Number.isSafeInteger(parsedNum)) {
      throw new PactiumCanonicalError(
        "jcs_unsafe_number",
        "Integer exceeds IEEE-754 safe integer range."
      );
    }
    return Object.is(parsedNum, -0) ? 0 : parsedNum;
  }

  const root = parseValue(0);
  skipWhitespace();
  if (cursor !== length) {
    throw new PactiumCanonicalError("json_syntax_error", "Trailing characters after JSON document.");
  }
  return root;
}

export function canonicalDecode(
  bytes: Uint8Array | ArrayBuffer | string,
  options?: { readonly maxBytes?: number; readonly maxDepth?: number }
): PactiumCanonicalValue {
  const text = typeof bytes === "string" ? bytes : utf8Decode(toBytes(bytes));
  return parseStrictCanonicalJson(text, options);
}
