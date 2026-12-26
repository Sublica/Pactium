const DEFAULT_MAX_DEPTH = 8;
const DEFAULT_MAX_ARRAY_ITEMS = 100;
const DEFAULT_MAX_OBJECT_KEYS = 100;
const DEFAULT_MAX_STRING_LENGTH = 1000;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function normalizeNumber(value: number): number | string {
  if (!Number.isFinite(value) || !Number.isSafeInteger(value)) {
    return String(value);
  }
  return Object.is(value, -0) ? 0 : value;
}

export interface CanonicalSafeValueOptions {
  readonly maxDepth?: number;
  readonly maxArrayItems?: number;
  readonly maxObjectKeys?: number;
  readonly maxStringLength?: number;
  readonly binaryMode?: "summary" | "preserve" | string;
}

/**
 * Projects an arbitrary host value into a bounded, digest-ready shape.
 * Zero Node/Buffer dependencies; works identically in edge and Node runtimes.
 */
export function toCanonicalSafeValue(
  value: unknown,
  options: CanonicalSafeValueOptions = {},
  depth = 0
): unknown {
  const maxDepth = Number(options.maxDepth ?? DEFAULT_MAX_DEPTH);
  const maxArrayItems = Number(options.maxArrayItems ?? DEFAULT_MAX_ARRAY_ITEMS);
  const maxObjectKeys = Number(options.maxObjectKeys ?? DEFAULT_MAX_OBJECT_KEYS);
  const maxStringLength = Number(options.maxStringLength ?? DEFAULT_MAX_STRING_LENGTH);
  const binaryMode = String(options.binaryMode || "summary");

  if (value === undefined || typeof value === "function" || typeof value === "symbol") {
    return undefined;
  }
  if (value === null) return null;
  if (typeof value === "string") {
    const normalized = value.normalize("NFC");
    return normalized.length > maxStringLength
      ? `${normalized.slice(0, maxStringLength)}...`
      : normalized;
  }
  if (typeof value === "number") return normalizeNumber(value);
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "boolean") return value;
  if (value instanceof Uint8Array) {
    if (binaryMode === "preserve") return value.slice();
    return { type: "uint8array", byteLength: value.byteLength };
  }
  if (depth > maxDepth) return "[truncated-depth]";
  if (Array.isArray(value)) {
    return value
      .slice(0, maxArrayItems)
      .map((item) => toCanonicalSafeValue(item, options, depth + 1))
      .filter((item) => item !== undefined);
  }
  if (isPlainRecord(value)) {
    const output: Record<string, unknown> = {};
    for (const [key, nested] of Object.entries(value).slice(0, maxObjectKeys)) {
      const safeKey = key === "$bytes" ? "bytes" : key;
      const cleaned = toCanonicalSafeValue(nested, options, depth + 1);
      if (cleaned !== undefined) output[safeKey] = cleaned;
    }
    return output;
  }
  return String(value);
}
