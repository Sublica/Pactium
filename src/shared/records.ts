import type { PactiumRecord } from "../protocol/types.js";

export function asRecord(value: unknown): PactiumRecord {
  if (!value || typeof value !== "object" || Array.isArray(value)) return {};
  return value as PactiumRecord;
}

export function asArray<T = unknown>(value: unknown): T[] {
  return Array.isArray(value) ? (value as T[]) : [];
}

export function safeText(value: unknown, fallback = ""): string {
  if (typeof value === "string") return value;
  if (value === null || value === undefined) return fallback;
  return String(value);
}

export function nowIso(): string {
  return new Date().toISOString();
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function isSha256PrefixedHex(value: unknown): value is string {
  return typeof value === "string" && /^sha256:[0-9a-f]{64}$/u.test(value);
}

export function isCidSha256(value: unknown): value is string {
  return typeof value === "string" && /^cid:sha256:[0-9a-f]{64}$/u.test(value);
}

/** Stored references must be validated before any sweep mutation. */
export function parseBlockRefs(text: string): string[] {
  const refs: unknown = JSON.parse(text);
  if (!Array.isArray(refs) || !refs.every(ref => typeof ref === "string" && ref.length > 0)) {
    throw new Error("Corrupt block refs_json: expected an array of reference strings.");
  }
  return refs;
}
