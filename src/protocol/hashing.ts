import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";

import { canonicalEncode } from "../canonical/jcs.js";
import { bytesToHex, concatBytes, toBytes, utf8Encode } from "../shared/bytes.js";
import { HASH_DOMAINS, PACTIUM_PROTOCOL } from "./constants.js";

const domainPrefixCache = new Map<string, Uint8Array>();

function toArrayBufferView(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (bytes.buffer instanceof ArrayBuffer) {
    return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

export function sha256Bytes(input: Uint8Array | ArrayBuffer | string): Uint8Array {
  return sha256(toBytes(input));
}

export function hashBytes(bytes: Uint8Array | ArrayBuffer | string): string {
  return bytesToHex(sha256Bytes(bytes));
}

export async function sha256Async(input: Uint8Array | ArrayBuffer | string): Promise<Uint8Array> {
  const data = toArrayBufferView(toBytes(input));
  const subtle = globalThis.crypto?.subtle;
  if (subtle) {
    const digest = await subtle.digest("SHA-256", data);
    return new Uint8Array(digest);
  }
  return sha256(data);
}

export function hmacSha256Bytes(key: Uint8Array, data: Uint8Array): Uint8Array {
  return hmac(sha256, key, data);
}

export async function hmacSha256Async(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const subtle = globalThis.crypto?.subtle;
  if (subtle) {
    const cryptoKey = await subtle.importKey(
      "raw",
      toArrayBufferView(key),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const sig = await subtle.sign("HMAC", cryptoKey, toArrayBufferView(data));
    return new Uint8Array(sig);
  }
  return hmac(sha256, key, data);
}

export function hkdfSha256Bytes(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  length = 32
): Uint8Array {
  return hkdf(sha256, ikm, salt, info, length);
}

export async function hkdfSha256Async(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  length = 32
): Promise<Uint8Array> {
  const subtle = globalThis.crypto?.subtle;
  if (subtle) {
    const baseKey = await subtle.importKey("raw", toArrayBufferView(ikm), "HKDF", false, [
      "deriveBits"
    ]);
    const bits = await subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: toArrayBufferView(salt),
        info: toArrayBufferView(info)
      },
      baseKey,
      length * 8
    );
    return new Uint8Array(bits);
  }
  return hkdf(sha256, ikm, salt, info, length);
}

export function cidFromHex(hex: string): string {
  return `cid:sha256:${hex}`;
}

export function hexFromCid(cid: string): string {
  const text = String(cid || "");
  return text.startsWith("cid:sha256:") ? text.slice("cid:sha256:".length) : "";
}

export function createId(prefix: string, value: unknown): string {
  return `${prefix}_${protocolHashHex(prefix, value).slice(0, 32)}`;
}

function domainPrefix(domain: string): Uint8Array {
  const separator =
    (HASH_DOMAINS as Record<string, string>)[domain] ||
    String(domain || `${PACTIUM_PROTOCOL}.generic`);
  let cached = domainPrefixCache.get(separator);
  if (!cached) {
    cached = utf8Encode(`${PACTIUM_PROTOCOL}:${separator}\0`);
    domainPrefixCache.set(separator, cached);
  }
  return cached;
}

export function protocolHashHex(domain: string, value: unknown): string {
  const bytes = value instanceof Uint8Array ? value : canonicalEncode(value);
  return bytesToHex(sha256(concatBytes(domainPrefix(domain), bytes)));
}

export function protocolHash(domain: string, value: unknown): string {
  return `sha256:${protocolHashHex(domain, value)}`;
}

export function cidForBytes(bytes: Uint8Array | ArrayBuffer | string): string {
  return cidFromHex(hashBytes(bytes));
}

export function cidForCanonical(value: unknown): string {
  return cidForBytes(canonicalEncode(value));
}
