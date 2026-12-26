const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });

const HEX_CHARS = "0123456789abcdef";
const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_LOOKUP = (() => {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < BASE64_ALPHABET.length; i += 1) {
    table[BASE64_ALPHABET.charCodeAt(i)] = i;
  }
  return table;
})();
const STANDARD_BASE64_SHAPE =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{4}|[A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{2}==)$/u;

export function utf8Encode(text: string): Uint8Array {
  return TEXT_ENCODER.encode(text);
}

export function utf8Decode(bytes: Uint8Array | ArrayBuffer | string): string {
  if (typeof bytes === "string") return bytes;
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return TEXT_DECODER.decode(view);
}

export function toBytes(input: Uint8Array | ArrayBuffer | string | null | undefined): Uint8Array {
  if (input == null) return new Uint8Array(0);
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  return utf8Encode(String(input));
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    const b = bytes[i]!;
    out += HEX_CHARS[(b >>> 4) & 0x0f]! + HEX_CHARS[b & 0x0f]!;
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = String(hex || "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/u.test(clean)) {
    throw new TypeError("Invalid hexadecimal string.");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...chunks: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const chunk of chunks) total += chunk.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export function constantTimeBytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < left.byteLength; i += 1) {
    diff |= left[i]! ^ right[i]!;
  }
  return diff === 0;
}

export function encodeStandardBase64(bytes: Uint8Array): string {
  let output = "";
  const len = bytes.byteLength;
  let index = 0;
  while (index + 2 < len) {
    const triple = (bytes[index]! << 16) | (bytes[index + 1]! << 8) | bytes[index + 2]!;
    output +=
      BASE64_ALPHABET[(triple >>> 18) & 0x3f]! +
      BASE64_ALPHABET[(triple >>> 12) & 0x3f]! +
      BASE64_ALPHABET[(triple >>> 6) & 0x3f]! +
      BASE64_ALPHABET[triple & 0x3f]!;
    index += 3;
  }
  const remaining = len - index;
  if (remaining === 1) {
    const b0 = bytes[index]!;
    output += BASE64_ALPHABET[(b0 >>> 2) & 0x3f]! + BASE64_ALPHABET[(b0 & 0x03) << 4]! + "==";
  } else if (remaining === 2) {
    const pair = (bytes[index]! << 8) | bytes[index + 1]!;
    output +=
      BASE64_ALPHABET[(pair >>> 10) & 0x3f]! +
      BASE64_ALPHABET[(pair >>> 4) & 0x3f]! +
      BASE64_ALPHABET[(pair & 0x0f) << 2]! +
      "=";
  }
  return output;
}

export function decodeStrictStandardBase64(
  value: string,
  expectedByteLength?: number
): Uint8Array | null {
  if (typeof value !== "string") return null;
  if (value.length === 0) {
    if (expectedByteLength !== undefined && expectedByteLength !== 0) return null;
    return new Uint8Array(0);
  }
  if (value.length % 4 !== 0 || !STANDARD_BASE64_SHAPE.test(value)) {
    return null;
  }
  const padChars = value.endsWith("==") ? 2 : value.endsWith("=") ? 1 : 0;
  const decodedLength = (value.length / 4) * 3 - padChars;
  if (expectedByteLength !== undefined && decodedLength !== expectedByteLength) {
    return null;
  }

  // Reject non-zero trailing pad bits to eliminate Base64 representation malleability.
  if (padChars === 2) {
    const c1 = BASE64_LOOKUP[value.charCodeAt(value.length - 3)] ?? -1;
    if (c1 < 0 || (c1 & 0x0f) !== 0) return null;
  } else if (padChars === 1) {
    const c2 = BASE64_LOOKUP[value.charCodeAt(value.length - 2)] ?? -1;
    if (c2 < 0 || (c2 & 0x03) !== 0) return null;
  }

  const out = new Uint8Array(decodedLength);
  let outOffset = 0;
  const fullGroupsEnd = padChars === 0 ? value.length : value.length - 4;

  for (let i = 0; i < fullGroupsEnd; i += 4) {
    const b0 = BASE64_LOOKUP[value.charCodeAt(i)]!;
    const b1 = BASE64_LOOKUP[value.charCodeAt(i + 1)]!;
    const b2 = BASE64_LOOKUP[value.charCodeAt(i + 2)]!;
    const b3 = BASE64_LOOKUP[value.charCodeAt(i + 3)]!;
    const triple = (b0 << 18) | (b1 << 12) | (b2 << 6) | b3;
    out[outOffset] = (triple >>> 16) & 0xff;
    out[outOffset + 1] = (triple >>> 8) & 0xff;
    out[outOffset + 2] = triple & 0xff;
    outOffset += 3;
  }

  if (padChars === 2) {
    const b0 = BASE64_LOOKUP[value.charCodeAt(fullGroupsEnd)]!;
    const b1 = BASE64_LOOKUP[value.charCodeAt(fullGroupsEnd + 1)]!;
    out[outOffset] = ((b0 << 2) | (b1 >>> 4)) & 0xff;
  } else if (padChars === 1) {
    const b0 = BASE64_LOOKUP[value.charCodeAt(fullGroupsEnd)]!;
    const b1 = BASE64_LOOKUP[value.charCodeAt(fullGroupsEnd + 1)]!;
    const b2 = BASE64_LOOKUP[value.charCodeAt(fullGroupsEnd + 2)]!;
    out[outOffset] = ((b0 << 2) | (b1 >>> 4)) & 0xff;
    out[outOffset + 1] = (((b1 & 0x0f) << 4) | (b2 >>> 2)) & 0xff;
  }

  return out;
}

export function randomBytes(length: number): Uint8Array {
  if (!Number.isSafeInteger(length) || length < 0) {
    throw new RangeError("randomBytes length must be a non-negative safe integer.");
  }
  const out = new Uint8Array(length);
  if (length === 0) return out;
  const webCrypto = globalThis.crypto;
  if (!webCrypto || typeof webCrypto.getRandomValues !== "function") {
    throw new Error("WebCrypto globalThis.crypto.getRandomValues is unavailable in this runtime.");
  }
  // WebCrypto caps getRandomValues at 65,536 bytes per call.
  const MAX_CHUNK = 65_536;
  for (let offset = 0; offset < length; offset += MAX_CHUNK) {
    webCrypto.getRandomValues(out.subarray(offset, Math.min(offset + MAX_CHUNK, length)));
  }
  return out;
}

export function randomUuid(): string {
  const webCrypto = globalThis.crypto;
  if (webCrypto && typeof webCrypto.randomUUID === "function") {
    return webCrypto.randomUUID();
  }
  const bytes = randomBytes(16);
  bytes[6] = (bytes[6]! & 0x0f) | 0x40;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = bytesToHex(bytes);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}
