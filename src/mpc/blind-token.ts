import { canonicalString } from "../canonical/jcs.js";
import { ENVELOPE_VERSION_V1 } from "../protocol/constants.js";
import {
  hkdfSha256Async,
  hkdfSha256Bytes,
  hmacSha256Async,
  hmacSha256Bytes
} from "../protocol/hashing.js";
import type { BlindTokenVerificationResult, BlindWriteToken } from "../protocol/types.js";
import { bytesToHex, constantTimeBytesEqual, hexToBytes, utf8Encode } from "../shared/bytes.js";

const BLIND_TOKEN_KEY_SALT = utf8Encode("pactium.v1.blind-token.salt");
const BLIND_TOKEN_DOMAIN = "pactium.v1.blind-token\0";
const HEX_64 = /^[0-9a-f]{64}$/u;

function buildAuthKeyInfo(ledgerId: string, epoch: number): Uint8Array {
  if (typeof ledgerId !== "string" || ledgerId.length === 0) {
    throw new TypeError("ledgerId must be a non-empty string.");
  }
  if (!Number.isSafeInteger(epoch) || epoch < 0) {
    throw new RangeError("epoch must be a non-negative safe integer.");
  }
  return utf8Encode(`pactium.v1.blind-token.key\0${ledgerId}\0${epoch}`);
}

function buildTokenInput(input: {
  readonly ledgerId: string;
  readonly epoch: number;
  readonly stateRoot: string;
  readonly payloadCid: string;
  readonly nonce: string;
}): Uint8Array {
  const canonical = canonicalString({
    epoch: input.epoch,
    ledgerId: input.ledgerId,
    nonce: input.nonce,
    payloadCid: input.payloadCid,
    stateRoot: input.stateRoot
  });
  return utf8Encode(`${BLIND_TOKEN_DOMAIN}${canonical}`);
}

/**
 * Derives the 32-byte epoch write-authorization key from an E2EE group epoch secret
 * via HKDF-SHA256. The derived key is one-way separated from E2EE decryption keys,
 * allowing an edge relay to verify membership write tokens without decryption access
 * or per-member identity visibility.
 */
export function deriveEpochAuthKey(input: {
  readonly epochSecret: Uint8Array;
  readonly ledgerId: string;
  readonly epoch: number;
}): Uint8Array {
  if (!(input.epochSecret instanceof Uint8Array) || input.epochSecret.byteLength < 16) {
    throw new TypeError("epochSecret must be a Uint8Array of at least 16 bytes.");
  }
  return hkdfSha256Bytes(
    input.epochSecret,
    BLIND_TOKEN_KEY_SALT,
    buildAuthKeyInfo(input.ledgerId, input.epoch),
    32
  );
}

/** WebCrypto `crypto.subtle` async equivalent of `deriveEpochAuthKey`. */
export async function deriveEpochAuthKeyAsync(input: {
  readonly epochSecret: Uint8Array;
  readonly ledgerId: string;
  readonly epoch: number;
}): Promise<Uint8Array> {
  if (!(input.epochSecret instanceof Uint8Array) || input.epochSecret.byteLength < 16) {
    throw new TypeError("epochSecret must be a Uint8Array of at least 16 bytes.");
  }
  return hkdfSha256Async(
    input.epochSecret,
    BLIND_TOKEN_KEY_SALT,
    buildAuthKeyInfo(input.ledgerId, input.epoch),
    32
  );
}

function resolveAuthKey(input: {
  readonly epochAuthKey?: Uint8Array;
  readonly epochSecret?: Uint8Array;
  readonly ledgerId: string;
  readonly epoch: number;
}): Uint8Array {
  if (input.epochAuthKey) {
    if (!(input.epochAuthKey instanceof Uint8Array) || input.epochAuthKey.byteLength !== 32) {
      throw new TypeError("epochAuthKey must be a 32-byte Uint8Array.");
    }
    return input.epochAuthKey;
  }
  if (input.epochSecret) {
    return deriveEpochAuthKey({
      epochSecret: input.epochSecret,
      ledgerId: input.ledgerId,
      epoch: input.epoch
    });
  }
  throw new TypeError("Either epochAuthKey or epochSecret must be supplied.");
}

/**
 * Derives an anonymous, epoch-scoped membership write token bound to
 * `(ledgerId, epoch, stateRoot, payloadCid, nonce)`.
 */
export function deriveEpochBlindToken(input: {
  readonly epochAuthKey?: Uint8Array;
  readonly epochSecret?: Uint8Array;
  readonly ledgerId: string;
  readonly epoch: number;
  readonly stateRoot: string;
  readonly payloadCid?: string;
  readonly nonce?: string;
}): BlindWriteToken {
  const authKey = resolveAuthKey(input);
  const payloadCid = input.payloadCid ?? "";
  const nonce = input.nonce ?? "";
  if (typeof input.stateRoot !== "string" || input.stateRoot.length === 0) {
    throw new TypeError("stateRoot must be a non-empty string.");
  }
  const tokenInput = buildTokenInput({
    ledgerId: input.ledgerId,
    epoch: input.epoch,
    stateRoot: input.stateRoot,
    payloadCid,
    nonce
  });
  const mac = bytesToHex(hmacSha256Bytes(authKey, tokenInput));
  return Object.freeze({
    v: ENVELOPE_VERSION_V1,
    ledgerId: input.ledgerId,
    epoch: input.epoch,
    stateRoot: input.stateRoot,
    payloadCid,
    nonce,
    mac
  });
}

/** WebCrypto `crypto.subtle` async equivalent of `deriveEpochBlindToken`. */
export async function deriveEpochBlindTokenAsync(input: {
  readonly epochAuthKey?: Uint8Array;
  readonly epochSecret?: Uint8Array;
  readonly ledgerId: string;
  readonly epoch: number;
  readonly stateRoot: string;
  readonly payloadCid?: string;
  readonly nonce?: string;
}): Promise<BlindWriteToken> {
  const authKey = input.epochAuthKey
    ? resolveAuthKey(input)
    : await deriveEpochAuthKeyAsync({
        epochSecret: input.epochSecret as Uint8Array,
        ledgerId: input.ledgerId,
        epoch: input.epoch
      });
  const payloadCid = input.payloadCid ?? "";
  const nonce = input.nonce ?? "";
  if (typeof input.stateRoot !== "string" || input.stateRoot.length === 0) {
    throw new TypeError("stateRoot must be a non-empty string.");
  }
  const tokenInput = buildTokenInput({
    ledgerId: input.ledgerId,
    epoch: input.epoch,
    stateRoot: input.stateRoot,
    payloadCid,
    nonce
  });
  const mac = bytesToHex(await hmacSha256Async(authKey, tokenInput));
  return Object.freeze({
    v: ENVELOPE_VERSION_V1,
    ledgerId: input.ledgerId,
    epoch: input.epoch,
    stateRoot: input.stateRoot,
    payloadCid,
    nonce,
    mac
  });
}

function precheckBlindToken(input: {
  readonly token: BlindWriteToken | null | undefined;
  readonly expectedLedgerId: string;
  readonly expectedEpoch: number;
  readonly expectedStateRoot?: string;
  readonly expectedPayloadCid?: string;
}): { ok: true; token: BlindWriteToken; macBytes: Uint8Array; tokenInput: Uint8Array } | {
  ok: false;
  code: string;
  reason: string;
} {
  const token = input.token;
  if (!token || typeof token !== "object") {
    return { ok: false, code: "blind_token_missing", reason: "Epoch blind write token is missing." };
  }
  if (token.v !== ENVELOPE_VERSION_V1) {
    return { ok: false, code: "blind_token_version_invalid", reason: "Unsupported blind token version." };
  }
  if (token.ledgerId !== input.expectedLedgerId) {
    return { ok: false, code: "blind_token_ledger_mismatch", reason: "Blind token ledgerId mismatch." };
  }
  if (token.epoch !== input.expectedEpoch) {
    return { ok: false, code: "blind_token_epoch_mismatch", reason: "Blind token epoch mismatch." };
  }
  if (input.expectedStateRoot !== undefined && token.stateRoot !== input.expectedStateRoot) {
    return {
      ok: false,
      code: "blind_token_state_root_mismatch",
      reason: "Blind token stateRoot mismatch."
    };
  }
  if (input.expectedPayloadCid !== undefined && token.payloadCid !== input.expectedPayloadCid) {
    return {
      ok: false,
      code: "blind_token_payload_mismatch",
      reason: "Blind token payloadCid mismatch."
    };
  }
  if (typeof token.mac !== "string" || !HEX_64.test(token.mac)) {
    return { ok: false, code: "blind_token_mac_malformed", reason: "Blind token mac must be 64 lowercase hex chars." };
  }
  const macBytes = hexToBytes(token.mac);
  const tokenInput = buildTokenInput({
    ledgerId: token.ledgerId,
    epoch: token.epoch,
    stateRoot: token.stateRoot,
    payloadCid: token.payloadCid ?? "",
    nonce: token.nonce ?? ""
  });
  return { ok: true, token, macBytes, tokenInput };
}

/** Verifies an epoch-derived blind membership write token in constant time. */
export function verifyEpochBlindToken(input: {
  readonly token: BlindWriteToken | null | undefined;
  readonly epochAuthKey: Uint8Array;
  readonly expectedLedgerId: string;
  readonly expectedEpoch: number;
  readonly expectedStateRoot?: string;
  readonly expectedPayloadCid?: string;
}): BlindTokenVerificationResult {
  if (!(input.epochAuthKey instanceof Uint8Array) || input.epochAuthKey.byteLength !== 32) {
    return { ok: false, code: "blind_token_key_invalid", reason: "epochAuthKey must be 32 bytes." };
  }
  const pre = precheckBlindToken(input);
  if (!pre.ok) return pre;
  const expectedMac = hmacSha256Bytes(input.epochAuthKey, pre.tokenInput);
  if (!constantTimeBytesEqual(expectedMac, pre.macBytes)) {
    return { ok: false, code: "blind_token_invalid", reason: "Blind write token MAC verification failed." };
  }
  return { ok: true };
}

/** WebCrypto `crypto.subtle` async equivalent of `verifyEpochBlindToken`. */
export async function verifyEpochBlindTokenAsync(input: {
  readonly token: BlindWriteToken | null | undefined;
  readonly epochAuthKey: Uint8Array;
  readonly expectedLedgerId: string;
  readonly expectedEpoch: number;
  readonly expectedStateRoot?: string;
  readonly expectedPayloadCid?: string;
}): Promise<BlindTokenVerificationResult> {
  if (!(input.epochAuthKey instanceof Uint8Array) || input.epochAuthKey.byteLength !== 32) {
    return { ok: false, code: "blind_token_key_invalid", reason: "epochAuthKey must be 32 bytes." };
  }
  const pre = precheckBlindToken(input);
  if (!pre.ok) return pre;
  const expectedMac = await hmacSha256Async(input.epochAuthKey, pre.tokenInput);
  if (!constantTimeBytesEqual(expectedMac, pre.macBytes)) {
    return { ok: false, code: "blind_token_invalid", reason: "Blind write token MAC verification failed." };
  }
  return { ok: true };
}
