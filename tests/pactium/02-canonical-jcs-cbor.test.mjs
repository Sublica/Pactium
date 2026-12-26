import assert from "node:assert/strict";
import test from "node:test";

import {
  PactiumCanonicalError,
  PactiumCborError,
  bytesToHex,
  canonicalDecode,
  canonicalEncode,
  canonicalString,
  cborDecode,
  cborEncode,
  concatBytes,
  constantTimeBytesEqual,
  createWeightedLruCache,
  decodeStrictStandardBase64,
  encodeStandardBase64,
  hexToBytes,
  normalizeCanonicalValue,
  parseStrictCanonicalJson,
  randomBytes,
  randomUuid,
  toCanonicalSafeValue,
  utf8Decode,
  utf8Encode
} from "../../dist/index.js";

test("JCS canonicalization covers NFC keys/values, __proto__, Uint8Array, safe integers, and rejections", () => {
  const nfd = "e\u0301";
  const nfc = "\u00e9";
  assert.equal(canonicalString({ [nfd]: nfd, b: -0, a: [true, false, null, undefined] }), `{"a":[true,false,null,null],"b":0,"${nfc}":"${nfc}"}`);

  const normalized = normalizeCanonicalValue({
    ["__proto__"]: { nested: 1 },
    bin: Uint8Array.of(1, 2, 3),
    skip: undefined
  });
  assert.deepEqual(normalized.bin, { $bytes: "AQID" });
  assert.deepEqual(Object.getOwnPropertyDescriptor(normalized, "__proto__").value, { nested: 1 });
  assert.equal(canonicalString({ bin: Uint8Array.of(1, 2, 3) }), '{"bin":{"$bytes":"AQID"}}');
  assert.deepEqual(canonicalDecode(canonicalEncode({ z: 1, a: "ok" })), { a: "ok", z: 1 });
  assert.deepEqual(canonicalDecode('{"k":"v"}'), { k: "v" });

  // Rejections
  assert.throws(() => canonicalString(1.25), (e) => e instanceof PactiumCanonicalError && e.code === "jcs_unsafe_number");
  assert.throws(() => canonicalString(Number.POSITIVE_INFINITY), (e) => e.code === "jcs_unsafe_number");
  assert.throws(() => canonicalString(Symbol("x")), (e) => e.code === "jcs_unsupported_type");
  assert.throws(() => canonicalString(new Date()), (e) => e.code === "jcs_unsupported_type");
  assert.throws(() => canonicalString({ $bytes: "abc" }), (e) => e.code === "jcs_reserved_bytes_key");
  assert.throws(() => canonicalString("\ud800"), (e) => e.code === "jcs_ill_formed_string");
  assert.throws(() => canonicalString({ [nfc]: 1, [nfd]: 2 }), (e) => e.code === "jcs_duplicate_key");
  assert.throws(() => normalizeCanonicalValue(1.5), (e) => e.code === "jcs_unsafe_number");
  assert.throws(() => normalizeCanonicalValue(new Map()), (e) => e.code === "jcs_unsupported_type");
  assert.throws(() => normalizeCanonicalValue({ $bytes: "x" }), (e) => e.code === "jcs_reserved_bytes_key");
  assert.throws(() => normalizeCanonicalValue(() => {}), (e) => e.code === "jcs_unsupported_type");

  // Cyclic detection
  const cycArr = [];
  cycArr.push(cycArr);
  assert.throws(() => canonicalString(cycArr), (e) => e.code === "jcs_cyclic_value");
  assert.throws(() => normalizeCanonicalValue(cycArr), (e) => e.code === "jcs_cyclic_value");
  const cycObj = {};
  cycObj.self = cycObj;
  assert.throws(() => canonicalString(cycObj), (e) => e.code === "jcs_cyclic_value");
  assert.throws(() => normalizeCanonicalValue(cycObj), (e) => e.code === "jcs_cyclic_value");

  // Depth limit
  let deep = 1;
  for (let i = 0; i < 270; i += 1) deep = [deep];
  assert.throws(() => canonicalString(deep), (e) => e.code === "jcs_max_depth_exceeded");

  // Strict JSON parser edge cases
  assert.deepEqual(parseStrictCanonicalJson(' { "b" : [ 1 , true , false , null , [] , {} ] , "a" : -0 } '), {
    b: [1, true, false, null, [], {}],
    a: 0
  });
  assert.throws(() => parseStrictCanonicalJson(""), (e) => e.code === "json_byte_budget_exceeded");
  assert.throws(() => parseStrictCanonicalJson('{"a":1}', { maxBytes: 2 }), (e) => e.code === "json_byte_budget_exceeded");
  assert.throws(() => parseStrictCanonicalJson('{"a":1}', { maxDepth: 0 }), (e) => e.code === "jcs_max_depth_exceeded");
  assert.throws(() => parseStrictCanonicalJson("{bad}"), (e) => e.code === "json_syntax_error");
  assert.throws(() => parseStrictCanonicalJson('{"a" 1}'), (e) => e.code === "json_syntax_error");
  assert.throws(() => parseStrictCanonicalJson('{"a":1 "b":2}'), (e) => e.code === "json_syntax_error");
  assert.throws(() => parseStrictCanonicalJson("[1 2]"), (e) => e.code === "json_syntax_error");
  assert.throws(() => parseStrictCanonicalJson('"unterminated'), (e) => e.code === "json_syntax_error");
  assert.throws(() => parseStrictCanonicalJson('"\u0001"'), (e) => e.code === "json_syntax_error");
  assert.throws(() => parseStrictCanonicalJson('"\\uD800"'), (e) => e.code === "jcs_ill_formed_string");
  assert.throws(() => parseStrictCanonicalJson("invalid"), (e) => e.code === "json_syntax_error");
  assert.throws(() => parseStrictCanonicalJson('{"a":'), (e) => e.code === "json_syntax_error");
});

test("Deterministic CBOR covers all integer sizes, byte strings, maps, and strict rejections", () => {
  const bigSafe = Number.MAX_SAFE_INTEGER;
  const negBigSafe = -Number.MAX_SAFE_INTEGER;
  const sample = {
    z: bigSafe,
    y: negBigSafe,
    u32: 70000,
    n32: -70000,
    u16: 300,
    n16: -300,
    u8: 30,
    n8: -30,
    small: [0, 1, 23, -1, -24, true, false, null],
    raw: Uint8Array.of(0xca, 0xfe),
    text: "cafe\u0301",
    skip: undefined
  };
  const encoded = cborEncode(sample);
  const decoded = cborDecode(encoded);
  assert.equal(decoded.z, bigSafe);
  assert.equal(decoded.y, negBigSafe);
  assert.equal(decoded.text, "caf\u00e9");
  assert.deepEqual(decoded.raw, Uint8Array.of(0xca, 0xfe));
  assert.equal(bytesToHex(cborEncode(null)), "f6");
  assert.equal(bytesToHex(cborEncode(undefined)), "f6");

  // Encode rejections
  assert.throws(() => cborEncode(1.5), (e) => e instanceof PactiumCborError && e.code === "cbor_unsafe_number");
  assert.throws(() => cborEncode(new Date()), (e) => e.code === "cbor_unsupported_type");
  assert.throws(() => cborEncode(Symbol("s")), (e) => e.code === "cbor_unsupported_type");
  assert.throws(() => cborEncode("\ud800"), (e) => e.code === "cbor_ill_formed_string");
  assert.throws(() => cborEncode({ "caf\u00e9": 1, "cafe\u0301": 2 }), (e) => e.code === "cbor_duplicate_key");
  const cyc = [];
  cyc.push(cyc);
  assert.throws(() => cborEncode(cyc), (e) => e.code === "cbor_cyclic_value");
  const cycObj = {};
  cycObj.a = cycObj;
  assert.throws(() => cborEncode(cycObj), (e) => e.code === "cbor_cyclic_value");

  // Decode rejections
  assert.throws(() => cborDecode("not-bytes"), (e) => e.code === "cbor_invalid_input");
  assert.throws(() => cborDecode(new Uint8Array(0)), (e) => e.code === "cbor_byte_budget_exceeded");
  assert.throws(() => cborDecode(hexToBytes("1900ff")), (e) => e.code === "cbor_non_canonical_integer");
  assert.throws(() => cborDecode(hexToBytes("1a0000ffff")), (e) => e.code === "cbor_non_canonical_integer");
  assert.throws(() => cborDecode(hexToBytes("1b00000000ffffffff")), (e) => e.code === "cbor_non_canonical_integer");
  assert.throws(() => cborDecode(hexToBytes("1bffffffffffffffff")), (e) => e.code === "cbor_unsafe_number");
  assert.throws(() => cborDecode(hexToBytes("1c")), (e) => e.code === "cbor_invalid_additional_info");
  assert.throws(() => cborDecode(hexToBytes("5fff")), (e) => e.code === "cbor_indefinite_length");
  assert.throws(() => cborDecode(hexToBytes("7fff")), (e) => e.code === "cbor_indefinite_length");
  assert.throws(() => cborDecode(hexToBytes("bfff")), (e) => e.code === "cbor_indefinite_length");
  assert.throws(() => cborDecode(hexToBytes("c000")), (e) => e.code === "cbor_unsupported_major_type");
  assert.throws(() => cborDecode(hexToBytes("a10102")), (e) => e.code === "cbor_non_string_map_key");
  assert.throws(() => cborDecode(hexToBytes("62fffe")), (e) => e.code === "cbor_invalid_utf8");
  // Non-NFC text string in CBOR ("e" + U+0301 = 0x65 0xcc 0x81)
  assert.throws(() => cborDecode(hexToBytes("6365cc81")), (e) => e.code === "cbor_non_nfc_string");
  assert.throws(() => cborDecode(hexToBytes("42aa")), (e) => e.code === "cbor_truncated");
});

test("bytes, base64 strictness, toCanonicalSafeValue, and weighted LRU cache", () => {
  assert.equal(utf8Decode(utf8Encode("hello")), "hello");
  assert.equal(utf8Decode("already"), "already");
  assert.equal(constantTimeBytesEqual(Uint8Array.of(1, 2), Uint8Array.of(1, 2)), true);
  assert.equal(constantTimeBytesEqual(Uint8Array.of(1, 2), Uint8Array.of(1, 3)), false);
  assert.equal(constantTimeBytesEqual(Uint8Array.of(1), Uint8Array.of(1, 2)), false);
  assert.deepEqual(concatBytes(Uint8Array.of(1), Uint8Array.of(2, 3)), Uint8Array.of(1, 2, 3));
  assert.throws(() => hexToBytes("abc"), TypeError);
  assert.throws(() => hexToBytes("zzzz"), TypeError);

  // Base64 strictness
  for (const len of [0, 1, 2, 3, 4, 31, 32, 33]) {
    const b = randomBytes(len);
    const enc = encodeStandardBase64(b);
    const dec = decodeStrictStandardBase64(enc, len);
    assert.deepEqual(dec, b);
  }
  assert.equal(decodeStrictStandardBase64("AB=="), null); // non-zero pad bits
  assert.equal(decodeStrictStandardBase64("AAB="), null); // non-zero pad bits
  assert.equal(decodeStrictStandardBase64("not base64!"), null);
  assert.equal(decodeStrictStandardBase64("AAAA", 10), null);
  assert.equal(decodeStrictStandardBase64("", 1), null);
  assert.throws(() => randomBytes(-1), RangeError);
  assert.match(randomUuid(), /^[0-9a-f-]{36}$/u);

  // toCanonicalSafeValue
  const safe = toCanonicalSafeValue({
    str: "a".repeat(20),
    num: 1.5,
    inf: Number.POSITIVE_INFINITY,
    negZero: -0,
    big: 123n,
    bool: true,
    nil: null,
    fn: () => {},
    arr: [1, undefined, 2],
    $bytes: Uint8Array.of(1, 2),
    deep: { a: { b: { c: 1 } } }
  }, { maxStringLength: 10, maxDepth: 2 });
  assert.equal(safe.str, "aaaaaaaaaa...");
  assert.equal(safe.num, "1.5");
  assert.equal(safe.negZero, 0);
  assert.equal(safe.big, "123");
  assert.deepEqual(safe.bytes, { type: "uint8array", byteLength: 2 });
  assert.deepEqual(toCanonicalSafeValue(Uint8Array.of(9), { binaryMode: "preserve" }), Uint8Array.of(9));

  // Weighted LRU cache
  const cache = createWeightedLruCache({ maxEntries: 2, maxWeight: 10, weightOf: (v) => v.w });
  cache.set("a", { w: 4 });
  cache.set("b", { w: 4 });
  assert.equal(cache.size, 2);
  assert.equal(cache.weight, 8);
  assert.equal(cache.get("a").w, 4); // promotes "a"
  cache.set("c", { w: 4 }); // evicts "b"
  assert.equal(cache.has("b"), false);
  assert.equal(cache.has("a"), true);
  assert.equal(cache.has("c"), true);
  cache.set("huge", { w: 999 }); // ignored > weightLimit
  assert.equal(cache.has("huge"), false);
  assert.equal([...cache.keys()].length, 2);
  assert.equal(cache.delete("a"), true);
  assert.equal(cache.delete("missing"), false);
  cache.clear();
  assert.equal(cache.size, 0);
  assert.equal(cache.weight, 0);
});
