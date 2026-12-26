import assert from "node:assert/strict";
import test from "node:test";

import {
  bytesToHex,
  combineShares,
  deriveEpochAuthKey,
  deriveEpochAuthKeyAsync,
  deriveEpochBlindToken,
  deriveEpochBlindTokenAsync,
  gf256Add,
  gf256Div,
  gf256Inv,
  gf256Mul,
  protocolHash,
  randomBytes,
  splitSecret,
  verifyEpochBlindToken,
  verifyEpochBlindTokenAsync,
  verifyShareCommitment
} from "../../dist/index.js";

test("GF(256) arithmetic field axioms", () => {
  for (let a = 1; a < 256; a += 1) {
    assert.equal(gf256Add(a, a), 0);
    assert.equal(gf256Mul(a, 1), a);
    assert.equal(gf256Mul(a, 0), 0);
    const inv = gf256Inv(a);
    assert.equal(gf256Mul(a, inv), 1);
    assert.equal(gf256Div(a, a), 1);
    assert.equal(gf256Div(0, a), 0);
  }
  assert.throws(() => gf256Inv(0), RangeError);
  assert.throws(() => gf256Div(5, 0), RangeError);
});

test("Shamir GF(256) split/combine with Merkle share commitments and tamper rejections", () => {
  const secret = randomBytes(48);
  const split = splitSecret(secret, { threshold: 3, totalShares: 5 });
  assert.equal(split.field, "gf256-0x11b");
  assert.equal(split.shares.length, 5);

  for (const share of split.shares) {
    assert.equal(verifyShareCommitment(share, split.commitmentRoot), true);
  }

  // Test multiple distinct 3-of-5 subsets
  for (const indices of [
    [0, 1, 2],
    [0, 2, 4],
    [1, 3, 4],
    [2, 3, 4]
  ]) {
    const recovered = combineShares(
      indices.map((i) => split.shares[i]),
      {
        expectedCommitmentRoot: split.commitmentRoot,
        expectedSecretCommitment: split.secretCommitment,
        secretSaltBase64: split.secretSaltBase64
      }
    );
    assert.equal(bytesToHex(recovered), bytesToHex(secret));
  }

  // 1-of-1 edge case
  const single = splitSecret(Uint8Array.of(42), { threshold: 1, totalShares: 1 });
  assert.deepEqual(combineShares(single.shares), Uint8Array.of(42));

  // Tampered share rejected
  const badShare = { ...split.shares[0], valueBase64: split.shares[1].valueBase64 };
  assert.equal(verifyShareCommitment(badShare, split.commitmentRoot), false);
  assert.throws(
    () =>
      combineShares([badShare, split.shares[1], split.shares[2]], {
        expectedCommitmentRoot: split.commitmentRoot
      }),
    /Share commitment verification failed/
  );

  // Wrong secret commitment rejected
  assert.throws(
    () =>
      combineShares(split.shares.slice(0, 3), {
        expectedSecretCommitment: protocolHash("mpc.shamir.secret", { wrong: true }),
        secretSaltBase64: split.secretSaltBase64
      }),
    /secretCommitment verification/
  );

  // Invalid inputs
  assert.throws(() => splitSecret(new Uint8Array(0), { threshold: 2, totalShares: 3 }), TypeError);
  assert.throws(() => splitSecret(secret, { threshold: 4, totalShares: 3 }), RangeError);
  assert.throws(() => splitSecret(secret, { threshold: 2, totalShares: 256 }), RangeError);
  assert.throws(() => combineShares([]), TypeError);
  assert.throws(() => combineShares(split.shares.slice(0, 2)), RangeError);
  assert.throws(() => combineShares([split.shares[0], split.shares[0], split.shares[1]]), TypeError);
});

test("Epoch-derived blind membership write tokens (sync + WebCrypto async)", async () => {
  const epochSecret = randomBytes(32);
  const ledgerId = "blind-ledger-42";
  const epoch = 7;
  const stateRoot = protocolHash("state.commit", { epoch });
  const payloadCid = "cid:sha256:" + "ab".repeat(32);

  const authKey = deriveEpochAuthKey({ epochSecret, ledgerId, epoch });
  const authKeyAsync = await deriveEpochAuthKeyAsync({ epochSecret, ledgerId, epoch });
  assert.equal(bytesToHex(authKey), bytesToHex(authKeyAsync));

  // Derive via epochSecret directly
  const token = deriveEpochBlindToken({
    epochSecret,
    ledgerId,
    epoch,
    stateRoot,
    payloadCid,
    nonce: "nonce-1"
  });
  const tokenAsync = await deriveEpochBlindTokenAsync({
    epochAuthKey: authKeyAsync,
    ledgerId,
    epoch,
    stateRoot,
    payloadCid,
    nonce: "nonce-1"
  });
  assert.deepEqual(token, tokenAsync);

  assert.equal(
    verifyEpochBlindToken({
      token,
      epochAuthKey: authKey,
      expectedLedgerId: ledgerId,
      expectedEpoch: epoch,
      expectedStateRoot: stateRoot,
      expectedPayloadCid: payloadCid
    }).ok,
    true
  );
  assert.equal(
    (
      await verifyEpochBlindTokenAsync({
        token,
        epochAuthKey: authKey,
        expectedLedgerId: ledgerId,
        expectedEpoch: epoch,
        expectedStateRoot: stateRoot,
        expectedPayloadCid: payloadCid
      })
    ).ok,
    true
  );

  // Rejections
  assert.equal(
    verifyEpochBlindToken({ token: null, epochAuthKey: authKey, expectedLedgerId: ledgerId, expectedEpoch: epoch }).code,
    "blind_token_missing"
  );
  assert.equal(
    verifyEpochBlindToken({ token, epochAuthKey: new Uint8Array(8), expectedLedgerId: ledgerId, expectedEpoch: epoch }).code,
    "blind_token_key_invalid"
  );
  assert.equal(
    verifyEpochBlindToken({ token, epochAuthKey: authKey, expectedLedgerId: "other", expectedEpoch: epoch }).code,
    "blind_token_ledger_mismatch"
  );
  assert.equal(
    verifyEpochBlindToken({ token, epochAuthKey: authKey, expectedLedgerId: ledgerId, expectedEpoch: epoch + 1 }).code,
    "blind_token_epoch_mismatch"
  );
  assert.equal(
    verifyEpochBlindToken({
      token,
      epochAuthKey: authKey,
      expectedLedgerId: ledgerId,
      expectedEpoch: epoch,
      expectedStateRoot: protocolHash("state.commit", { other: true })
    }).code,
    "blind_token_state_root_mismatch"
  );
  assert.equal(
    verifyEpochBlindToken({
      token,
      epochAuthKey: authKey,
      expectedLedgerId: ledgerId,
      expectedEpoch: epoch,
      expectedPayloadCid: "cid:sha256:" + "cd".repeat(32)
    }).code,
    "blind_token_payload_mismatch"
  );
  assert.equal(
    verifyEpochBlindToken({
      token: { ...token, mac: "00".repeat(32) },
      epochAuthKey: authKey,
      expectedLedgerId: ledgerId,
      expectedEpoch: epoch
    }).code,
    "blind_token_invalid"
  );
  assert.equal(
    verifyEpochBlindToken({
      token: { ...token, mac: "not-hex" },
      epochAuthKey: authKey,
      expectedLedgerId: ledgerId,
      expectedEpoch: epoch
    }).code,
    "blind_token_mac_malformed"
  );
  assert.equal(
    (
      await verifyEpochBlindTokenAsync({
        token: { ...token, mac: "00".repeat(32) },
        epochAuthKey: authKey,
        expectedLedgerId: ledgerId,
        expectedEpoch: epoch
      })
    ).code,
    "blind_token_invalid"
  );
});
