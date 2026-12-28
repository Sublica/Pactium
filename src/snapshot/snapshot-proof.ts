import { signEnvelope, verifyQuorumEnvelope, type SignerCredential } from "../crypto/envelope.js";
import {
  computeMerkleTreeRoot,
  createLedgerConsistencyProof,
  createLedgerInclusionProof,
  ledgerLeafHash,
  verifyLedgerConsistencyProof,
  verifyLedgerInclusionProof
} from "../ledger/transparency-log.js";
import {
  ENVELOPE_DOMAINS,
  ENVELOPE_VERSION_V1,
  PACTIUM_CRYPTO_SUITE,
  PACTIUM_PROTOCOL
} from "../protocol/constants.js";
import { protocolHash } from "../protocol/hashing.js";
import type {
  LedgerInclusionProof,
  PactiumVerificationFailure,
  ProofPolicyConfig,
  SnapshotDeltaEntry,
  SnapshotProof,
  SnapshotTransitionCore,
  SnapshotVerificationResult
} from "../protocol/types.js";
import { isCidSha256, isSha256PrefixedHex, nowIso } from "../shared/records.js";
import { createVerificationFailure } from "../verification/failure.js";

function compareUtf16(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

export function snapshotDeltaLeafHash(delta: SnapshotDeltaEntry): string {
  return ledgerLeafHash({
    commitHash: delta.commitHash,
    epoch: delta.epoch,
    payloadCid: delta.payloadCid,
    seq: delta.seq
  });
}

export function computeDeltaMerkleRoot(deltas: readonly SnapshotDeltaEntry[]): string {
  const leaves = deltas.map(snapshotDeltaLeafHash);
  return computeMerkleTreeRoot(leaves);
}

export function computeSnapshotTransitionHash(input: {
  readonly ledgerId: string;
  readonly epoch: number;
  readonly fromSeq: number;
  readonly toSeq: number;
  readonly prevStateRoot: string;
  readonly deltaMerkleRoot: string;
  readonly deltaCount: number;
  readonly nextStateRoot: string;
  readonly snapshotCid: string;
  readonly snapshotBytes: number;
  readonly parentHeadHashes: readonly string[];
  readonly prevLedgerSize?: number;
  readonly prevLedgerRootHash?: string;
  readonly nextLedgerSize?: number;
  readonly nextLedgerRootHash?: string;
}): string {
  const payload: Record<string, unknown> = {
    deltaCount: input.deltaCount,
    deltaMerkleRoot: input.deltaMerkleRoot,
    epoch: input.epoch,
    fromSeq: input.fromSeq,
    ledgerId: input.ledgerId,
    nextStateRoot: input.nextStateRoot,
    parentHeadHashes: [...input.parentHeadHashes],
    prevStateRoot: input.prevStateRoot,
    snapshotBytes: input.snapshotBytes,
    snapshotCid: input.snapshotCid,
    toSeq: input.toSeq
  };
  if (
    input.prevLedgerSize !== undefined ||
    input.prevLedgerRootHash !== undefined ||
    input.nextLedgerSize !== undefined ||
    input.nextLedgerRootHash !== undefined
  ) {
    payload["prevLedgerSize"] = input.prevLedgerSize;
    payload["prevLedgerRootHash"] = input.prevLedgerRootHash;
    payload["nextLedgerSize"] = input.nextLedgerSize;
    payload["nextLedgerRootHash"] = input.nextLedgerRootHash;
  }
  return protocolHash("snapshot.transition", payload);
}

/**
 * Creates a verifiable `SnapshotProof` binding `(prevStateRoot, deltaMerkleRoot, nextStateRoot)`,
 * RFC 6962 ledger consistency proof (`prevLedgerHead -> nextLedgerHead`), delta Merkle inclusion
 * proofs (for boundary/sampled or all deltas), and ML-DSA-87 quorum signatures.
 */
export function createSnapshotProof(input: {
  readonly ledgerId: string;
  readonly epoch: number;
  readonly fromSeq: number;
  readonly toSeq: number;
  readonly prevStateRoot: string;
  readonly nextStateRoot: string;
  readonly deltas: readonly SnapshotDeltaEntry[];
  readonly snapshotCid: string;
  readonly snapshotBytes: number;
  readonly parentHeadHashes: readonly string[];
  readonly prevLedgerHead: { readonly size: number; readonly rootHash: string };
  readonly ledgerLeafHashes: readonly string[];
  readonly signers: readonly SignerCredential[];
  readonly createdAt?: string;
  readonly deterministic?: boolean;
  readonly inclusionSampleIndices?: readonly number[];
}): SnapshotProof {
  const sortedHeads = [...new Set(input.parentHeadHashes)].sort(compareUtf16);
  const deltaLeaves = input.deltas.map(snapshotDeltaLeafHash);
  const deltaMerkleRoot = computeMerkleTreeRoot(deltaLeaves);
  const deltaCount = input.deltas.length;

  const nextLedgerHead = {
    size: input.ledgerLeafHashes.length,
    rootHash: computeMerkleTreeRoot(input.ledgerLeafHashes)
  };

  const transitionHash = computeSnapshotTransitionHash({
    ledgerId: input.ledgerId,
    epoch: input.epoch,
    fromSeq: input.fromSeq,
    toSeq: input.toSeq,
    prevStateRoot: input.prevStateRoot,
    deltaMerkleRoot,
    deltaCount,
    nextStateRoot: input.nextStateRoot,
    snapshotCid: input.snapshotCid,
    snapshotBytes: input.snapshotBytes,
    parentHeadHashes: sortedHeads,
    prevLedgerSize: input.prevLedgerHead.size,
    prevLedgerRootHash: input.prevLedgerHead.rootHash,
    nextLedgerSize: nextLedgerHead.size,
    nextLedgerRootHash: nextLedgerHead.rootHash
  });

  const core: SnapshotTransitionCore = {
    v: ENVELOPE_VERSION_V1,
    cryptoSuite: PACTIUM_CRYPTO_SUITE,
    protocol: PACTIUM_PROTOCOL,
    kind: "pactium.snapshot-checkpoint",
    ledgerId: input.ledgerId,
    epoch: input.epoch,
    fromSeq: input.fromSeq,
    toSeq: input.toSeq,
    prevStateRoot: input.prevStateRoot,
    deltaMerkleRoot,
    deltaCount,
    nextStateRoot: input.nextStateRoot,
    snapshotCid: input.snapshotCid,
    snapshotBytes: input.snapshotBytes,
    parentHeadHashes: Object.freeze(sortedHeads),
    transitionHash,
    prevLedgerSize: input.prevLedgerHead.size,
    prevLedgerRootHash: input.prevLedgerHead.rootHash,
    nextLedgerSize: nextLedgerHead.size,
    nextLedgerRootHash: nextLedgerHead.rootHash,
    createdAt: input.createdAt ?? nowIso()
  };

  const checkpoint = signEnvelope({
    domain: ENVELOPE_DOMAINS.snapshot,
    core,
    signers: input.signers,
    deterministic: input.deterministic
  });

  const ledgerConsistencyProof = createLedgerConsistencyProof({
    oldHead: input.prevLedgerHead,
    newLeafHashes: input.ledgerLeafHashes
  });

  // Default inclusion proofs: first and last delta (or all if <= 4 deltas)
  let indices: number[];
  if (input.inclusionSampleIndices) {
    indices = [...input.inclusionSampleIndices];
  } else if (deltaCount === 0) {
    indices = [];
  } else if (deltaCount <= 4) {
    indices = Array.from({ length: deltaCount }, (_, i) => i);
  } else {
    indices = [0, Math.floor(deltaCount / 2), deltaCount - 1];
  }

  const deltaInclusionProofs: LedgerInclusionProof[] = indices.map((idx) =>
    createLedgerInclusionProof({
      leafHashes: deltaLeaves,
      index: idx
    })
  );

  return Object.freeze({
    protocol: PACTIUM_PROTOCOL,
    kind: "pactium.snapshot-proof",
    checkpoint,
    prevLedgerHead: Object.freeze({ ...input.prevLedgerHead }),
    nextLedgerHead: Object.freeze(nextLedgerHead),
    ledgerConsistencyProof,
    deltaInclusionProofs: Object.freeze(deltaInclusionProofs)
  });
}

/**
 * Verifies a `SnapshotProof` deterministically under `policy.snapshotPolicy` and `policy.quorumPolicy`.
 * Rejects tampered `prevStateRoot`, `deltaMerkleRoot`, `nextStateRoot`, `snapshotCid`, invalid
 * consistency proofs, invalid delta inclusion proofs, or missing quorum signatures.
 */
export function verifySnapshotProof(
  proof: SnapshotProof,
  policy: ProofPolicyConfig,
  options: {
    readonly expectedPrevStateRoot?: string | undefined;
    readonly expectedPrevLedgerHead?: { readonly size: number; readonly rootHash: string };
    readonly expectedNextLedgerHead?: { readonly size: number; readonly rootHash: string };
    readonly requireSignedLedgerHeads?: boolean;
    readonly deltas?: readonly SnapshotDeltaEntry[] | undefined;
    readonly now?: string | undefined;
    readonly verifyIndexProof?: (indexProof: Record<string, unknown>) => boolean;
  } = {}
): SnapshotVerificationResult {
  const failures: PactiumVerificationFailure[] = [];

  if (!policy.snapshotPolicy.enabled) {
    failures.push(
      createVerificationFailure({
        layer: "snapshot",
        code: "snapshot_policy_disabled",
        message: "Snapshot compaction is disabled by ProofPolicyConfig."
      })
    );
    return { ok: false, failures };
  }

  if (!proof || typeof proof !== "object" || proof.kind !== "pactium.snapshot-proof") {
    failures.push(
      createVerificationFailure({
        layer: "snapshot",
        code: "snapshot_proof_malformed",
        message: "SnapshotProof is malformed."
      })
    );
    return { ok: false, failures };
  }

  const cp = proof.checkpoint;
  if (!cp || typeof cp !== "object" || cp.kind !== "pactium.snapshot-checkpoint") {
    failures.push(
      createVerificationFailure({
        layer: "snapshot",
        code: "snapshot_checkpoint_malformed",
        message: "SnapshotProof.checkpoint is missing or malformed."
      })
    );
    return { ok: false, failures };
  }

  if (
    !isSha256PrefixedHex(cp.prevStateRoot) ||
    !isSha256PrefixedHex(cp.deltaMerkleRoot) ||
    !isSha256PrefixedHex(cp.nextStateRoot) ||
    !isCidSha256(cp.snapshotCid)
  ) {
    failures.push(
      createVerificationFailure({
        layer: "snapshot",
        code: "snapshot_root_format_invalid",
        message: "Snapshot roots must be sha256:<64-hex> and snapshotCid must be cid:sha256:<64-hex>."
      })
    );
  }

  if (
    !Number.isSafeInteger(cp.fromSeq) ||
    !Number.isSafeInteger(cp.toSeq) ||
    cp.fromSeq < 0 ||
    cp.toSeq < cp.fromSeq ||
    !Number.isSafeInteger(cp.deltaCount) ||
    cp.deltaCount < 0
  ) {
    failures.push(
      createVerificationFailure({
        layer: "snapshot",
        code: "snapshot_seq_range_invalid",
        message: "Invalid snapshot sequence range or deltaCount."
      })
    );
  }

  // 1. Recompute canonical transitionHash
  const hasAnySignedLedgerHead =
    cp.prevLedgerSize !== undefined ||
    cp.prevLedgerRootHash !== undefined ||
    cp.nextLedgerSize !== undefined ||
    cp.nextLedgerRootHash !== undefined;
  const hasAllSignedLedgerHeads =
    Number.isSafeInteger(cp.prevLedgerSize) &&
    cp.prevLedgerSize! >= 0 &&
    typeof cp.prevLedgerRootHash === "string" &&
    isSha256PrefixedHex(cp.prevLedgerRootHash) &&
    Number.isSafeInteger(cp.nextLedgerSize) &&
    cp.nextLedgerSize! >= cp.prevLedgerSize! &&
    typeof cp.nextLedgerRootHash === "string" &&
    isSha256PrefixedHex(cp.nextLedgerRootHash);

  const recomputedTransitionHash = computeSnapshotTransitionHash({
    ledgerId: cp.ledgerId,
    epoch: cp.epoch,
    fromSeq: cp.fromSeq,
    toSeq: cp.toSeq,
    prevStateRoot: cp.prevStateRoot,
    deltaMerkleRoot: cp.deltaMerkleRoot,
    deltaCount: cp.deltaCount,
    nextStateRoot: cp.nextStateRoot,
    snapshotCid: cp.snapshotCid,
    snapshotBytes: cp.snapshotBytes,
    parentHeadHashes: cp.parentHeadHashes,
    ...(hasAllSignedLedgerHeads
      ? {
          prevLedgerSize: cp.prevLedgerSize,
          prevLedgerRootHash: cp.prevLedgerRootHash,
          nextLedgerSize: cp.nextLedgerSize,
          nextLedgerRootHash: cp.nextLedgerRootHash
        }
      : {})
  });
  if (cp.transitionHash !== recomputedTransitionHash) {
    failures.push(
      createVerificationFailure({
        layer: "snapshot",
        code: "snapshot_transition_hash_mismatch",
        message: "Snapshot checkpoint transitionHash does not match (prevStateRoot, deltaMerkleRoot, nextStateRoot)."
      })
    );
  }

  // 1b. Verify signed ledger head commitments when present or required
  if (hasAnySignedLedgerHead) {
    const validAnchor =
      hasAllSignedLedgerHeads &&
      Boolean(proof.prevLedgerHead) &&
      Boolean(proof.nextLedgerHead) &&
      cp.prevLedgerSize === proof.prevLedgerHead.size &&
      cp.prevLedgerRootHash === proof.prevLedgerHead.rootHash &&
      cp.nextLedgerSize === proof.nextLedgerHead.size &&
      cp.nextLedgerRootHash === proof.nextLedgerHead.rootHash;
    if (!validAnchor) {
      failures.push(
        createVerificationFailure({
          layer: "snapshot",
          code: "snapshot_ledger_head_anchor_mismatch",
          message: "Signed checkpoint ledger head commitments do not match SnapshotProof prevLedgerHead/nextLedgerHead."
        })
      );
    }
  } else if (options.requireSignedLedgerHeads) {
    failures.push(
      createVerificationFailure({
        layer: "snapshot",
        code: "snapshot_ledger_head_anchor_missing",
        message: "Snapshot checkpoint is missing signed prevLedgerHead/nextLedgerHead commitments."
      })
    );
  }

  if (options.expectedPrevLedgerHead) {
    if (
      !proof.prevLedgerHead ||
      proof.prevLedgerHead.size !== options.expectedPrevLedgerHead.size ||
      proof.prevLedgerHead.rootHash !== options.expectedPrevLedgerHead.rootHash
    ) {
      failures.push(
        createVerificationFailure({
          layer: "snapshot",
          code: "snapshot_ledger_head_mismatch",
          message: "SnapshotProof.prevLedgerHead does not match expectedPrevLedgerHead."
        })
      );
    }
  }

  if (options.expectedNextLedgerHead) {
    if (
      !proof.nextLedgerHead ||
      proof.nextLedgerHead.size !== options.expectedNextLedgerHead.size ||
      proof.nextLedgerHead.rootHash !== options.expectedNextLedgerHead.rootHash
    ) {
      failures.push(
        createVerificationFailure({
          layer: "snapshot",
          code: "snapshot_ledger_head_mismatch",
          message: "SnapshotProof.nextLedgerHead does not match expectedNextLedgerHead."
        })
      );
    }
  }

  // 2. Check expectedPrevStateRoot anchor
  if (options.expectedPrevStateRoot && cp.prevStateRoot !== options.expectedPrevStateRoot) {
    failures.push(
      createVerificationFailure({
        layer: "snapshot",
        code: "snapshot_prev_root_mismatch",
        message: `Expected prevStateRoot ${options.expectedPrevStateRoot}, got ${cp.prevStateRoot}.`
      })
    );
  }

  // 3. Recompute deltaMerkleRoot if deltas supplied
  if (options.deltas !== undefined) {
    if (options.deltas.length !== cp.deltaCount) {
      failures.push(
        createVerificationFailure({
          layer: "snapshot",
          code: "snapshot_delta_count_mismatch",
          message: `Supplied ${options.deltas.length} deltas, checkpoint claims ${cp.deltaCount}.`
        })
      );
    } else {
      const computedDeltaRoot = computeDeltaMerkleRoot(options.deltas);
      if (computedDeltaRoot !== cp.deltaMerkleRoot) {
        failures.push(
          createVerificationFailure({
            layer: "snapshot",
            code: "snapshot_delta_root_mismatch",
            message: "Recomputed deltaMerkleRoot does not match checkpoint.deltaMerkleRoot."
          })
        );
      }
    }
  }

  // 4. Verify delta inclusion proofs & RFC 6962 ledger consistency proof
  if (policy.snapshotPolicy.requireConsistencyProof) {
    const consistencyOk = verifyLedgerConsistencyProof({
      oldHead: proof.prevLedgerHead,
      newHead: proof.nextLedgerHead,
      proof: proof.ledgerConsistencyProof
    });
    if (!consistencyOk) {
      failures.push(
        createVerificationFailure({
          layer: "snapshot",
          code: "snapshot_consistency_proof_invalid",
          message: "RFC 6962 ledger consistency proof failed for snapshot transition."
        })
      );
    }

    if (cp.deltaCount > 0) {
      if (!Array.isArray(proof.deltaInclusionProofs) || proof.deltaInclusionProofs.length === 0) {
        failures.push(
          createVerificationFailure({
            layer: "snapshot",
            code: "snapshot_delta_inclusion_missing",
            message: "At least one delta inclusion proof is required when deltaCount > 0."
          })
        );
      } else {
        for (const inc of proof.deltaInclusionProofs) {
          const ok = verifyLedgerInclusionProof({
            head: { size: cp.deltaCount, rootHash: cp.deltaMerkleRoot },
            proof: inc
          });
          if (!ok) {
            failures.push(
              createVerificationFailure({
                layer: "snapshot",
                code: "snapshot_delta_inclusion_invalid",
                message: `Delta inclusion proof failed at index ${inc?.index}.`
              })
            );
            break;
          }
        }
      }
    }
  }

  // 5. Verify optional Prolly index transition proof
  if (proof.indexTransitionProof && options.verifyIndexProof) {
    if (!options.verifyIndexProof(proof.indexTransitionProof)) {
      failures.push(
        createVerificationFailure({
          layer: "snapshot",
          code: "snapshot_index_proof_invalid",
          message: "Prolly index transition proof failed verification."
        })
      );
    }
  }

  // 6. Verify quorum signature on checkpoint SignedEnvelope
  if (policy.snapshotPolicy.requireQuorumSignature) {
    const q = verifyQuorumEnvelope(cp, policy.quorumPolicy, {
      domain: ENVELOPE_DOMAINS.snapshot,
      allowedCoreKeys: [
        "v",
        "cryptoSuite",
        "protocol",
        "kind",
        "ledgerId",
        "epoch",
        "fromSeq",
        "toSeq",
        "prevStateRoot",
        "deltaMerkleRoot",
        "deltaCount",
        "nextStateRoot",
        "snapshotCid",
        "snapshotBytes",
        "parentHeadHashes",
        "transitionHash",
        "prevLedgerSize",
        "prevLedgerRootHash",
        "nextLedgerSize",
        "nextLedgerRootHash",
        "createdAt"
      ],
      at: options.now ?? cp.createdAt
    });
    if (!q.ok) {
      failures.push(
        createVerificationFailure({
          layer: "snapshot",
          code: q.code,
          message: q.reason
        })
      );
    }
  }

  return {
    ok: failures.length === 0,
    transitionHash: recomputedTransitionHash,
    failures
  };
}
