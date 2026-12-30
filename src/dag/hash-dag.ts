import { verifyQuorumEnvelope } from "../crypto/envelope.js";
import { verifyEpochBlindToken } from "../mpc/blind-token.js";
import { ENVELOPE_DOMAINS, PACTIUM_PROTOCOL } from "../protocol/constants.js";
import { protocolHash } from "../protocol/hashing.js";
import type {
  BlindCommit,
  BlindCommitCore,
  BlindWriteToken,
  DagCompactionPlanResult,
  DagConsistencyResult,
  DagEquivocationFinding,
  PactiumCanonicalValue,
  PactiumVerificationFailure,
  ProofPolicyConfig,
  SignedEnvelope,
  SnapshotDeltaEntry,
  TopologyMode
} from "../protocol/types.js";
import { isCidSha256, isSha256PrefixedHex, nowIso } from "../shared/records.js";
import { createVerificationFailure } from "../verification/failure.js";

function compareUtf16(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

export function isSortedUniqueHashes(hashes: readonly string[]): boolean {
  for (let i = 0; i < hashes.length; i += 1) {
    const h = hashes[i]!;
    if (!isSha256PrefixedHex(h)) return false;
    if (i > 0 && compareUtf16(hashes[i - 1]!, h) >= 0) return false;
  }
  return true;
}

export function computeBlindCommitHash(core: BlindCommitCore): string {
  return protocolHash("blind.commit", {
    createdAt: core.createdAt,
    epoch: core.epoch,
    kind: core.kind,
    ledgerId: core.ledgerId,
    parentHashes: [...core.parentHashes],
    payloadBytes: core.payloadBytes,
    payloadCid: core.payloadCid,
    protocol: core.protocol,
    seq: core.seq,
    stateRoot: core.stateRoot
  });
}

export function computeBlindCommitId(commitHash: string): string {
  const hex = commitHash.replace(/^sha256:/u, "");
  return `bc_${hex.slice(0, 32)}`;
}

/**
 * Deterministic multi-branch Hash-DAG merge state root commitment over sorted parent
 * head commit hashes and the new branch merge payload CID.
 */
export function computeDagMergeStateRoot(input: {
  readonly ledgerId: string;
  readonly epoch: number;
  readonly parentHashes: readonly string[];
  readonly mergePayloadCid: string;
}): string {
  const sorted = [...input.parentHashes].sort(compareUtf16);
  return protocolHash("dag.merge", {
    epoch: input.epoch,
    ledgerId: input.ledgerId,
    mergePayloadCid: input.mergePayloadCid,
    parentHashes: sorted
  });
}

/**
 * Builds a canonical `BlindCommit` (sorted unique `parentHashes`, deterministic `commitHash` & `commitId`).
 */
export function createBlindCommit(input: {
  readonly ledgerId: string;
  readonly epoch: number;
  readonly seq: number;
  readonly parentHashes: readonly string[];
  readonly payloadCid: string;
  readonly payloadBytes: number;
  readonly stateRoot: string;
  readonly createdAt?: string;
  readonly blindToken?: BlindWriteToken;
  readonly envelope?: SignedEnvelope<Record<string, PactiumCanonicalValue>>;
}): BlindCommit {
  const sortedParents = [...new Set(input.parentHashes)].sort(compareUtf16);
  const core: BlindCommitCore = {
    protocol: PACTIUM_PROTOCOL,
    kind: "pactium.blind-commit",
    ledgerId: input.ledgerId,
    epoch: input.epoch,
    seq: input.seq,
    parentHashes: Object.freeze(sortedParents),
    payloadCid: input.payloadCid,
    payloadBytes: input.payloadBytes,
    stateRoot: input.stateRoot,
    createdAt: input.createdAt ?? nowIso()
  };
  const commitHash = computeBlindCommitHash(core);
  const commitId = computeBlindCommitId(commitHash);
  return Object.freeze({
    ...core,
    commitId,
    commitHash,
    ...(input.blindToken ? { blindToken: input.blindToken } : {}),
    ...(input.envelope ? { envelope: input.envelope } : {})
  });
}

/**
 * Validates a single `BlindCommit` against a `ProofPolicyConfig` and existing parent commits.
 * Server receives and validates ONLY `payloadCid`, byte-size bounds, `parentHashes[]`,
 * `stateRoot`, `epoch`, blind write token, and quorum proofs — ZERO plaintext visibility.
 */
export function validateBlindCommitAgainstPolicy(input: {
  readonly commit: BlindCommit;
  readonly policy: ProofPolicyConfig;
  readonly existingCommitsByHash: ReadonlyMap<string, BlindCommit>;
  readonly existingCommitCount?: number;
  readonly existingChildForParent?: ((parentHash: string) => string | null) | undefined;
  readonly epochAuthKey?: Uint8Array | undefined;
  readonly now?: string;
}): { readonly ok: boolean; readonly failures: readonly PactiumVerificationFailure[] } {
  const failures: PactiumVerificationFailure[] = [];
  const { commit, policy, existingCommitsByHash } = input;

  if (policy.payloadMode !== "blind_commitment") {
    failures.push(
      createVerificationFailure({
        layer: "blind-commit",
        code: "policy_payload_mode_mismatch",
        message: "BlindCommit requires policy.payloadMode === 'blind_commitment'."
      })
    );
    return { ok: false, failures };
  }

  if (!commit || typeof commit !== "object" || commit.kind !== "pactium.blind-commit") {
    failures.push(
      createVerificationFailure({
        layer: "blind-commit",
        code: "blind_commit_malformed",
        message: "Invalid BlindCommit structure."
      })
    );
    return { ok: false, failures };
  }

  if (commit.protocol !== PACTIUM_PROTOCOL) {
    failures.push(
      createVerificationFailure({
        layer: "blind-commit",
        code: "protocol_version_mismatch",
        message: `Expected protocol ${PACTIUM_PROTOCOL}.`
      })
    );
  }

  if (!commit.ledgerId || typeof commit.ledgerId !== "string") {
    failures.push(
      createVerificationFailure({
        layer: "blind-commit",
        code: "blind_commit_ledger_invalid",
        message: "BlindCommit.ledgerId must be a non-empty string."
      })
    );
  }
  if (!Number.isSafeInteger(commit.epoch) || commit.epoch < 0) {
    failures.push(
      createVerificationFailure({
        layer: "blind-commit",
        code: "blind_commit_epoch_invalid",
        message: "BlindCommit.epoch must be a non-negative safe integer."
      })
    );
  }
  if (!Number.isSafeInteger(commit.seq) || commit.seq < 0) {
    failures.push(
      createVerificationFailure({
        layer: "blind-commit",
        code: "blind_commit_seq_invalid",
        message: "BlindCommit.seq must be a non-negative safe integer."
      })
    );
  }
  if (!isCidSha256(commit.payloadCid)) {
    failures.push(
      createVerificationFailure({
        layer: "blind-commit",
        code: "blind_commit_payload_cid_invalid",
        message: "BlindCommit.payloadCid must be cid:sha256:<64-hex>."
      })
    );
  }
  if (!isSha256PrefixedHex(commit.stateRoot)) {
    failures.push(
      createVerificationFailure({
        layer: "blind-commit",
        code: "blind_commit_state_root_invalid",
        message: "BlindCommit.stateRoot must be sha256:<64-hex>."
      })
    );
  }

  const bounds = policy.blindCommitment!;
  const minBytes = bounds.minPayloadBytes ?? 0;
  if (
    !Number.isSafeInteger(commit.payloadBytes) ||
    commit.payloadBytes < minBytes ||
    commit.payloadBytes > bounds.maxPayloadBytes
  ) {
    failures.push(
      createVerificationFailure({
        layer: "blind-commit",
        code: "blind_commit_payload_bytes_out_of_bounds",
        message: `payloadBytes (${commit.payloadBytes}) outside [${minBytes}, ${bounds.maxPayloadBytes}].`
      })
    );
  }

  if (!Array.isArray(commit.parentHashes) || !isSortedUniqueHashes(commit.parentHashes)) {
    failures.push(
      createVerificationFailure({
        layer: "blind-commit",
        code: "dag_unsorted_or_duplicate_parents",
        message: "parentHashes must be strictly sorted unique sha256:<64-hex> hashes."
      })
    );
  } else {
    const recomputedHash = computeBlindCommitHash(commit);
    if (commit.commitHash !== recomputedHash || commit.commitId !== computeBlindCommitId(recomputedHash)) {
      failures.push(
        createVerificationFailure({
          layer: "blind-commit",
          code: "dag_commit_hash_mismatch",
          message: "BlindCommit commitHash/commitId does not match canonical hash."
        })
      );
    }

    if (commit.parentHashes.length === 0) {
      if (commit.seq !== 0 || commit.epoch !== 0) {
        failures.push(
          createVerificationFailure({
            layer: "blind-commit",
            code: "dag_missing_parent",
            message: "Non-genesis commits (seq > 0 or epoch > 0) must reference at least one parentHash."
          })
        );
      }
      const totalExisting = input.existingCommitCount ?? existingCommitsByHash.size;
      if (totalExisting > 0 && policy.topologyMode === "linear") {
        failures.push(
          createVerificationFailure({
            layer: "blind-commit",
            code: "dag_linear_fork_detected",
            message: "Linear ledger already has a genesis commit."
          })
        );
      }
    } else {
      if (policy.topologyMode === "linear" && commit.parentHashes.length !== 1) {
        failures.push(
          createVerificationFailure({
            layer: "blind-commit",
            code: "dag_linear_parent_count_invalid",
            message: "Linear topology requires exactly 1 parentHash for non-genesis commits."
          })
        );
      }

      let maxParentEpoch = 0;
      let maxParentSeq = -1;
      for (const parentHash of commit.parentHashes) {
        const parent = existingCommitsByHash.get(parentHash);
        if (!parent) {
          failures.push(
            createVerificationFailure({
              layer: "blind-commit",
              code: "dag_missing_parent",
              message: `Parent commit ${parentHash} not found in ledger.`,
              evidenceRef: parentHash
            })
          );
          continue;
        }
        if (parent.ledgerId !== commit.ledgerId) {
          failures.push(
            createVerificationFailure({
              layer: "blind-commit",
              code: "dag_parent_ledger_mismatch",
              message: `Parent commit ${parentHash} belongs to a different ledgerId.`
            })
          );
        }
        if (parent.epoch > maxParentEpoch) maxParentEpoch = parent.epoch;
        if (parent.seq > maxParentSeq) maxParentSeq = parent.seq;
      }

      if (commit.epoch < maxParentEpoch) {
        failures.push(
          createVerificationFailure({
            layer: "blind-commit",
            code: "dag_epoch_regression",
            message: `Commit epoch (${commit.epoch}) regresses below parent epoch (${maxParentEpoch}).`
          })
        );
      }

      if (policy.topologyMode === "linear") {
        if (maxParentSeq >= 0 && commit.seq !== maxParentSeq + 1) {
          failures.push(
            createVerificationFailure({
              layer: "blind-commit",
              code: "dag_seq_regression",
              message: `Linear commit seq (${commit.seq}) must equal parent seq + 1 (${maxParentSeq + 1}).`
            })
          );
        }
        // Reject forks off an already-extended parent in linear mode
        const singleParent = commit.parentHashes[0]!;
        if (input.existingChildForParent) {
          const existingChild = input.existingChildForParent(singleParent);
          if (existingChild && existingChild !== commit.commitHash) {
            failures.push(
              createVerificationFailure({
                layer: "blind-commit",
                code: "dag_linear_fork_detected",
                message: `Parent ${singleParent} already has child ${existingChild} in linear topology.`,
                evidenceRef: existingChild
              })
            );
          }
        } else {
          for (const existing of existingCommitsByHash.values()) {
            if (
              existing.commitHash !== commit.commitHash &&
              existing.parentHashes.includes(singleParent)
            ) {
              failures.push(
                createVerificationFailure({
                  layer: "blind-commit",
                  code: "dag_linear_fork_detected",
                  message: `Parent ${singleParent} already has child ${existing.commitHash} in linear topology.`,
                  evidenceRef: existing.commitHash
                })
              );
              break;
            }
          }
        }
      } else if (maxParentSeq >= 0 && commit.seq <= maxParentSeq) {
        failures.push(
          createVerificationFailure({
            layer: "blind-commit",
            code: "dag_seq_regression",
            message: `Hash-DAG commit seq (${commit.seq}) must be strictly greater than max parent seq (${maxParentSeq}).`
          })
        );
      }

      // If epoch advanced above parent epoch and policy requires quorum on epoch advance
      const epochAdvanced = commit.parentHashes.length > 0 && commit.epoch > maxParentEpoch;
      if (epochAdvanced && (bounds.requireQuorumOnEpochAdvance ?? true)) {
        if (!commit.envelope) {
          failures.push(
            createVerificationFailure({
              layer: "blind-commit",
              code: "epoch_advance_quorum_missing",
              message: "Epoch transition commit requires a quorum-signed SignedEnvelope."
            })
          );
        }
      }
    }
  }

  // Verify epoch blind write token when required
  if (bounds.requireEpochBlindToken !== false) {
    if (!input.epochAuthKey) {
      failures.push(
        createVerificationFailure({
          layer: "blind-commit",
          code: "blind_token_key_missing",
          message: "epochAuthKey is required to verify epoch blind write token."
        })
      );
    } else {
      const tokenResult = verifyEpochBlindToken({
        token: commit.blindToken,
        epochAuthKey: input.epochAuthKey,
        expectedLedgerId: commit.ledgerId,
        expectedEpoch: commit.epoch,
        expectedStateRoot: commit.stateRoot,
        expectedPayloadCid: commit.payloadCid
      });
      if (!tokenResult.ok) {
        failures.push(
          createVerificationFailure({
            layer: "blind-commit",
            code: tokenResult.code,
            message: tokenResult.reason
          })
        );
      }
    }
  }

  // Verify attached quorum SignedEnvelope if present
  if (commit.envelope) {
    const q = verifyQuorumEnvelope(commit.envelope, policy.quorumPolicy, {
      domain: ENVELOPE_DOMAINS.blindCommit,
      at: input.now ?? commit.createdAt
    });
    if (!q.ok) {
      failures.push(
        createVerificationFailure({
          layer: "blind-commit",
          code: q.code,
          message: q.reason
        })
      );
    } else if (q.core["commitHash"] !== commit.commitHash) {
      failures.push(
        createVerificationFailure({
          layer: "blind-commit",
          code: "blind_commit_envelope_binding_mismatch",
          message: "SignedEnvelope core.commitHash does not match BlindCommit.commitHash."
        })
      );
    }
  }

  return { ok: failures.length === 0, failures };
}

/**
 * Light-client & server Hash-DAG consistency & equivocation verifier.
 * Verifies:
 * 1. Every commit's canonical `commitHash` & `commitId`;
 * 2. Sorted unique `parentHashes`, all parents present, acyclic graph, monotonic epoch & seq;
 * 3. Linear mode: zero forks (`parentHashes.length === 1`, unique child per parent, unique seq);
 * 4. Split-view / equivocation detection: every `trustedHeadHash` MUST be present and an
 *    ancestor of (or equal to) the current heads — if a server withholds or forks away from
 *    a previously seen trusted head, fails deterministically with `dag_split_view_detected`
 *    or `dag_missing_trusted_ancestor`!
 * 5. Expected epoch root consistency: if two commits or `expectedEpochRoots` disagree on
 *    an anchored epoch root, fails with `dag_equivocation_detected`.
 */
export function verifyDagConsistency(input: {
  readonly commits: readonly BlindCommit[];
  readonly topologyMode: TopologyMode;
  readonly trustedHeadHashes?: readonly string[] | undefined;
  readonly expectedEpochRoots?: Readonly<Record<string, string>> | undefined;
  readonly compactedAncestorHashes?: ReadonlySet<string> | readonly string[] | undefined;
}): DagConsistencyResult {
  const findings: DagEquivocationFinding[] = [];
  const byHash = new Map<string, BlindCommit>();
  const childrenOf = new Map<string, string[]>();
  const compactedAncestors =
    input.compactedAncestorHashes instanceof Set
      ? input.compactedAncestorHashes
      : new Set(input.compactedAncestorHashes ?? []);

  for (const commit of input.commits) {
    if (!Array.isArray(commit.parentHashes) || !isSortedUniqueHashes(commit.parentHashes)) {
      findings.push({
        code: "dag_unsorted_or_duplicate_parents",
        message: `Commit ${commit.commitHash} has unsorted, malformed, or duplicate parentHashes.`,
        commitHash: commit.commitHash
      });
    }
    const expectedHash = computeBlindCommitHash(commit);
    if (commit.commitHash !== expectedHash || commit.commitId !== computeBlindCommitId(expectedHash)) {
      findings.push({
        code: "dag_commit_hash_mismatch",
        message: `Commit ${commit.commitHash} failed canonical hash recomputation.`,
        commitHash: commit.commitHash
      });
    }
    if (byHash.has(commit.commitHash)) {
      continue;
    }
    byHash.set(commit.commitHash, commit);
    childrenOf.set(commit.commitHash, []);
  }

  // Link edges and check parent existence, epoch/seq monotonicity, linear rules
  const seqOwners = new Map<number, string>();
  let genesisCount = 0;

  for (const commit of byHash.values()) {
    if (commit.parentHashes.length === 0) {
      genesisCount += 1;
      if (commit.seq !== 0 || commit.epoch !== 0) {
        findings.push({
          code: "dag_missing_parent",
          message: `Non-genesis commit ${commit.commitHash} has empty parentHashes.`,
          commitHash: commit.commitHash
        });
      }
      if (input.topologyMode === "linear" && genesisCount > 1) {
        findings.push({
          code: "dag_linear_fork_detected",
          message: "Multiple genesis commits detected in linear topology.",
          commitHash: commit.commitHash
        });
      }
    } else {
      if (input.topologyMode === "linear" && commit.parentHashes.length !== 1) {
        findings.push({
          code: "dag_linear_parent_count_invalid",
          message: `Commit ${commit.commitHash} has ${commit.parentHashes.length} parents in linear mode.`,
          commitHash: commit.commitHash
        });
      }
      let maxParentEpoch = 0;
      let maxParentSeq = -1;
      for (const pHash of commit.parentHashes) {
        const parent = byHash.get(pHash);
        if (!parent) {
          if (compactedAncestors.has(pHash)) {
            continue;
          }
          findings.push({
            code: "dag_missing_parent",
            message: `Parent ${pHash} referenced by ${commit.commitHash} is missing.`,
            commitHash: commit.commitHash,
            relatedCommitHash: pHash
          });
          continue;
        }
        childrenOf.get(pHash)!.push(commit.commitHash);
        if (parent.epoch > maxParentEpoch) maxParentEpoch = parent.epoch;
        if (parent.seq > maxParentSeq) maxParentSeq = parent.seq;
      }
      if (commit.epoch < maxParentEpoch) {
        findings.push({
          code: "dag_epoch_regression",
          message: `Commit ${commit.commitHash} epoch ${commit.epoch} < parent epoch ${maxParentEpoch}.`,
          commitHash: commit.commitHash
        });
      }
      if (maxParentSeq >= 0) {
        if (input.topologyMode === "linear" && commit.seq !== maxParentSeq + 1) {
          findings.push({
            code: "dag_seq_regression",
            message: `Linear commit ${commit.commitHash} seq ${commit.seq} !== ${maxParentSeq + 1}.`,
            commitHash: commit.commitHash
          });
        } else if (input.topologyMode === "hash_dag" && commit.seq <= maxParentSeq) {
          findings.push({
            code: "dag_seq_regression",
            message: `Commit ${commit.commitHash} seq ${commit.seq} <= max parent seq ${maxParentSeq}.`,
            commitHash: commit.commitHash
          });
        }
      }
    }

    if (input.topologyMode === "linear") {
      const existingAtSeq = seqOwners.get(commit.seq);
      if (existingAtSeq && existingAtSeq !== commit.commitHash) {
        findings.push({
          code: "dag_linear_fork_detected",
          message: `Equivocating linear commits at seq=${commit.seq}: ${existingAtSeq} vs ${commit.commitHash}.`,
          commitHash: commit.commitHash,
          relatedCommitHash: existingAtSeq
        });
      } else {
        seqOwners.set(commit.seq, commit.commitHash);
      }
    }
  }

  // Linear fork check by out-degree > 1
  if (input.topologyMode === "linear") {
    for (const [parentHash, kids] of childrenOf.entries()) {
      if (kids.length > 1) {
        findings.push({
          code: "dag_linear_fork_detected",
          message: `Linear parent ${parentHash} forked into ${kids.length} children.`,
          commitHash: kids[1],
          relatedCommitHash: parentHash
        });
      }
    }
  }

  // Cycle detection via 3-color DFS (0=unvisited, 1=visiting, 2=visited)
  const color = new Map<string, number>();
  function visit(hash: string): boolean {
    const state = color.get(hash) ?? 0;
    if (state === 1) return true;
    if (state === 2) return false;
    color.set(hash, 1);
    const node = byHash.get(hash);
    if (node) {
      for (const pHash of node.parentHashes) {
        if (byHash.has(pHash) && visit(pHash)) {
          findings.push({
            code: "dag_cycle_detected",
            message: `Causal cycle detected involving ${hash} -> ${pHash}.`,
            commitHash: hash,
            relatedCommitHash: pHash
          });
          color.set(hash, 2);
          return true;
        }
      }
    }
    color.set(hash, 2);
    return false;
  }
  for (const hash of byHash.keys()) {
    if ((color.get(hash) ?? 0) === 0) visit(hash);
  }

  // Compute DAG heads (nodes with out-degree 0)
  const heads: string[] = [];
  for (const [hash, kids] of childrenOf.entries()) {
    if (kids.length === 0) heads.push(hash);
  }
  heads.sort(compareUtf16);

  // Split-view / equivocation check against light-client trustedHeadHashes
  if (input.trustedHeadHashes && input.trustedHeadHashes.length > 0) {
    // Compute all ancestors reachable from current heads
    const reachableFromHeads = new Set<string>();
    const queue = [...heads];
    while (queue.length > 0) {
      const current = queue.pop()!;
      if (reachableFromHeads.has(current)) continue;
      reachableFromHeads.add(current);
      const node = byHash.get(current);
      if (node) {
        for (const pHash of node.parentHashes) {
          if (byHash.has(pHash) && !reachableFromHeads.has(pHash)) {
            queue.push(pHash);
          }
        }
      }
    }

    for (const trusted of input.trustedHeadHashes) {
      if (!byHash.has(trusted)) {
        findings.push({
          code: "dag_split_view_detected",
          message: `Previously trusted head ${trusted} is absent from server DAG view (split-view attack).`,
          commitHash: trusted
        });
      } else if (!reachableFromHeads.has(trusted)) {
        findings.push({
          code: "dag_missing_trusted_ancestor",
          message: `Previously trusted head ${trusted} is not an ancestor of current DAG heads.`,
          commitHash: trusted
        });
      }
    }
  }

  // Check expected epoch root anchors (detects conflicting epoch root claims)
  if (input.expectedEpochRoots) {
    for (const [epochKey, expectedRoot] of Object.entries(input.expectedEpochRoots)) {
      const epochNum = Number(epochKey);
      const epochTransitions = [...byHash.values()].filter(
        (c) => c.epoch === epochNum && c.envelope !== undefined
      );
      for (const c of epochTransitions) {
        if (c.stateRoot !== expectedRoot) {
          findings.push({
            code: "dag_equivocation_detected",
            message: `Epoch ${epochNum} stateRoot ${c.stateRoot} conflicts with anchored root ${expectedRoot}.`,
            commitHash: c.commitHash
          });
        }
      }
    }
  }

  return {
    ok: findings.length === 0,
    topologyMode: input.topologyMode,
    heads: Object.freeze(heads),
    findings: Object.freeze(findings)
  };
}

/**
 * Pure zero-I/O causal-closure planner for snapshot delta compaction.
 *
 * Walks backwards strictly from `parentHeadHashes` so concurrent branches sharing
 * sequence numbers in `[fromSeq, toSeq]` are NEVER pruned, verifies that all
 * declared `deltas` lie inside that causal closure, computes the new compacted
 * frontier anchors (`compactedAnchors`), and verifies post-compaction DAG consistency.
 */
export function planDagCausalCompaction(input: {
  readonly commits: readonly BlindCommit[];
  readonly topologyMode: TopologyMode;
  readonly fromSeq: number;
  readonly toSeq: number;
  readonly parentHeadHashes: readonly string[];
  readonly deltas?: readonly SnapshotDeltaEntry[] | undefined;
  readonly priorCompactedAnchors?: readonly string[] | undefined;
}): DagCompactionPlanResult {
  const commitsMap = new Map<string, BlindCommit>();
  for (const commit of input.commits) {
    commitsMap.set(commit.commitHash, commit);
  }
  const remainingMap = new Map(commitsMap);
  const protectedHeads = new Set(input.parentHeadHashes);

  const causalClosure = new Set<string>();
  const walkQueue = [...input.parentHeadHashes];
  while (walkQueue.length > 0) {
    const hash = walkQueue.pop()!;
    if (causalClosure.has(hash)) continue;
    const commit = commitsMap.get(hash);
    if (!commit) continue;
    causalClosure.add(hash);
    for (const pHash of commit.parentHashes) {
      if (commitsMap.has(pHash) && !causalClosure.has(pHash)) {
        walkQueue.push(pHash);
      }
    }
  }

  if (input.deltas && input.deltas.length > 0) {
    for (const delta of input.deltas) {
      if (!commitsMap.has(delta.commitHash)) {
        return {
          ok: false,
          prunedCommitHashes: [],
          remainingCommitCount: commitsMap.size,
          heads: [],
          compactedAnchors: [...(input.priorCompactedAnchors ?? [])].sort(compareUtf16),
          failures: [
            createVerificationFailure({
              layer: "snapshot",
              code: "snapshot_delta_not_found",
              message: `Delta commit ${delta.commitHash} is missing from commits set.`,
              evidenceRef: delta.commitHash
            })
          ]
        };
      }
      if (!causalClosure.has(delta.commitHash)) {
        return {
          ok: false,
          prunedCommitHashes: [],
          remainingCommitCount: commitsMap.size,
          heads: [],
          compactedAnchors: [...(input.priorCompactedAnchors ?? [])].sort(compareUtf16),
          failures: [
            createVerificationFailure({
              layer: "snapshot",
              code: "snapshot_delta_not_in_causal_closure",
              message: `Delta commit ${delta.commitHash} is not an ancestor of checkpoint parentHeadHashes.`,
              evidenceRef: delta.commitHash
            })
          ]
        };
      }
    }
  }

  const prunedSet = new Set<string>();
  const prunedCommitHashes: string[] = [];
  for (const commitHash of causalClosure) {
    const commit = commitsMap.get(commitHash)!;
    if (
      commit.seq >= input.fromSeq &&
      commit.seq <= input.toSeq &&
      !protectedHeads.has(commit.commitHash)
    ) {
      remainingMap.delete(commit.commitHash);
      prunedSet.add(commit.commitHash);
      prunedCommitHashes.push(commit.commitHash);
    }
  }
  prunedCommitHashes.sort(compareUtf16);

  const priorAnchors = new Set(input.priorCompactedAnchors ?? []);
  const nextCompactedAnchors = new Set<string>();
  for (const commit of remainingMap.values()) {
    for (const pHash of commit.parentHashes) {
      if (!remainingMap.has(pHash) && (prunedSet.has(pHash) || priorAnchors.has(pHash))) {
        nextCompactedAnchors.add(pHash);
      }
    }
  }

  const remainingStatus = verifyDagConsistency({
    commits: [...remainingMap.values()],
    topologyMode: input.topologyMode,
    compactedAncestorHashes: nextCompactedAnchors
  });
  if (!remainingStatus.ok) {
    return {
      ok: false,
      prunedCommitHashes: [],
      remainingCommitCount: commitsMap.size,
      heads: [],
      compactedAnchors: [...priorAnchors].sort(compareUtf16),
      failures: remainingStatus.findings.map((finding) =>
        createVerificationFailure({
          layer: "dag",
          code: finding.code,
          message: finding.message,
          evidenceRef: finding.commitHash
        })
      )
    };
  }

  const compactedAnchors = [...nextCompactedAnchors].sort(compareUtf16);
  return {
    ok: true,
    prunedCommitHashes: Object.freeze(prunedCommitHashes),
    remainingCommitCount: remainingMap.size,
    heads: remainingStatus.heads,
    compactedAnchors: Object.freeze(compactedAnchors),
    failures: []
  };
}
