import {
  PACTIUM_PROTOCOL,
  PACTIUM_SCHEMA_VERSION,
  createCompactRange,
  createMemoryBlockStore,
  createProofRef,
  createSubtreeConsistencyProof,
  createSubtreeInclusionProof,
  finalizeEnvelope,
  ledgerLeafHash,
  protocolHash,
  verifyLedgerConsistencyProof,
  verifyProofEnvelope
} from "../dist/index.js";

const blocks = createMemoryBlockStore();
const frontier = createCompactRange();
const subtrees = new Map();

const intentFact = {
  factType: "operation.intent",
  intentId: "intent_001",
  operationId: "workspace.document.create",
  inputHash: protocolHash("operation.intent", { path: "README.md" })
};
for (const n of frontier.append(ledgerLeafHash(intentFact))) {
  subtrees.set(`${n.level}:${n.index}`, n.hash);
}
const intentHead = {
  protocol: PACTIUM_PROTOCOL,
  schema: PACTIUM_SCHEMA_VERSION,
  size: frontier.size,
  rootHash: frontier.rootHash(),
  root: frontier.rootHash()
};

const outcomeFact = {
  factType: "operation.outcome",
  intentId: "intent_001",
  outcomeId: "outcome_001",
  resultHash: protocolHash("operation.outcome", { status: "succeeded" })
};
for (const n of frontier.append(ledgerLeafHash(outcomeFact))) {
  subtrees.set(`${n.level}:${n.index}`, n.hash);
}
const outcomeHead = {
  protocol: PACTIUM_PROTOCOL,
  schema: PACTIUM_SCHEMA_VERSION,
  size: frontier.size,
  rootHash: frontier.rootHash(),
  root: frontier.rootHash()
};

const getSubtreeHash = (level, idx) => subtrees.get(`${level}:${idx}`) ?? null;
const inclusion = await createSubtreeInclusionProof({
  treeSize: outcomeHead.size,
  index: 1,
  expectedRootHash: outcomeHead.rootHash,
  getSubtreeHash
});
const consistency = await createSubtreeConsistencyProof({
  firstSize: intentHead.size,
  secondSize: outcomeHead.size,
  expectedFirstRootHash: intentHead.rootHash,
  expectedSecondRootHash: outcomeHead.rootHash,
  getSubtreeHash
});

const outcomeEnvelope = finalizeEnvelope({
  envelopeKind: "outcome",
  factType: "operation.outcome",
  factId: "outcome_001",
  factRef: { cid: (await blocks.putBlock(outcomeFact)).cid },
  ledgerHead: outcomeHead,
  proofRefs: [await createProofRef(blocks, inclusion)]
});

const result = await verifyProofEnvelope(outcomeEnvelope, { blocks });
console.log(
  JSON.stringify(
    {
      verified: result.ok,
      consistencyOk: verifyLedgerConsistencyProof({
        oldHead: intentHead,
        newHead: outcomeHead,
        proof: consistency
      }),
      checked: result.checked,
      failures: result.failures
    },
    null,
    2
  )
);
