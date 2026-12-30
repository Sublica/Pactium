import {
  PACTIUM_PROTOCOL,
  PACTIUM_SCHEMA_VERSION,
  createCompactRange,
  createMemoryBlockStore,
  createProofRef,
  createSubtreeInclusionProof,
  finalizeEnvelope,
  ledgerLeafHash,
  materializeExtension,
  protocolHash,
  verifyProofEnvelope
} from "../dist/index.js";

const blocks = createMemoryBlockStore();
const fact = {
  factType: "operation.receipt",
  operationId: "example.write",
  workspaceId: "example",
  inputHash: protocolHash("operation.intent", { target: "hello.json" }),
  resultHash: protocolHash("operation.outcome", { status: "recorded" })
};
const factBlock = await blocks.putBlock(fact);
const leafHash = ledgerLeafHash(fact);
const frontier = createCompactRange();
const completed = frontier.append(leafHash);
const subtrees = new Map(completed.map((n) => [`${n.level}:${n.index}`, n.hash]));
const inclusionProof = await createSubtreeInclusionProof({
  treeSize: frontier.size,
  index: 0,
  expectedRootHash: frontier.rootHash(),
  getSubtreeHash: (level, idx) => subtrees.get(`${level}:${idx}`) ?? null
});
const proofRef = await createProofRef(blocks, inclusionProof);
const ext = await materializeExtension(blocks, {
  name: "host.operation-copy",
  critical: false,
  value: { target: "hello.json", status: "recorded" }
});

const envelope = finalizeEnvelope({
  envelopeKind: "receipt",
  factType: "operation.receipt",
  factId: "rcpt_example_write",
  factRef: { cid: factBlock.cid, factHash: protocolHash("operation.receipt", fact) },
  ledgerHead: {
    protocol: PACTIUM_PROTOCOL,
    schema: PACTIUM_SCHEMA_VERSION,
    size: frontier.size,
    rootHash: frontier.rootHash(),
    root: frontier.rootHash()
  },
  proofRefs: [proofRef],
  extensions: [ext]
});

console.log(
  JSON.stringify(
    {
      envelopeId: envelope.envelopeId,
      verification: await verifyProofEnvelope(envelope, { blocks })
    },
    null,
    2
  )
);
