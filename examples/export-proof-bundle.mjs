import {
  PACTIUM_PROTOCOL,
  PACTIUM_SCHEMA_VERSION,
  buildProofBundle,
  createLedgerInclusionProof,
  createMemoryBlockStore,
  createProofRef,
  finalizeEnvelope,
  ledgerLeafHash,
  verifyProofBundle
} from "../dist/index.js";

const blocks = createMemoryBlockStore();
const fact = { factType: "operation.receipt", operationId: "workspace.config.update" };
const factBlock = await blocks.putBlock(fact);
const leafHash = ledgerLeafHash(fact);
const inclusion = createLedgerInclusionProof({ leafHashes: [leafHash], index: 0 });
const proofRef = await createProofRef(blocks, inclusion);

const envelope = finalizeEnvelope({
  envelopeKind: "receipt",
  factType: "operation.receipt",
  factId: "rcpt_theme",
  factRef: { cid: factBlock.cid },
  ledgerHead: {
    protocol: PACTIUM_PROTOCOL,
    schema: PACTIUM_SCHEMA_VERSION,
    size: 1,
    rootHash: leafHash,
    root: leafHash
  },
  proofRefs: [proofRef]
});

const bundle = await buildProofBundle({ envelope, blocks });
const result = await verifyProofBundle(bundle);

console.log(
  JSON.stringify(
    {
      verified: result.ok,
      bundleType: bundle.bundleType,
      bundleHash: result.bundleHash,
      blocks: bundle.index?.length ?? 0,
      failures: result.failures
    },
    null,
    2
  )
);
