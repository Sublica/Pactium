import {
  createVerifiableIndexEngine,
  protocolHash,
  verifyIndexProof
} from "../dist/index.js";

const engine = createVerifiableIndexEngine({ domain: "ws-member:project-alpha" });
const index = await engine.createIndex([
  {
    key: "evt_alpha_1",
    valueRef: "000000000000",
    valueHash: protocolHash("workspace.projection", { eventId: "evt_alpha_1", ordinal: 0 })
  }
]);

const membershipProof = await engine.prove(index.root, "evt_alpha_1");
const nonMembershipProof = await engine.prove(index.root, "evt_beta_1");

console.log(
  JSON.stringify(
    {
      root: index.root,
      rootHash: index.rootHash,
      alphaMember:
        verifyIndexProof(membershipProof, { expectedDomain: "ws-member:project-alpha", expectedRootHash: index.rootHash }) &&
        membershipProof.proofType.includes("membership"),
      betaNonMember:
        verifyIndexProof(nonMembershipProof, { expectedDomain: "ws-member:project-alpha", expectedRootHash: index.rootHash }) &&
        nonMembershipProof.proofType.includes("non-membership")
    },
    null,
    2
  )
);
