import { z } from "zod";
import { loadVerifier } from "../utils/wasm.js";

const InclusionProofInput = z.object({
  profile: z.literal("AKG-MMR-v2"),
  leaf_index: z.number().int().min(0),
  total_leaves: z.number().int().min(1),
  hashes: z.array(z.string().regex(/^[a-fA-F0-9]{64}$/)).max(128),
  directions: z.array(z.string().min(1).max(32)).max(128)
}).strict();

export const VerifyMmrInput = z.object({
  leafHex: z.string().max(131072).regex(/^(?:[a-fA-F0-9]{2})*$/),
  expectedRootHex: z.string().regex(/^[a-fA-F0-9]{64}$/),
  proof: InclusionProofInput
}).strict();

/** Inclusão AKG-MMR-v2 relativa a uma raiz fornecida pelo chamador; sem concessão de autoridade. */
export async function verifyMmr(input: unknown) {
  const args = VerifyMmrInput.parse(input);
  const wasm = await loadVerifier();
  const bytes = (hex: string) => Uint8Array.from(Buffer.from(hex, "hex"));
  const serializedProof = {
    profile: args.proof.profile,
    leaf_index: args.proof.leaf_index,
    total_leaves: args.proof.total_leaves,
    hashes: args.proof.hashes.map(hashHex => Array.from(bytes(hashHex))),
    directions: args.proof.directions
  };
  let inclusionVerified = false;
  let proofShapeValid = true;
  try {
    inclusionVerified = wasm.verify_mmr(
      bytes(args.leafHex),
      JSON.stringify(serializedProof),
      bytes(args.expectedRootHex)
    );
  } catch {
    proofShapeValid = false;
    inclusionVerified = false;
  }
  return {
    schema: "arkhe-mmr-inclusion-result/v2",
    profile: "AKG-MMR-v2",
    status: inclusionVerified ? "PROOF_VALID" : "PROOF_INVALID",
    inclusionVerified,
    proofShapeValid,
    expectedRootHex: args.expectedRootHex.toLowerCase(),
    leafIndex: args.proof.leaf_index,
    leafCount: args.proof.total_leaves,
    checkpointAuthentication: "NOT_PERFORMED",
    provenanceVerification: "NOT_PERFORMED",
    policyAuthorization: "NOT_PERFORMED",
    authority: false
  } as const;
}
