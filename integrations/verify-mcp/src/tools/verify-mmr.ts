import { z } from "zod";
import { loadVerifier } from "../utils/wasm.js";

export const VerifyMmrInput = z.object({
  profile: z.literal("AKG-MMR-v2"),
  leafHex: z.string().regex(/^[a-fA-F0-9]{64}$/),
  leafIndex: z.number().int().min(0).max(0xfffffffe),
  leafCount: z.number().int().min(1).max(0xffffffff),
  expectedRootHex: z.string().regex(/^[a-fA-F0-9]{64}$/),
  proof: z.object({
    hashesHex: z.array(z.string().regex(/^[a-fA-F0-9]{64}$/)).max(128),
    directions: z.array(z.string().min(1).max(32)).max(128),
  }).strict(),
}).strict();

/** Inclusion relative to a caller-supplied root (`AKG-MMR-v2`); no trust or authorization grant. */
export async function verifyMmr(input: unknown) {
  const args = VerifyMmrInput.parse(input);
  if (args.leafIndex >= args.leafCount) {
    throw new Error("leafIndex must be strictly less than leafCount");
  }
  if (args.proof.hashesHex.length !== args.proof.directions.length) {
    throw new Error("proof.hashesHex and proof.directions must have identical length");
  }
  const wasm = await loadVerifier();
  const bytes = (hex: string) => Uint8Array.from(Buffer.from(hex, "hex"));
  const proof = {
    profile: args.profile,
    leaf_index: args.leafIndex,
    total_leaves: args.leafCount,
    hashes: args.proof.hashesHex.map((h) => Array.from(bytes(h))),
    directions: args.proof.directions,
  };
  const inclusionVerified = wasm.verify_mmr(
    bytes(args.leafHex),
    args.leafCount,
    JSON.stringify(proof),
    bytes(args.expectedRootHex),
  );
  return {
    schema: "arkhe-mmr-inclusion-result/v2",
    profile: args.profile,
    status: inclusionVerified ? "PROOF_VALID" : "PROOF_INVALID",
    inclusionVerified,
    expectedRootHex: args.expectedRootHex.toLowerCase(),
    leafIndex: args.leafIndex,
    leafCount: args.leafCount,
    checkpointAuthentication: "NOT_PERFORMED",
    provenanceVerification: "NOT_PERFORMED",
    policyAuthorization: "NOT_PERFORMED",
    authority: false,
  } as const;
}
