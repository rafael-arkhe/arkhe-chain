import { z } from "zod";
import { loadVerifier } from "../utils/wasm.js";

export const VerifyMmrInput = z.object({
  profile: z.literal("AKG-MMR-v2"),
  leafHex: z.string().max(131072).regex(/^(?:[a-fA-F0-9]{2})*$/),
  leafIndex: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
  totalLeaves: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
  expectedRootHex: z.string().regex(/^[a-fA-F0-9]{64}$/),
  hashes: z.array(z.string().regex(/^[a-fA-F0-9]{64}$/)).max(128),
  directions: z.array(z.string().regex(/^(?:left|right|bag_peak_(?:0|[1-9][0-9]*))$/)).max(128),
}).strict();

/** Inclusion relative to a caller-supplied root under AKG-MMR-v2; no trust or authorization grant. */
export async function verifyMmr(input: unknown) {
  const args = VerifyMmrInput.parse(input);
  if (args.leafIndex >= args.totalLeaves) {
    throw new Error(`leafIndex ${args.leafIndex} out of bounds for totalLeaves ${args.totalLeaves}`);
  }
  if (args.hashes.length !== args.directions.length) {
    throw new Error("hashes and directions length mismatch");
  }
  const wasm = await loadVerifier();
  const bytes = (hex: string) => Uint8Array.from(Buffer.from(hex, "hex"));
  const proof = {
    profile: args.profile,
    leaf_index: args.leafIndex,
    total_leaves: args.totalLeaves,
    hashes: args.hashes.map((hashHex) => Array.from(bytes(hashHex))),
    directions: args.directions,
  };
  const inclusionVerified = wasm.verify_mmr(
    bytes(args.leafHex),
    JSON.stringify(proof),
    bytes(args.expectedRootHex),
  );
  return {
    schema: "arkhe-mmr-inclusion-result/v2",
    profile: "AKG-MMR-v2",
    status: inclusionVerified ? "PROOF_VALID" : "PROOF_INVALID",
    inclusionVerified,
    expectedRootHex: args.expectedRootHex.toLowerCase(),
    leafIndex: args.leafIndex,
    totalLeaves: args.totalLeaves,
    checkpointAuthentication: "NOT_PERFORMED",
    provenanceVerification: "NOT_PERFORMED",
    policyAuthorization: "NOT_PERFORMED",
    authority: false,
  } as const;
}
