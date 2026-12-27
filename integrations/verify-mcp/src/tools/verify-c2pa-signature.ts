import { z } from "zod";
import { loadVerifier } from "../utils/wasm.js";

export const VerifyC2paSignatureInput = z.object({
  envelopeJson: z.string().min(2).max(65536),
  trustRootsJson: z.string().min(2).max(65536),
}).strict();

/** Verify a C2PA claim signature (legacy Ed25519 v1 or standard COSE_Sign1 + X.509 profile). */
export async function verifyC2paSignature(input: unknown) {
  const args = VerifyC2paSignatureInput.parse(input);
  const wasm = await loadVerifier();
  const result = JSON.parse(wasm.verify_c2pa_claim_signature(args.envelopeJson, args.trustRootsJson));
  return {
    ...result,
    authority: false,
  };
}

/** Verify a standard C2PA COSE_Sign1 signature and X.509 certificate chain offline. */
export async function verifyC2paStandardSignature(input: unknown) {
  const args = VerifyC2paSignatureInput.parse(input);
  const wasm = await loadVerifier();
  const result = JSON.parse(wasm.verify_c2pa_standard_signature(args.envelopeJson, args.trustRootsJson));
  return {
    ...result,
    authority: false,
  };
}
