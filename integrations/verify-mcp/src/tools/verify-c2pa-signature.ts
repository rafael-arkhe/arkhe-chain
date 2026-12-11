import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import { z } from "zod";
import { loadVerifier } from "../utils/wasm.js";

const MAX_ASSET_BASE64_LEN = 16 * 1024 * 1024;
const SIDECAR_TIMEOUT_MS = 30_000;
const SIDECAR_MAX_STDOUT_BYTES = 2 * 1024 * 1024;

export const VerifyC2paSignatureInput = z.object({
  envelopeJson: z.string().min(2).max(65536).optional(),
  trustRootsJson: z.string().min(2).max(65536).optional(),
  assetBase64: z.string().min(4).max(MAX_ASSET_BASE64_LEN).optional(),
  assetMimeType: z.string().min(3).max(128).optional(),
  trustAnchorsPem: z.string().min(32).max(262144).optional(),
  sidecarBinaryPath: z.string().min(1).max(1024).optional(),
  vectorId: z.string().min(1).max(128).optional(),
}).strict();

function invokeC2paSidecar(
  sidecarPath: string,
  payload: Record<string, unknown>,
) {
  const env: Record<string, string | undefined> = {
    PATH: process.env.PATH,
    HTTP_PROXY: "http://127.0.0.1:1",
    HTTPS_PROXY: "http://127.0.0.1:1",
    NO_PROXY: "*",
  };
  try {
    const stdout = execFileSync(resolve(sidecarPath), [], {
      input: JSON.stringify(payload),
      maxBuffer: SIDECAR_MAX_STDOUT_BYTES,
      timeout: SIDECAR_TIMEOUT_MS,
      windowsHide: true,
      encoding: "utf8",
      env,
    });
    return JSON.parse(stdout);
  } catch (error: unknown) {
    const execErr = error as { status?: number; stdout?: string; stderr?: string; message?: string };
    // Sidecar exits with code 1 when it emits a structured INVALID/UNTRUSTED JSON verdict.
    if (execErr.status === 1 && typeof execErr.stdout === "string" && execErr.stdout.trim().startsWith("{")) {
      return JSON.parse(execErr.stdout);
    }
    throw new Error(`C2PA sidecar execution failed: ${execErr.stderr?.trim() || execErr.message || "unknown error"}`);
  }
}

/**
 * Verifies C2PA signatures:
 * - Standard C2PA COSE_Sign1 / X.509 / JUMBF via the standalone native `arkhe-c2pa-sidecar`
 *   when `assetBase64`, `assetMimeType`, and `trustAnchorsPem` are supplied.
 * - Native standard C2PA COSE_Sign1 + X.509 (`c2pa-cose-sign1-x509-v1`) or local-only
 *   Arkhe Ed25519 claim-signature profile via WASM when `envelopeJson` and `trustRootsJson`
 *   are supplied.
 */
export async function verifyC2paSignature(input: unknown) {
  const args = VerifyC2paSignatureInput.parse(input);
  const hasStandard = Boolean(args.assetBase64 || args.assetMimeType || args.trustAnchorsPem);
  const hasLocal = Boolean(args.envelopeJson || args.trustRootsJson);

  if (!hasStandard && !hasLocal) {
    throw new Error("Provide either (envelopeJson, trustRootsJson) for local-only Ed25519 verification or (assetBase64, assetMimeType, trustAnchorsPem) for standard C2PA sidecar validation");
  }

  let localResult: Record<string, unknown> | undefined;
  if (hasLocal) {
    if (!args.envelopeJson || !args.trustRootsJson) {
      throw new Error("Both envelopeJson and trustRootsJson are required for local-only Ed25519 verification");
    }
    const wasm = await loadVerifier();
    localResult = JSON.parse(wasm.verify_c2pa_claim_signature(args.envelopeJson, args.trustRootsJson));
  }

  if (!hasStandard) {
    return {
      ...localResult,
      verification_scope:
        localResult?.profile === "c2pa-cose-sign1-x509-v1"
          ? "STANDARD_C2PA_COSE_X509"
          : "LOCAL_ONLY_ED25519",
    };
  }

  if (!args.assetBase64 || !args.assetMimeType || !args.trustAnchorsPem) {
    throw new Error("Standard C2PA sidecar validation requires assetBase64, assetMimeType, and trustAnchorsPem");
  }

  const sidecarBin = args.sidecarBinaryPath || process.env.ARKHE_C2PA_SIDECAR_BIN;
  if (!sidecarBin) {
    throw new Error("Standard C2PA validation requires sidecarBinaryPath or ARKHE_C2PA_SIDECAR_BIN");
  }

  const sidecarVerdict = invokeC2paSidecar(sidecarBin, {
    schema: 1,
    asset_base64: args.assetBase64,
    mime_type: args.assetMimeType,
    trust_anchors_pem: args.trustAnchorsPem,
    ...(localResult?.claim_canonical_sha256 ? { expected_claim_canonical_sha256: localResult.claim_canonical_sha256 } : {}),
    ...(args.vectorId ? { vector_id: args.vectorId } : {}),
  });

  if (localResult) {
    const standardValid = sidecarVerdict.c2pa_standard_validation === "VALID" && sidecarVerdict.trust_chain_valid === true;
    return {
      ...localResult,
      status: standardValid ? localResult.status : sidecarVerdict.status,
      signature_verified: Boolean(localResult.signature_verified) && standardValid,
      c2pa_standard_validation: sidecarVerdict.c2pa_standard_validation,
      provenance_verification: sidecarVerdict.provenance_verification,
      sidecar_verdict: sidecarVerdict,
      verification_scope: "STANDARD_C2PA_SIDECAR_BOUND",
      authority: false,
    };
  }

  return {
    ...sidecarVerdict,
    verification_scope: "STANDARD_C2PA_SIDECAR",
    authority: false,
  };
}

/** Verify a standard C2PA COSE_Sign1 signature and X.509 certificate chain offline. */
export async function verifyC2paStandardSignature(input: unknown) {
  const args = VerifyC2paSignatureInput.parse(input);
  if (!args.envelopeJson || !args.trustRootsJson) {
    throw new Error("Both envelopeJson and trustRootsJson are required for standard C2PA COSE_Sign1 verification");
  }
  const wasm = await loadVerifier();
  return JSON.parse(wasm.verify_c2pa_standard_signature(args.envelopeJson, args.trustRootsJson));
}
