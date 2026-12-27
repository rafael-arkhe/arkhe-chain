import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import { z } from "zod";
import { loadVerifier } from "../utils/wasm.js";

const MAX_ASSET_BASE64_LEN = 16 * 1024 * 1024;
export const SIDECAR_TIMEOUT_MS = 30_000;
const SIDECAR_MAX_STDOUT_BYTES = 2 * 1024 * 1024;

const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/i;

const SidecarDsseSignatureSchema = z.object({
  keyid: z.string().min(1).max(256),
  sig: z.string().min(1).max(1024),
}).strict();

const SidecarDsseReceiptSchema = z.object({
  payloadType: z.string().min(1).max(128),
  payload: z.string().min(1).max(262144),
  signatures: z.array(SidecarDsseSignatureSchema).min(1).max(8),
}).strict();

export const SidecarVerdictSchema = z.object({
  schema: z.literal(1),
  profile: z.literal("arkhe-c2pa-sidecar-standard-v1"),
  status: z.string().min(1).max(64),
  c2pa_standard_validation: z.enum(["VALID", "INVALID", "UNTRUSTED"]),
  provenance_verification: z.string().min(1).max(64),
  asset_sha256: z.string().regex(SHA256_HEX_REGEX),
  trust_anchors_sha256: z.string().regex(SHA256_HEX_REGEX),
  claim_canonical_sha256: z.string().regex(SHA256_HEX_REGEX).nullable().optional(),
  manifest_label: z.string().max(256).nullable().optional(),
  signer_subject: z.string().max(512).nullable().optional(),
  issuer: z.string().max(512).nullable().optional(),
  signature_algorithm: z.string().max(128).nullable().optional(),
  trust_chain_valid: z.boolean(),
  ocsp_network_disabled: z.literal(true),
  vector_id: z.string().max(128).nullable().optional(),
  dsse_receipt: SidecarDsseReceiptSchema.nullable().optional(),
  authority: z.literal(false),
  findings: z.array(z.string().max(512)).max(64).default([]),
}).strict();

export type SidecarVerdict = z.infer<typeof SidecarVerdictSchema>;

export const VerifyC2paSignatureInput = z.object({
  envelopeJson: z.string().min(2).max(65536).optional(),
  trustRootsJson: z.string().min(2).max(65536).optional(),
  assetBase64: z.string().min(4).max(MAX_ASSET_BASE64_LEN).optional(),
  assetMimeType: z.string().min(3).max(128).optional(),
  trustAnchorsPem: z.string().min(32).max(262144).optional(),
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

/** Verify a C2PA claim signature (legacy Ed25519 v1 or standard COSE_Sign1 + X.509 profile). */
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
      verification_scope: "LOCAL_ONLY_ED25519",
    };
  }

  if (!args.assetBase64 || !args.assetMimeType || !args.trustAnchorsPem) {
    throw new Error("Standard C2PA sidecar validation requires assetBase64, assetMimeType, and trustAnchorsPem");
  }

  const sidecarBin = process.env.ARKHE_C2PA_SIDECAR_BIN;
  if (!sidecarBin) {
    throw new Error("Standard C2PA validation requires ARKHE_C2PA_SIDECAR_BIN");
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
    throw new Error("Both envelopeJson and trustRootsJson are required for standard C2PA signature verification");
  }
  const wasm = await loadVerifier();
  return JSON.parse(wasm.verify_c2pa_standard_signature(args.envelopeJson, args.trustRootsJson));
}
