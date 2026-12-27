import { execFile, type ExecFileException } from "node:child_process";
import { access, constants, lstat, realpath } from "node:fs/promises";
import { isAbsolute, resolve } from "node:path";
import { z } from "zod";
import { buildSidecarOfflineEnv, parseStrictJsonF01 } from "../utils/strict-json.js";
import { loadVerifier } from "../utils/wasm.js";

const MAX_ASSET_BASE64_LEN = 16 * 1024 * 1024;
export const SIDECAR_TIMEOUT_MS = 5_000;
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

async function validateSidecarBinaryPath(rawPath: string): Promise<string> {
  if (!rawPath || rawPath.trim() !== rawPath || rawPath.includes("\0")) {
    throw new Error("ARKHE_C2PA_SIDECAR_BIN must be a valid non-empty absolute path");
  }
  if (!isAbsolute(rawPath) || resolve(rawPath) !== rawPath) {
    throw new Error("ARKHE_C2PA_SIDECAR_BIN must be a normalized absolute path without traversal segments");
  }
  let stat;
  try {
    stat = await lstat(rawPath);
  } catch {
    throw new Error("ARKHE_C2PA_SIDECAR_BIN does not exist or cannot be inspected");
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error("ARKHE_C2PA_SIDECAR_BIN must point to an existing regular file without symlinks");
  }
  let canonicalPath: string;
  try {
    canonicalPath = await realpath(rawPath);
  } catch {
    throw new Error("ARKHE_C2PA_SIDECAR_BIN could not be resolved to a canonical path");
  }
  if (canonicalPath !== rawPath) {
    throw new Error("ARKHE_C2PA_SIDECAR_BIN path must not contain symlinks");
  }
  try {
    await access(canonicalPath, constants.X_OK);
  } catch {
    throw new Error("ARKHE_C2PA_SIDECAR_BIN is not executable");
  }
  return canonicalPath;
}

function parseStrictJsonObject(rawText: string, contextLabel: string): Record<string, unknown> {
  const parsed = parseStrictJsonF01(rawText, contextLabel);
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Expected JSON object in ${contextLabel}`);
  }
  return parsed as Record<string, unknown>;
}

function parseSidecarVerdict(stdout: string): SidecarVerdict {
  let parsed: unknown;
  try {
    parsed = parseStrictJsonF01(stdout, "c2pa_sidecar_verdict");
  } catch (err) {
    const detail = err instanceof Error ? err.message : "malformed JSON";
    throw new Error(`C2PA sidecar returned malformed JSON: ${detail}`);
  }
  return SidecarVerdictSchema.parse(parsed);
}

async function invokeC2paSidecar(
  sidecarPath: string,
  payload: Record<string, unknown>,
): Promise<SidecarVerdict> {
  const env = buildSidecarOfflineEnv(process.env.PATH);

  return await new Promise<SidecarVerdict>((resolvePromise, rejectPromise) => {
    const child = execFile(
      sidecarPath,
      [],
      {
        maxBuffer: SIDECAR_MAX_STDOUT_BYTES,
        timeout: SIDECAR_TIMEOUT_MS,
        windowsHide: true,
        encoding: "utf8",
        env,
      },
      (error, stdout, stderr) => {
        if (!error) {
          try {
            resolvePromise(parseSidecarVerdict(stdout));
          } catch (parseErr) {
            rejectPromise(parseErr);
          }
          return;
        }

        const execErr: ExecFileException = error;
        // Sidecar exits with code 1 when it emits a structured INVALID/UNTRUSTED JSON verdict.
        if (execErr.code === 1 && !execErr.killed && typeof stdout === "string" && stdout.trim().startsWith("{")) {
          try {
            resolvePromise(parseSidecarVerdict(stdout));
          } catch (parseErr) {
            rejectPromise(parseErr);
          }
          return;
        }
        if (execErr.killed || execErr.signal === "SIGTERM") {
          rejectPromise(new Error(`C2PA sidecar execution timed out after ${SIDECAR_TIMEOUT_MS}ms`));
          return;
        }
        rejectPromise(
          new Error(`C2PA sidecar execution failed: ${stderr?.trim() || execErr.message || "unknown error"}`),
        );
      },
    );

    if (child.stdin) {
      child.stdin.on("error", () => {});
      child.stdin.end(JSON.stringify(payload));
    }
  });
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
    localResult = parseStrictJsonObject(
      wasm.verify_c2pa_claim_signature(args.envelopeJson, args.trustRootsJson),
      "wasm.verify_c2pa_claim_signature",
    );
  }

  if (!hasStandard) {
    return {
      ...localResult,
      verification_scope: "LOCAL_ONLY_ED25519",
      authority: false,
    };
  }

  if (!args.assetBase64 || !args.assetMimeType || !args.trustAnchorsPem) {
    throw new Error("Standard C2PA sidecar validation requires assetBase64, assetMimeType, and trustAnchorsPem");
  }

  const sidecarBin = process.env.ARKHE_C2PA_SIDECAR_BIN;
  if (!sidecarBin) {
    throw new Error("Standard C2PA validation requires ARKHE_C2PA_SIDECAR_BIN");
  }
  const validatedSidecarBin = await validateSidecarBinaryPath(sidecarBin);

  const sidecarVerdict = await invokeC2paSidecar(validatedSidecarBin, {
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
  const result = parseStrictJsonObject(
    wasm.verify_c2pa_standard_signature(args.envelopeJson, args.trustRootsJson),
    "wasm.verify_c2pa_standard_signature",
  );
  return {
    ...result,
    authority: false,
  };
}
