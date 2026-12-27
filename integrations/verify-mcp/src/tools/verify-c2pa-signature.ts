import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import { z } from "zod";
import { loadVerifier } from "../utils/wasm.js";

const MAX_ASSET_BASE64_LEN = 16 * 1024 * 1024;
const SIDECAR_TIMEOUT_MS = 30_000;
const SIDECAR_MAX_STDOUT_BYTES = 2 * 1024 * 1024;

export const VerifyC2paSignatureInput = z.object({
  envelopeJson: z.string().min(2).max(65536),
  trustRootsJson: z.string().min(2).max(65536),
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
