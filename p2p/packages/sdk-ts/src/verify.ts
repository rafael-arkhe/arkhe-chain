export interface TrustedVerifyKeys {
  checkpoint_trust_root: {
    trusted_strongbox_pqc_keys: unknown[];
    trusted_tee_ed25519_keys: unknown[];
  };
  trusted_afir_keys: unknown[];
  require_afir_provenance?: boolean;
  titan_m2_policy?: unknown;
  require_tee_attestation?: boolean;
  tee_measurement_allowlist?: unknown;
  tee_tcb_policy?: unknown;
  require_zkml_proof?: boolean;
  verification_time_unix_secs?: number | null;
}

export interface OfflineBundleWasmVerifier {
  verify_bundle_json(bundleJson: string, trustRootJson: string): string;
}

export interface OfflineVerificationReport {
  werHash: string;
  mmrInclusionValid: boolean;
  checkpointSignatureValid: boolean;
  afirProvenanceValid: boolean;
  hardwareBindingValid: boolean;
  teeAttestationValid?: boolean;
  zkmlProofValid?: boolean;
  overallValid: boolean;
}

export class FailClosedVerificationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "FailClosedVerificationError";
  }
}

function normalizeDigestHex(value: unknown): string {
  if (typeof value === "string") {
    return value;
  }
  if (
    Array.isArray(value) &&
    value.length === 32 &&
    value.every((b) => typeof b === "number" && Number.isInteger(b) && b >= 0 && b <= 255)
  ) {
    return value.map((b) => b.toString(16).padStart(2, "0")).join("");
  }
  return "";
}

function requireBooleanField(obj: Record<string, unknown>, key: string): boolean {
  const val = obj[key];
  if (typeof val !== "boolean") {
    throw new FailClosedVerificationError(
      `Relatório WASM inválido: campo booleano obrigatório '${key}' ausente ou malformado`
    );
  }
  return val;
}

/**
 * Verifica um OfflineVerificationBundle localmente invocando um verificador WASM real
 * com raiz de confiança externa (`trustRoot`). Falha de forma fechada se o trust root
 * ou o módulo WASM estiverem ausentes ou se a resposta for inválida.
 */
export function verifyOfflineBundleLocally(
  bundle: unknown,
  trustRoot?: TrustedVerifyKeys,
  verifier?: OfflineBundleWasmVerifier
): OfflineVerificationReport {
  if (typeof bundle !== "object" || bundle === null || Array.isArray(bundle)) {
    throw new FailClosedVerificationError(
      "Bundle offline inválido ou ausente; verificação falha de forma fechada"
    );
  }

  if (typeof trustRoot !== "object" || trustRoot === null || Array.isArray(trustRoot)) {
    throw new FailClosedVerificationError(
      "Raiz de confiança externa (TrustedVerifyKeys) obrigatória; verificação falha de forma fechada"
    );
  }

  if (
    typeof verifier !== "object" ||
    verifier === null ||
    typeof verifier.verify_bundle_json !== "function"
  ) {
    throw new FailClosedVerificationError(
      "Módulo verificador WASM real (verify_bundle_json) não configurado; verificação local sem criptografia é proibida (fail-closed)"
    );
  }

  let rawReport: string;
  try {
    rawReport = verifier.verify_bundle_json(
      JSON.stringify(bundle),
      JSON.stringify(trustRoot)
    );
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new FailClosedVerificationError(
      `Falha ao executar verificador WASM de bundle offline: ${detail}`
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawReport);
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new FailClosedVerificationError(
      `Resposta JSON malformada do verificador WASM: ${detail}`
    );
  }

  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new FailClosedVerificationError(
      "Relatório do verificador WASM deve ser um objeto JSON"
    );
  }

  const record = parsed as Record<string, unknown>;
  const mmrInclusionValid = requireBooleanField(record, "mmr_inclusion_valid");
  const checkpointSignatureValid = requireBooleanField(record, "checkpoint_signature_valid");
  const afirProvenanceValid = requireBooleanField(record, "afir_provenance_valid");
  const hardwareBindingValid = requireBooleanField(record, "hardware_binding_valid");
  const wasmOverallValid = requireBooleanField(record, "overall_valid");

  const teeAttestationValid =
    record.tee_attestation_valid === undefined
      ? undefined
      : requireBooleanField(record, "tee_attestation_valid");
  const zkmlProofValid =
    record.zkml_proof_valid === undefined
      ? undefined
      : requireBooleanField(record, "zkml_proof_valid");

  const overallValid =
    wasmOverallValid &&
    mmrInclusionValid &&
    checkpointSignatureValid &&
    afirProvenanceValid &&
    hardwareBindingValid &&
    (teeAttestationValid ?? true) &&
    (zkmlProofValid ?? true);

  return {
    werHash: normalizeDigestHex(record.wer_hash),
    mmrInclusionValid,
    checkpointSignatureValid,
    afirProvenanceValid,
    hardwareBindingValid,
    ...(teeAttestationValid !== undefined ? { teeAttestationValid } : {}),
    ...(zkmlProofValid !== undefined ? { zkmlProofValid } : {}),
    overallValid,
  };
}

