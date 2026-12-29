import { loadWasmVerifier, WasmMobileVerifier } from "../utils/wasm";
import { parseStrictJsonF01 } from "../utils/strict-json";

export interface VerifyAfirResult {
  valid: boolean;
  error?: string;
}

export interface VerifyAfirOptions {
  trustedKeysJson?: string;
  trustedKeys?: unknown[];
  wasmVerifier?: WasmMobileVerifier;
  wasmModulePath?: string;
}

function resolveTrustedKeysJson(options?: VerifyAfirOptions): string | null {
  if (!options) {
    return null;
  }
  if (typeof options.trustedKeysJson === "string") {
    const parsed: unknown = parseStrictJsonF01(options.trustedKeysJson);
    if (!Array.isArray(parsed) || parsed.length === 0) {
      return null;
    }
    return JSON.stringify(parsed);
  }
  if (Array.isArray(options.trustedKeys) && options.trustedKeys.length > 0) {
    return JSON.stringify(options.trustedKeys);
  }
  return null;
}

/**
 * Verifica um recibo AFiR de forma estritamente fail-closed.
 * Exige chaves confiáveis externas (`trustedKeys` / `trustedKeysJson`) e
 * um verificador criptográfico WASM real — nunca aprova apenas por estrutura JSON.
 */
export async function verifyAfirTool(
  receiptJson: string,
  options?: VerifyAfirOptions
): Promise<VerifyAfirResult> {
  try {
    const parsed: unknown = parseStrictJsonF01(receiptJson);
    if (
      typeof parsed !== "object" ||
      parsed === null ||
      Array.isArray(parsed) ||
      !(parsed as Record<string, unknown>).session_id ||
      !(parsed as Record<string, unknown>).signature ||
      !(parsed as Record<string, unknown>).signer_public_key
    ) {
      return { valid: false, error: "Estrutura de recibo AFiR inválida" };
    }

    const trustedKeysJson = resolveTrustedKeysJson(options);
    if (!trustedKeysJson) {
      return {
        valid: false,
        error:
          "Chaves confiáveis (trustedKeys) ausentes ou vazias; verificação AFiR falha de forma fechada",
      };
    }

    const verifier =
      options?.wasmVerifier ??
      (await loadWasmVerifier({ modulePath: options?.wasmModulePath }));

    if (typeof verifier.verify_afir_receipt_json !== "function") {
      return {
        valid: false,
        error:
          "Verificador WASM não expõe verify_afir_receipt_json; verificação AFiR falha de forma fechada",
      };
    }

    const canonicalReceiptJson = JSON.stringify(parsed);
    const rawVerdict = verifier.verify_afir_receipt_json(
      canonicalReceiptJson,
      trustedKeysJson
    );
    const verdict: unknown = parseStrictJsonF01(rawVerdict);
    if (
      typeof verdict !== "object" ||
      verdict === null ||
      Array.isArray(verdict) ||
      typeof (verdict as Record<string, unknown>).valid !== "boolean"
    ) {
      return {
        valid: false,
        error: "Resposta malformada do verificador WASM AFiR (fail-closed)",
      };
    }

    const valid = (verdict as Record<string, unknown>).valid as boolean;
    const errorField = (verdict as Record<string, unknown>).error;
    if (!valid) {
      return {
        valid: false,
        error:
          typeof errorField === "string" && errorField.length > 0
            ? errorField
            : "Verificação criptográfica AFiR rejeitada pelo módulo WASM",
      };
    }

    return { valid: true };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return { valid: false, error: message };
  }
}

