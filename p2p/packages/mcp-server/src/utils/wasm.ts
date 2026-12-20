import * as path from "path";

export interface WasmMobileVerifier {
  verify_bundle_json(bundleJson: string, trustRootJson: string): string;
  verify_afir_receipt_json?(receiptJson: string, trustedKeysJson: string): string;
}

export interface LoadWasmVerifierOptions {
  modulePath?: string;
}

export class WasmVerifierUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WasmVerifierUnavailableError";
  }
}

function isWasmMobileVerifier(candidate: unknown): candidate is WasmMobileVerifier {
  return (
    typeof candidate === "object" &&
    candidate !== null &&
    typeof (candidate as Record<string, unknown>).verify_bundle_json === "function"
  );
}

/**
 * Carrega o módulo WASM real `arkhe_mobile_verify` de forma fail-closed.
 * Nunca retorna stub permissivo quando o binário WASM não está disponível.
 */
export async function loadWasmVerifier(
  options?: LoadWasmVerifierOptions
): Promise<WasmMobileVerifier> {
  const candidates: string[] = [];

  if (options?.modulePath && options.modulePath.trim().length > 0) {
    candidates.push(path.resolve(options.modulePath));
  } else {
    const envPath = process.env.ARKHE_MOBILE_VERIFY_WASM_PATH;
    if (envPath && envPath.trim().length > 0) {
      candidates.push(path.resolve(envPath));
    }
    candidates.push(
      path.resolve(__dirname, "../../wasm/arkhe_mobile_verify.js"),
      path.resolve(__dirname, "../../../wasm/arkhe_mobile_verify.js")
    );
  }

  const errors: string[] = [];
  for (const candidate of candidates) {
    try {
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const loaded: unknown = require(candidate);
      if (isWasmMobileVerifier(loaded)) {
        return loaded;
      }
      errors.push(
        `${candidate}: módulo carregado não exporta verify_bundle_json(bundleJson, trustRootJson)`
      );
    } catch (err: unknown) {
      const detail = err instanceof Error ? err.message : String(err);
      errors.push(`${candidate}: ${detail}`);
    }
  }

  throw new WasmVerifierUnavailableError(
    `Verificador WASM arkhe_mobile_verify indisponível (fail-closed). ` +
      `Compile o módulo WASM ou informe modulePath/ARKHE_MOBILE_VERIFY_WASM_PATH. ` +
      `Detalhes: ${errors.join("; ")}`
  );
}

