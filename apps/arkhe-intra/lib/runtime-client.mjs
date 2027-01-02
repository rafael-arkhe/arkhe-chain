/**
 * Contrato canônico de integração dos apps Node/Next (`arkhe-intra`, `arkhe-govtech`,
 * `arkhe-enterprise`) com o `arkhe-runtime` (`/v1` -> `ContainmentGate` -> `WormGraph`)
 * e com o verificador canônico `arkhe-verify-wasm` em modo fail-closed (A03).
 *
 * Sem fallback silencioso para assinatura/aprovação local ou verificadores JS ad-hoc.
 */

export const DEFAULT_RUNTIME_TIMEOUT_MS = 10_000;
export const DEFAULT_RUNTIME_MAX_RESPONSE_BYTES = 262_144;
export const RUNTIME_API_WORK_PATH = '/v1/work';
export const RUNTIME_API_EVIDENCE_PREFIX = '/v1/evidence/';

export class RuntimeClientError extends Error {
  constructor(status, message, code = 'RUNTIME_UNAVAILABLE') {
    super(message);
    this.name = 'RuntimeClientError';
    this.status = status;
    this.code = code;
  }
}

/**
 * Interface canônica do cliente HTTP do `arkhe-runtime` (`/v1`).
 */
export class ArkheRuntimeClient {
  /**
   * Submete uma transição protegida ao pipeline `/v1/work` (`ContainmentGate` -> `WormGraph`).
   * @param {{
   *   app: 'arkhe-intra' | 'arkhe-govtech' | 'arkhe-enterprise',
   *   intentType: string,
   *   action: string,
   *   actorId: string,
   *   actorRole: string,
   *   resourceId: string,
   *   revision?: number,
   *   digest: string,
   *   statement?: string | null,
   *   signature?: string | null,
   *   publicKey?: string | null,
   *   payload?: Record<string, unknown>,
   * }} _input
   */
  async submitProtectedTransition(_input) {
    throw new RuntimeClientError(
      501,
      'ArkheRuntimeClient.submitProtectedTransition ainda não implementado.',
      'RUNTIME_CLIENT_NOT_IMPLEMENTED',
    );
  }

  /**
   * Lê um envelope de evidência imutável em `/v1/evidence/{digest}`.
   * @param {string} _digest
   */
  async fetchEvidence(_digest) {
    throw new RuntimeClientError(
      501,
      'ArkheRuntimeClient.fetchEvidence ainda não implementado.',
      'RUNTIME_CLIENT_NOT_IMPLEMENTED',
    );
  }
}

export class HttpArkheRuntimeClient extends ArkheRuntimeClient {
  constructor({
    baseUrl,
    bearerToken,
    timeoutMs = DEFAULT_RUNTIME_TIMEOUT_MS,
    maxResponseBytes = DEFAULT_RUNTIME_MAX_RESPONSE_BYTES,
  } = {}) {
    super();
    this.baseUrl = baseUrl;
    this.bearerToken = bearerToken;
    this.timeoutMs = timeoutMs;
    this.maxResponseBytes = maxResponseBytes;
  }
}

export function validateRuntimeClient(impl) {
  if (!impl || typeof impl.submitProtectedTransition !== 'function') {
    throw new TypeError(
      'ArkheRuntimeClient implementation must expose async submitProtectedTransition(input)',
    );
  }
  return impl;
}

export function isRuntimeConfigured() {
  return Boolean(process.env.ARKHE_RUNTIME_URL && process.env.ARKHE_RUNTIME_BEARER_TOKEN);
}

export function createRuntimeClientFromEnv() {
  throw new RuntimeClientError(
    501,
    'createRuntimeClientFromEnv ainda não implementado.',
    'RUNTIME_CLIENT_NOT_IMPLEMENTED',
  );
}

export function validateVerifyWasm(impl) {
  if (!impl || typeof impl.blake3_hex !== 'function') {
    throw new RuntimeClientError(
      503,
      'Verificador canônico arkhe-verify-wasm inválido ou indisponível (fail-closed).',
      'VERIFY_WASM_UNAVAILABLE',
    );
  }
  return impl;
}

export function loadVerifyWasm(_options = {}) {
  throw new RuntimeClientError(
    501,
    'loadVerifyWasm ainda não implementado.',
    'VERIFY_WASM_NOT_IMPLEMENTED',
  );
}

export function verifyRuntimeReceiptWithWasm(_input) {
  throw new RuntimeClientError(
    501,
    'verifyRuntimeReceiptWithWasm ainda não implementado.',
    'VERIFY_WASM_NOT_IMPLEMENTED',
  );
}
