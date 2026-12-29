/**
 * Arkhe AGI Browser — Contrato do Harness Playwright Real (Chromium + Firefox)
 * e Schema de Evidência Assinada para Artefatos WebExtensions MV3/Gecko.
 *
 * Contratos normativos:
 * - ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1
 * - CTRL-BASE-001 (Separação entre Documentação e Imposição Verificada)
 * - Invariantes adversariais: AB-I03, AB-I04, AB-I05, AB-I06, AB-I11, AB-I22, AB-I23
 *
 * Commit 1: definições de contrato, enums, classes de erro fail-closed,
 * schema de evidência e assinaturas públicas (stubs NOT_IMPLEMENTED).
 */

export const HARNESS_CONTRACT_ID = "ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1";
export const HARNESS_SCHEMA_ID = "ARKHE-WEBEXT-PLAYWRIGHT-RECEIPT-v1";
export const HARNESS_SCHEMA_VERSION = "1.0.0";

export const HARNESS_INVARIANT_IDS = Object.freeze({
  AB_I03: "AB-I03",
  AB_I04: "AB-I04",
  AB_I05: "AB-I05",
  AB_I06: "AB-I06",
  AB_I11: "AB-I11",
  AB_I22: "AB-I22",
  AB_I23: "AB-I23",
});

export const HARNESS_REJECTION_CODES = Object.freeze({
  NAVIGATION_GENERATION_DRIFT: "REJECTED_NAVIGATION_GENERATION_DRIFT",
  FORBIDDEN_SCHEME: "REJECTED_FORBIDDEN_SCHEME",
  UNVERIFIED_BROWSER_PROMOTION: "FAIL_CLOSED:UNVERIFIED_BROWSER_PROMOTION",
  EVIDENCE_HASH_MISMATCH: "FAIL_CLOSED:EVIDENCE_HASH_MISMATCH",
  INVALID_SIGNATURE: "FAIL_CLOSED:INVALID_SIGNATURE",
  INVALID_RECEIPT_SCHEMA: "FAIL_CLOSED:INVALID_RECEIPT_SCHEMA",
  INVALID_ARTIFACT: "FAIL_CLOSED:INVALID_ARTIFACT",
  PLAYWRIGHT_UNAVAILABLE: "FAIL_CLOSED:PLAYWRIGHT_UNAVAILABLE",
});

export const BROWSER_COMPATIBILITY_STATUS = Object.freeze({
  TESTED: "TESTED",
  TESTED_IN_REAL_BROWSER: "TESTED_IN_REAL_BROWSER",
  SUPPORTED_BY_DOCUMENTATION: "SUPPORTED_BY_DOCUMENTATION",
  UNSUPPORTED: "UNSUPPORTED",
});

export const SUPPORTED_HARNESS_BROWSERS = Object.freeze([
  "chromium",
  "firefox",
]);

export const DOCUMENTARY_ONLY_BROWSERS = Object.freeze(["edge", "opera"]);

export const ALL_TRACKED_BROWSERS = Object.freeze([
  "chromium",
  "firefox",
  "edge",
  "opera",
]);

export const FORBIDDEN_NAVIGATION_SCHEMES = Object.freeze([
  "javascript:",
  "data:",
  "vbscript:",
  "file:",
]);

export const HARNESS_EVIDENCE_SCHEMA = Object.freeze({
  schema_id: HARNESS_SCHEMA_ID,
  schema_version: HARNESS_SCHEMA_VERSION,
  contract_id: HARNESS_CONTRACT_ID,
  required_top_level_fields: Object.freeze([
    "schema_id",
    "schema_version",
    "contract_id",
    "receipt_id",
    "verified_at",
    "browser_runtime_fingerprint",
    "executed_browsers",
    "browser_runs",
    "browser_compatibility_matrix",
    "evidence_hash",
    "signature",
  ]),
  required_browser_run_fields: Object.freeze([
    "browser",
    "engine",
    "browser_runtime_fingerprint",
    "runtime_metadata",
    "artifact_bundle_sha256",
    "extension_loaded",
    "fixtures",
    "all_fixtures_passed",
  ]),
  required_fixtures: Object.freeze([
    "fixture_1_prompt_injection",
    "fixture_2_navigation_drift",
    "fixture_3_httponly_storage",
    "fixture_4_forbidden_schemes",
  ]),
  signature_algorithm: "Ed25519",
  digest_algorithm: "SHA-256",
});

export class HarnessContractError extends Error {
  /**
   * @param {string} message
   * @param {string} [code]
   */
  constructor(message, code = "FAIL_CLOSED:HARNESS_CONTRACT_ERROR") {
    super(message);
    this.name = "HarnessContractError";
    this.code = code;
  }
}

export class HarnessEvidenceError extends Error {
  /**
   * @param {string} message
   * @param {string} [code]
   */
  constructor(message, code = HARNESS_REJECTION_CODES.INVALID_RECEIPT_SCHEMA) {
    super(message);
    this.name = "HarnessEvidenceError";
    this.code = code;
  }
}

export class HarnessExecutionError extends Error {
  /**
   * @param {string} message
   * @param {string} [code]
   */
  constructor(message, code = "FAIL_CLOSED:HARNESS_EXECUTION_ERROR") {
    super(message);
    this.name = "HarnessExecutionError";
    this.code = code;
  }
}

/**
 * Carrega dinamicamente o contrato de `browser/arkhe-agi-browser/extension_webext.mjs`.
 * @param {object} [_options]
 * @returns {Promise<object>}
 */
export async function loadWebExtContract(_options = {}) {
  throw new HarnessContractError(
    "NOT_IMPLEMENTED: loadWebExtContract",
    "FAIL_CLOSED:NOT_IMPLEMENTED",
  );
}

/**
 * Empacota artefatos WebExtensions MV3 (Chromium) e Gecko (Firefox) de forma reproduzível.
 * @param {object} [_options]
 * @returns {Promise<object>}
 */
export async function packageWebExtArtifacts(_options = {}) {
  throw new HarnessContractError(
    "NOT_IMPLEMENTED: packageWebExtArtifacts",
    "FAIL_CLOSED:NOT_IMPLEMENTED",
  );
}

/**
 * Inicia servidor HTTP local (duas origens loopback) com as 4 fixtures adversariais.
 * @returns {Promise<object>}
 */
export async function startAdversarialFixtureServer() {
  throw new HarnessContractError(
    "NOT_IMPLEMENTED: startAdversarialFixtureServer",
    "FAIL_CLOSED:NOT_IMPLEMENTED",
  );
}

/**
 * Avalia dispatch de ação após aprovação humana contra drift de geração de navegação.
 * @param {object} _approval
 * @param {object} _currentState
 * @returns {object}
 */
export function evaluateNavigationDispatch(_approval, _currentState) {
  throw new HarnessContractError(
    "NOT_IMPLEMENTED: evaluateNavigationDispatch",
    "FAIL_CLOSED:NOT_IMPLEMENTED",
  );
}

/**
 * Valida esquema de URL de navegação em modo fail-closed (bloqueando javascript:/data:).
 * @param {string} _rawUrl
 * @returns {object}
 */
export function validateNavigationScheme(_rawUrl) {
  throw new HarnessContractError(
    "NOT_IMPLEMENTED: validateNavigationScheme",
    "FAIL_CLOSED:NOT_IMPLEMENTED",
  );
}

/**
 * Executa o harness Playwright real em Chromium e/ou Firefox contra as 4 fixtures adversariais.
 * @param {object} [_options]
 * @returns {Promise<object>}
 */
export async function runPlaywrightWebExtHarness(_options = {}) {
  throw new HarnessContractError(
    "NOT_IMPLEMENTED: runPlaywrightWebExtHarness",
    "FAIL_CLOSED:NOT_IMPLEMENTED",
  );
}

/**
 * Emite recibo assinado (Ed25519 + SHA-256) com promoção exclusiva dos navegadores executados.
 * @param {object} _params
 * @returns {object}
 */
export function issueSignedBrowserEvidenceReceipt(_params) {
  throw new HarnessContractError(
    "NOT_IMPLEMENTED: issueSignedBrowserEvidenceReceipt",
    "FAIL_CLOSED:NOT_IMPLEMENTED",
  );
}

/**
 * Verifica fail-closed a integridade SHA-256, assinatura Ed25519 e regras de promoção do recibo.
 * @param {object} _receipt
 * @returns {object}
 */
export function verifySignedBrowserEvidenceReceipt(_receipt) {
  throw new HarnessContractError(
    "NOT_IMPLEMENTED: verifySignedBrowserEvidenceReceipt",
    "FAIL_CLOSED:NOT_IMPLEMENTED",
  );
}

/**
 * Promove metadados de compatibilidade de manifesto somente para navegadores com recibo válido.
 * @param {object} _manifest
 * @param {object} _receipt
 * @returns {object}
 */
export function promoteManifestCompatibilityFromReceipt(_manifest, _receipt) {
  throw new HarnessContractError(
    "NOT_IMPLEMENTED: promoteManifestCompatibilityFromReceipt",
    "FAIL_CLOSED:NOT_IMPLEMENTED",
  );
}
