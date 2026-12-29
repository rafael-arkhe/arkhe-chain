/**
 * Arkhe AGI Browser — Harness E2E Chromium MV3 (Fase 1: Chromium Primeiro)
 *
 * Contratos normativos:
 * - ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1
 * - CTRL-BASE-001 (Documentary-to-Enforcement Separation)
 * - CTRL-I02..I04 (Evidência Criptográfica e Proibição de Promoção Documental/Mock/Estática)
 * - CTRL-I08 (Trust Monitor UI — Separação Estrita de Estados e Limites Extension-Only)
 *
 * Fase atual (`CHROMIUM_MV3_FIRST`):
 * - Executa o harness E2E real apenas em Chromium MV3 via `chromium.launchPersistentContext`
 *   com `--load-extension` e `--disable-extensions-except`.
 * - Registra evidência `TESTED` (`TESTED_IN_REAL_BROWSER`) somente para `chromium`,
 *   mediante execução real verificada e hash SHA-256 determinístico.
 * - Mantém `firefox`, `edge` e `opera` travados em `SUPPORTED_BY_DOCUMENTATION`
 *   até o PR seguinte.
 */

export const CONTRACT_ID = "ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1";
export const BASE_CONTROL_ID = "CTRL-BASE-001";
export const TRUST_MONITOR_CONTROL_ID = "CTRL-I08";
export const HARNESS_PHASE = "CHROMIUM_MV3_FIRST";

export const BROWSER_TARGETS = Object.freeze([
  "chromium",
  "firefox",
  "edge",
  "opera",
]);

export const DEFERRED_DOCUMENTATION_BROWSERS = Object.freeze([
  "firefox",
  "edge",
  "opera",
]);

export const COMPATIBILITY_STATUS = Object.freeze({
  SUPPORTED_BY_DOCUMENTATION: "SUPPORTED_BY_DOCUMENTATION",
  TESTED_IN_REAL_BROWSER: "TESTED_IN_REAL_BROWSER",
  UNSUPPORTED: "UNSUPPORTED",
});

export const EVIDENCE_BADGE = Object.freeze({
  TESTED: "TESTED",
  SUPPORTED_BY_DOCUMENTATION: "SUPPORTED_BY_DOCUMENTATION",
});

export const VERIFICATION_METHOD = Object.freeze({
  RUNTIME_E2E_VERIFIED: "RUNTIME_E2E_VERIFIED",
});

export const EXECUTION_MODE = Object.freeze({
  EXTENSION_ONLY: "extension_only",
});

export const MINIMAL_EXTENSION_PERMISSIONS = Object.freeze([
  "activeTab",
  "storage",
]);

export const FORBIDDEN_EXTENSION_PERMISSIONS = Object.freeze([
  "<all_urls>",
  "*://*/*",
  "http://*/*",
  "https://*/*",
  "*://*",
  "cookies",
  "debugger",
  "nativeMessaging",
  "proxy",
  "webRequestBlocking",
]);

export const EXTENSION_ONLY_LIMITS = Object.freeze([
  Object.freeze({
    control_id: "CTRL-EXT-LIMIT-01",
    category: "os_process_isolation",
    title_pt_br: "Isolamento de processo no sistema operacional (SO)",
    control_state: "NOT_ENFORCEABLE_IN_SCOPE",
    audit_state: "EXTERNAL_DEPENDENCY",
  }),
  Object.freeze({
    control_id: "CTRL-EXT-LIMIT-02",
    category: "hardware_hsm_custody",
    title_pt_br: "Custódia criptográfica em hardware / HSM",
    control_state: "NOT_ENFORCEABLE_IN_SCOPE",
    audit_state: "EXTERNAL_DEPENDENCY",
  }),
  Object.freeze({
    control_id: "CTRL-EXT-LIMIT-03",
    category: "out_of_browser_egress_blocking",
    title_pt_br: "Bloqueio de egress de rede fora do navegador",
    control_state: "NOT_ENFORCEABLE_IN_SCOPE",
    audit_state: "EXTERNAL_DEPENDENCY",
  }),
  Object.freeze({
    control_id: "CTRL-EXT-LIMIT-04",
    category: "corporate_managed_policy_enforcement",
    title_pt_br: "Imposição de política gerenciada corporativa",
    control_state: "NOT_ENFORCEABLE_IN_SCOPE",
    audit_state: "EXTERNAL_DEPENDENCY",
  }),
  Object.freeze({
    control_id: "CTRL-EXT-LIMIT-05",
    category: "os_kernel_persistence_protection",
    title_pt_br: "Proteção de persistência em nível de SO / kernel",
    control_state: "NOT_ENFORCEABLE_IN_SCOPE",
    audit_state: "EXTERNAL_DEPENDENCY",
  }),
  Object.freeze({
    control_id: "CTRL-EXT-LIMIT-06",
    category: "external_app_exfiltration_prevention",
    title_pt_br: "Prevenção de exfiltração por aplicativos externos",
    control_state: "NOT_ENFORCEABLE_IN_SCOPE",
    audit_state: "EXTERNAL_DEPENDENCY",
  }),
]);

export class ChromiumMv3HarnessError extends Error {
  /**
   * @param {string} message
   * @param {string} [code]
   * @param {string[]} [details]
   */
  constructor(message, code = "FAIL_CLOSED:HARNESS_ERROR", details = []) {
    super(message);
    this.name = "ChromiumMv3HarnessError";
    this.code = code;
    this.details = details;
  }
}

/**
 * Constrói o manifesto MV3 mínimo e governado para carregamento em Chromium.
 * @param {object} [options]
 * @returns {object}
 */
export function buildChromiumMv3ExtensionManifest(_options = {}) {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Valida fail-closed um manifesto Chromium MV3 (permissões mínimas, CSP estrita e metadados).
 * @param {object} _manifest
 * @param {object} [options]
 * @returns {object}
 */
export function validateChromiumMv3Manifest(_manifest, _options = {}) {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Materializa em disco os arquivos reais da extensão MV3 (manifest.json, service_worker.js,
 * ui/trust_monitor.html e ui/trust_monitor.js) para carregamento com `--load-extension`.
 * @param {string} _targetDir
 * @param {object} [options]
 * @returns {Promise<{extensionDir: string, manifest: object, manifestSha256: string, files: string[]}>}
 */
export async function materializeChromiumMv3Extension(_targetDir, _options = {}) {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Constrói a matriz de compatibilidade multi-navegador registrando `TESTED` somente para
 * Chromium (com evidência SHA-256 real) e mantendo Firefox/Edge/Opera em
 * `SUPPORTED_BY_DOCUMENTATION`.
 * @param {object} _chromiumEvidence
 * @returns {object}
 */
export function buildBrowserCompatibilityMatrix(_chromiumEvidence) {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Valida fail-closed a matriz de compatibilidade de navegadores para a fase `CHROMIUM_MV3_FIRST`.
 * @param {object} _matrix
 * @returns {object}
 */
export function validateBrowserCompatibilityMatrix(_matrix) {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Resolve o lançador `chromium` do Playwright de forma fail-closed.
 * @param {object} [options]
 * @returns {Promise<object>}
 */
export async function resolvePlaywrightChromium(_options = {}) {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Executa o harness E2E real em Chromium MV3 usando `chromium.launchPersistentContext`
 * com `--load-extension`, verificando service worker, `chrome.storage.local`, rejeição
 * fail-closed de mensagens desconhecidas e renderização do Trust Monitor UI.
 * @param {object} [options]
 * @returns {Promise<{evidence: object, matrix: object, manifest: object, screenshotPath: string | null}>}
 */
export async function runChromiumMv3E2eHarness(_options = {}) {
  throw new Error("NOT_IMPLEMENTED");
}
