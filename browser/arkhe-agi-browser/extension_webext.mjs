/**
 * Arkhe AGI Browser — WebExtensions MV3/Firefox & Trust Monitor UI
 *
 * Contratos normativos:
 * - ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1
 * - CTRL-BASE-001 (Documentary-to-Enforcement Separation)
 * - CTRL-I02..I04 (Evidência Criptográfica e Proibição de Promoção Documental/Mock/Estática)
 * - CTRL-I08 (Trust Monitor UI — Separação Estrita de Estados e Limites Extension-Only)
 *
 * Módulo autossuficiente sem dependências externas (apenas APIs nativas do Node).
 */

export const CONTRACT_ID = "ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1";
export const BASE_CONTROL_ID = "CTRL-BASE-001";
export const TRUST_MONITOR_CONTROL_ID = "CTRL-I08";

export const COMPATIBILITY_STATUS = Object.freeze({
  SUPPORTED_BY_DOCUMENTATION: "SUPPORTED_BY_DOCUMENTATION",
  TESTED_IN_REAL_BROWSER: "TESTED_IN_REAL_BROWSER",
  UNSUPPORTED: "UNSUPPORTED",
});

export const CONTROL_STATE = Object.freeze({
  ENFORCED_VERIFIED: "ENFORCED_VERIFIED",
  IMPLEMENTED_UNVERIFIED: "IMPLEMENTED_UNVERIFIED",
  SPECIFIED_OR_PLANNED: "SPECIFIED_OR_PLANNED",
  NOT_ENFORCEABLE_IN_SCOPE: "NOT_ENFORCEABLE_IN_SCOPE",
});

export const AUDIT_STATE = Object.freeze({
  VERIFIED_RUNTIME: "VERIFIED_RUNTIME",
  UNVERIFIED: "UNVERIFIED",
  DOCUMENTARY_ONLY: "DOCUMENTARY_ONLY",
  EXTERNAL_DEPENDENCY: "EXTERNAL_DEPENDENCY",
});

export const EXECUTION_MODE = Object.freeze({
  EXTENSION_ONLY: "extension_only",
  MANAGED_ENTERPRISE_BROWSER: "managed_enterprise_browser",
  HARDENED_OS_CONTAINER: "hardened_os_container",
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

export const ALLOWED_RUNTIME_VERIFICATION_METHODS = Object.freeze([
  "RUNTIME_E2E_VERIFIED",
  "BROWSER_INTEGRATION_TEST",
  "CRYPTOGRAPHIC_ATTESTATION",
  "LIVE_HARNESS_PROBE",
]);

export const FORBIDDEN_VERIFICATION_METHODS = Object.freeze([
  "DOCUMENTARY",
  "DOCUMENTARY_ONLY",
  "DOC_ONLY",
  "MOCK",
  "MOCKED",
  "STATIC",
  "STATIC_ANALYSIS",
  "SELF_ATTESTED",
  "MANUAL_CLAIM",
  "NONE",
]);

export const EXTENSION_ONLY_LIMIT_IDS = Object.freeze([
  "CTRL-EXT-LIMIT-01",
  "CTRL-EXT-LIMIT-02",
  "CTRL-EXT-LIMIT-03",
  "CTRL-EXT-LIMIT-04",
  "CTRL-EXT-LIMIT-05",
  "CTRL-EXT-LIMIT-06",
]);

export const EXTENSION_ONLY_LIMIT_CATEGORIES = Object.freeze([
  "os_process_isolation",
  "hardware_hsm_custody",
  "out_of_browser_egress_blocking",
  "corporate_managed_policy_enforcement",
  "os_kernel_persistence_protection",
  "external_app_exfiltration_prevention",
]);

export const TRUST_MONITOR_BADGE_META = Object.freeze({
  [CONTROL_STATE.ENFORCED_VERIFIED]: Object.freeze({
    state: CONTROL_STATE.ENFORCED_VERIFIED,
    label_pt_br: "Aplicado e Verificado",
    short_label_pt_br: "Verificado",
    severity: "ok",
    css_class: "arkhe-badge--enforced-verified",
  }),
  [CONTROL_STATE.IMPLEMENTED_UNVERIFIED]: Object.freeze({
    state: CONTROL_STATE.IMPLEMENTED_UNVERIFIED,
    label_pt_br: "Implementado (Não Verificado)",
    short_label_pt_br: "Não Verificado",
    severity: "warn",
    css_class: "arkhe-badge--implemented-unverified",
  }),
  [CONTROL_STATE.SPECIFIED_OR_PLANNED]: Object.freeze({
    state: CONTROL_STATE.SPECIFIED_OR_PLANNED,
    label_pt_br: "Especificado ou Planejado",
    short_label_pt_br: "Planejado",
    severity: "info",
    css_class: "arkhe-badge--specified-or-planned",
  }),
  [CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE]: Object.freeze({
    state: CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE,
    label_pt_br: "Não Aplicável no Escopo da Extensão",
    short_label_pt_br: "Fora de Escopo",
    severity: "limit",
    css_class: "arkhe-badge--not-enforceable",
  }),
});

export class ManifestValidationError extends Error {
  /**
   * @param {string} message
   * @param {string} [code]
   * @param {string[]} [details]
   */
  constructor(message, code = "FAIL_CLOSED:INVALID_MANIFEST", details = []) {
    super(message);
    this.name = "ManifestValidationError";
    this.code = code;
    this.details = details;
  }
}

export class ExtensionScopeViolationError extends Error {
  /**
   * @param {string} message
   * @param {string} [controlId]
   */
  constructor(message, controlId = "") {
    super(message);
    this.name = "ExtensionScopeViolationError";
    this.code = "FAIL_CLOSED:EXTENSION_SCOPE_VIOLATION";
    this.controlId = controlId;
  }
}

export class TrustMonitorValidationError extends Error {
  /**
   * @param {string} message
   * @param {string} [code]
   * @param {string} [controlId]
   */
  constructor(message, code = "FAIL_CLOSED:INVALID_EVIDENCE", controlId = "") {
    super(message);
    this.name = "TrustMonitorValidationError";
    this.code = code;
    this.controlId = controlId;
  }
}

/**
 * Gera manifesto WebExtensions MV3 para navegadores Chromium (Chrome/Edge/Opera).
 * @param {object} [_options]
 * @returns {object}
 */
export function buildChromeMv3Manifest(_options = {}) {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Gera manifesto WebExtensions MV3 compatível com Firefox Gecko.
 * @param {object} [_options]
 * @returns {object}
 */
export function buildFirefoxWebExtManifest(_options = {}) {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Valida fail-closed um manifesto WebExtensions MV3 (Chromium ou Firefox).
 * @param {object} _manifest
 * @param {object} [_options]
 * @returns {object}
 */
export function validateExtensionManifest(_manifest, _options = {}) {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Retorna os 6 controles travados como NOT_ENFORCEABLE_IN_SCOPE / EXTERNAL_DEPENDENCY
 * no modo extension_only (CTRL-BASE-001).
 * @returns {readonly object[]}
 */
export function getExtensionOnlyLimits() {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Valida fail-closed que nenhum dos 6 limites extension-only foi promovido indevidamente.
 * @param {object[]} _records
 * @param {object} [_options]
 * @returns {object}
 */
export function assertExtensionScopeTruth(_records, _options = {}) {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Valida evidência de um ControlRecord conforme CTRL-I02..I04.
 * @param {object} _record
 * @returns {object}
 */
export function validateControlRecordEvidence(_record) {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Constrói snapshot auditável do Trust Monitor UI (CTRL-I08) com contagens
 * estritamente separadas e badges tipados em pt-BR.
 * @param {object[]} _records
 * @param {object} [_options]
 * @returns {object}
 */
export function buildTrustMonitorSnapshot(_records, _options = {}) {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Renderiza HTML seguro (anti-XSS, <html lang="pt-BR">) para o Trust Monitor UI.
 * @param {object} _snapshot
 * @returns {string}
 */
export function renderTrustMonitorHtml(_snapshot) {
  throw new Error("NOT_IMPLEMENTED");
}
