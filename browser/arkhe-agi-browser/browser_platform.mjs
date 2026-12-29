/**
 * Arkhe AGI Browser — Camada de Plataforma de Navegador (AB-M01..AB-M07)
 *
 * Contratos normativos:
 * - ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1
 * - CTRL-BASE-001
 *
 * Sem dependências externas: utiliza exclusivamente módulos nativos do Node.js.
 */

export const CONTRACT_VERSION = "ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1";
export const CONTROL_BASELINE = "CTRL-BASE-001";

export const BROWSER_FAMILIES = Object.freeze({
  CHROMIUM: "chromium",
  FIREFOX: "firefox",
});

export const COMPATIBILITY_STATUS = Object.freeze({
  SUPPORTED_BY_DOCUMENTATION: "SUPPORTED_BY_DOCUMENTATION",
  TESTED: "TESTED",
  UNSUPPORTED: "UNSUPPORTED",
});

export const NAVIGATION_EVENTS = Object.freeze({
  NAVIGATE: "navigate",
  RELOAD: "reload",
  REDIRECT: "redirect",
  ORIGIN_CHANGE: "origin_change",
});

export const TRUST_LEVEL = Object.freeze({
  UNTRUSTED_EXTERNAL_CONTENT: "UNTRUSTED_EXTERNAL_CONTENT",
});

export const PERMISSION_DECISION = Object.freeze({
  ALLOW: "ALLOW",
  DENY: "DENY",
});

export const LIFECYCLE_STATE = Object.freeze({
  ACTIVE: "ACTIVE",
  SUSPENDED: "SUSPENDED",
  TERMINATED: "TERMINATED",
});

export const PROTECTED_STORAGE_NAMESPACES = Object.freeze([
  "credentials",
  "cookies",
  "auth_tokens",
]);

export const BLOCKED_URL_SCHEMES = Object.freeze([
  "javascript:",
  "data:",
  "blob:",
  "file:",
]);

export const ALLOWED_URL_SCHEMES = Object.freeze(["https:", "http:"]);

export const ERROR_CODES = Object.freeze({
  NOT_IMPLEMENTED: "NOT_IMPLEMENTED",
  AUTHORITY_DENIED: "AUTHORITY_DENIED",
  INVALID_EVIDENCE: "INVALID_EVIDENCE",
  INVALID_TAB_IDENTITY: "INVALID_TAB_IDENTITY",
  TAB_NOT_FOUND: "TAB_NOT_FOUND",
  STALE_GENERATION: "STALE_GENERATION",
  BLOCKED_SCHEME: "BLOCKED_SCHEME",
  MALFORMED_URL: "MALFORMED_URL",
  REJECTED_CREDENTIAL_ISOLATION: "REJECTED_CREDENTIAL_ISOLATION",
  PERMISSION_DENIED: "PERMISSION_DENIED",
  LIFECYCLE_INACTIVE: "LIFECYCLE_INACTIVE",
  LIFECYCLE_TERMINATED: "LIFECYCLE_TERMINATED",
  INVALID_TRANSITION: "INVALID_TRANSITION",
});

export class BrowserPlatformError extends Error {
  constructor(code, message, details = null) {
    super(message);
    this.name = "BrowserPlatformError";
    this.code = code;
    this.details = details ? Object.freeze({ ...details }) : null;
  }
}

/**
 * AB-M01 — Contrato abstrato cross-browser.
 * Nenhum método tem autoridade para aprovar ações ou emitir capacidades.
 */
export class BrowserAdapter {
  constructor(_config = {}) {
    throw new Error("NOT_IMPLEMENTED");
  }

  getBrowserFamily() {
    throw new Error("NOT_IMPLEMENTED");
  }

  getManifestVersion() {
    throw new Error("NOT_IMPLEMENTED");
  }

  getSupportedBrowsers() {
    throw new Error("NOT_IMPLEMENTED");
  }

  getCompatibilityMatrix() {
    throw new Error("NOT_IMPLEMENTED");
  }

  getFeatureStatus(_feature) {
    throw new Error("NOT_IMPLEMENTED");
  }

  isFeatureTested(_feature) {
    throw new Error("NOT_IMPLEMENTED");
  }

  promoteCompatibilityToTested(_feature, _evidence) {
    throw new Error("NOT_IMPLEMENTED");
  }

  hasActionAuthority() {
    throw new Error("NOT_IMPLEMENTED");
  }

  approveAction(_action) {
    throw new Error("NOT_IMPLEMENTED");
  }

  issueCapability(_capabilityRequest) {
    throw new Error("NOT_IMPLEMENTED");
  }
}

/**
 * AB-M01 — Implementação Chromium MV3 (Chrome/Edge/Opera).
 */
export class ChromiumMV3Adapter extends BrowserAdapter {
  constructor(_config = {}) {
    super(_config);
  }
}

/**
 * AB-M01 — Implementação Firefox WebExtensions (Gecko).
 */
export class FirefoxWebExtAdapter extends BrowserAdapter {
  constructor(_config = {}) {
    super(_config);
  }
}

/**
 * AB-M02 — Gerenciador de abas, janelas e geração monotônica de navegação.
 */
export class TabWindowManager {
  registerTab(_params) {
    throw new Error("NOT_IMPLEMENTED");
  }

  recordNavigation(_tabId, _event) {
    throw new Error("NOT_IMPLEMENTED");
  }

  getTabIdentity(_tabId) {
    throw new Error("NOT_IMPLEMENTED");
  }

  getCurrentBinding(_tabId) {
    throw new Error("NOT_IMPLEMENTED");
  }

  verifyBinding(_expectedBinding) {
    throw new Error("NOT_IMPLEMENTED");
  }

  closeTab(_tabId) {
    throw new Error("NOT_IMPLEMENTED");
  }

  invalidateAllBindings() {
    throw new Error("NOT_IMPLEMENTED");
  }
}

/**
 * AB-M03 — Adaptador de captura de contexto de página (sempre não confiável).
 */
export class PageContextAdapter {
  capturePage(_rawPage, _binding = null) {
    throw new Error("NOT_IMPLEMENTED");
  }
}

/**
 * AB-M04 — Motor de normalização de URL, extração de origem estrita e bloqueio fail-closed.
 */
export class NavigationEngine {
  normalizeUrl(_rawUrl, _options = {}) {
    throw new Error("NOT_IMPLEMENTED");
  }

  extractOrigin(_rawUrl, _options = {}) {
    throw new Error("NOT_IMPLEMENTED");
  }

  validateNavigationTarget(_rawUrl, _options = {}) {
    throw new Error("NOT_IMPLEMENTED");
  }
}

/**
 * AB-M05 — Adaptador de armazenamento com isolamento de credenciais, cookies e segredos.
 */
export class StorageAdapter {
  isProtectedNamespace(_namespace) {
    throw new Error("NOT_IMPLEMENTED");
  }

  write(_principal, _namespace, _key, _value, _options = {}) {
    throw new Error("NOT_IMPLEMENTED");
  }

  read(_principal, _namespace, _key) {
    throw new Error("NOT_IMPLEMENTED");
  }

  listKeys(_principal, _namespace) {
    throw new Error("NOT_IMPLEMENTED");
  }

  delete(_principal, _namespace, _key) {
    throw new Error("NOT_IMPLEMENTED");
  }
}

/**
 * AB-M06 — Adaptador de permissões estritamente fail-closed.
 */
export class PermissionAdapter {
  grantPermission(_grant) {
    throw new Error("NOT_IMPLEMENTED");
  }

  revokePermission(_target) {
    throw new Error("NOT_IMPLEMENTED");
  }

  revokeAll(_principal = null) {
    throw new Error("NOT_IMPLEMENTED");
  }

  checkPermission(_request) {
    throw new Error("NOT_IMPLEMENTED");
  }
}

/**
 * AB-M07 — Gerenciador de ciclo de vida (ACTIVE, SUSPENDED, TERMINATED) e invalidação de leases.
 */
export class LifecycleManager {
  getState() {
    throw new Error("NOT_IMPLEMENTED");
  }

  onInvalidate(_listener) {
    throw new Error("NOT_IMPLEMENTED");
  }

  acquireLease(_binding, _ttlMs = 60_000) {
    throw new Error("NOT_IMPLEMENTED");
  }

  isLeaseValid(_leaseId) {
    throw new Error("NOT_IMPLEMENTED");
  }

  validateLease(_leaseId) {
    throw new Error("NOT_IMPLEMENTED");
  }

  suspend(_reason = "SUSPENDED") {
    throw new Error("NOT_IMPLEMENTED");
  }

  resume() {
    throw new Error("NOT_IMPLEMENTED");
  }

  terminate(_reason = "TERMINATED") {
    throw new Error("NOT_IMPLEMENTED");
  }

  getHistory() {
    throw new Error("NOT_IMPLEMENTED");
  }
}
