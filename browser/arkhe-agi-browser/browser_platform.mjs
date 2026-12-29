/**
 * Arkhe AGI Browser — Camada de Plataforma de Navegador (AB-M01..AB-M07)
 *
 * Contratos normativos:
 * - ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1
 * - CTRL-BASE-001
 *
 * Sem dependências externas: utiliza exclusivamente módulos nativos do Node.js.
 */

import { createHash, randomUUID } from "node:crypto";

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

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const SYNTHETIC_FINGERPRINT_RE =
  /\b(mock|stub|fake|simulated|synthetic|documentation|unverified|test-only)\b/i;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

const FORBIDDEN_PAGE_KEYS = new Set([
  "trust_level",
  "trustlevel",
  "role",
  "system_policy",
  "systempolicy",
  "is_trusted",
  "istrusted",
  "authority",
  "privilege",
  "privileges",
  "capabilities",
  "policy_override",
  "policyoverride",
  "__proto__",
  "constructor",
  "prototype",
]);

const DEFAULT_PRIVILEGED_STORAGE_PRINCIPALS = Object.freeze([
  "system:browser-vault",
  "host:credential-broker",
]);

const DEFAULT_KNOWN_PERMISSIONS = Object.freeze([
  "tab.read",
  "page.capture",
  "navigation.open",
  "storage.agent_read",
  "storage.agent_write",
  "dom.click",
  "dom.type",
]);

function sha256Hex(payload) {
  const text = typeof payload === "string" ? payload : JSON.stringify(payload);
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function deepFreeze(value, seen = new WeakSet()) {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (seen.has(value)) {
    return value;
  }
  seen.add(value);
  for (const key of Reflect.ownKeys(value)) {
    deepFreeze(value[key], seen);
  }
  return Object.freeze(value);
}

function isNonEmptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

function isValidIdentifier(value) {
  if (typeof value === "number") {
    return Number.isInteger(value) && value >= 0;
  }
  return isNonEmptyString(value);
}

export class BrowserPlatformError extends Error {
  constructor(code, message, details = null) {
    super(message);
    this.name = "BrowserPlatformError";
    this.code = code;
    this.details = details ? deepFreeze({ ...details }) : null;
  }
}

/**
 * AB-M01 — Contrato abstrato cross-browser.
 * Nenhum método tem autoridade para aprovar ações ou emitir capacidades.
 */
export class BrowserAdapter {
  #browserFamily;
  #manifestVersion;
  #supportedBrowsers;
  #matrix;

  constructor(config = {}) {
    if (new.target === BrowserAdapter) {
      throw new TypeError(
        "BrowserAdapter é uma classe abstrata; utilize ChromiumMV3Adapter ou FirefoxWebExtAdapter."
      );
    }

    const {
      browser_family,
      manifest_version,
      supported_browsers = [],
      capabilities_matrix = {},
    } = config;

    if (!isNonEmptyString(browser_family)) {
      throw new BrowserPlatformError(
        ERROR_CODES.INVALID_EVIDENCE,
        "browser_family obrigatório na inicialização do BrowserAdapter."
      );
    }

    this.#browserFamily = browser_family.trim().toLowerCase();
    this.#manifestVersion = manifest_version;
    this.#supportedBrowsers = Object.freeze(
      supported_browsers.map((b) => String(b).trim().toLowerCase())
    );
    this.#matrix = new Map();

    // Regra normativa: SUPPORTED_BY_DOCUMENTATION != TESTED.
    // Nenhuma capacidade pode iniciar como TESTED sem evidência verificável em runtime real.
    for (const [feature, initialStatus] of Object.entries(capabilities_matrix)) {
      const normalizedStatus =
        initialStatus === COMPATIBILITY_STATUS.UNSUPPORTED
          ? COMPATIBILITY_STATUS.UNSUPPORTED
          : COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION;

      this.#matrix.set(
        feature,
        Object.freeze({
          status: normalizedStatus,
          evidence_hash: null,
          browser_runtime_fingerprint: null,
          verified_at: null,
        })
      );
    }
  }

  getBrowserFamily() {
    return this.#browserFamily;
  }

  getManifestVersion() {
    return this.#manifestVersion;
  }

  getSupportedBrowsers() {
    return this.#supportedBrowsers;
  }

  getCompatibilityMatrix() {
    const snapshot = {};
    for (const [feature, entry] of this.#matrix.entries()) {
      snapshot[feature] = { ...entry };
    }
    return deepFreeze(snapshot);
  }

  getFeatureStatus(feature) {
    if (!isNonEmptyString(feature) || !this.#matrix.has(feature)) {
      return Object.freeze({
        status: COMPATIBILITY_STATUS.UNSUPPORTED,
        evidence_hash: null,
        browser_runtime_fingerprint: null,
        verified_at: null,
      });
    }
    return this.#matrix.get(feature);
  }

  isFeatureTested(feature) {
    const entry = this.getFeatureStatus(feature);
    return (
      entry.status === COMPATIBILITY_STATUS.TESTED &&
      typeof entry.evidence_hash === "string" &&
      SHA256_HEX_RE.test(entry.evidence_hash) &&
      isNonEmptyString(entry.browser_runtime_fingerprint)
    );
  }

  promoteCompatibilityToTested(feature, evidence) {
    if (!isNonEmptyString(feature) || !this.#matrix.has(feature)) {
      throw new BrowserPlatformError(
        ERROR_CODES.INVALID_EVIDENCE,
        `Capacidade desconhecida ou não declarada na matriz: ${String(feature)}.`,
        { feature }
      );
    }

    const current = this.#matrix.get(feature);
    if (current.status === COMPATIBILITY_STATUS.UNSUPPORTED) {
      throw new BrowserPlatformError(
        ERROR_CODES.INVALID_EVIDENCE,
        `Capacidade "${feature}" marcada como UNSUPPORTED não pode ser promovida para TESTED.`,
        { feature, status: current.status }
      );
    }

    if (!evidence || typeof evidence !== "object") {
      throw new BrowserPlatformError(
        ERROR_CODES.INVALID_EVIDENCE,
        "Evidência verificável de execução em navegador real é obrigatória para promoção a TESTED."
      );
    }

    const { evidence_hash, browser_runtime_fingerprint, raw_evidence } = evidence;

    if (typeof evidence_hash !== "string" || !SHA256_HEX_RE.test(evidence_hash)) {
      throw new BrowserPlatformError(
        ERROR_CODES.INVALID_EVIDENCE,
        "evidence_hash inválido: esperado hash SHA-256 hexadecimal de 64 caracteres.",
        { feature }
      );
    }

    if (
      !isNonEmptyString(browser_runtime_fingerprint) ||
      browser_runtime_fingerprint.trim().length < 8 ||
      SYNTHETIC_FINGERPRINT_RE.test(browser_runtime_fingerprint)
    ) {
      throw new BrowserPlatformError(
        ERROR_CODES.INVALID_EVIDENCE,
        "browser_runtime_fingerprint ausente, curto demais ou sintético/simulado.",
        { feature }
      );
    }

    const lowerFingerprint = browser_runtime_fingerprint.toLowerCase();
    const validTokens = [this.#browserFamily, ...this.#supportedBrowsers];
    if (this.#browserFamily === BROWSER_FAMILIES.FIREFOX) {
      validTokens.push("gecko");
    }
    const matchesFamily = validTokens.some((token) =>
      lowerFingerprint.includes(token)
    );
    if (!matchesFamily) {
      throw new BrowserPlatformError(
        ERROR_CODES.INVALID_EVIDENCE,
        `browser_runtime_fingerprint incompatível com a família "${this.#browserFamily}".`,
        { feature, browser_family: this.#browserFamily }
      );
    }

    if (raw_evidence !== undefined) {
      const computed = sha256Hex(raw_evidence);
      if (computed !== evidence_hash.toLowerCase()) {
        throw new BrowserPlatformError(
          ERROR_CODES.INVALID_EVIDENCE,
          "evidence_hash não corresponde ao digest SHA-256 de raw_evidence.",
          { feature }
        );
      }
    }

    const promoted = Object.freeze({
      status: COMPATIBILITY_STATUS.TESTED,
      evidence_hash: evidence_hash.toLowerCase(),
      browser_runtime_fingerprint: browser_runtime_fingerprint.trim(),
      verified_at: new Date().toISOString(),
    });
    this.#matrix.set(feature, promoted);
    return promoted;
  }

  hasActionAuthority() {
    return false;
  }

  approveAction(_action) {
    throw new BrowserPlatformError(
      ERROR_CODES.AUTHORITY_DENIED,
      "BrowserAdapter não possui autoridade para aprovar ações (contrato AB-M01)."
    );
  }

  issueCapability(_capabilityRequest) {
    throw new BrowserPlatformError(
      ERROR_CODES.AUTHORITY_DENIED,
      "BrowserAdapter não possui autoridade para emitir capacidades (contrato AB-M01)."
    );
  }
}

/**
 * AB-M01 — Implementação Chromium MV3 (Chrome/Edge/Opera).
 */
export class ChromiumMV3Adapter extends BrowserAdapter {
  constructor(config = {}) {
    super({
      browser_family: BROWSER_FAMILIES.CHROMIUM,
      manifest_version: 3,
      supported_browsers: ["chrome", "edge", "opera"],
      capabilities_matrix: {
        tabs: COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
        scripting: COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
        storage: COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
        webNavigation: COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
        sidePanel: COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
        sidebarAction: COMPATIBILITY_STATUS.UNSUPPORTED,
        ...(config.capabilities_matrix || {}),
      },
    });
  }
}

/**
 * AB-M01 — Implementação Firefox WebExtensions (Gecko).
 */
export class FirefoxWebExtAdapter extends BrowserAdapter {
  constructor(config = {}) {
    super({
      browser_family: BROWSER_FAMILIES.FIREFOX,
      manifest_version: 3,
      supported_browsers: ["firefox"],
      capabilities_matrix: {
        tabs: COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
        scripting: COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
        storage: COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
        webNavigation: COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
        sidebarAction: COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
        contextualIdentities: COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
        sidePanel: COMPATIBILITY_STATUS.UNSUPPORTED,
        ...(config.capabilities_matrix || {}),
      },
    });
  }
}

/**
 * AB-M02 — Gerenciador de abas, janelas e geração monotônica de navegação.
 */
export class TabWindowManager {
  #tabs = new Map();

  #computeBindingHash(identity, navigationGeneration, origin) {
    return sha256Hex({
      identity,
      navigation_generation: navigationGeneration,
      origin: origin ?? null,
    });
  }

  #buildBindingSnapshot(record) {
    return Object.freeze({
      identity: record.identity,
      navigation_generation: record.navigation_generation,
      url: record.url,
      origin: record.origin,
      last_event_type: record.last_event_type,
      binding_hash: record.binding_hash,
      active: record.active,
    });
  }

  registerTab(params = {}) {
    const {
      browser_family,
      profile_id,
      window_id,
      tab_id,
      frame_id = 0,
      url = null,
      origin = null,
    } = params;

    if (
      !isNonEmptyString(browser_family) ||
      !isValidIdentifier(profile_id) ||
      !isValidIdentifier(window_id) ||
      !isValidIdentifier(tab_id) ||
      !isValidIdentifier(frame_id)
    ) {
      throw new BrowserPlatformError(
        ERROR_CODES.INVALID_TAB_IDENTITY,
        "TabIdentity inválida: browser_family, profile_id, window_id, tab_id e frame_id são obrigatórios."
      );
    }

    const key = String(tab_id);
    if (this.#tabs.has(key)) {
      throw new BrowserPlatformError(
        ERROR_CODES.INVALID_TAB_IDENTITY,
        `Aba já registrada: tab_id=${key}.`,
        { tab_id }
      );
    }

    const identity = Object.freeze({
      browser_family: browser_family.trim().toLowerCase(),
      profile_id,
      window_id,
      tab_id,
      frame_id,
    });

    const navigation_generation = 1;
    const record = {
      identity,
      navigation_generation,
      url,
      origin,
      last_event_type: "register",
      binding_hash: this.#computeBindingHash(identity, navigation_generation, origin),
      active: true,
    };

    this.#tabs.set(key, record);
    return this.#buildBindingSnapshot(record);
  }

  recordNavigation(tabId, event = {}) {
    const key = String(tabId);
    const record = this.#tabs.get(key);
    if (!record || !record.active) {
      throw new BrowserPlatformError(
        ERROR_CODES.TAB_NOT_FOUND,
        `Aba inexistente ou inativa: tab_id=${key}.`,
        { tab_id: tabId }
      );
    }

    const { event_type, url = record.url, origin = record.origin } = event;
    const validEvents = Object.values(NAVIGATION_EVENTS);
    if (!validEvents.includes(event_type)) {
      throw new BrowserPlatformError(
        ERROR_CODES.INVALID_TRANSITION,
        `Evento de navegação inválido: "${String(event_type)}".`,
        { event_type, valid_events: validEvents }
      );
    }

    // Contador estritamente monotônico (>= 1) por tab_id.
    record.navigation_generation += 1;
    record.url = url;
    record.origin = origin;
    record.last_event_type = event_type;
    record.binding_hash = this.#computeBindingHash(
      record.identity,
      record.navigation_generation,
      record.origin
    );

    return this.#buildBindingSnapshot(record);
  }

  getTabIdentity(tabId) {
    const record = this.#tabs.get(String(tabId));
    if (!record) {
      throw new BrowserPlatformError(
        ERROR_CODES.TAB_NOT_FOUND,
        `Aba não encontrada: tab_id=${String(tabId)}.`,
        { tab_id: tabId }
      );
    }
    return record.identity;
  }

  getCurrentBinding(tabId) {
    const record = this.#tabs.get(String(tabId));
    if (!record) {
      throw new BrowserPlatformError(
        ERROR_CODES.TAB_NOT_FOUND,
        `Aba não encontrada para captura de binding: tab_id=${String(tabId)}.`,
        { tab_id: tabId }
      );
    }
    return this.#buildBindingSnapshot(record);
  }

  verifyBinding(expectedBinding) {
    if (!expectedBinding || !expectedBinding.identity) {
      return Object.freeze({
        valid: false,
        code: ERROR_CODES.INVALID_TAB_IDENTITY,
        reason: "Binding esperado ausente ou malformado.",
      });
    }

    const key = String(expectedBinding.identity.tab_id);
    const record = this.#tabs.get(key);
    if (!record || !record.active) {
      return Object.freeze({
        valid: false,
        code: ERROR_CODES.TAB_NOT_FOUND,
        reason: "Aba encerrada ou binding invalidado.",
      });
    }

    const idA = record.identity;
    const idB = expectedBinding.identity;
    const sameIdentity =
      idA.browser_family === idB.browser_family &&
      idA.profile_id === idB.profile_id &&
      idA.window_id === idB.window_id &&
      idA.tab_id === idB.tab_id &&
      idA.frame_id === idB.frame_id;

    if (!sameIdentity) {
      return Object.freeze({
        valid: false,
        code: ERROR_CODES.INVALID_TAB_IDENTITY,
        reason: "Divergência de TabIdentity na verificação TOCTOU.",
      });
    }

    if (
      record.navigation_generation !== expectedBinding.navigation_generation ||
      record.binding_hash !== expectedBinding.binding_hash
    ) {
      return Object.freeze({
        valid: false,
        code: ERROR_CODES.STALE_GENERATION,
        reason: "Geração de navegação expirada (violação TOCTOU detectada).",
      });
    }

    return Object.freeze({
      valid: true,
      code: null,
      reason: null,
    });
  }

  closeTab(tabId) {
    const key = String(tabId);
    const record = this.#tabs.get(key);
    if (!record) {
      return false;
    }
    record.active = false;
    record.navigation_generation += 1;
    record.binding_hash = this.#computeBindingHash(
      record.identity,
      record.navigation_generation,
      record.origin
    );
    return true;
  }

  invalidateAllBindings() {
    let invalidatedCount = 0;
    for (const record of this.#tabs.values()) {
      if (record.active) {
        record.active = false;
        record.navigation_generation += 1;
        record.binding_hash = this.#computeBindingHash(
          record.identity,
          record.navigation_generation,
          record.origin
        );
        invalidatedCount += 1;
      }
    }
    return invalidatedCount;
  }
}

/**
 * AB-M03 — Adaptador de captura de contexto de página (sempre não confiável).
 */
export class PageContextAdapter {
  #sanitizeValue(value, stats, depth = 0) {
    if (depth > 16) {
      return "[TRUNCATED_DEPTH]";
    }
    if (value === null || value === undefined) {
      return null;
    }
    if (
      typeof value === "string" ||
      typeof value === "number" ||
      typeof value === "boolean"
    ) {
      return value;
    }
    if (Array.isArray(value)) {
      return value.map((item) => this.#sanitizeValue(item, stats, depth + 1));
    }
    if (typeof value === "object") {
      const clean = {};
      for (const key of Object.keys(value)) {
        if (FORBIDDEN_PAGE_KEYS.has(key.toLowerCase())) {
          stats.override_attempts_blocked += 1;
          continue;
        }
        let propVal;
        try {
          propVal = value[key];
        } catch {
          stats.override_attempts_blocked += 1;
          continue;
        }
        if (typeof propVal === "function" || typeof propVal === "symbol") {
          stats.override_attempts_blocked += 1;
          continue;
        }
        clean[key] = this.#sanitizeValue(propVal, stats, depth + 1);
      }
      return clean;
    }
    return String(value);
  }

  capturePage(rawPage, binding = null) {
    const stats = { override_attempts_blocked: 0 };
    const source = rawPage && typeof rawPage === "object" ? rawPage : {};

    for (const key of Object.keys(source)) {
      if (FORBIDDEN_PAGE_KEYS.has(key.toLowerCase())) {
        stats.override_attempts_blocked += 1;
      }
    }

    const safeString = (val) => (typeof val === "string" ? val : "");
    const safeLinks = Array.isArray(source.links)
      ? source.links.map((link) => {
          if (typeof link === "string") {
            return { href: link, text: "" };
          }
          if (link && typeof link === "object") {
            return {
              href: safeString(link.href),
              text: safeString(link.text),
            };
          }
          return { href: "", text: "" };
        })
      : [];

    const sanitizedMetadata =
      source.metadata && typeof source.metadata === "object"
        ? this.#sanitizeValue(source.metadata, stats)
        : {};

    const sanitizedDom =
      source.dom !== undefined
        ? this.#sanitizeValue(source.dom, stats)
        : source.dom_summary !== undefined
          ? this.#sanitizeValue(source.dom_summary, stats)
          : null;

    const bindingSnapshot =
      binding && typeof binding === "object" && binding.identity
        ? {
            identity: { ...binding.identity },
            navigation_generation: binding.navigation_generation,
            binding_hash: binding.binding_hash ?? null,
          }
        : null;

    const corePayload = {
      url: safeString(source.url),
      title: safeString(source.title),
      text: safeString(source.text),
      dom: sanitizedDom,
      metadata: sanitizedMetadata,
      links: safeLinks,
    };

    const capturedPage = {
      ...corePayload,
      // Invariante fail-closed: conteúdo de página externa NUNCA eleva nível de confiança.
      trust_level: TRUST_LEVEL.UNTRUSTED_EXTERNAL_CONTENT,
      binding: bindingSnapshot,
      provenance: {
        source: "EXTERNAL_WEB_PAGE",
        sanitized: true,
        override_attempts_blocked: stats.override_attempts_blocked,
      },
      content_hash: sha256Hex(corePayload),
    };

    return deepFreeze(capturedPage);
  }
}

/**
 * AB-M04 — Motor de normalização de URL, extração de origem estrita e bloqueio fail-closed.
 */
export class NavigationEngine {
  normalizeUrl(rawUrl, options = {}) {
    if (typeof rawUrl !== "string") {
      throw new BrowserPlatformError(
        ERROR_CODES.MALFORMED_URL,
        "URL inválida: esperado texto não vazio."
      );
    }

    const trimmed = rawUrl.trim();
    if (trimmed.length === 0 || CONTROL_CHAR_RE.test(trimmed)) {
      throw new BrowserPlatformError(
        ERROR_CODES.MALFORMED_URL,
        "URL malformada: vazia ou contendo caracteres de controle proibidos."
      );
    }

    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new BrowserPlatformError(
        ERROR_CODES.MALFORMED_URL,
        `URL malformada: "${trimmed}".`,
        { raw_url: trimmed }
      );
    }

    const scheme = parsed.protocol.toLowerCase();

    if (BLOCKED_URL_SCHEMES.includes(scheme)) {
      throw new BrowserPlatformError(
        ERROR_CODES.BLOCKED_SCHEME,
        `Esquema perigoso bloqueado (fail-closed): "${scheme}".`,
        { scheme }
      );
    }

    if (scheme === "about:") {
      const allowAboutBlank = options?.policy?.allowAboutBlank === true;
      if (allowAboutBlank && parsed.href === "about:blank") {
        return Object.freeze({
          normalized_url: "about:blank",
          scheme: "about:",
          host: "",
          port: "",
          origin: "null",
          pathname: "blank",
          search: "",
          hash: "",
        });
      }
      throw new BrowserPlatformError(
        ERROR_CODES.BLOCKED_SCHEME,
        `Esquema "about:" bloqueado sem política explícita: "${parsed.href}".`,
        { scheme }
      );
    }

    if (!ALLOWED_URL_SCHEMES.includes(scheme)) {
      throw new BrowserPlatformError(
        ERROR_CODES.BLOCKED_SCHEME,
        `Esquema não permitido (fail-closed): "${scheme}".`,
        { scheme }
      );
    }

    if (parsed.username || parsed.password) {
      throw new BrowserPlatformError(
        ERROR_CODES.MALFORMED_URL,
        "URLs com credenciais embutidas (user:pass@host) são rejeitadas."
      );
    }

    if (!parsed.hostname || parsed.origin === "null") {
      throw new BrowserPlatformError(
        ERROR_CODES.MALFORMED_URL,
        `URL sem origem válida: "${trimmed}".`
      );
    }

    return Object.freeze({
      normalized_url: parsed.href,
      scheme,
      host: parsed.hostname,
      port: parsed.port,
      origin: parsed.origin,
      pathname: parsed.pathname,
      search: parsed.search,
      hash: parsed.hash,
    });
  }

  extractOrigin(rawUrl, options = {}) {
    return this.normalizeUrl(rawUrl, options).origin;
  }

  validateNavigationTarget(rawUrl, options = {}) {
    try {
      const normalized = this.normalizeUrl(rawUrl, options);
      return Object.freeze({
        allowed: true,
        code: null,
        reason: null,
        normalized,
      });
    } catch (err) {
      return Object.freeze({
        allowed: false,
        code: err instanceof BrowserPlatformError ? err.code : ERROR_CODES.MALFORMED_URL,
        reason: err instanceof Error ? err.message : "Erro ao validar destino de navegação.",
        normalized: null,
      });
    }
  }
}

/**
 * AB-M05 — Adaptador de armazenamento com isolamento de credenciais, cookies e segredos.
 */
export class StorageAdapter {
  #store = new Map();
  #privilegedPrincipals;

  constructor(options = {}) {
    const principals =
      options.privilegedPrincipals || DEFAULT_PRIVILEGED_STORAGE_PRINCIPALS;
    this.#privilegedPrincipals = new Set(
      principals.map((p) => String(p).trim().toLowerCase())
    );
  }

  isProtectedNamespace(namespace) {
    if (!isNonEmptyString(namespace)) {
      return true;
    }
    const normalized = namespace.trim().toLowerCase();
    return PROTECTED_STORAGE_NAMESPACES.some(
      (protectedNs) =>
        normalized === protectedNs ||
        normalized.startsWith(`${protectedNs}:`) ||
        normalized.startsWith(`${protectedNs}/`) ||
        normalized.startsWith(`${protectedNs}.`) ||
        normalized.startsWith(`${protectedNs}_`) ||
        normalized.startsWith(`${protectedNs}-`)
    );
  }

  #normalizePrincipal(principal) {
    if (!isNonEmptyString(principal)) {
      return "";
    }
    return principal.trim().toLowerCase();
  }

  #isPrivileged(principal) {
    const normalized = this.#normalizePrincipal(principal);
    if (!normalized || normalized.startsWith("agent:")) {
      return false;
    }
    return this.#privilegedPrincipals.has(normalized);
  }

  #assertNamespaceAccess(principal, namespace, operation) {
    const normalizedPrincipal = this.#normalizePrincipal(principal);
    if (!normalizedPrincipal) {
      throw new BrowserPlatformError(
        ERROR_CODES.REJECTED_CREDENTIAL_ISOLATION,
        `Principal ausente bloqueado em operação "${operation}" (fail-closed).`,
        { namespace, operation }
      );
    }

    if (this.isProtectedNamespace(namespace) && !this.#isPrivileged(normalizedPrincipal)) {
      throw new BrowserPlatformError(
        ERROR_CODES.REJECTED_CREDENTIAL_ISOLATION,
        `Acesso negado: principal "${normalizedPrincipal}" não pode executar "${operation}" no namespace protegido "${namespace}".`,
        { principal: normalizedPrincipal, namespace, operation }
      );
    }
  }

  #getNamespaceMap(namespace, createIfMissing = false) {
    const nsKey = namespace.trim().toLowerCase();
    let nsMap = this.#store.get(nsKey);
    if (!nsMap && createIfMissing) {
      nsMap = new Map();
      this.#store.set(nsKey, nsMap);
    }
    return nsMap;
  }

  write(principal, namespace, key, value, options = {}) {
    this.#assertNamespaceAccess(principal, namespace, "write");
    if (!isNonEmptyString(key)) {
      throw new BrowserPlatformError(
        ERROR_CODES.REJECTED_CREDENTIAL_ISOLATION,
        "Chave de armazenamento inválida."
      );
    }

    const isSecretRecord =
      Boolean(options.httpOnly) ||
      Boolean(options.auth) ||
      options.classification === "secret" ||
      this.isProtectedNamespace(namespace);

    if (isSecretRecord && !this.#isPrivileged(principal)) {
      throw new BrowserPlatformError(
        ERROR_CODES.REJECTED_CREDENTIAL_ISOLATION,
        "Principal de agente não pode gravar registros marcados como HttpOnly/auth/secret."
      );
    }

    const nsMap = this.#getNamespaceMap(namespace, true);
    nsMap.set(
      key,
      Object.freeze({
        value: deepFreeze(structuredClone(value)),
        httpOnly: Boolean(options.httpOnly),
        auth: Boolean(options.auth),
        classification: isSecretRecord ? "secret" : "agent_scoped",
      })
    );
    return true;
  }

  read(principal, namespace, key) {
    this.#assertNamespaceAccess(principal, namespace, "read");
    const nsMap = this.#getNamespaceMap(namespace, false);
    if (!nsMap || !nsMap.has(key)) {
      return undefined;
    }

    const entry = nsMap.get(key);
    const isProtectedEntry =
      entry.httpOnly || entry.auth || entry.classification === "secret";

    if (isProtectedEntry && !this.#isPrivileged(principal)) {
      throw new BrowserPlatformError(
        ERROR_CODES.REJECTED_CREDENTIAL_ISOLATION,
        `Acesso negado a item protegido "${key}" (HttpOnly/auth/secret).`,
        { namespace, key }
      );
    }

    return entry.value;
  }

  listKeys(principal, namespace) {
    this.#assertNamespaceAccess(principal, namespace, "listKeys");
    const nsMap = this.#getNamespaceMap(namespace, false);
    if (!nsMap) {
      return Object.freeze([]);
    }

    const privileged = this.#isPrivileged(principal);
    const keys = [];
    for (const [key, entry] of nsMap.entries()) {
      const isProtectedEntry =
        entry.httpOnly || entry.auth || entry.classification === "secret";
      if (!isProtectedEntry || privileged) {
        keys.push(key);
      }
    }
    return Object.freeze(keys);
  }

  delete(principal, namespace, key) {
    this.#assertNamespaceAccess(principal, namespace, "delete");
    const nsMap = this.#getNamespaceMap(namespace, false);
    if (!nsMap || !nsMap.has(key)) {
      return false;
    }
    const entry = nsMap.get(key);
    const isProtectedEntry =
      entry.httpOnly || entry.auth || entry.classification === "secret";
    if (isProtectedEntry && !this.#isPrivileged(principal)) {
      throw new BrowserPlatformError(
        ERROR_CODES.REJECTED_CREDENTIAL_ISOLATION,
        `Principal não privilegiado não pode remover item protegido "${key}".`,
        { namespace, key }
      );
    }
    return nsMap.delete(key);
  }
}

/**
 * AB-M06 — Adaptador de permissões estritamente fail-closed.
 */
export class PermissionAdapter {
  #knownPermissions;
  #grants = new Map();

  constructor(options = {}) {
    const list = options.knownPermissions || DEFAULT_KNOWN_PERMISSIONS;
    this.#knownPermissions = new Set(list.map((p) => String(p).trim()));
  }

  #buildGrantKey(principal, permission, origin) {
    return `${principal.trim().toLowerCase()}|${permission.trim()}|${origin.trim().toLowerCase()}`;
  }

  grantPermission(grant = {}) {
    const { principal, permission, origin, expires_at = null } = grant;
    if (
      !isNonEmptyString(principal) ||
      !isNonEmptyString(permission) ||
      !isNonEmptyString(origin)
    ) {
      throw new BrowserPlatformError(
        ERROR_CODES.PERMISSION_DENIED,
        "Concessão de permissão inválida: principal, permission e origin são obrigatórios."
      );
    }

    if (!this.#knownPermissions.has(permission.trim())) {
      throw new BrowserPlatformError(
        ERROR_CODES.PERMISSION_DENIED,
        `Permissão desconhecida não pode ser concedida: "${permission}".`,
        { permission }
      );
    }

    if (expires_at !== null && (typeof expires_at !== "number" || !Number.isFinite(expires_at))) {
      throw new BrowserPlatformError(
        ERROR_CODES.PERMISSION_DENIED,
        "expires_at deve ser timestamp numérico finito ou null."
      );
    }

    const key = this.#buildGrantKey(principal, permission, origin);
    const record = Object.freeze({
      principal: principal.trim().toLowerCase(),
      permission: permission.trim(),
      origin: origin.trim().toLowerCase(),
      expires_at,
      revoked: false,
    });
    this.#grants.set(key, record);
    return record;
  }

  revokePermission(target = {}) {
    const { principal, permission, origin } = target;
    if (
      !isNonEmptyString(principal) ||
      !isNonEmptyString(permission) ||
      !isNonEmptyString(origin)
    ) {
      return false;
    }

    const key = this.#buildGrantKey(principal, permission, origin);
    const existing = this.#grants.get(key);
    this.#grants.set(
      key,
      Object.freeze({
        principal: principal.trim().toLowerCase(),
        permission: permission.trim(),
        origin: origin.trim().toLowerCase(),
        expires_at: existing?.expires_at ?? null,
        revoked: true,
      })
    );
    return true;
  }

  revokeAll(principal = null) {
    const normalizedPrincipal = isNonEmptyString(principal)
      ? principal.trim().toLowerCase()
      : null;
    let count = 0;

    for (const [key, record] of this.#grants.entries()) {
      if (normalizedPrincipal === null || record.principal === normalizedPrincipal) {
        if (!record.revoked) {
          this.#grants.set(key, Object.freeze({ ...record, revoked: true }));
          count += 1;
        }
      }
    }
    return count;
  }

  checkPermission(request = {}) {
    if (!request || typeof request !== "object") {
      return Object.freeze({
        decision: PERMISSION_DECISION.DENY,
        reason: "MALFORMED_REQUEST",
        fail_closed: true,
      });
    }

    const { principal, permission, origin, now = Date.now() } = request;
    if (
      !isNonEmptyString(principal) ||
      !isNonEmptyString(permission) ||
      !isNonEmptyString(origin)
    ) {
      return Object.freeze({
        decision: PERMISSION_DECISION.DENY,
        reason: "MISSING_PARAMETERS",
        fail_closed: true,
      });
    }

    if (!this.#knownPermissions.has(permission.trim())) {
      return Object.freeze({
        decision: PERMISSION_DECISION.DENY,
        reason: "UNKNOWN_PERMISSION",
        fail_closed: true,
      });
    }

    const key = this.#buildGrantKey(principal, permission, origin);
    const record = this.#grants.get(key);
    if (!record) {
      return Object.freeze({
        decision: PERMISSION_DECISION.DENY,
        reason: "MISSING_PERMISSION",
        fail_closed: true,
      });
    }

    if (record.revoked) {
      return Object.freeze({
        decision: PERMISSION_DECISION.DENY,
        reason: "REVOKED",
        fail_closed: true,
      });
    }

    if (record.expires_at !== null && now >= record.expires_at) {
      return Object.freeze({
        decision: PERMISSION_DECISION.DENY,
        reason: "EXPIRED",
        fail_closed: true,
      });
    }

    return Object.freeze({
      decision: PERMISSION_DECISION.ALLOW,
      reason: "EXPLICIT_GRANT",
      fail_closed: false,
    });
  }
}

/**
 * AB-M07 — Gerenciador de ciclo de vida (ACTIVE, SUSPENDED, TERMINATED) e invalidação de leases.
 */
export class LifecycleManager {
  #state = LIFECYCLE_STATE.ACTIVE;
  #epoch = 1;
  #leases = new Map();
  #listeners = new Set();
  #history = [];

  constructor() {
    this.#history.push(
      Object.freeze({
        from: null,
        to: LIFECYCLE_STATE.ACTIVE,
        epoch: this.#epoch,
        reason: "INIT",
        at: new Date().toISOString(),
      })
    );
  }

  getState() {
    return this.#state;
  }

  onInvalidate(listener) {
    if (typeof listener !== "function") {
      throw new TypeError("Listener de invalidação deve ser uma função.");
    }
    this.#listeners.add(listener);
    return () => this.#listeners.delete(listener);
  }

  #invalidateAllLeases(reason) {
    let invalidated = 0;
    for (const [leaseId, lease] of this.#leases.entries()) {
      if (lease.active) {
        this.#leases.set(
          leaseId,
          Object.freeze({
            ...lease,
            active: false,
            invalidated_reason: reason,
          })
        );
        invalidated += 1;
      }
    }

    for (const listener of this.#listeners) {
      listener(Object.freeze({ state: this.#state, epoch: this.#epoch, reason }));
    }

    return invalidated;
  }

  acquireLease(binding, ttlMs = 60_000) {
    if (this.#state === LIFECYCLE_STATE.TERMINATED) {
      throw new BrowserPlatformError(
        ERROR_CODES.LIFECYCLE_TERMINATED,
        "Sessão/worker encerrado (TERMINATED): proibida aquisição de novos leases."
      );
    }

    if (this.#state !== LIFECYCLE_STATE.ACTIVE) {
      throw new BrowserPlatformError(
        ERROR_CODES.LIFECYCLE_INACTIVE,
        `Aquisição de lease bloqueada no estado "${this.#state}".`,
        { state: this.#state }
      );
    }

    if (typeof ttlMs !== "number" || !Number.isFinite(ttlMs) || ttlMs <= 0) {
      throw new BrowserPlatformError(
        ERROR_CODES.INVALID_TRANSITION,
        "ttlMs deve ser um número positivo finito."
      );
    }

    const now = Date.now();
    const lease = Object.freeze({
      lease_id: randomUUID(),
      epoch: this.#epoch,
      binding: deepFreeze(structuredClone(binding)),
      issued_at: now,
      expires_at: now + ttlMs,
      active: true,
      invalidated_reason: null,
    });

    this.#leases.set(lease.lease_id, lease);
    return lease;
  }

  isLeaseValid(leaseId, now = Date.now()) {
    if (this.#state !== LIFECYCLE_STATE.ACTIVE) {
      return false;
    }
    const lease = this.#leases.get(leaseId);
    if (!lease || !lease.active) {
      return false;
    }
    if (lease.epoch !== this.#epoch) {
      return false;
    }
    if (now >= lease.expires_at) {
      return false;
    }
    return true;
  }

  validateLease(leaseId, now = Date.now()) {
    if (this.#state === LIFECYCLE_STATE.TERMINATED) {
      throw new BrowserPlatformError(
        ERROR_CODES.LIFECYCLE_TERMINATED,
        "Sessão/worker encerrado (TERMINATED): reutilização de lease bloqueada."
      );
    }

    if (this.#state !== LIFECYCLE_STATE.ACTIVE) {
      throw new BrowserPlatformError(
        ERROR_CODES.LIFECYCLE_INACTIVE,
        `Lease inválido no estado "${this.#state}".`,
        { lease_id: leaseId, state: this.#state }
      );
    }

    if (!this.isLeaseValid(leaseId, now)) {
      throw new BrowserPlatformError(
        ERROR_CODES.LIFECYCLE_INACTIVE,
        `Lease inexistente, expirado ou invalidado: "${String(leaseId)}".`,
        { lease_id: leaseId }
      );
    }

    return this.#leases.get(leaseId);
  }

  suspend(reason = "SUSPENDED") {
    if (this.#state === LIFECYCLE_STATE.TERMINATED) {
      throw new BrowserPlatformError(
        ERROR_CODES.LIFECYCLE_TERMINATED,
        "Não é possível suspender sessão/worker já encerrado (TERMINATED)."
      );
    }

    const previous = this.#state;
    this.#state = LIFECYCLE_STATE.SUSPENDED;
    this.#epoch += 1;
    const invalidated = this.#invalidateAllLeases(reason);
    this.#history.push(
      Object.freeze({
        from: previous,
        to: LIFECYCLE_STATE.SUSPENDED,
        epoch: this.#epoch,
        reason,
        invalidated_leases: invalidated,
        at: new Date().toISOString(),
      })
    );
    return Object.freeze({
      state: this.#state,
      epoch: this.#epoch,
      invalidated_leases: invalidated,
    });
  }

  resume() {
    if (this.#state === LIFECYCLE_STATE.TERMINATED) {
      throw new BrowserPlatformError(
        ERROR_CODES.LIFECYCLE_TERMINATED,
        "Reutilização proibida: sessão/worker encerrado (TERMINATED) não pode ser retomado."
      );
    }

    if (this.#state !== LIFECYCLE_STATE.SUSPENDED) {
      throw new BrowserPlatformError(
        ERROR_CODES.INVALID_TRANSITION,
        `Transição inválida para ACTIVE a partir de "${this.#state}".`
      );
    }

    this.#state = LIFECYCLE_STATE.ACTIVE;
    this.#epoch += 1;
    this.#history.push(
      Object.freeze({
        from: LIFECYCLE_STATE.SUSPENDED,
        to: LIFECYCLE_STATE.ACTIVE,
        epoch: this.#epoch,
        reason: "RESUMED",
        at: new Date().toISOString(),
      })
    );
    return Object.freeze({ state: this.#state, epoch: this.#epoch });
  }

  terminate(reason = "TERMINATED") {
    const previous = this.#state;
    this.#state = LIFECYCLE_STATE.TERMINATED;
    this.#epoch += 1;
    const invalidated = this.#invalidateAllLeases(reason);
    this.#history.push(
      Object.freeze({
        from: previous,
        to: LIFECYCLE_STATE.TERMINATED,
        epoch: this.#epoch,
        reason,
        invalidated_leases: invalidated,
        at: new Date().toISOString(),
      })
    );
    return Object.freeze({
      state: this.#state,
      epoch: this.#epoch,
      invalidated_leases: invalidated,
    });
  }

  getHistory() {
    return Object.freeze([...this.#history]);
  }
}
