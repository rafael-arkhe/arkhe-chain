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

import { createHash } from "node:crypto";

export const CONTRACT_ID = "ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1";
export const BASE_CONTROL_ID = "CTRL-BASE-001";
export const TRUST_MONITOR_CONTROL_ID = "CTRL-I08";

export const COMPATIBILITY_STATUS = Object.freeze({
  SUPPORTED_BY_DOCUMENTATION: "SUPPORTED_BY_DOCUMENTATION",
  TESTED_IN_REAL_BROWSER: "TESTED_IN_REAL_BROWSER",
  UNSUPPORTED: "UNSUPPORTED",
});

export const CONTROL_STATE = Object.freeze({
  PLANNED: "PLANNED",
  SPECIFIED: "SPECIFIED",
  IMPLEMENTED_UNVERIFIED: "IMPLEMENTED_UNVERIFIED",
  ENFORCED_VERIFIED: "ENFORCED_VERIFIED",
  NOT_ENFORCEABLE_IN_SCOPE: "NOT_ENFORCEABLE_IN_SCOPE",
});

export const TRUST_MONITOR_BUCKET = Object.freeze({
  ENFORCED_VERIFIED: "ENFORCED_VERIFIED",
  IMPLEMENTED_UNVERIFIED: "IMPLEMENTED_UNVERIFIED",
  SPECIFIED_OR_PLANNED: "SPECIFIED_OR_PLANNED",
  NOT_ENFORCEABLE_IN_SCOPE: "NOT_ENFORCEABLE_IN_SCOPE",
});

export const AUDIT_STATE = Object.freeze({
  FAILED: "FAILED",
  NOT_TESTED: "NOT_TESTED",
  NOT_APPLICABLE: "NOT_APPLICABLE",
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
  [TRUST_MONITOR_BUCKET.ENFORCED_VERIFIED]: Object.freeze({
    state: TRUST_MONITOR_BUCKET.ENFORCED_VERIFIED,
    label_pt_br: "Aplicado e Verificado",
    short_label_pt_br: "Verificado",
    severity: "ok",
    css_class: "arkhe-badge--enforced-verified",
  }),
  [TRUST_MONITOR_BUCKET.IMPLEMENTED_UNVERIFIED]: Object.freeze({
    state: TRUST_MONITOR_BUCKET.IMPLEMENTED_UNVERIFIED,
    label_pt_br: "Implementado (Não Verificado)",
    short_label_pt_br: "Não Verificado",
    severity: "warn",
    css_class: "arkhe-badge--implemented-unverified",
  }),
  [TRUST_MONITOR_BUCKET.SPECIFIED_OR_PLANNED]: Object.freeze({
    state: TRUST_MONITOR_BUCKET.SPECIFIED_OR_PLANNED,
    label_pt_br: "Especificado ou Planejado",
    short_label_pt_br: "Planejado",
    severity: "info",
    css_class: "arkhe-badge--specified-or-planned",
  }),
  [TRUST_MONITOR_BUCKET.NOT_ENFORCEABLE_IN_SCOPE]: Object.freeze({
    state: TRUST_MONITOR_BUCKET.NOT_ENFORCEABLE_IN_SCOPE,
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

const VALID_CONTROL_STATES = new Set(Object.values(CONTROL_STATE));
const LEGACY_CONTROL_STATE_ALIASES = Object.freeze({
  SPECIFIED_OR_PLANNED: CONTROL_STATE.SPECIFIED,
});
const OPTIONAL_AUDIT_STATES = Object.freeze({
  VERIFIED_RUNTIME: "VERIFIED_RUNTIME",
});
const VALID_AUDIT_STATES = new Set([
  ...Object.values(AUDIT_STATE),
  ...Object.values(OPTIONAL_AUDIT_STATES),
]);
const VALID_COMPATIBILITY_STATUSES = new Set(Object.values(COMPATIBILITY_STATUS));
const FORBIDDEN_PERMISSIONS_SET = new Set(FORBIDDEN_EXTENSION_PERMISSIONS);
const ALLOWED_METHODS_SET = new Set(ALLOWED_RUNTIME_VERIFICATION_METHODS);
const FORBIDDEN_METHODS_SET = new Set(FORBIDDEN_VERIFICATION_METHODS);
const EXTENSION_ONLY_LIMIT_ID_SET = new Set(EXTENSION_ONLY_LIMIT_IDS);
const EXTENSION_ONLY_LIMIT_CATEGORY_SET = new Set(EXTENSION_ONLY_LIMIT_CATEGORIES);

const CANONICAL_COUNT_KEYS = Object.freeze([
  TRUST_MONITOR_BUCKET.ENFORCED_VERIFIED,
  TRUST_MONITOR_BUCKET.IMPLEMENTED_UNVERIFIED,
  TRUST_MONITOR_BUCKET.SPECIFIED_OR_PLANNED,
  TRUST_MONITOR_BUCKET.NOT_ENFORCEABLE_IN_SCOPE,
]);

/**
 * Mapeia um control_state canônico de CTRL-BASE-001 para seu bucket segregado
 * no Trust Monitor UI (CTRL-I08), agrupando SPECIFIED e PLANNED em SPECIFIED_OR_PLANNED.
 * @param {string} controlState
 * @returns {string}
 */
function resolveTrustMonitorBucket(controlState) {
  if (
    controlState === CONTROL_STATE.SPECIFIED ||
    controlState === CONTROL_STATE.PLANNED
  ) {
    return TRUST_MONITOR_BUCKET.SPECIFIED_OR_PLANNED;
  }
  return controlState;
}

const EXTENSION_ONLY_LIMITS_TEMPLATE = Object.freeze([
  Object.freeze({
    control_id: "CTRL-EXT-LIMIT-01",
    category: "os_process_isolation",
    title_pt_br: "Isolamento de processo no sistema operacional (SO)",
    description_pt_br:
      "Uma WebExtension executa sob o modelo de sandbox do navegador e não pode criar nem impor isolamento de processo, namespaces ou seccomp no sistema operacional.",
    control_state: CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE,
    audit_state: AUDIT_STATE.EXTERNAL_DEPENDENCY,
    scope_mode: EXECUTION_MODE.EXTENSION_ONLY,
    normative_ref: BASE_CONTROL_ID,
    evidence_hash: null,
    verification_method: null,
    external_dependency_pt_br:
      "Kernel do SO / contêiner endurecido (Firecracker, Landlock, seccomp)",
  }),
  Object.freeze({
    control_id: "CTRL-EXT-LIMIT-02",
    category: "hardware_hsm_custody",
    title_pt_br: "Custódia criptográfica em hardware / HSM",
    description_pt_br:
      "Extensões de navegador não possuem acesso direto a módulos HSM/TPM ou enclaves de hardware para custódia não exportável de chaves privadas.",
    control_state: CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE,
    audit_state: AUDIT_STATE.EXTERNAL_DEPENDENCY,
    scope_mode: EXECUTION_MODE.EXTENSION_ONLY,
    normative_ref: BASE_CONTROL_ID,
    evidence_hash: null,
    verification_method: null,
    external_dependency_pt_br:
      "HSM corporativo, TPM 2.0 ou serviço KMS com atestação de hardware",
  }),
  Object.freeze({
    control_id: "CTRL-EXT-LIMIT-03",
    category: "out_of_browser_egress_blocking",
    title_pt_br: "Bloqueio de egress de rede fora do navegador",
    description_pt_br:
      "Uma extensão não consegue interceptar nem bloquear tráfego de rede originado por processos externos ao navegador ou conexões de sistema operacional.",
    control_state: CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE,
    audit_state: AUDIT_STATE.EXTERNAL_DEPENDENCY,
    scope_mode: EXECUTION_MODE.EXTENSION_ONLY,
    normative_ref: BASE_CONTROL_ID,
    evidence_hash: null,
    verification_method: null,
    external_dependency_pt_br:
      "Firewall de egress do SO, eBPF ou gateway de rede Zero-Trust",
  }),
  Object.freeze({
    control_id: "CTRL-EXT-LIMIT-04",
    category: "corporate_managed_policy_enforcement",
    title_pt_br: "Imposição de política gerenciada corporativa",
    description_pt_br:
      "Uma extensão em modo extension-only não pode impedir a própria remoção, desativação ou alteração de políticas corporativas gerenciadas do navegador.",
    control_state: CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE,
    audit_state: AUDIT_STATE.EXTERNAL_DEPENDENCY,
    scope_mode: EXECUTION_MODE.EXTENSION_ONLY,
    normative_ref: BASE_CONTROL_ID,
    evidence_hash: null,
    verification_method: null,
    external_dependency_pt_br:
      "MDM / GPO / políticas corporativas gerenciadas do navegador",
  }),
  Object.freeze({
    control_id: "CTRL-EXT-LIMIT-05",
    category: "os_kernel_persistence_protection",
    title_pt_br: "Proteção de persistência em nível de SO / kernel",
    description_pt_br:
      "O armazenamento da extensão (chrome.storage / browser.storage) não protege contra adulteração de arquivos no disco por processos privilegiados no SO ou kernel.",
    control_state: CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE,
    audit_state: AUDIT_STATE.EXTERNAL_DEPENDENCY,
    scope_mode: EXECUTION_MODE.EXTENSION_ONLY,
    normative_ref: BASE_CONTROL_ID,
    evidence_hash: null,
    verification_method: null,
    external_dependency_pt_br:
      "Criptografia de disco, dm-verity/IMA e controles de integridade do SO",
  }),
  Object.freeze({
    control_id: "CTRL-EXT-LIMIT-06",
    category: "external_app_exfiltration_prevention",
    title_pt_br: "Prevenção de exfiltração por aplicativos externos",
    description_pt_br:
      "Uma WebExtension não consegue monitorar nem bloquear captura de tela, área de transferência global ou leitura de dados por aplicativos externos ao navegador.",
    control_state: CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE,
    audit_state: AUDIT_STATE.EXTERNAL_DEPENDENCY,
    scope_mode: EXECUTION_MODE.EXTENSION_ONLY,
    normative_ref: BASE_CONTROL_ID,
    evidence_hash: null,
    verification_method: null,
    external_dependency_pt_br:
      "DLP de endpoint, EDR e isolamento de sessão do sistema operacional",
  }),
]);

/**
 * @param {unknown} value
 * @returns {boolean}
 */
function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * @param {unknown} value
 * @returns {boolean}
 */
function isValidSha256Hex(value) {
  return (
    typeof value === "string" &&
    /^[a-f0-9]{64}$/i.test(value) &&
    !/^0{64}$/.test(value)
  );
}

/**
 * @param {string} perm
 * @returns {boolean}
 */
function isBroadHostPattern(perm) {
  if (typeof perm !== "string") return true;
  const trimmed = perm.trim();
  if (FORBIDDEN_PERMISSIONS_SET.has(trimmed)) return true;
  if (/^(https?|ws|wss|\*):\/\/\*(\/.*)?$/i.test(trimmed)) return true;
  if (trimmed === "<all_urls>") return true;
  return false;
}

/**
 * @template T
 * @param {T} obj
 * @returns {T}
 */
function deepFreeze(obj) {
  if (obj === null || typeof obj !== "object") return obj;
  Object.freeze(obj);
  for (const key of Object.keys(obj)) {
    deepFreeze(obj[key]);
  }
  return obj;
}

/**
 * Escapa caracteres críticos para HTML/atributos prevenindo XSS.
 * @param {unknown} value
 * @returns {string}
 */
function escapeHtml(value) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;")
    .replaceAll("`", "&#96;");
}

/**
 * Constrói metadados normativos comuns aos manifestos WebExtensions.
 * @param {object} options
 * @param {"chromium" | "gecko"} targetFamily
 * @param {string[]} supportedBrowsers
 * @returns {object}
 */
function buildArkheMetadata(options, targetFamily, supportedBrowsers) {
  const compatibilityStatus =
    options.compatibilityStatus ?? COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION;
  const realBrowserVerified = Boolean(options.realBrowserVerified);
  const browserExecutionEvidenceHash =
    options.browserExecutionEvidenceHash ?? null;

  return {
    contract_id: CONTRACT_ID,
    normative_controls: [BASE_CONTROL_ID, TRUST_MONITOR_CONTROL_ID],
    target_family: targetFamily,
    supported_browsers: [...supportedBrowsers],
    execution_mode: EXECUTION_MODE.EXTENSION_ONLY,
    compatibility_status: compatibilityStatus,
    real_browser_verified: realBrowserVerified,
    browser_execution_evidence_hash: browserExecutionEvidenceHash,
  };
}

/**
 * Gera manifesto WebExtensions MV3 para navegadores Chromium (Chrome/Edge/Opera).
 * @param {object} [options]
 * @returns {object}
 */
export function buildChromeMv3Manifest(options = {}) {
  if (!isPlainObject(options)) {
    throw new ManifestValidationError(
      "FAIL_CLOSED: opções do manifesto Chromium devem ser um objeto.",
    );
  }

  const workerPath = options.serviceWorkerPath ?? "background/service_worker.js";
  const popupPath = options.popupPath ?? "ui/trust_monitor.html";
  const permissions = options.permissions
    ? [...options.permissions]
    : [...MINIMAL_EXTENSION_PERMISSIONS];
  const hostPermissions = options.hostPermissions
    ? [...options.hostPermissions]
    : [];

  const manifest = {
    manifest_version: 3,
    name: options.name ?? "Arkhe AGI Browser — Monitor de Confiança",
    version: options.version ?? "0.1.0",
    description:
      options.description ??
      "Extensão governada do Arkhe AGI Browser com permissões mínimas e Monitor de Confiança.",
    permissions,
    host_permissions: hostPermissions,
    background: {
      service_worker: workerPath,
      type: "module",
    },
    action: {
      default_title: "Arkhe AGI Browser — Monitor de Confiança",
      default_popup: popupPath,
    },
    content_security_policy: {
      extension_pages:
        options.extensionPagesCsp ??
        "script-src 'self'; object-src 'none'; base-uri 'none';",
    },
    x_arkhe_metadata: buildArkheMetadata(options, "chromium", [
      "chrome",
      "edge",
      "opera",
    ]),
  };

  validateExtensionManifest(manifest, { target: "chromium" });
  return manifest;
}

/**
 * Gera manifesto WebExtensions MV3 compatível com Firefox Gecko.
 * @param {object} [options]
 * @returns {object}
 */
export function buildFirefoxWebExtManifest(options = {}) {
  if (!isPlainObject(options)) {
    throw new ManifestValidationError(
      "FAIL_CLOSED: opções do manifesto Firefox devem ser um objeto.",
    );
  }

  const workerPath = options.serviceWorkerPath ?? "background/service_worker.js";
  const popupPath = options.popupPath ?? "ui/trust_monitor.html";
  const permissions = options.permissions
    ? [...options.permissions]
    : [...MINIMAL_EXTENSION_PERMISSIONS];
  const hostPermissions = options.hostPermissions
    ? [...options.hostPermissions]
    : [];

  const manifest = {
    manifest_version: 3,
    name: options.name ?? "Arkhe AGI Browser — Monitor de Confiança",
    version: options.version ?? "0.1.0",
    description:
      options.description ??
      "Extensão governada do Arkhe AGI Browser com permissões mínimas e Monitor de Confiança.",
    permissions,
    host_permissions: hostPermissions,
    background: {
      scripts: [workerPath],
      service_worker: workerPath,
      type: "module",
    },
    browser_specific_settings: {
      gecko: {
        id: options.geckoId ?? "arkhe-agi-browser@arkhe.network",
        strict_min_version: options.geckoMinVersion ?? "121.0",
      },
    },
    action: {
      default_title: "Arkhe AGI Browser — Monitor de Confiança",
      default_popup: popupPath,
    },
    content_security_policy: {
      extension_pages:
        options.extensionPagesCsp ??
        "script-src 'self'; object-src 'none'; base-uri 'none';",
    },
    x_arkhe_metadata: buildArkheMetadata(options, "gecko", ["firefox"]),
  };

  validateExtensionManifest(manifest, { target: "firefox" });
  return manifest;
}

/**
 * Valida fail-closed um manifesto WebExtensions MV3 (Chromium ou Firefox).
 * @param {object} manifest
 * @param {object} [options]
 * @returns {object}
 */
export function validateExtensionManifest(manifest, options = {}) {
  const throwOnError = options.throwOnError !== false;
  const errors = [];

  if (!isPlainObject(manifest)) {
    const err = new ManifestValidationError(
      "FAIL_CLOSED: manifesto inválido (esperado objeto não nulo).",
      "FAIL_CLOSED:INVALID_MANIFEST",
      ["manifest must be a plain object"],
    );
    if (throwOnError) throw err;
    return { valid: false, target: options.target ?? "unknown", errors: err.details };
  }

  const inferredTarget = manifest.browser_specific_settings?.gecko
    ? "firefox"
    : "chromium";
  const rawTarget = String(options.target ?? inferredTarget).toLowerCase();
  const target =
    rawTarget === "firefox" || rawTarget === "gecko" ? "firefox" : "chromium";

  if (manifest.manifest_version !== 3) {
    errors.push("manifest_version deve ser estritamente 3 (MV3).");
  }

  if (typeof manifest.name !== "string" || manifest.name.trim().length === 0) {
    errors.push("name deve ser uma string não vazia.");
  }

  if (
    typeof manifest.version !== "string" ||
    !/^\d+\.\d+\.\d+(\.\d+)?$/.test(manifest.version)
  ) {
    errors.push("version deve seguir formato semântico numérico válido (ex.: 0.1.0).");
  }

  // Validação de permissões mínimas e bloqueio de permissões amplas/perigosas
  if (!Array.isArray(manifest.permissions)) {
    errors.push("permissions deve ser um array.");
  } else {
    for (const perm of manifest.permissions) {
      if (typeof perm !== "string" || perm.trim().length === 0) {
        errors.push("permissions contém entrada inválida não-string.");
        continue;
      }
      if (isBroadHostPattern(perm)) {
        errors.push(`Permissão proibida em modo extension_only: ${perm}`);
      }
    }
    for (const requiredPerm of MINIMAL_EXTENSION_PERMISSIONS) {
      if (!manifest.permissions.includes(requiredPerm)) {
        errors.push(`Permissão mínima obrigatória ausente: ${requiredPerm}`);
      }
    }
  }

  for (const field of [
    "optional_permissions",
    "host_permissions",
    "optional_host_permissions",
  ]) {
    if (manifest[field] !== undefined) {
      if (!Array.isArray(manifest[field])) {
        errors.push(`${field} deve ser um array quando presente.`);
      } else {
        for (const entry of manifest[field]) {
          if (typeof entry !== "string" || isBroadHostPattern(entry)) {
            errors.push(`Permissão ampla/proibida em ${field}: ${String(entry)}`);
          }
        }
      }
    }
  }

  // CSP segura em extension_pages
  const extensionPagesCsp = manifest.content_security_policy?.extension_pages;
  if (typeof extensionPagesCsp === "string") {
    if (/unsafe-eval|unsafe-inline/i.test(extensionPagesCsp)) {
      errors.push(
        "content_security_policy.extension_pages não pode conter unsafe-eval nem unsafe-inline.",
      );
    }
  }

  // Requisitos específicos por família de navegador
  if (target === "chromium") {
    const sw = manifest.background?.service_worker;
    if (typeof sw !== "string" || sw.trim().length === 0) {
      errors.push("Manifesto Chromium MV3 exige background.service_worker não vazio.");
    }
  } else {
    const gecko = manifest.browser_specific_settings?.gecko;
    if (!isPlainObject(gecko)) {
      errors.push("Manifesto Firefox exige browser_specific_settings.gecko.");
    } else {
      if (
        typeof gecko.id !== "string" ||
        gecko.id.trim().length === 0 ||
        (!gecko.id.includes("@") && !/^\{[0-9a-f-]{36}\}$/i.test(gecko.id))
      ) {
        errors.push(
          "browser_specific_settings.gecko.id deve ser um identificador Gecko válido.",
        );
      }
      if (
        typeof gecko.strict_min_version !== "string" ||
        gecko.strict_min_version.trim().length === 0
      ) {
        errors.push(
          "browser_specific_settings.gecko.strict_min_version é obrigatório.",
        );
      }
    }

    const hasScripts =
      Array.isArray(manifest.background?.scripts) &&
      manifest.background.scripts.length > 0 &&
      manifest.background.scripts.every(
        (s) => typeof s === "string" && s.trim().length > 0,
      );
    const hasServiceWorker =
      typeof manifest.background?.service_worker === "string" &&
      manifest.background.service_worker.trim().length > 0;
    if (!hasScripts && !hasServiceWorker) {
      errors.push(
        "Manifesto Firefox MV3 exige background.scripts ou background.service_worker compatível.",
      );
    }
  }

  // Metadados de compatibilidade (proíbe alegar TESTED sem evidência verificada real)
  const meta = manifest.x_arkhe_metadata;
  if (!isPlainObject(meta)) {
    errors.push("x_arkhe_metadata é obrigatório para rastreabilidade normativa.");
  } else {
    const status = meta.compatibility_status;
    if (typeof status !== "string" || status.trim().length === 0) {
      errors.push("x_arkhe_metadata.compatibility_status é obrigatório.");
    } else {
      const claimsTested =
        status === "TESTED" ||
        status === COMPATIBILITY_STATUS.TESTED_IN_REAL_BROWSER ||
        /TESTED/i.test(status);

      if (claimsTested) {
        if (
          meta.real_browser_verified !== true ||
          !isValidSha256Hex(meta.browser_execution_evidence_hash)
        ) {
          errors.push(
            `compatibility_status="${status}" proibido sem real_browser_verified=true e browser_execution_evidence_hash SHA-256 válido.`,
          );
        }
      }

      if (!VALID_COMPATIBILITY_STATUSES.has(status)) {
        errors.push(
          `compatibility_status inválido: "${status}". Valores permitidos: ${[
            ...VALID_COMPATIBILITY_STATUSES,
          ].join(", ")}.`,
        );
      }
    }
  }

  if (errors.length > 0) {
    if (throwOnError) {
      throw new ManifestValidationError(
        `FAIL_CLOSED: manifesto WebExtensions inválido (${errors.join(" | ")})`,
        "FAIL_CLOSED:INVALID_MANIFEST",
        errors,
      );
    }
    return { valid: false, target, errors };
  }

  return Object.freeze({
    valid: true,
    target,
    compatibility_status: manifest.x_arkhe_metadata.compatibility_status,
    permissions: Object.freeze([...manifest.permissions]),
    errors: Object.freeze([]),
  });
}

/**
 * Retorna os 6 controles travados como NOT_ENFORCEABLE_IN_SCOPE / EXTERNAL_DEPENDENCY
 * no modo extension_only (CTRL-BASE-001).
 * @returns {readonly object[]}
 */
export function getExtensionOnlyLimits() {
  return deepFreeze(EXTENSION_ONLY_LIMITS_TEMPLATE.map((item) => ({ ...item })));
}

/**
 * Valida fail-closed que nenhum dos 6 limites extension-only foi promovido indevidamente.
 * @param {object[]} records
 * @param {object} [options]
 * @returns {object}
 */
export function assertExtensionScopeTruth(records, options = {}) {
  if (!Array.isArray(records)) {
    throw new ExtensionScopeViolationError(
      "FAIL_CLOSED: records deve ser um array de ControlRecord.",
    );
  }

  const mode = options.mode ?? EXECUTION_MODE.EXTENSION_ONLY;

  for (const record of records) {
    if (!isPlainObject(record)) {
      throw new ExtensionScopeViolationError(
        "FAIL_CLOSED: ControlRecord inválido (esperado objeto não nulo).",
      );
    }

    const isExtensionOnlyLimit =
      EXTENSION_ONLY_LIMIT_ID_SET.has(record.control_id) ||
      EXTENSION_ONLY_LIMIT_CATEGORY_SET.has(record.category);

    if (mode === EXECUTION_MODE.EXTENSION_ONLY && isExtensionOnlyLimit) {
      if (record.control_state !== CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE) {
        throw new ExtensionScopeViolationError(
          `FAIL_CLOSED: controle ${record.control_id ?? record.category} não pode ser promovido para "${record.control_state}" em modo extension_only (CTRL-BASE-001 exige NOT_ENFORCEABLE_IN_SCOPE).`,
          String(record.control_id ?? ""),
        );
      }

      if (record.audit_state !== AUDIT_STATE.EXTERNAL_DEPENDENCY) {
        throw new ExtensionScopeViolationError(
          `FAIL_CLOSED: controle ${record.control_id ?? record.category} em modo extension_only exige audit_state="EXTERNAL_DEPENDENCY" (recebido "${record.audit_state}").`,
          String(record.control_id ?? ""),
        );
      }
    }
  }

  return Object.freeze({
    ok: true,
    mode,
    checked_count: records.length,
    locked_limit_ids: EXTENSION_ONLY_LIMIT_IDS,
  });
}

/**
 * Valida evidência de um ControlRecord conforme CTRL-I02..I04.
 * Rejeita fail-closed qualquer ENFORCED_VERIFIED sem SHA-256 válido ou
 * com verification_method documental/mock/estático.
 * @param {object} record
 * @returns {object}
 */
export function validateControlRecordEvidence(record) {
  if (!isPlainObject(record)) {
    throw new TrustMonitorValidationError(
      "FAIL_CLOSED: ControlRecord deve ser um objeto não nulo.",
      "FAIL_CLOSED:INVALID_RECORD",
    );
  }

  if (
    typeof record.control_id !== "string" ||
    record.control_id.trim().length === 0
  ) {
    throw new TrustMonitorValidationError(
      "FAIL_CLOSED: ControlRecord exige control_id não vazio.",
      "FAIL_CLOSED:INVALID_RECORD",
    );
  }

  const rawState = record.control_state;
  const state = Object.prototype.hasOwnProperty.call(
    LEGACY_CONTROL_STATE_ALIASES,
    rawState,
  )
    ? LEGACY_CONTROL_STATE_ALIASES[rawState]
    : rawState;

  if (!VALID_CONTROL_STATES.has(state)) {
    throw new TrustMonitorValidationError(
      `FAIL_CLOSED: control_state inválido "${String(rawState)}" em ${record.control_id}.`,
      "FAIL_CLOSED:INVALID_CONTROL_STATE",
      record.control_id,
    );
  }

  const hasAuditState =
    record.audit_state !== undefined && record.audit_state !== null;
  if (hasAuditState && !VALID_AUDIT_STATES.has(record.audit_state)) {
    throw new TrustMonitorValidationError(
      `FAIL_CLOSED: audit_state inválido "${String(record.audit_state)}" em ${record.control_id}.`,
      "FAIL_CLOSED:INVALID_AUDIT_STATE",
      record.control_id,
    );
  }

  if (state === CONTROL_STATE.ENFORCED_VERIFIED) {
    if (!isValidSha256Hex(record.evidence_hash)) {
      throw new TrustMonitorValidationError(
        `FAIL_CLOSED: controle ${record.control_id} declarado ENFORCED_VERIFIED sem evidence_hash SHA-256 válido (CTRL-I02).`,
        "FAIL_CLOSED:MISSING_OR_INVALID_EVIDENCE_HASH",
        record.control_id,
      );
    }

    if (
      typeof record.verification_method !== "string" ||
      record.verification_method.trim().length === 0
    ) {
      throw new TrustMonitorValidationError(
        `FAIL_CLOSED: controle ${record.control_id} declarado ENFORCED_VERIFIED sem verification_method válido (CTRL-I03).`,
        "FAIL_CLOSED:INVALID_VERIFICATION_METHOD",
        record.control_id,
      );
    }

    const normalizedMethod = record.verification_method.trim().toUpperCase();
    const isForbiddenKeyword =
      FORBIDDEN_METHODS_SET.has(normalizedMethod) ||
      /(DOC|MOCK|STATIC|MANUAL|SELF_ATTEST|STUB|FAKE)/i.test(normalizedMethod);

    if (isForbiddenKeyword || !ALLOWED_METHODS_SET.has(normalizedMethod)) {
      throw new TrustMonitorValidationError(
        `FAIL_CLOSED: controle ${record.control_id} não pode ser ENFORCED_VERIFIED com verification_method="${record.verification_method}" (método documental, mock ou estático proibido por CTRL-I03/I04).`,
        "FAIL_CLOSED:FORBIDDEN_VERIFICATION_METHOD",
        record.control_id,
      );
    }

    if (
      hasAuditState &&
      (record.audit_state === AUDIT_STATE.FAILED ||
        record.audit_state === AUDIT_STATE.NOT_TESTED)
    ) {
      throw new TrustMonitorValidationError(
        `FAIL_CLOSED: controle ${record.control_id} em ENFORCED_VERIFIED não pode ter audit_state="${record.audit_state}" (CTRL-BASE-001).`,
        "FAIL_CLOSED:INVALID_AUDIT_STATE",
        record.control_id,
      );
    }
  } else if (
    hasAuditState &&
    record.audit_state === OPTIONAL_AUDIT_STATES.VERIFIED_RUNTIME
  ) {
    throw new TrustMonitorValidationError(
      `FAIL_CLOSED: controle ${record.control_id} em ${state} não pode declarar audit_state="VERIFIED_RUNTIME".`,
      "FAIL_CLOSED:INVALID_AUDIT_STATE",
      record.control_id,
    );
  }

  const resolvedAuditState = hasAuditState
    ? record.audit_state
    : state === CONTROL_STATE.ENFORCED_VERIFIED
      ? null
      : state === CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE
        ? AUDIT_STATE.EXTERNAL_DEPENDENCY
        : AUDIT_STATE.NOT_TESTED;

  const normalized = {
    control_id: record.control_id.trim(),
    category: record.category ?? "general",
    title_pt_br: String(record.title_pt_br ?? record.title ?? record.control_id),
    description_pt_br: String(
      record.description_pt_br ?? record.description ?? "",
    ),
    control_state: state,
    audit_state: resolvedAuditState,
    evidence_hash: record.evidence_hash ?? null,
    verification_method: record.verification_method ?? null,
    normative_ref: record.normative_ref ?? CONTRACT_ID,
    external_dependency_pt_br: record.external_dependency_pt_br ?? null,
  };

  if (record.enforcement_layer !== undefined) {
    normalized.enforcement_layer = record.enforcement_layer;
  }
  if (record.code_location !== undefined) {
    normalized.code_location = record.code_location;
  }
  if (record.verified_at !== undefined) {
    normalized.verified_at = record.verified_at;
  }
  if (record.limitations !== undefined) {
    normalized.limitations = Array.isArray(record.limitations)
      ? [...record.limitations]
      : record.limitations;
  }

  return deepFreeze(normalized);
}

/**
 * Constrói snapshot auditável do Trust Monitor UI (CTRL-I08) com contagens
 * estritamente separadas e badges tipados em pt-BR.
 * @param {object[]} records
 * @param {object} [options]
 * @returns {object}
 */
export function buildTrustMonitorSnapshot(records, options = {}) {
  const mode = options.mode ?? EXECUTION_MODE.EXTENSION_ONLY;
  const includeDefaultExtensionLimits =
    options.includeDefaultExtensionLimits !== false;

  // 1. Rejeita fail-closed qualquer violação de escopo extension-only (CTRL-BASE-001)
  assertExtensionScopeTruth(records, { mode });

  // 2. Valida unicidade e evidência criptográfica/runtime de cada registro (CTRL-I02..I04)
  const seenIds = new Set();
  const validated = [];
  for (const rawRecord of records) {
    const normalized = validateControlRecordEvidence(rawRecord);
    if (seenIds.has(normalized.control_id)) {
      throw new TrustMonitorValidationError(
        `FAIL_CLOSED: control_id duplicado detectado: ${normalized.control_id}.`,
        "FAIL_CLOSED:DUPLICATE_CONTROL_ID",
        normalized.control_id,
      );
    }
    seenIds.add(normalized.control_id);
    validated.push(normalized);
  }

  // 3. Garante presença explícita dos 6 limites extension_only quando em modo extension_only
  const defaultLimits = getExtensionOnlyLimits();
  if (mode === EXECUTION_MODE.EXTENSION_ONLY && includeDefaultExtensionLimits) {
    for (const limit of defaultLimits) {
      if (!seenIds.has(limit.control_id)) {
        seenIds.add(limit.control_id);
        validated.push(validateControlRecordEvidence(limit));
      }
    }
  }

  // 4. Agrupamento e contagens estritamente separadas (PROIBIDO campo agregado misto)
  const sections = {
    [TRUST_MONITOR_BUCKET.ENFORCED_VERIFIED]: [],
    [TRUST_MONITOR_BUCKET.IMPLEMENTED_UNVERIFIED]: [],
    [TRUST_MONITOR_BUCKET.SPECIFIED_OR_PLANNED]: [],
    [TRUST_MONITOR_BUCKET.NOT_ENFORCEABLE_IN_SCOPE]: [],
  };

  for (const item of validated) {
    const bucket = resolveTrustMonitorBucket(item.control_state);
    sections[bucket].push(item);
  }

  const counts = {
    [TRUST_MONITOR_BUCKET.ENFORCED_VERIFIED]:
      sections[TRUST_MONITOR_BUCKET.ENFORCED_VERIFIED].length,
    [TRUST_MONITOR_BUCKET.IMPLEMENTED_UNVERIFIED]:
      sections[TRUST_MONITOR_BUCKET.IMPLEMENTED_UNVERIFIED].length,
    [TRUST_MONITOR_BUCKET.SPECIFIED_OR_PLANNED]:
      sections[TRUST_MONITOR_BUCKET.SPECIFIED_OR_PLANNED].length,
    [TRUST_MONITOR_BUCKET.NOT_ENFORCEABLE_IN_SCOPE]:
      sections[TRUST_MONITOR_BUCKET.NOT_ENFORCEABLE_IN_SCOPE].length,
  };

  const badges = CANONICAL_COUNT_KEYS.map((state) => ({
    ...TRUST_MONITOR_BADGE_META[state],
    count: counts[state],
  }));

  const extensionOnlyLimits = sections[
    TRUST_MONITOR_BUCKET.NOT_ENFORCEABLE_IN_SCOPE
  ].filter((item) => EXTENSION_ONLY_LIMIT_ID_SET.has(item.control_id));

  const canonicalPayload = {
    contract_id: CONTRACT_ID,
    control_id: TRUST_MONITOR_CONTROL_ID,
    normative_ref: BASE_CONTROL_ID,
    locale: "pt-BR",
    execution_mode: mode,
    counts,
    badges,
    sections,
    extension_only_limits: extensionOnlyLimits,
  };

  const snapshotSha256 = createHash("sha256")
    .update(JSON.stringify(canonicalPayload))
    .digest("hex");

  return deepFreeze({
    ...canonicalPayload,
    snapshot_sha256: snapshotSha256,
  });
}

/**
 * Renderiza uma seção individual de controles para um estado específico.
 * @param {string} state
 * @param {object[]} items
 * @param {object} badge
 * @returns {string}
 */
function renderStateSectionHtml(state, items, badge) {
  const safeState = escapeHtml(state);
  const safeLabel = escapeHtml(badge.label_pt_br);
  const safeCss = escapeHtml(badge.css_class);
  const count = Number(badge.count) || 0;

  const listItemsHtml =
    items.length === 0
      ? `<li class="arkhe-empty">Nenhum controle registrado neste estado.</li>`
      : items
          .map((item) => {
            const safeId = escapeHtml(item.control_id);
            const safeItemState = escapeHtml(item.control_state);
            const safeTitle = escapeHtml(item.title_pt_br);
            const safeDesc = escapeHtml(item.description_pt_br);
            const auditTag = item.audit_state
              ? `<span class="arkhe-audit-tag">${escapeHtml(item.audit_state)}</span>`
              : "";
            const evidenceLine = item.evidence_hash
              ? `<div class="arkhe-meta"><strong>SHA-256:</strong> <code>${escapeHtml(item.evidence_hash)}</code> · <strong>Método:</strong> <code>${escapeHtml(item.verification_method)}</code></div>`
              : "";
            const extDepLine = item.external_dependency_pt_br
              ? `<div class="arkhe-meta"><strong>Dependência externa:</strong> ${escapeHtml(item.external_dependency_pt_br)}</div>`
              : "";
            return `<li class="arkhe-control-item" data-control-id="${safeId}" data-control-state="${safeItemState}">
              <div class="arkhe-control-header">
                <code class="arkhe-control-id">${safeId}</code>
                <span class="arkhe-control-title">${safeTitle}</span>
                ${auditTag}
              </div>
              ${safeDesc ? `<p class="arkhe-control-desc">${safeDesc}</p>` : ""}
              ${evidenceLine}
              ${extDepLine}
            </li>`;
          })
          .join("\n");

  return `<section class="arkhe-section" data-control-state="${safeState}" aria-labelledby="heading-${safeState}">
    <header class="arkhe-section-header">
      <h2 id="heading-${safeState}">${safeLabel}</h2>
      <span class="arkhe-badge ${safeCss}" data-badge-state="${safeState}">${safeLabel}: ${count}</span>
    </header>
    <ul class="arkhe-control-list">
      ${listItemsHtml}
    </ul>
  </section>`;
}

/**
 * Renderiza HTML seguro (anti-XSS, <html lang="pt-BR">) para o Trust Monitor UI.
 * @param {object} snapshot
 * @returns {string}
 */
export function renderTrustMonitorHtml(snapshot) {
  if (
    !isPlainObject(snapshot) ||
    !isPlainObject(snapshot.counts) ||
    !isPlainObject(snapshot.sections) ||
    !Array.isArray(snapshot.badges)
  ) {
    throw new TrustMonitorValidationError(
      "FAIL_CLOSED: snapshot inválido para renderização do Trust Monitor UI.",
      "FAIL_CLOSED:INVALID_SNAPSHOT",
    );
  }

  // Garante separação estrita das 4 chaves de contagem (sem agregados proibidos)
  const countKeys = Object.keys(snapshot.counts);
  const hasOnlyCanonicalKeys =
    countKeys.length === CANONICAL_COUNT_KEYS.length &&
    CANONICAL_COUNT_KEYS.every((k) => countKeys.includes(k));
  if (!hasOnlyCanonicalKeys) {
    throw new TrustMonitorValidationError(
      "FAIL_CLOSED: snapshot.counts deve conter exatamente os 4 estados canônicos sem campos agregados (CTRL-I08).",
      "FAIL_CLOSED:INVALID_SNAPSHOT_COUNTS",
    );
  }

  const badgeByState = new Map();
  for (const badge of snapshot.badges) {
    if (isPlainObject(badge) && typeof badge.state === "string") {
      badgeByState.set(badge.state, badge);
    }
  }

  const badgesSummaryHtml = CANONICAL_COUNT_KEYS.map((state) => {
    const badge = badgeByState.get(state) ?? {
      ...TRUST_MONITOR_BADGE_META[state],
      count: snapshot.counts[state],
    };
    return `<div class="arkhe-summary-card ${escapeHtml(badge.css_class)}" data-summary-state="${escapeHtml(state)}">
      <span class="arkhe-summary-label">${escapeHtml(badge.label_pt_br)}</span>
      <strong class="arkhe-summary-count">${Number(snapshot.counts[state]) || 0}</strong>
    </div>`;
  }).join("\n");

  const sectionsHtml = CANONICAL_COUNT_KEYS.map((state) => {
    const badge = badgeByState.get(state) ?? {
      ...TRUST_MONITOR_BADGE_META[state],
      count: snapshot.counts[state],
    };
    const items = Array.isArray(snapshot.sections[state])
      ? snapshot.sections[state]
      : [];
    return renderStateSectionHtml(state, items, badge);
  }).join("\n");

  const platformCapabilities = Array.isArray(snapshot.platform_capabilities)
    ? snapshot.platform_capabilities
    : [];
  const platformCapabilitiesHtml =
    platformCapabilities.length > 0
      ? `<section class="arkhe-section" data-section="platform-capabilities" aria-labelledby="heading-platform-capabilities">
    <header class="arkhe-section-header">
      <h2 id="heading-platform-capabilities">Capacidades de Plataforma (ABSC-I21..I24)</h2>
      <span class="arkhe-badge" data-badge-section="platform-capabilities">Registradas: ${platformCapabilities.length}</span>
    </header>
    <ul class="arkhe-control-list">
      ${platformCapabilities
        .map((cap) => {
          const safeCapId = escapeHtml(cap.capability_id ?? "");
          const safeAssurance = escapeHtml(cap.assurance_level ?? "");
          const safeBrowser = escapeHtml(
            `${cap.browser_name ?? ""} ${cap.browser_version ?? ""} (MV${cap.manifest_version ?? ""})`.trim(),
          );
          const limitationsText = Array.isArray(cap.limitations)
            ? cap.limitations.map((item) => String(item)).join("; ")
            : String(cap.limitations ?? "");
          const artifactHash = cap.verification_artifact?.artifact_sha256;
          const artifactMethod = cap.verification_artifact?.verification_method;
          const artifactLine = artifactHash
            ? `<div class="arkhe-meta"><strong>SHA-256:</strong> <code>${escapeHtml(artifactHash)}</code> · <strong>Método:</strong> <code>${escapeHtml(artifactMethod ?? "")}</code></div>`
            : "";
          return `<li class="arkhe-control-item" data-capability-id="${safeCapId}" data-assurance-level="${safeAssurance}">
              <div class="arkhe-control-header">
                <code class="arkhe-control-id">${safeCapId}</code>
                <span class="arkhe-control-title">${safeBrowser}</span>
                <span class="arkhe-audit-tag">${safeAssurance}</span>
              </div>
              ${limitationsText ? `<p class="arkhe-control-desc">${escapeHtml(limitationsText)}</p>` : ""}
              ${artifactLine}
            </li>`;
        })
        .join("\n")}
    </ul>
  </section>`
      : "";

  const safeContract = escapeHtml(snapshot.contract_id ?? CONTRACT_ID);
  const safeMode = escapeHtml(
    snapshot.execution_mode ?? EXECUTION_MODE.EXTENSION_ONLY,
  );
  const safeHash = escapeHtml(snapshot.snapshot_sha256 ?? "");

  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
  <title>Arkhe AGI Browser — Monitor de Confiança (${safeContract})</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0d1117;
      --surface: #161b22;
      --border: #30363d;
      --text: #e6edf3;
      --muted: #8b949e;
      --ok: #2ea043;
      --warn: #d29922;
      --info: #388bfd;
      --limit: #f85149;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 24px;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    .arkhe-container { max-width: 960px; margin: 0 auto; }
    .arkhe-header {
      border-bottom: 1px solid var(--border);
      padding-bottom: 16px;
      margin-bottom: 20px;
    }
    .arkhe-header h1 { margin: 0 0 6px 0; font-size: 1.4rem; }
    .arkhe-subtitle { margin: 0; color: var(--muted); font-size: 0.9rem; }
    .arkhe-notice {
      background: #1c2128;
      border-left: 4px solid var(--limit);
      padding: 12px 16px;
      border-radius: 6px;
      margin-bottom: 20px;
      font-size: 0.9rem;
    }
    .arkhe-summary-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 12px;
      margin-bottom: 24px;
    }
    .arkhe-summary-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .arkhe-summary-label { font-size: 0.82rem; color: var(--muted); }
    .arkhe-summary-count { font-size: 1.6rem; }
    .arkhe-badge--enforced-verified { border-top: 3px solid var(--ok); }
    .arkhe-badge--implemented-unverified { border-top: 3px solid var(--warn); }
    .arkhe-badge--specified-or-planned { border-top: 3px solid var(--info); }
    .arkhe-badge--not-enforceable { border-top: 3px solid var(--limit); }
    .arkhe-section {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 16px;
      margin-bottom: 16px;
    }
    .arkhe-section-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 12px;
    }
    .arkhe-section-header h2 { margin: 0; font-size: 1.05rem; }
    .arkhe-badge {
      font-size: 0.8rem;
      padding: 4px 10px;
      border-radius: 999px;
      background: #21262d;
      border: 1px solid var(--border);
    }
    .arkhe-control-list { list-style: none; padding: 0; margin: 0; display: grid; gap: 10px; }
    .arkhe-control-item {
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 12px;
      background: #0d1117;
    }
    .arkhe-control-header {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }
    .arkhe-control-id {
      background: #21262d;
      padding: 2px 6px;
      border-radius: 4px;
      font-size: 0.82rem;
    }
    .arkhe-control-title { font-weight: 600; }
    .arkhe-audit-tag {
      margin-left: auto;
      font-size: 0.75rem;
      color: var(--muted);
      border: 1px solid var(--border);
      padding: 2px 8px;
      border-radius: 999px;
    }
    .arkhe-control-desc { margin: 8px 0 0 0; font-size: 0.88rem; color: #c9d1d9; }
    .arkhe-meta { margin-top: 6px; font-size: 0.78rem; color: var(--muted); word-break: break-all; }
    .arkhe-empty { color: var(--muted); font-style: italic; font-size: 0.88rem; }
    .arkhe-footer {
      margin-top: 20px;
      font-size: 0.78rem;
      color: var(--muted);
      border-top: 1px solid var(--border);
      padding-top: 12px;
      word-break: break-all;
    }
  </style>
</head>
<body>
  <main class="arkhe-container">
    <header class="arkhe-header">
      <h1>Monitor de Confiança — Arkhe AGI Browser</h1>
      <p class="arkhe-subtitle">Contrato: <code>${safeContract}</code> · Modo: <code>${safeMode}</code> · Controle: <code>CTRL-I08</code></p>
    </header>
    <aside class="arkhe-notice" role="note">
      <strong>Separação Normativa (CTRL-BASE-001):</strong> Controles <em>Especificados ou Planejados</em> e <em>Implementados (Não Verificados)</em> nunca são agregados a controles <em>Aplicados e Verificados</em>. Os 6 limites de escopo <code>extension_only</code> permanecem travados como <code>NOT_ENFORCEABLE_IN_SCOPE</code>.
    </aside>
    <section class="arkhe-summary-grid" aria-label="Resumo separado por estado de controle">
      ${badgesSummaryHtml}
    </section>
    ${sectionsHtml}
    ${platformCapabilitiesHtml}
    <footer class="arkhe-footer">
      Integridade do Snapshot (SHA-256): <code>${safeHash}</code>
    </footer>
  </main>
</body>
</html>`;
}
