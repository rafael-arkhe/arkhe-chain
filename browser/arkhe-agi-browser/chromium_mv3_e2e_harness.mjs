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

import { createHash, randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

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

const FORBIDDEN_PERMISSIONS_SET = new Set(FORBIDDEN_EXTENSION_PERMISSIONS);
const VALID_COMPATIBILITY_STATUSES = new Set(Object.values(COMPATIBILITY_STATUS));
const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(THIS_DIR, "../..");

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
 * Resolve o status de compatibilidade de navegador somente após validação fail-closed
 * de execução real verificada e hash SHA-256 não zerado (CTRL-BASE-001).
 * @param {boolean} realBrowserVerified
 * @param {string | null | undefined} browserExecutionEvidenceHash
 * @returns {string}
 */
export function resolveValidatedCompatibilityStatus(
  realBrowserVerified,
  browserExecutionEvidenceHash,
) {
  if (
    realBrowserVerified === true &&
    isValidSha256Hex(browserExecutionEvidenceHash)
  ) {
    return COMPATIBILITY_STATUS.TESTED_IN_REAL_BROWSER;
  }
  return COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION;
}

/**
 * @param {unknown} perm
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
 * Serialização JSON determinística com chaves ordenadas para cálculo de hash SHA-256.
 * @param {unknown} value
 * @returns {string}
 */
function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
    .join(",")}}`;
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function sha256Canonical(value) {
  return createHash("sha256").update(canonicalJson(value)).digest("hex");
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
 * Constrói o manifesto MV3 mínimo e governado para carregamento em Chromium.
 * @param {object} [options]
 * @returns {object}
 */
export function buildChromiumMv3ExtensionManifest(options = {}) {
  if (!isPlainObject(options)) {
    throw new ChromiumMv3HarnessError(
      "FAIL_CLOSED: opções do manifesto Chromium MV3 devem ser um objeto.",
      "FAIL_CLOSED:INVALID_OPTIONS",
    );
  }

  const serviceWorkerPath =
    options.serviceWorkerPath ?? "background/service_worker.js";
  const popupPath = options.popupPath ?? "ui/trust_monitor.html";
  const permissions = options.permissions
    ? [...options.permissions]
    : [...MINIMAL_EXTENSION_PERMISSIONS];
  const hostPermissions = options.hostPermissions
    ? [...options.hostPermissions]
    : [];
  const compatibilityStatus =
    options.compatibilityStatus ?? COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION;
  const realBrowserVerified = Boolean(options.realBrowserVerified);
  const browserExecutionEvidenceHash =
    options.browserExecutionEvidenceHash ?? null;
  const supportedBrowsers = options.supportedBrowsers
    ? [...options.supportedBrowsers]
    : ["chromium"];

  const manifest = {
    manifest_version: 3,
    name: options.name ?? "Arkhe AGI Browser — Monitor de Confiança",
    version: options.version ?? "0.1.0",
    description:
      options.description ??
      "Extensão governada do Arkhe AGI Browser com permissões mínimas e Monitor de Confiança MV3.",
    permissions,
    host_permissions: hostPermissions,
    background: {
      service_worker: serviceWorkerPath,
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
    x_arkhe_metadata: {
      contract_id: CONTRACT_ID,
      normative_controls: [BASE_CONTROL_ID, TRUST_MONITOR_CONTROL_ID],
      harness_phase: HARNESS_PHASE,
      target_family: "chromium",
      supported_browsers: supportedBrowsers,
      execution_mode: EXECUTION_MODE.EXTENSION_ONLY,
      compatibility_status: compatibilityStatus,
      real_browser_verified: realBrowserVerified,
      browser_execution_evidence_hash: browserExecutionEvidenceHash,
    },
  };

  validateChromiumMv3Manifest(manifest);
  return manifest;
}

/**
 * Valida fail-closed um manifesto Chromium MV3 (permissões mínimas, CSP estrita e metadados).
 * @param {object} manifest
 * @param {object} [options]
 * @returns {object}
 */
export function validateChromiumMv3Manifest(manifest, options = {}) {
  const throwOnError = options.throwOnError !== false;
  const errors = [];

  if (!isPlainObject(manifest)) {
    const err = new ChromiumMv3HarnessError(
      "FAIL_CLOSED: manifesto MV3 inválido (esperado objeto não nulo).",
      "FAIL_CLOSED:INVALID_MANIFEST",
      ["manifest must be a plain object"],
    );
    if (throwOnError) throw err;
    return { valid: false, errors: err.details };
  }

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

  if (!Array.isArray(manifest.permissions)) {
    errors.push("permissions deve ser um array.");
  } else {
    for (const perm of manifest.permissions) {
      if (typeof perm !== "string" || perm.trim().length === 0) {
        errors.push("permissions contém entrada inválida.");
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

  const sw = manifest.background?.service_worker;
  if (typeof sw !== "string" || sw.trim().length === 0) {
    errors.push("Manifesto Chromium MV3 exige background.service_worker não vazio.");
  }

  const extensionPagesCsp = manifest.content_security_policy?.extension_pages;
  if (
    typeof extensionPagesCsp !== "string" ||
    extensionPagesCsp.trim().length === 0
  ) {
    errors.push("content_security_policy.extension_pages é obrigatório.");
  } else if (/unsafe-eval|unsafe-inline/i.test(extensionPagesCsp)) {
    errors.push(
      "content_security_policy.extension_pages não pode conter unsafe-eval nem unsafe-inline.",
    );
  }

  const meta = manifest.x_arkhe_metadata;
  if (!isPlainObject(meta)) {
    errors.push("x_arkhe_metadata é obrigatório para rastreabilidade normativa.");
  } else {
    const status = meta.compatibility_status;
    if (typeof status !== "string" || status.trim().length === 0) {
      errors.push("x_arkhe_metadata.compatibility_status é obrigatório.");
    } else {
      const claimsTested =
        status === EVIDENCE_BADGE.TESTED ||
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
      throw new ChromiumMv3HarnessError(
        `FAIL_CLOSED: manifesto Chromium MV3 inválido (${errors.join(" | ")})`,
        "FAIL_CLOSED:INVALID_MANIFEST",
        errors,
      );
    }
    return { valid: false, errors };
  }

  return Object.freeze({
    valid: true,
    target: "chromium",
    compatibility_status: manifest.x_arkhe_metadata.compatibility_status,
    permissions: Object.freeze([...manifest.permissions]),
    errors: Object.freeze([]),
  });
}

/**
 * Gera o código do Service Worker MV3 da extensão.
 * @returns {string}
 */
function buildServiceWorkerSource() {
  const limitsJson = JSON.stringify(EXTENSION_ONLY_LIMITS, null, 2);
  return `// Arkhe AGI Browser — Service Worker MV3 (Chromium Primeiro)
const CONTRACT_ID = ${JSON.stringify(CONTRACT_ID)};
const HARNESS_PHASE = ${JSON.stringify(HARNESS_PHASE)};
const EXTENSION_ONLY_LIMITS = ${limitsJson};
const VERIFIED_EVIDENCE_BADGE = ${JSON.stringify(EVIDENCE_BADGE.TESTED)};
const VERIFIED_BROWSER_STATUS = ${JSON.stringify(COMPATIBILITY_STATUS.TESTED_IN_REAL_BROWSER)};
const RUNTIME_EVIDENCE_STORAGE_KEY = "arkhe_chromium_runtime_evidence";

const INITIAL_COMPATIBILITY_STATE = Object.freeze({
  chromium: Object.freeze({
    browser: "chromium",
    evidence_status: "SUPPORTED_BY_DOCUMENTATION",
    compatibility_status: "SUPPORTED_BY_DOCUMENTATION",
    real_browser_verified: false,
    browser_execution_evidence_hash: null,
    note_pt_br:
      "Inicializado em SUPPORTED_BY_DOCUMENTATION; promovido somente após evidência SHA-256 verificada em runtime.",
  }),
  firefox: Object.freeze({
    browser: "firefox",
    evidence_status: "SUPPORTED_BY_DOCUMENTATION",
    compatibility_status: "SUPPORTED_BY_DOCUMENTATION",
    real_browser_verified: false,
    browser_execution_evidence_hash: null,
    note_pt_br: "Adiado para o PR seguinte (fase Firefox Gecko).",
  }),
  edge: Object.freeze({
    browser: "edge",
    evidence_status: "SUPPORTED_BY_DOCUMENTATION",
    compatibility_status: "SUPPORTED_BY_DOCUMENTATION",
    real_browser_verified: false,
    browser_execution_evidence_hash: null,
    note_pt_br: "Mantido em SUPPORTED_BY_DOCUMENTATION até validação em navegador real.",
  }),
  opera: Object.freeze({
    browser: "opera",
    evidence_status: "SUPPORTED_BY_DOCUMENTATION",
    compatibility_status: "SUPPORTED_BY_DOCUMENTATION",
    real_browser_verified: false,
    browser_execution_evidence_hash: null,
    note_pt_br: "Mantido em SUPPORTED_BY_DOCUMENTATION até validação em navegador real.",
  }),
});

let chromiumRuntimeEvidence = null;

function isValidSha256Hex(value) {
  return (
    typeof value === "string" &&
    /^[a-f0-9]{64}$/i.test(value) &&
    !/^0{64}$/.test(value)
  );
}

function buildCompatibilitySnapshot(verifiedEvidence) {
  const hasVerifiedEvidence = Boolean(
    verifiedEvidence &&
      verifiedEvidence.real_browser_verified === true &&
      isValidSha256Hex(verifiedEvidence.browser_execution_evidence_hash),
  );
  const chromiumEntry = hasVerifiedEvidence
    ? Object.freeze({
        browser: "chromium",
        evidence_status: VERIFIED_EVIDENCE_BADGE,
        compatibility_status: VERIFIED_BROWSER_STATUS,
        real_browser_verified: true,
        browser_execution_evidence_hash:
          verifiedEvidence.browser_execution_evidence_hash,
        note_pt_br:
          "Validado em Chromium MV3 real via launchPersistentContext (--load-extension) com evidência SHA-256.",
      })
    : INITIAL_COMPATIBILITY_STATE.chromium;

  return {
    browsers: {
      chromium: chromiumEntry,
      firefox: INITIAL_COMPATIBILITY_STATE.firefox,
      edge: INITIAL_COMPATIBILITY_STATE.edge,
      opera: INITIAL_COMPATIBILITY_STATE.opera,
    },
    counts: {
      ENFORCED_VERIFIED: hasVerifiedEvidence ? 1 : 0,
      IMPLEMENTED_UNVERIFIED: hasVerifiedEvidence ? 0 : 1,
      SPECIFIED_OR_PLANNED: 3,
      NOT_ENFORCEABLE_IN_SCOPE: EXTENSION_ONLY_LIMITS.length,
    },
  };
}

async function loadVerifiedChromiumEvidence() {
  if (chromiumRuntimeEvidence) {
    return chromiumRuntimeEvidence;
  }
  const stored = await chrome.storage.local.get([RUNTIME_EVIDENCE_STORAGE_KEY]);
  const candidate = stored[RUNTIME_EVIDENCE_STORAGE_KEY];
  if (
    candidate &&
    candidate.real_browser_verified === true &&
    isValidSha256Hex(candidate.browser_execution_evidence_hash)
  ) {
    chromiumRuntimeEvidence = Object.freeze({
      real_browser_verified: true,
      browser_execution_evidence_hash: candidate.browser_execution_evidence_hash,
    });
    return chromiumRuntimeEvidence;
  }
  return null;
}

chrome.runtime.onInstalled.addListener(async () => {
  await chrome.storage.local.set({
    arkhe_contract_id: CONTRACT_ID,
    arkhe_harness_phase: HARNESS_PHASE,
    arkhe_installed_at: new Date().toISOString(),
  });
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  (async () => {
    if (!message || typeof message !== "object" || typeof message.type !== "string") {
      sendResponse({
        ok: false,
        error: "FAIL_CLOSED:MALFORMED_MESSAGE",
      });
      return;
    }

    if (message.type === "ARKHE_RUNTIME_PING") {
      sendResponse({
        ok: true,
        contract_id: CONTRACT_ID,
        harness_phase: HARNESS_PHASE,
        runtime: "chromium-mv3-service-worker",
        extension_id: chrome.runtime.id,
        storage_api_available: Boolean(chrome.storage && chrome.storage.local),
      });
      return;
    }

    if (message.type === "ARKHE_STORAGE_ROUNDTRIP") {
      if (typeof message.nonce !== "string" || message.nonce.length < 8) {
        sendResponse({
          ok: false,
          error: "FAIL_CLOSED:INVALID_NONCE",
        });
        return;
      }
      const key = "arkhe_e2e_probe_nonce";
      await chrome.storage.local.set({ [key]: message.nonce });
      const stored = await chrome.storage.local.get([key]);
      sendResponse({
        ok: stored[key] === message.nonce,
        echoed_nonce: stored[key] ?? null,
        extension_id: chrome.runtime.id,
      });
      return;
    }

    if (message.type === "ARKHE_PROMOTE_CHROMIUM_EVIDENCE") {
      if (
        message.real_browser_verified !== true ||
        !isValidSha256Hex(message.browser_execution_evidence_hash)
      ) {
        sendResponse({
          ok: false,
          error: "FAIL_CLOSED:INVALID_RUNTIME_EVIDENCE",
        });
        return;
      }
      const verified = Object.freeze({
        real_browser_verified: true,
        browser_execution_evidence_hash: message.browser_execution_evidence_hash,
      });
      chromiumRuntimeEvidence = verified;
      await chrome.storage.local.set({ [RUNTIME_EVIDENCE_STORAGE_KEY]: verified });
      const snapshot = buildCompatibilitySnapshot(verified);
      sendResponse({
        ok: true,
        contract_id: CONTRACT_ID,
        harness_phase: HARNESS_PHASE,
        extension_id: chrome.runtime.id,
        chromium: snapshot.browsers.chromium,
      });
      return;
    }

    if (message.type === "ARKHE_GET_COMPATIBILITY_STATE") {
      const verified = await loadVerifiedChromiumEvidence();
      const snapshot = buildCompatibilitySnapshot(verified);
      sendResponse({
        ok: true,
        contract_id: CONTRACT_ID,
        harness_phase: HARNESS_PHASE,
        extension_id: chrome.runtime.id,
        browsers: snapshot.browsers,
        counts: snapshot.counts,
        extension_only_limits: EXTENSION_ONLY_LIMITS,
      });
      return;
    }

    sendResponse({
      ok: false,
      error: "FAIL_CLOSED:UNKNOWN_MESSAGE_TYPE",
    });
  })().catch((err) => {
    sendResponse({
      ok: false,
      error: "FAIL_CLOSED:INTERNAL_WORKER_ERROR",
      detail: String(err && err.message ? err.message : err),
    });
  });

  return true;
});
`;
}

/**
 * Gera o HTML do Trust Monitor UI em pt-BR (zero scripts inline, CSP estrita MV3).
 * @returns {string}
 */
function buildTrustMonitorPopupHtml() {
  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Arkhe AGI Browser — Monitor de Confiança MV3</title>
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
      padding: 20px;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.45;
    }
    .arkhe-container { max-width: 920px; margin: 0 auto; }
    .arkhe-header {
      border-bottom: 1px solid var(--border);
      padding-bottom: 12px;
      margin-bottom: 16px;
    }
    .arkhe-header h1 { margin: 0 0 6px 0; font-size: 1.35rem; }
    .arkhe-subtitle { margin: 0; color: var(--muted); font-size: 0.88rem; }
    .arkhe-notice {
      background: #1c2128;
      border-left: 4px solid var(--ok);
      padding: 10px 14px;
      border-radius: 6px;
      margin-bottom: 16px;
      font-size: 0.88rem;
    }
    .arkhe-summary-grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 10px;
      margin-bottom: 18px;
    }
    .arkhe-summary-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }
    .arkhe-summary-label { font-size: 0.78rem; color: var(--muted); }
    .arkhe-summary-count { font-size: 1.5rem; }
    .arkhe-card--ok { border-top: 3px solid var(--ok); }
    .arkhe-card--warn { border-top: 3px solid var(--warn); }
    .arkhe-card--info { border-top: 3px solid var(--info); }
    .arkhe-card--limit { border-top: 3px solid var(--limit); }
    .arkhe-panel {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px;
      margin-bottom: 16px;
    }
    .arkhe-panel h2 { margin: 0 0 10px 0; font-size: 1rem; }
    table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
    th, td {
      text-align: left;
      padding: 8px 10px;
      border-bottom: 1px solid var(--border);
    }
    th { color: var(--muted); font-weight: 600; }
    .arkhe-pill {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.76rem;
      font-weight: 600;
      border: 1px solid var(--border);
    }
    .arkhe-pill--tested { background: rgba(46, 160, 67, 0.18); color: #56d364; border-color: var(--ok); }
    .arkhe-pill--doc { background: rgba(56, 139, 253, 0.15); color: #79c0ff; border-color: var(--info); }
    .arkhe-limits { list-style: none; padding: 0; margin: 0; display: grid; gap: 8px; }
    .arkhe-limits li {
      background: #0d1117;
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 8px 10px;
      font-size: 0.85rem;
      display: flex;
      justify-content: space-between;
      gap: 10px;
    }
    .arkhe-footer {
      color: var(--muted);
      font-size: 0.78rem;
      border-top: 1px solid var(--border);
      padding-top: 10px;
    }
  </style>
</head>
<body>
  <main class="arkhe-container">
    <header class="arkhe-header">
      <h1>Monitor de Confiança — Arkhe AGI Browser (MV3)</h1>
      <p class="arkhe-subtitle">
        Contrato: <code id="contract-id">ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1</code>
        · Fase: <code id="harness-phase">CHROMIUM_MV3_FIRST</code>
        · Extensão: <code id="extension-id">aguardando-service-worker</code>
      </p>
    </header>

    <aside class="arkhe-notice" role="status" id="runtime-status">
      Aguardando resposta autenticada do Service Worker MV3...
    </aside>

    <section class="arkhe-summary-grid" aria-label="Contagens separadas por estado de controle">
      <div class="arkhe-summary-card arkhe-card--ok" data-summary-state="ENFORCED_VERIFIED">
        <span class="arkhe-summary-label">Aplicado e Verificado</span>
        <strong class="arkhe-summary-count" id="count-enforced-verified">0</strong>
      </div>
      <div class="arkhe-summary-card arkhe-card--warn" data-summary-state="IMPLEMENTED_UNVERIFIED">
        <span class="arkhe-summary-label">Implementado (Não Verificado)</span>
        <strong class="arkhe-summary-count" id="count-implemented-unverified">0</strong>
      </div>
      <div class="arkhe-summary-card arkhe-card--info" data-summary-state="SPECIFIED_OR_PLANNED">
        <span class="arkhe-summary-label">Especificado ou Planejado</span>
        <strong class="arkhe-summary-count" id="count-specified-or-planned">0</strong>
      </div>
      <div class="arkhe-summary-card arkhe-card--limit" data-summary-state="NOT_ENFORCEABLE_IN_SCOPE">
        <span class="arkhe-summary-label">Não Aplicável no Escopo</span>
        <strong class="arkhe-summary-count" id="count-not-enforceable">0</strong>
      </div>
    </section>

    <section class="arkhe-panel" aria-labelledby="heading-browsers">
      <h2 id="heading-browsers">Matriz de Compatibilidade de Navegadores (Fase Chromium Primeiro)</h2>
      <table>
        <thead>
          <tr>
            <th>Navegador</th>
            <th>Evidência</th>
            <th>Status Normativo</th>
            <th>Observação</th>
          </tr>
        </thead>
        <tbody id="browser-matrix-body"></tbody>
      </table>
    </section>

    <section class="arkhe-panel" aria-labelledby="heading-limits">
      <h2 id="heading-limits">Limites Extension-Only (CTRL-BASE-001 — NOT_ENFORCEABLE_IN_SCOPE)</h2>
      <ul class="arkhe-limits" id="extension-limits-list"></ul>
    </section>

    <footer class="arkhe-footer">
      Separação estrita CTRL-BASE-001 / CTRL-I08: Firefox, Edge e Opera permanecem em <code>SUPPORTED_BY_DOCUMENTATION</code> até validação em navegador real no PR seguinte.
    </footer>
  </main>
  <script type="module" src="./trust_monitor.js"></script>
</body>
</html>
`;
}

/**
 * Gera o script externo do popup MV3 (anti-XSS via textContent, sem inline scripts).
 * @returns {string}
 */
function buildTrustMonitorPopupScript() {
  return `// Arkhe AGI Browser — Trust Monitor UI MV3 (sem innerHTML / sem scripts inline)
function setText(id, value) {
  const el = document.getElementById(id);
  if (el) el.textContent = String(value);
}

async function bootstrapTrustMonitor() {
  const statusEl = document.getElementById("runtime-status");
  try {
    const ping = await chrome.runtime.sendMessage({ type: "ARKHE_RUNTIME_PING" });
    if (!ping || ping.ok !== true) {
      throw new Error("FAIL_CLOSED:SERVICE_WORKER_PING_FAILED");
    }

    const state = await chrome.runtime.sendMessage({
      type: "ARKHE_GET_COMPATIBILITY_STATE",
    });
    if (!state || state.ok !== true) {
      throw new Error("FAIL_CLOSED:COMPATIBILITY_STATE_UNAVAILABLE");
    }

    setText("contract-id", state.contract_id);
    setText("harness-phase", state.harness_phase);
    setText("extension-id", state.extension_id);

    setText("count-enforced-verified", state.counts.ENFORCED_VERIFIED);
    setText("count-implemented-unverified", state.counts.IMPLEMENTED_UNVERIFIED);
    setText("count-specified-or-planned", state.counts.SPECIFIED_OR_PLANNED);
    setText("count-not-enforceable", state.counts.NOT_ENFORCEABLE_IN_SCOPE);

    const tbody = document.getElementById("browser-matrix-body");
    if (tbody) {
      tbody.replaceChildren();
      for (const browserKey of ["chromium", "firefox", "edge", "opera"]) {
        const rowData = state.browsers[browserKey];
        if (!rowData) continue;
        const tr = document.createElement("tr");
        tr.dataset.browser = browserKey;
        tr.dataset.evidenceStatus = rowData.evidence_status;

        const tdName = document.createElement("td");
        tdName.textContent = browserKey.toUpperCase();

        const tdBadge = document.createElement("td");
        const pill = document.createElement("span");
        pill.className =
          rowData.evidence_status === "TESTED"
            ? "arkhe-pill arkhe-pill--tested"
            : "arkhe-pill arkhe-pill--doc";
        pill.textContent = rowData.evidence_status;
        tdBadge.appendChild(pill);

        const tdStatus = document.createElement("td");
        const code = document.createElement("code");
        code.textContent = rowData.compatibility_status;
        tdStatus.appendChild(code);

        const tdNote = document.createElement("td");
        tdNote.textContent = rowData.note_pt_br;

        tr.append(tdName, tdBadge, tdStatus, tdNote);
        tbody.appendChild(tr);
      }
    }

    const limitsList = document.getElementById("extension-limits-list");
    if (limitsList && Array.isArray(state.extension_only_limits)) {
      limitsList.replaceChildren();
      for (const limit of state.extension_only_limits) {
        const li = document.createElement("li");
        li.dataset.controlId = limit.control_id;
        const left = document.createElement("span");
        left.textContent = limit.control_id + " — " + limit.title_pt_br;
        const right = document.createElement("code");
        right.textContent = limit.control_state + " / " + limit.audit_state;
        li.append(left, right);
        limitsList.appendChild(li);
      }
    }

    if (statusEl) {
      statusEl.textContent =
        "Service Worker MV3 ativo e verificado em Chromium real (extensão " +
        ping.extension_id +
        ").";
    }
    document.documentElement.dataset.runtimeVerified = "true";
  } catch (err) {
    if (statusEl) {
      statusEl.textContent =
        "Falha fechada (fail-closed) ao verificar o runtime MV3: " +
        String(err && err.message ? err.message : err);
    }
    document.documentElement.dataset.runtimeVerified = "false";
  }
}

document.addEventListener("DOMContentLoaded", () => {
  void bootstrapTrustMonitor();
});
`;
}

/**
 * Materializa em disco os arquivos reais da extensão MV3 (manifest.json, service_worker.js,
 * ui/trust_monitor.html e ui/trust_monitor.js) para carregamento com `--load-extension`.
 * @param {string} targetDir
 * @param {object} [options]
 * @returns {Promise<{extensionDir: string, manifest: object, manifestSha256: string, files: string[]}>}
 */
export async function materializeChromiumMv3Extension(targetDir, options = {}) {
  if (typeof targetDir !== "string" || targetDir.trim().length === 0) {
    throw new ChromiumMv3HarnessError(
      "FAIL_CLOSED: targetDir deve ser um caminho de diretório não vazio.",
      "FAIL_CLOSED:INVALID_TARGET_DIR",
    );
  }

  const manifest = buildChromiumMv3ExtensionManifest(options.manifestOptions ?? {});
  const extensionDir = path.resolve(targetDir);
  const bgDir = path.join(extensionDir, "background");
  const uiDir = path.join(extensionDir, "ui");

  await mkdir(bgDir, { recursive: true });
  await mkdir(uiDir, { recursive: true });

  const manifestContent = `${JSON.stringify(manifest, null, 2)}\n`;
  const serviceWorkerContent = buildServiceWorkerSource();
  const popupHtmlContent = buildTrustMonitorPopupHtml();
  const popupScriptContent = buildTrustMonitorPopupScript();

  const manifestPath = path.join(extensionDir, "manifest.json");
  const swPath = path.join(bgDir, "service_worker.js");
  const htmlPath = path.join(uiDir, "trust_monitor.html");
  const jsPath = path.join(uiDir, "trust_monitor.js");

  await Promise.all([
    writeFile(manifestPath, manifestContent, "utf8"),
    writeFile(swPath, serviceWorkerContent, "utf8"),
    writeFile(htmlPath, popupHtmlContent, "utf8"),
    writeFile(jsPath, popupScriptContent, "utf8"),
  ]);

  const manifestSha256 = createHash("sha256")
    .update(manifestContent, "utf8")
    .digest("hex");

  return {
    extensionDir,
    manifest,
    manifestSha256,
    files: [
      "manifest.json",
      "background/service_worker.js",
      "ui/trust_monitor.html",
      "ui/trust_monitor.js",
    ],
  };
}

/**
 * Constrói a matriz de compatibilidade multi-navegador registrando `TESTED` somente para
 * Chromium (com evidência SHA-256 real) e mantendo Firefox/Edge/Opera em
 * `SUPPORTED_BY_DOCUMENTATION`.
 * @param {object} chromiumEvidence
 * @returns {object}
 */
export function buildBrowserCompatibilityMatrix(chromiumEvidence) {
  if (!isPlainObject(chromiumEvidence)) {
    throw new ChromiumMv3HarnessError(
      "FAIL_CLOSED: chromiumEvidence deve ser um objeto não nulo.",
      "FAIL_CLOSED:INVALID_EVIDENCE",
    );
  }

  const failures = [];
  if (chromiumEvidence.real_browser_verified !== true) {
    failures.push("real_browser_verified deve ser true.");
  }
  if (!isValidSha256Hex(chromiumEvidence.browser_execution_evidence_hash)) {
    failures.push("browser_execution_evidence_hash deve ser SHA-256 hexadecimal válido não nulo.");
  }
  if (
    typeof chromiumEvidence.extension_id !== "string" ||
    !/^[a-p]{32}$/.test(chromiumEvidence.extension_id)
  ) {
    failures.push("extension_id deve ser um identificador de extensão Chromium MV3 válido (32 chars [a-p]).");
  }
  if (chromiumEvidence.service_worker_active !== true) {
    failures.push("service_worker_active deve ser true.");
  }
  if (chromiumEvidence.storage_roundtrip_ok !== true) {
    failures.push("storage_roundtrip_ok deve ser true.");
  }
  if (chromiumEvidence.popup_rendered_ok !== true) {
    failures.push("popup_rendered_ok deve ser true.");
  }
  if (chromiumEvidence.fail_closed_probe_rejected !== true) {
    failures.push("fail_closed_probe_rejected deve ser true.");
  }
  if (chromiumEvidence.console_error_count !== 0) {
    failures.push("console_error_count deve ser 0.");
  }
  if (chromiumEvidence.page_error_count !== 0) {
    failures.push("page_error_count deve ser 0.");
  }

  if (failures.length > 0) {
    throw new ChromiumMv3HarnessError(
      `FAIL_CLOSED: evidência de execução Chromium insuficiente para promover TESTED (${failures.join(" | ")})`,
      "FAIL_CLOSED:INCOMPLETE_CHROMIUM_EVIDENCE",
      failures,
    );
  }

  const validatedChromiumStatus = resolveValidatedCompatibilityStatus(
    chromiumEvidence.real_browser_verified,
    chromiumEvidence.browser_execution_evidence_hash,
  );
  if (validatedChromiumStatus !== COMPATIBILITY_STATUS.TESTED_IN_REAL_BROWSER) {
    throw new ChromiumMv3HarnessError(
      "FAIL_CLOSED: evidência de execução Chromium insuficiente para promover status de compatibilidade.",
      "FAIL_CLOSED:INCOMPLETE_CHROMIUM_EVIDENCE",
    );
  }

  const promotedManifest = buildChromiumMv3ExtensionManifest({
    compatibilityStatus: validatedChromiumStatus,
    realBrowserVerified: true,
    browserExecutionEvidenceHash: chromiumEvidence.browser_execution_evidence_hash,
    supportedBrowsers: ["chromium"],
  });

  const matrix = {
    contract_id: CONTRACT_ID,
    normative_ref: BASE_CONTROL_ID,
    harness_phase: HARNESS_PHASE,
    execution_mode: EXECUTION_MODE.EXTENSION_ONLY,
    tested_browsers: ["chromium"],
    documentation_only_browsers: [...DEFERRED_DOCUMENTATION_BROWSERS],
    browsers: {
      chromium: {
        browser: "chromium",
        engine: "Blink/V8",
        manifest_version: 3,
        evidence_status: EVIDENCE_BADGE.TESTED,
        compatibility_status: validatedChromiumStatus,
        real_browser_verified: true,
        browser_execution_evidence_hash:
          chromiumEvidence.browser_execution_evidence_hash,
        verification_method: VERIFICATION_METHOD.RUNTIME_E2E_VERIFIED,
        harness: "playwright:chromium.launchPersistentContext(--load-extension)",
        extension_id: chromiumEvidence.extension_id,
        runtime_version: chromiumEvidence.chromium_version ?? "unknown",
        deferred_to_next_pr: false,
      },
      firefox: {
        browser: "firefox",
        engine: "Gecko",
        manifest_version: 3,
        evidence_status: EVIDENCE_BADGE.SUPPORTED_BY_DOCUMENTATION,
        compatibility_status: COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
        real_browser_verified: false,
        browser_execution_evidence_hash: null,
        verification_method: null,
        harness: null,
        deferred_to_next_pr: true,
      },
      edge: {
        browser: "edge",
        engine: "Chromium/Edge",
        manifest_version: 3,
        evidence_status: EVIDENCE_BADGE.SUPPORTED_BY_DOCUMENTATION,
        compatibility_status: COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
        real_browser_verified: false,
        browser_execution_evidence_hash: null,
        verification_method: null,
        harness: null,
        deferred_to_next_pr: true,
      },
      opera: {
        browser: "opera",
        engine: "Chromium/Opera",
        manifest_version: 3,
        evidence_status: EVIDENCE_BADGE.SUPPORTED_BY_DOCUMENTATION,
        compatibility_status: COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
        real_browser_verified: false,
        browser_execution_evidence_hash: null,
        verification_method: null,
        harness: null,
        deferred_to_next_pr: true,
      },
    },
    promoted_manifest: promotedManifest,
  };

  validateBrowserCompatibilityMatrix(matrix);
  return deepFreeze(matrix);
}

/**
 * Valida fail-closed a matriz de compatibilidade de navegadores para a fase `CHROMIUM_MV3_FIRST`.
 * @param {object} matrix
 * @returns {object}
 */
export function validateBrowserCompatibilityMatrix(matrix) {
  if (!isPlainObject(matrix) || !isPlainObject(matrix.browsers)) {
    throw new ChromiumMv3HarnessError(
      "FAIL_CLOSED: matriz de compatibilidade inválida.",
      "FAIL_CLOSED:INVALID_COMPATIBILITY_MATRIX",
    );
  }

  const chromiumEntry = matrix.browsers.chromium;
  if (!isPlainObject(chromiumEntry)) {
    throw new ChromiumMv3HarnessError(
      "FAIL_CLOSED: entrada 'chromium' ausente na matriz de compatibilidade.",
      "FAIL_CLOSED:MISSING_CHROMIUM_ENTRY",
    );
  }

  const chromiumClaimsTested =
    chromiumEntry.evidence_status === EVIDENCE_BADGE.TESTED ||
    chromiumEntry.compatibility_status ===
      COMPATIBILITY_STATUS.TESTED_IN_REAL_BROWSER ||
    /TESTED/i.test(String(chromiumEntry.evidence_status ?? "")) ||
    /TESTED/i.test(String(chromiumEntry.compatibility_status ?? ""));

  if (chromiumClaimsTested) {
    if (
      chromiumEntry.real_browser_verified !== true ||
      !isValidSha256Hex(chromiumEntry.browser_execution_evidence_hash)
    ) {
      throw new ChromiumMv3HarnessError(
        "FAIL_CLOSED: Chromium não pode alegar TESTED sem real_browser_verified=true e browser_execution_evidence_hash SHA-256 válido.",
        "FAIL_CLOSED:UNBACKED_CHROMIUM_TESTED_CLAIM",
      );
    }
  }

  for (const deferredBrowser of DEFERRED_DOCUMENTATION_BROWSERS) {
    const entry = matrix.browsers[deferredBrowser];
    if (!isPlainObject(entry)) {
      throw new ChromiumMv3HarnessError(
        `FAIL_CLOSED: entrada '${deferredBrowser}' ausente na matriz de compatibilidade.`,
        "FAIL_CLOSED:MISSING_DEFERRED_BROWSER_ENTRY",
      );
    }

    const claimsTested =
      entry.evidence_status !== EVIDENCE_BADGE.SUPPORTED_BY_DOCUMENTATION ||
      entry.compatibility_status !==
        COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION ||
      entry.real_browser_verified !== false ||
      entry.browser_execution_evidence_hash !== null;

    if (claimsTested) {
      throw new ChromiumMv3HarnessError(
        `FAIL_CLOSED: na fase ${HARNESS_PHASE}, o navegador '${deferredBrowser}' deve permanecer estritamente em SUPPORTED_BY_DOCUMENTATION (sem evidência TESTED até o PR seguinte).`,
        "FAIL_CLOSED:DEFERRED_BROWSER_CANNOT_CLAIM_TESTED",
      );
    }
  }

  return Object.freeze({
    valid: true,
    harness_phase: HARNESS_PHASE,
    tested_browsers: chromiumClaimsTested ? Object.freeze(["chromium"]) : Object.freeze([]),
    documentation_only_browsers: DEFERRED_DOCUMENTATION_BROWSERS,
  });
}

/**
 * Resolve o lançador `chromium` do Playwright de forma fail-closed.
 * @param {object} [options]
 * @returns {Promise<object>}
 */
export async function resolvePlaywrightChromium(options = {}) {
  if (
    options.chromiumLauncher &&
    typeof options.chromiumLauncher.launchPersistentContext === "function"
  ) {
    return options.chromiumLauncher;
  }

  const explicitModulePath =
    options.playwrightModulePath ?? process.env.PLAYWRIGHT_MODULE_PATH ?? null;

  if (explicitModulePath) {
    try {
      const mod = await import(
        path.isAbsolute(explicitModulePath)
          ? pathToFileURL(explicitModulePath).href
          : explicitModulePath
      );
      const launcher = mod?.chromium ?? mod?.default?.chromium;
      if (launcher && typeof launcher.launchPersistentContext === "function") {
        return launcher;
      }
    } catch (err) {
      throw new ChromiumMv3HarnessError(
        `FAIL_CLOSED: não foi possível carregar Playwright em '${explicitModulePath}': ${err.message}`,
        "FAIL_CLOSED:PLAYWRIGHT_UNAVAILABLE",
      );
    }
    throw new ChromiumMv3HarnessError(
      `FAIL_CLOSED: módulo em '${explicitModulePath}' não expõe chromium.launchPersistentContext.`,
      "FAIL_CLOSED:PLAYWRIGHT_UNAVAILABLE",
    );
  }

  try {
    const mod = await import("playwright");
    const launcher = mod?.chromium ?? mod?.default?.chromium;
    if (launcher && typeof launcher.launchPersistentContext === "function") {
      return launcher;
    }
  } catch {
    // Tenta resolução determinística nos pacotes do workspace que declaram playwright
  }

  const workspaceCandidates = [
    path.join(REPO_ROOT, "apps/arkhe-enterprise/node_modules/playwright/index.mjs"),
    path.join(REPO_ROOT, "apps/arkhe-enterprise/node_modules/playwright/index.js"),
    path.join(REPO_ROOT, "apps/arkhe-intra/node_modules/@playwright/test/index.mjs"),
    path.join(REPO_ROOT, "apps/melodic-lab/node_modules/playwright/index.mjs"),
    path.join(REPO_ROOT, "apps/preflight/node_modules/playwright/index.mjs"),
  ];

  const req = createRequire(import.meta.url);
  for (const candidate of workspaceCandidates) {
    if (!existsSync(candidate)) continue;
    try {
      const loaded = candidate.endsWith(".mjs")
        ? await import(pathToFileURL(candidate).href)
        : req(candidate);
      const launcher = loaded?.chromium ?? loaded?.default?.chromium;
      if (launcher && typeof launcher.launchPersistentContext === "function") {
        return launcher;
      }
    } catch {
      // Continua para o próximo candidato
    }
  }

  throw new ChromiumMv3HarnessError(
    "FAIL_CLOSED: Playwright (chromium.launchPersistentContext) não está disponível neste ambiente. Instale as dependências com pnpm antes de executar o harness E2E Chromium MV3.",
    "FAIL_CLOSED:PLAYWRIGHT_UNAVAILABLE",
  );
}

/**
 * Extrai o extensionId de uma URL `chrome-extension://<id>/...`.
 * @param {string} url
 * @returns {string}
 */
function extractExtensionIdFromUrl(url) {
  const match = /^chrome-extension:\/\/([a-p]{32})\//.exec(String(url ?? ""));
  if (!match) {
    throw new ChromiumMv3HarnessError(
      `FAIL_CLOSED: URL do Service Worker MV3 inesperada: "${String(url ?? "")}".`,
      "FAIL_CLOSED:INVALID_EXTENSION_URL",
    );
  }
  return match[1];
}

/**
 * Executa o harness E2E real em Chromium MV3 usando `chromium.launchPersistentContext`
 * com `--load-extension`, verificando service worker, `chrome.storage.local`, rejeição
 * fail-closed de mensagens desconhecidas e renderização do Trust Monitor UI.
 * @param {object} [options]
 * @returns {Promise<{evidence: object, matrix: object, manifest: object, screenshotPath: string | null}>}
 */
export async function runChromiumMv3E2eHarness(options = {}) {
  const timeoutMs = Number(options.timeoutMs ?? 20_000);
  const headless = options.headless !== false;
  const screenshotPath = options.screenshotPath
    ? path.resolve(options.screenshotPath)
    : null;
  const chromiumLauncher = await resolvePlaywrightChromium(options);

  const ownsExtensionDir = !options.extensionDir;
  const extensionRootDir = options.extensionDir
    ? path.resolve(options.extensionDir)
    : await mkdtemp(path.join(os.tmpdir(), "arkhe-mv3-ext-"));
  const userDataDir = await mkdtemp(path.join(os.tmpdir(), "arkhe-mv3-profile-"));

  let context = null;
  try {
    const materialized = await materializeChromiumMv3Extension(extensionRootDir, {
      manifestOptions: options.manifestOptions ?? {},
    });

    const launchArgs = [
      `--disable-extensions-except=${materialized.extensionDir}`,
      `--load-extension=${materialized.extensionDir}`,
      "--no-sandbox",
      "--disable-gpu",
      "--disable-dev-shm-usage",
    ];
    if (headless) {
      launchArgs.unshift("--headless=new");
    }

    const launchOptions = {
      headless,
      args: launchArgs,
      viewport: { width: 1024, height: 860 },
    };

    if (options.executablePath) {
      launchOptions.executablePath = options.executablePath;
    } else if (headless) {
      // Usa o binário completo do Chromium (não headless_shell) para suportar --load-extension MV3
      launchOptions.channel = "chromium";
    }

    context = await chromiumLauncher.launchPersistentContext(
      userDataDir,
      launchOptions,
    );

    let serviceWorker = context.serviceWorkers()[0];
    if (!serviceWorker) {
      serviceWorker = await context.waitForEvent("serviceworker", {
        timeout: timeoutMs,
      });
    }

    const serviceWorkerUrl = serviceWorker.url();
    const extensionId = extractExtensionIdFromUrl(serviceWorkerUrl);
    const popupUrl = `chrome-extension://${extensionId}/ui/trust_monitor.html`;

    const consoleErrors = [];
    const pageErrors = [];

    const page = await context.newPage();
    page.on("console", (msg) => {
      if (msg.type() === "error") {
        consoleErrors.push(msg.text());
      }
    });
    page.on("pageerror", (err) => {
      pageErrors.push(String(err?.message ?? err));
    });

    await page.goto(popupUrl, {
      waitUntil: "domcontentloaded",
      timeout: timeoutMs,
    });
    await page
      .locator('[data-runtime-verified="true"]')
      .waitFor({ state: "attached", timeout: timeoutMs });

    const probeNonce = randomBytes(16).toString("hex");
    const runtimeProbe = await page.evaluate(async (nonce) => {
      const initialCompatibilityState = await chrome.runtime.sendMessage({
        type: "ARKHE_GET_COMPATIBILITY_STATE",
      });
      const rejectedPromotionWithoutHash = await chrome.runtime.sendMessage({
        type: "ARKHE_PROMOTE_CHROMIUM_EVIDENCE",
        real_browser_verified: true,
        browser_execution_evidence_hash: "0".repeat(64),
      });
      const ping = await chrome.runtime.sendMessage({ type: "ARKHE_RUNTIME_PING" });
      const storage = await chrome.runtime.sendMessage({
        type: "ARKHE_STORAGE_ROUNDTRIP",
        nonce,
      });
      const rejectedUnknown = await chrome.runtime.sendMessage({
        type: "ARKHE_UNTRUSTED_ARBITRARY_COMMAND",
      });

      const htmlLang = document.documentElement.lang;
      const runtimeVerifiedAttr = document.documentElement.dataset.runtimeVerified;
      const browserRows = Array.from(
        document.querySelectorAll("#browser-matrix-body tr"),
      ).map((tr) => ({
        browser: tr.dataset.browser,
        evidence_status: tr.dataset.evidenceStatus,
      }));
      const limitIds = Array.from(
        document.querySelectorAll("#extension-limits-list li"),
      ).map((li) => li.dataset.controlId);
      const summaryStates = Array.from(
        document.querySelectorAll("[data-summary-state]"),
      ).map((el) => el.getAttribute("data-summary-state"));

      return {
        initialCompatibilityState,
        rejectedPromotionWithoutHash,
        ping,
        storage,
        rejectedUnknown,
        htmlLang,
        runtimeVerifiedAttr,
        browserRows,
        limitIds,
        summaryStates,
      };
    }, probeNonce);

    const browserVersion =
      typeof context.browser === "function" && context.browser()
        ? context.browser().version()
        : "chromium-mv3-persistent-context";

    const initialStateUnpromoted =
      runtimeProbe?.initialCompatibilityState?.ok === true &&
      runtimeProbe?.initialCompatibilityState?.browsers?.chromium
        ?.compatibility_status ===
        COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION &&
      runtimeProbe?.initialCompatibilityState?.browsers?.chromium
        ?.real_browser_verified === false &&
      runtimeProbe?.initialCompatibilityState?.browsers?.chromium
        ?.browser_execution_evidence_hash === null;
    const promotionWithoutHashRejected =
      runtimeProbe?.rejectedPromotionWithoutHash?.ok === false &&
      runtimeProbe?.rejectedPromotionWithoutHash?.error ===
        "FAIL_CLOSED:INVALID_RUNTIME_EVIDENCE";
    const serviceWorkerActive =
      runtimeProbe?.ping?.ok === true &&
      runtimeProbe?.ping?.extension_id === extensionId &&
      runtimeProbe?.ping?.storage_api_available === true;
    const storageRoundtripOk =
      runtimeProbe?.storage?.ok === true &&
      runtimeProbe?.storage?.echoed_nonce === probeNonce;
    const failClosedProbeRejected =
      runtimeProbe?.rejectedUnknown?.ok === false &&
      runtimeProbe?.rejectedUnknown?.error === "FAIL_CLOSED:UNKNOWN_MESSAGE_TYPE" &&
      promotionWithoutHashRejected;
    const popupRenderedOk =
      runtimeProbe?.htmlLang === "pt-BR" &&
      runtimeProbe?.runtimeVerifiedAttr === "true" &&
      runtimeProbe?.limitIds?.length === EXTENSION_ONLY_LIMITS.length &&
      runtimeProbe?.summaryStates?.length === 4;

    if (
      !initialStateUnpromoted ||
      !serviceWorkerActive ||
      !storageRoundtripOk ||
      !failClosedProbeRejected ||
      !popupRenderedOk ||
      consoleErrors.length > 0 ||
      pageErrors.length > 0
    ) {
      throw new ChromiumMv3HarnessError(
        "FAIL_CLOSED: verificação E2E em Chromium MV3 falhou em uma ou mais asserções de runtime.",
        "FAIL_CLOSED:E2E_RUNTIME_ASSERTION_FAILED",
        [
          `initialStateUnpromoted=${initialStateUnpromoted}`,
          `promotionWithoutHashRejected=${promotionWithoutHashRejected}`,
          `serviceWorkerActive=${serviceWorkerActive}`,
          `storageRoundtripOk=${storageRoundtripOk}`,
          `failClosedProbeRejected=${failClosedProbeRejected}`,
          `popupRenderedOk=${popupRenderedOk}`,
          `consoleErrors=${consoleErrors.length}`,
          `pageErrors=${pageErrors.length}`,
        ],
      );
    }

    const evidenceCore = {
      contract_id: CONTRACT_ID,
      normative_ref: BASE_CONTROL_ID,
      harness_phase: HARNESS_PHASE,
      browser: "chromium",
      chromium_version: browserVersion,
      launch_method: "chromium.launchPersistentContext",
      launch_flags: ["--disable-extensions-except", "--load-extension"],
      extension_id: extensionId,
      service_worker_url: serviceWorkerUrl,
      popup_url: popupUrl,
      manifest_sha256: materialized.manifestSha256,
      service_worker_active: serviceWorkerActive,
      storage_roundtrip_ok: storageRoundtripOk,
      popup_rendered_ok: popupRenderedOk,
      fail_closed_probe_rejected: failClosedProbeRejected,
      html_lang: runtimeProbe.htmlLang,
      browser_matrix_rows: runtimeProbe.browserRows,
      extension_only_limit_ids: runtimeProbe.limitIds,
      console_error_count: consoleErrors.length,
      page_error_count: pageErrors.length,
      real_browser_verified: true,
      verification_method: VERIFICATION_METHOD.RUNTIME_E2E_VERIFIED,
    };

    const browserExecutionEvidenceHash = sha256Canonical(evidenceCore);

    const promotedRuntime = await page.evaluate(async (evidenceHash) => {
      const promoteResponse = await chrome.runtime.sendMessage({
        type: "ARKHE_PROMOTE_CHROMIUM_EVIDENCE",
        real_browser_verified: true,
        browser_execution_evidence_hash: evidenceHash,
      });
      const updatedState = await chrome.runtime.sendMessage({
        type: "ARKHE_GET_COMPATIBILITY_STATE",
      });
      return { promoteResponse, updatedState };
    }, browserExecutionEvidenceHash);

    if (
      promotedRuntime?.promoteResponse?.ok !== true ||
      promotedRuntime?.updatedState?.ok !== true ||
      promotedRuntime?.updatedState?.browsers?.chromium?.compatibility_status !==
        COMPATIBILITY_STATUS.TESTED_IN_REAL_BROWSER ||
      promotedRuntime?.updatedState?.browsers?.chromium
        ?.browser_execution_evidence_hash !== browserExecutionEvidenceHash
    ) {
      throw new ChromiumMv3HarnessError(
        "FAIL_CLOSED: Service Worker MV3 não promoveu Chromium após evidência SHA-256 em runtime.",
        "FAIL_CLOSED:SERVICE_WORKER_PROMOTION_FAILED",
      );
    }

    if (screenshotPath) {
      await page.reload({ waitUntil: "domcontentloaded", timeout: timeoutMs });
      await page
        .locator('[data-runtime-verified="true"]')
        .waitFor({ state: "attached", timeout: timeoutMs });
      await mkdir(path.dirname(screenshotPath), { recursive: true });
      await page.screenshot({ path: screenshotPath, fullPage: true });
    }
    const evidence = deepFreeze({
      ...evidenceCore,
      browser_execution_evidence_hash: browserExecutionEvidenceHash,
    });

    const matrix = buildBrowserCompatibilityMatrix(evidence);

    return {
      evidence,
      matrix,
      manifest: matrix.promoted_manifest,
      screenshotPath,
    };
  } finally {
    if (context) {
      await context.close().catch(() => {});
    }
    await rm(userDataDir, { recursive: true, force: true }).catch(() => {});
    if (ownsExtensionDir) {
      await rm(extensionRootDir, { recursive: true, force: true }).catch(() => {});
    }
  }
}

async function runCli() {
  const args = process.argv.slice(2);
  let evidenceOut = null;
  let screenshotOut = null;

  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "--evidence-out" && args[i + 1]) {
      evidenceOut = path.resolve(args[i + 1]);
      i += 1;
    } else if (args[i] === "--screenshot" && args[i + 1]) {
      screenshotOut = path.resolve(args[i + 1]);
      i += 1;
    }
  }

  const result = await runChromiumMv3E2eHarness({
    screenshotPath: screenshotOut,
  });

  if (evidenceOut) {
    await mkdir(path.dirname(evidenceOut), { recursive: true });
    await writeFile(
      evidenceOut,
      `${JSON.stringify({ evidence: result.evidence, matrix: result.matrix }, null, 2)}\n`,
      "utf8",
    );
  }

  process.stdout.write(
    `${JSON.stringify(
      {
        harness_phase: HARNESS_PHASE,
        chromium_status: result.matrix.browsers.chromium.evidence_status,
        deferred_browsers: Object.fromEntries(
          DEFERRED_DOCUMENTATION_BROWSERS.map((b) => [
            b,
            result.matrix.browsers[b].evidence_status,
          ]),
        ),
        browser_execution_evidence_hash:
          result.evidence.browser_execution_evidence_hash,
        screenshot_path: result.screenshotPath,
      },
      null,
      2,
    )}\n`,
  );
}

const isMainEntrypoint =
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainEntrypoint) {
  runCli().catch((err) => {
    process.stderr.write(`${err?.stack ?? err}\n`);
    process.exitCode = 1;
  });
}
