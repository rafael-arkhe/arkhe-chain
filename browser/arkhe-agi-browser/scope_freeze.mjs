/**
 * Arkhe AGI Browser — Congelamento de Escopo Extension-Only (Pré-G5)
 *
 * Contratos normativos:
 * - ARKHE-BROWSER-SCOPE-FREEZE-v1 (ADR-032)
 * - ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1
 * - CTRL-BASE-001 (Documentary-to-Enforcement Separation)
 * - CTRL-I08 (Trust Monitor UI — Separação Estrita de Estados e Limites Extension-Only)
 *
 * Congela explicitamente o escopo atual em Arkhe Browser Extension (extension-only)
 * até concluir Onda 1, Onda 2 (integrador), CI fail-closed e E2E Playwright (Gates G0–G5),
 * mantendo CTRL-EXT-LIMIT-01..06 permanentemente em NOT_ENFORCEABLE_IN_SCOPE
 * (EXTERNAL_DEPENDENCY) no Trust Monitor UI e diferindo o Native OS Companion e o
 * Arkhe Browser Desktop (Gates G6–G13) para pós-G5.
 *
 * Módulo autossuficiente sem dependências externas (apenas APIs nativas do Node.js).
 */

import { createHash } from "node:crypto";

export const SCOPE_FREEZE_CONTRACT_ID = "ARKHE-BROWSER-SCOPE-FREEZE-v1";
export const SECURITY_CONTRACT_ID = "ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1";
export const SCOPE_FREEZE_ADR_ID = "ADR-032";
export const BASE_CONTROL_ID = "CTRL-BASE-001";
export const TRUST_MONITOR_CONTROL_ID = "CTRL-I08";

export const FROZEN_EXECUTION_MODE = "extension_only";
export const COMPANION_DEFER_STATE = "DEFERRED_POST_G5";
export const DESKTOP_DEFER_STATE = "DEFERRED_POST_G5";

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

export const ACTIVE_EXTENSION_ONLY_GATES = Object.freeze([
  "G0",
  "G1",
  "G2",
  "G3",
  "G4",
  "G5",
]);

export const DEFERRED_COMPANION_DESKTOP_GATES = Object.freeze([
  "G6",
  "G7",
  "G8",
  "G9",
  "G10",
  "G11",
  "G12",
  "G13",
]);

export const REQUIRED_POST_G5_PREREQUISITES = Object.freeze([
  "wave_1_complete",
  "wave_2_integrator_complete",
  "ci_fail_closed_green",
  "playwright_e2e_g0_g5_verified",
]);

export const FORBIDDEN_PRE_G5_PERMISSIONS = Object.freeze([
  "nativeMessaging",
  "<all_urls>",
  "*://*/*",
  "http://*/*",
  "https://*/*",
  "*://*",
  "cookies",
  "debugger",
  "proxy",
  "webRequestBlocking",
]);

export const FORBIDDEN_PRE_G5_SURFACE_IDENTIFIERS = Object.freeze([
  "arkhe-browser-companion",
  "arkhe_browser_companion",
  "arkhe-browser-desktop",
  "arkhe_browser_desktop",
]);

export const ALLOWED_RUNTIME_VERIFICATION_METHODS = Object.freeze([
  "RUNTIME_E2E_VERIFIED",
  "BROWSER_INTEGRATION_TEST",
  "CRYPTOGRAPHIC_ATTESTATION",
  "LIVE_HARNESS_PROBE",
  "CI_FAIL_CLOSED_RUN",
  "PLAYWRIGHT_E2E_VERIFIED",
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

export const FORBIDDEN_MIXED_AGGREGATE_COUNT_KEYS = Object.freeze([
  "total_controls",
  "total",
  "combined",
  "combined_count",
  "all_controls",
  "aggregate",
]);

export const EXTENSION_ONLY_LIMIT_IDS = Object.freeze([
  "CTRL-EXT-LIMIT-01",
  "CTRL-EXT-LIMIT-02",
  "CTRL-EXT-LIMIT-03",
  "CTRL-EXT-LIMIT-04",
  "CTRL-EXT-LIMIT-05",
  "CTRL-EXT-LIMIT-06",
]);

const FROZEN_LIMITS_TEMPLATE = Object.freeze([
  Object.freeze({
    control_id: "CTRL-EXT-LIMIT-01",
    category: "os_process_isolation",
    title_pt_br: "Isolamento de processo no sistema operacional (SO)",
    control_state: CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE,
    audit_state: AUDIT_STATE.EXTERNAL_DEPENDENCY,
    scope_mode: FROZEN_EXECUTION_MODE,
    normative_ref: BASE_CONTROL_ID,
    deferred_target_gates: Object.freeze(["G6", "G7"]),
    deferred_surface: COMPANION_DEFER_STATE,
    evidence_hash: null,
    verification_method: null,
  }),
  Object.freeze({
    control_id: "CTRL-EXT-LIMIT-02",
    category: "hardware_hsm_custody",
    title_pt_br: "Custódia criptográfica em hardware / HSM",
    control_state: CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE,
    audit_state: AUDIT_STATE.EXTERNAL_DEPENDENCY,
    scope_mode: FROZEN_EXECUTION_MODE,
    normative_ref: BASE_CONTROL_ID,
    deferred_target_gates: Object.freeze(["G8", "G9"]),
    deferred_surface: COMPANION_DEFER_STATE,
    evidence_hash: null,
    verification_method: null,
  }),
  Object.freeze({
    control_id: "CTRL-EXT-LIMIT-03",
    category: "out_of_browser_egress_blocking",
    title_pt_br: "Bloqueio de egress de rede fora do navegador",
    control_state: CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE,
    audit_state: AUDIT_STATE.EXTERNAL_DEPENDENCY,
    scope_mode: FROZEN_EXECUTION_MODE,
    normative_ref: BASE_CONTROL_ID,
    deferred_target_gates: Object.freeze(["G10"]),
    deferred_surface: COMPANION_DEFER_STATE,
    evidence_hash: null,
    verification_method: null,
  }),
  Object.freeze({
    control_id: "CTRL-EXT-LIMIT-04",
    category: "corporate_managed_policy_enforcement",
    title_pt_br: "Imposição de política gerenciada corporativa",
    control_state: CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE,
    audit_state: AUDIT_STATE.EXTERNAL_DEPENDENCY,
    scope_mode: FROZEN_EXECUTION_MODE,
    normative_ref: BASE_CONTROL_ID,
    deferred_target_gates: Object.freeze(["G11"]),
    deferred_surface: COMPANION_DEFER_STATE,
    evidence_hash: null,
    verification_method: null,
  }),
  Object.freeze({
    control_id: "CTRL-EXT-LIMIT-05",
    category: "os_kernel_persistence_protection",
    title_pt_br: "Proteção de persistência em nível de SO / kernel",
    control_state: CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE,
    audit_state: AUDIT_STATE.EXTERNAL_DEPENDENCY,
    scope_mode: FROZEN_EXECUTION_MODE,
    normative_ref: BASE_CONTROL_ID,
    deferred_target_gates: Object.freeze(["G12"]),
    deferred_surface: COMPANION_DEFER_STATE,
    evidence_hash: null,
    verification_method: null,
  }),
  Object.freeze({
    control_id: "CTRL-EXT-LIMIT-06",
    category: "external_app_exfiltration_prevention",
    title_pt_br: "Prevenção de exfiltração por aplicativos externos",
    control_state: CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE,
    audit_state: AUDIT_STATE.EXTERNAL_DEPENDENCY,
    scope_mode: FROZEN_EXECUTION_MODE,
    normative_ref: BASE_CONTROL_ID,
    deferred_target_gates: Object.freeze(["G13"]),
    deferred_surface: COMPANION_DEFER_STATE,
    evidence_hash: null,
    verification_method: null,
  }),
]);

const ACTIVE_GATES_SET = new Set(ACTIVE_EXTENSION_ONLY_GATES);
const DEFERRED_GATES_SET = new Set(DEFERRED_COMPANION_DESKTOP_GATES);
const LIMIT_IDS_SET = new Set(EXTENSION_ONLY_LIMIT_IDS);
const FORBIDDEN_PERMS_SET = new Set(FORBIDDEN_PRE_G5_PERMISSIONS);
const ALLOWED_METHODS_SET = new Set(ALLOWED_RUNTIME_VERIFICATION_METHODS);
const FORBIDDEN_METHODS_SET = new Set(FORBIDDEN_VERIFICATION_METHODS);
const FORBIDDEN_AGGREGATE_KEYS_SET = new Set(FORBIDDEN_MIXED_AGGREGATE_COUNT_KEYS);

export class ScopeFreezeViolationError extends Error {
  /**
   * @param {string} message
   * @param {string} [code]
   * @param {string[]} [details]
   */
  constructor(
    message,
    code = "FAIL_CLOSED:SCOPE_FREEZE_VIOLATION",
    details = [],
  ) {
    super(message);
    this.name = "ScopeFreezeViolationError";
    this.code = code;
    this.details = Object.freeze([...details]);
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
 * Serialização determinística com ordenação lexicográfica de chaves.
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
  const pairs = keys.map(
    (key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`,
  );
  return `{${pairs.join(",")}}`;
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function sha256Canonical(value) {
  return createHash("sha256").update(canonicalJson(value)).digest("hex");
}

/**
 * Retorna os 6 limites extension-only congelados em NOT_ENFORCEABLE_IN_SCOPE
 * (EXTERNAL_DEPENDENCY) para o Trust Monitor UI.
 * @returns {readonly object[]}
 */
export function getFrozenExtensionOnlyLimits() {
  return deepFreeze(
    FROZEN_LIMITS_TEMPLATE.map((item) => ({
      ...item,
      deferred_target_gates: [...item.deferred_target_gates],
    })),
  );
}

/**
 * Retorna o manifesto canônico congelado do escopo extension-only pré-G5
 * (ADR-032 / ARKHE-BROWSER-SCOPE-FREEZE-v1).
 * @returns {object}
 */
export function getExtensionOnlyScopeFreezeManifest() {
  const payload = {
    contract_id: SCOPE_FREEZE_CONTRACT_ID,
    security_contract_id: SECURITY_CONTRACT_ID,
    adr_id: SCOPE_FREEZE_ADR_ID,
    normative_controls: [BASE_CONTROL_ID, TRUST_MONITOR_CONTROL_ID],
    active_execution_mode: FROZEN_EXECUTION_MODE,
    companion_status: COMPANION_DEFER_STATE,
    desktop_status: DESKTOP_DEFER_STATE,
    active_gates: [...ACTIVE_EXTENSION_ONLY_GATES],
    deferred_gates: [...DEFERRED_COMPANION_DESKTOP_GATES],
    required_post_g5_prerequisites: [...REQUIRED_POST_G5_PREREQUISITES],
    frozen_limits: FROZEN_LIMITS_TEMPLATE.map((item) => ({
      ...item,
      deferred_target_gates: [...item.deferred_target_gates],
    })),
    trade_offs_pt_br: {
      pros: "Foco total em fechar 100% da base extension-only (Onda 1, Onda 2 integrador, CI fail-closed e E2E Playwright G0–G5) antes de abrir nova superfície nativa de SO.",
      cons: "Posterga o Arkhe Browser Desktop e os controles de nível de SO/HSM/egress (Gates G6–G13) para depois do fechamento verificado de G5.",
    },
  };

  return deepFreeze({
    ...payload,
    manifest_sha256: sha256Canonical(payload),
  });
}

/**
 * Valida fail-closed que uma configuração ou manifesto de extensão respeita o
 * congelamento pré-G5 em modo extension_only.
 * @param {object} configOrManifest
 * @returns {object}
 */
export function assertPreG5ExtensionOnlyScope(configOrManifest) {
  if (!isPlainObject(configOrManifest)) {
    throw new ScopeFreezeViolationError(
      "FAIL_CLOSED: configuração/manifesto de escopo deve ser um objeto não nulo.",
      "FAIL_CLOSED:INVALID_SCOPE_CONFIG",
    );
  }

  const violations = [];

  const mode =
    configOrManifest.execution_mode ??
    configOrManifest.x_arkhe_metadata?.execution_mode ??
    FROZEN_EXECUTION_MODE;

  if (mode !== FROZEN_EXECUTION_MODE) {
    violations.push(
      `execution_mode="${String(mode)}" proibido no congelamento pré-G5; somente "${FROZEN_EXECUTION_MODE}" é autorizado.`,
    );
  }

  if (configOrManifest.companion_enabled === true) {
    violations.push(
      "companion_enabled=true proibido antes da conclusão verificada dos Gates G0–G5 (DEFERRED_POST_G5).",
    );
  }

  if (configOrManifest.desktop_enabled === true) {
    violations.push(
      "desktop_enabled=true proibido antes da conclusão verificada dos Gates G0–G5 (DEFERRED_POST_G5).",
    );
  }

  if (
    configOrManifest.native_companion_host !== undefined &&
    configOrManifest.native_companion_host !== null
  ) {
    violations.push(
      "native_companion_host não pode ser configurado durante o congelamento extension-only pré-G5.",
    );
  }

  const permissionLists = [
    configOrManifest.permissions,
    configOrManifest.optional_permissions,
    configOrManifest.host_permissions,
    configOrManifest.optional_host_permissions,
  ];
  for (const list of permissionLists) {
    if (!Array.isArray(list)) continue;
    for (const perm of list) {
      if (typeof perm !== "string" || FORBIDDEN_PERMS_SET.has(perm.trim())) {
        violations.push(
          `Permissão proibida no escopo extension-only pré-G5: ${String(perm)}`,
        );
      }
    }
  }

  if (configOrManifest.target_gate !== undefined) {
    const gate = String(configOrManifest.target_gate);
    if (DEFERRED_GATES_SET.has(gate)) {
      violations.push(
        `Gate "${gate}" está diferido para pós-G5 (DEFERRED_POST_G5) e bloqueado no escopo extension-only atual.`,
      );
    } else if (!ACTIVE_GATES_SET.has(gate)) {
      violations.push(`Gate desconhecido ou inválido: "${gate}".`);
    }
  }

  if (Array.isArray(configOrManifest.target_gates)) {
    for (const rawGate of configOrManifest.target_gates) {
      const gate = String(rawGate);
      if (DEFERRED_GATES_SET.has(gate)) {
        violations.push(
          `Gate "${gate}" em target_gates está diferido para pós-G5 (DEFERRED_POST_G5).`,
        );
      } else if (!ACTIVE_GATES_SET.has(gate)) {
        violations.push(`Gate desconhecido em target_gates: "${gate}".`);
      }
    }
  }

  if (violations.length > 0) {
    throw new ScopeFreezeViolationError(
      `FAIL_CLOSED: violação do congelamento de escopo extension-only pré-G5 (${violations.join(" | ")})`,
      "FAIL_CLOSED:SCOPE_FREEZE_VIOLATION",
      violations,
    );
  }

  return deepFreeze({
    valid: true,
    execution_mode: FROZEN_EXECUTION_MODE,
    companion_status: COMPANION_DEFER_STATE,
    desktop_status: DESKTOP_DEFER_STATE,
    active_gates: [...ACTIVE_EXTENSION_ONLY_GATES],
  });
}

/**
 * Valida fail-closed que o Trust Monitor UI (snapshot ou lista de ControlRecord)
 * mantém todos os 6 limites CTRL-EXT-LIMIT-01..06 travados em
 * NOT_ENFORCEABLE_IN_SCOPE (EXTERNAL_DEPENDENCY), sem promoção nem contagens mistas.
 * @param {object | object[]} snapshotOrRecords
 * @returns {object}
 */
export function assertTrustMonitorExtensionOnlyLimits(snapshotOrRecords) {
  const violations = [];
  let records = null;
  let counts = null;

  if (Array.isArray(snapshotOrRecords)) {
    records = snapshotOrRecords;
  } else if (isPlainObject(snapshotOrRecords)) {
    if (isPlainObject(snapshotOrRecords.counts)) {
      counts = snapshotOrRecords.counts;
      for (const key of Object.keys(counts)) {
        if (FORBIDDEN_AGGREGATE_KEYS_SET.has(key)) {
          violations.push(
            `Contagem agregada mista proibida em counts: "${key}" (CTRL-I08).`,
          );
        }
      }
      const notEnforceableCount = counts[CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE];
      if (
        typeof notEnforceableCount !== "number" ||
        !Number.isInteger(notEnforceableCount) ||
        notEnforceableCount < EXTENSION_ONLY_LIMIT_IDS.length
      ) {
        violations.push(
          `counts.NOT_ENFORCEABLE_IN_SCOPE deve ser inteiro >= ${EXTENSION_ONLY_LIMIT_IDS.length}.`,
        );
      }
    } else if (snapshotOrRecords.counts !== undefined) {
      violations.push("snapshot.counts deve ser um objeto plano.");
    }

    if (Array.isArray(snapshotOrRecords.controls)) {
      records = snapshotOrRecords.controls;
    } else if (Array.isArray(snapshotOrRecords.limits)) {
      records = snapshotOrRecords.limits;
    } else if (Array.isArray(snapshotOrRecords.records)) {
      records = snapshotOrRecords.records;
    } else {
      violations.push(
        "Snapshot do Trust Monitor deve expor array controls, limits ou records.",
      );
    }
  } else {
    throw new ScopeFreezeViolationError(
      "FAIL_CLOSED: entrada do Trust Monitor deve ser um snapshot ou array de ControlRecord.",
      "FAIL_CLOSED:INVALID_TRUST_MONITOR_INPUT",
    );
  }

  const seenLimitIds = new Set();

  if (Array.isArray(records)) {
    for (const record of records) {
      if (!isPlainObject(record)) {
        violations.push("ControlRecord inválido (esperado objeto não nulo).");
        continue;
      }
      const id = record.control_id;
      if (typeof id !== "string" || !LIMIT_IDS_SET.has(id)) {
        continue;
      }
      if (seenLimitIds.has(id)) {
        violations.push(`Limite extension-only duplicado no Trust Monitor: ${id}.`);
        continue;
      }
      seenLimitIds.add(id);

      if (record.control_state !== CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE) {
        violations.push(
          `${id} deve permanecer em control_state="${CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE}" (recebido: "${String(record.control_state)}").`,
        );
      }
      if (record.audit_state !== AUDIT_STATE.EXTERNAL_DEPENDENCY) {
        violations.push(
          `${id} deve permanecer em audit_state="${AUDIT_STATE.EXTERNAL_DEPENDENCY}" (recebido: "${String(record.audit_state)}").`,
        );
      }
      if (record.scope_mode !== undefined && record.scope_mode !== FROZEN_EXECUTION_MODE) {
        violations.push(
          `${id} deve permanecer em scope_mode="${FROZEN_EXECUTION_MODE}" (recebido: "${String(record.scope_mode)}").`,
        );
      }
      if (record.evidence_hash !== undefined && record.evidence_hash !== null) {
        violations.push(
          `${id} não pode declarar evidence_hash em modo extension_only pré-G5.`,
        );
      }
      if (
        record.verification_method !== undefined &&
        record.verification_method !== null
      ) {
        violations.push(
          `${id} não pode declarar verification_method em modo extension_only pré-G5.`,
        );
      }
    }

    for (const requiredId of EXTENSION_ONLY_LIMIT_IDS) {
      if (!seenLimitIds.has(requiredId)) {
        violations.push(
          `Limite obrigatório ausente no Trust Monitor UI: ${requiredId}.`,
        );
      }
    }
  }

  if (violations.length > 0) {
    throw new ScopeFreezeViolationError(
      `FAIL_CLOSED: violação dos limites CTRL-EXT-LIMIT-01..06 no Trust Monitor UI (${violations.join(" | ")})`,
      "FAIL_CLOSED:TRUST_MONITOR_LIMIT_VIOLATION",
      violations,
    );
  }

  return deepFreeze({
    valid: true,
    verified_limit_ids: [...EXTENSION_ONLY_LIMIT_IDS],
    locked_control_state: CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE,
    locked_audit_state: AUDIT_STATE.EXTERNAL_DEPENDENCY,
    checked_counts: counts !== null,
  });
}

/**
 * Valida uma entrada individual de evidência runtime (SHA-256 + método permitido).
 * @param {unknown} entry
 * @returns {{ valid: boolean, reason?: string }}
 */
function validateRuntimeEvidenceEntry(entry) {
  if (!isPlainObject(entry)) {
    return { valid: false, reason: "evidência ausente ou não-objeto" };
  }
  if (entry.verified !== true) {
    return { valid: false, reason: "verified !== true" };
  }
  if (!isValidSha256Hex(entry.evidence_hash)) {
    return { valid: false, reason: "evidence_hash SHA-256 inválido ou zerado" };
  }
  const method = String(entry.verification_method ?? "").trim().toUpperCase();
  if (!method || FORBIDDEN_METHODS_SET.has(method)) {
    return {
      valid: false,
      reason: `verification_method proibido (documental/mock/estático): "${method || "VAZIO"}"`,
    };
  }
  if (!ALLOWED_METHODS_SET.has(method)) {
    return {
      valid: false,
      reason: `verification_method não autorizado: "${method}"`,
    };
  }
  return { valid: true };
}

/**
 * Avalia fail-closed se todos os pré-requisitos (Onda 1, Onda 2 integrador,
 * CI fail-closed e E2E Playwright) e os Gates G0–G5 possuem evidência runtime
 * criptograficamente válida para autorizar abertura do escopo pós-G5 (G6–G13).
 *
 * @param {object} [evidence]
 * @returns {object}
 */
export function evaluatePostG5UnfreezeEligibility(evidence = {}) {
  if (!isPlainObject(evidence)) {
    throw new ScopeFreezeViolationError(
      "FAIL_CLOSED: pacote de evidências pós-G5 deve ser um objeto plano.",
      "FAIL_CLOSED:INVALID_UNFREEZE_EVIDENCE",
    );
  }

  if (evidence.forceUnfreeze === true || evidence.bypass === true) {
    throw new ScopeFreezeViolationError(
      "FAIL_CLOSED: forceUnfreeze/bypass é estritamente proibido; descongelamento pós-G5 exige evidência verificada de G0–G5.",
      "FAIL_CLOSED:UNFREEZE_BYPASS_FORBIDDEN",
    );
  }

  const prereqMap = isPlainObject(evidence.prerequisites)
    ? evidence.prerequisites
    : {};
  const gateMap = isPlainObject(evidence.gates) ? evidence.gates : {};

  const verifiedPrerequisites = [];
  const missingPrerequisites = [];
  const rejectionReasons = [];

  for (const prereqId of REQUIRED_POST_G5_PREREQUISITES) {
    const res = validateRuntimeEvidenceEntry(prereqMap[prereqId]);
    if (res.valid) {
      verifiedPrerequisites.push(prereqId);
    } else {
      missingPrerequisites.push(prereqId);
      rejectionReasons.push(`prerequisite:${prereqId} (${res.reason})`);
    }
  }

  const verifiedGates = [];
  const missingGates = [];

  for (const gateId of ACTIVE_EXTENSION_ONLY_GATES) {
    const res = validateRuntimeEvidenceEntry(gateMap[gateId]);
    if (res.valid) {
      verifiedGates.push(gateId);
    } else {
      missingGates.push(gateId);
      rejectionReasons.push(`gate:${gateId} (${res.reason})`);
    }
  }

  const eligible =
    missingPrerequisites.length === 0 && missingGates.length === 0;

  const result = {
    contract_id: SCOPE_FREEZE_CONTRACT_ID,
    adr_id: SCOPE_FREEZE_ADR_ID,
    eligible,
    active_mode: eligible ? "post_g5_eligible" : FROZEN_EXECUTION_MODE,
    companion_status: eligible ? "ELIGIBLE_FOR_ADR_REVIEW" : COMPANION_DEFER_STATE,
    desktop_status: eligible ? "ELIGIBLE_FOR_ADR_REVIEW" : DESKTOP_DEFER_STATE,
    verified_prerequisites: verifiedPrerequisites,
    missing_prerequisites: missingPrerequisites,
    verified_gates: verifiedGates,
    missing_gates: missingGates,
    blocked_gates: eligible ? [] : [...DEFERRED_COMPANION_DESKTOP_GATES],
    rejection_reasons: rejectionReasons,
  };

  return deepFreeze({
    ...result,
    evaluation_sha256: sha256Canonical(result),
  });
}

/**
 * Verifica fail-closed se um Gate (G0–G13) está autorizado no escopo atual.
 * G0–G5 são autorizados em modo extension_only; G6–G13 falham fechado enquanto
 * a elegibilidade pós-G5 não estiver integralmente comprovada.
 *
 * @param {string} gateId
 * @param {object} [evidence]
 * @returns {object}
 */
export function assertGateAuthorizedInScope(gateId, evidence = {}) {
  if (typeof gateId !== "string" || gateId.trim().length === 0) {
    throw new ScopeFreezeViolationError(
      "FAIL_CLOSED: gateId deve ser uma string não vazia.",
      "FAIL_CLOSED:INVALID_GATE_ID",
    );
  }

  const normalized = gateId.trim().toUpperCase();

  if (ACTIVE_GATES_SET.has(normalized)) {
    return deepFreeze({
      authorized: true,
      gate_id: normalized,
      scope_mode: FROZEN_EXECUTION_MODE,
      companion_status: COMPANION_DEFER_STATE,
    });
  }

  if (DEFERRED_GATES_SET.has(normalized)) {
    const eligibility = evaluatePostG5UnfreezeEligibility(evidence);
    if (!eligibility.eligible) {
      throw new ScopeFreezeViolationError(
        `FAIL_CLOSED: Gate ${normalized} bloqueado (DEFERRED_POST_G5). Pré-requisitos/gates pendentes: ${[
          ...eligibility.missing_prerequisites,
          ...eligibility.missing_gates,
        ].join(", ")}.`,
        "FAIL_CLOSED:GATE_DEFERRED_POST_G5",
        eligibility.rejection_reasons,
      );
    }

    return deepFreeze({
      authorized: true,
      gate_id: normalized,
      scope_mode: "post_g5_eligible",
      companion_status: eligibility.companion_status,
      evaluation_sha256: eligibility.evaluation_sha256,
    });
  }

  throw new ScopeFreezeViolationError(
    `FAIL_CLOSED: Gate desconhecido "${gateId}". Gates reconhecidos: G0–G13.`,
    "FAIL_CLOSED:UNKNOWN_GATE_ID",
  );
}
