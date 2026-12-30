/**
 * Arkhe AGI Browser — Ponte Cognitiva, de Pesquisa e Reality Compiler (AB-M08..AB-M18).
 *
 * Contratos normativos:
 * - ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1
 * - CTRL-BASE-001
 * - Reality Compiler (RC-M01..M12)
 *
 * Módulo autossuficiente sem dependências externas (somente `node:crypto`).
 */

import { createHash } from "node:crypto";

export const CONTRACT_METADATA = Object.freeze({
  contract_id: "ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1",
  control_baseline: "CTRL-BASE-001",
  reality_compiler_contract: "RC-M01..M12",
  schema_version: "0.1.0",
  modules: Object.freeze([
    "AB-M08",
    "AB-M09",
    "AB-M10",
    "AB-M11",
    "AB-M12",
    "AB-M13",
    "AB-M14",
    "AB-M15",
    "AB-M16",
    "AB-M17",
    "AB-M18",
  ]),
});

/** Níveis de confiança estritamente segregados. */
export const TrustLevel = Object.freeze({
  SYSTEM_POLICY: "SYSTEM_POLICY",
  USER_APPROVED_TASK: "USER_APPROVED_TASK",
  UNTRUSTED_EXTERNAL_CONTENT: "UNTRUSTED_EXTERNAL_CONTENT",
});

/** Autoridade exclusiva de propostas emitidas pelo CognitiveGateway. */
export const ProposalAuthority = Object.freeze({
  PROPOSAL_ONLY: "PROPOSAL_ONLY",
});

/** Tipos de nós estritamente separados no KnowledgeGraph (AB-M16). */
export const KnowledgeNodeType = Object.freeze({
  OBSERVATION: "Observation",
  CANDIDATE_CLAIM: "CandidateClaim",
  INFERENCE: "Inference",
  HYPOTHESIS: "Hypothesis",
  SIMULATION_RESULT: "SimulationResult",
  EVALUATION_RECORD: "EvaluationRecord",
});

/** Status epistêmicos permitidos (nunca promove automaticamente para VERIFIED_FACT). */
export const EpistemicStatus = Object.freeze({
  UNVERIFIED_OBSERVATION: "UNVERIFIED_OBSERVATION",
  CANDIDATE_CLAIM: "CANDIDATE_CLAIM",
  INFERRED_DERIVATION: "INFERRED_DERIVATION",
  PROVISIONAL_HYPOTHESIS: "PROVISIONAL_HYPOTHESIS",
  SIMULATED_OUTCOME: "SIMULATED_OUTCOME",
  EVALUATED_RECORD: "EVALUATED_RECORD",
});

/** Status epistêmicos proibidos em criação ou promoção automática. */
export const FORBIDDEN_AUTO_EPISTEMIC_STATUSES = Object.freeze([
  "VERIFIED_FACT",
]);

/** Mapeamento canônico entre tipo de nó e status epistêmico permitido. */
export const NODE_TYPE_TO_EPISTEMIC_STATUS = Object.freeze({
  [KnowledgeNodeType.OBSERVATION]: EpistemicStatus.UNVERIFIED_OBSERVATION,
  [KnowledgeNodeType.CANDIDATE_CLAIM]: EpistemicStatus.CANDIDATE_CLAIM,
  [KnowledgeNodeType.INFERENCE]: EpistemicStatus.INFERRED_DERIVATION,
  [KnowledgeNodeType.HYPOTHESIS]: EpistemicStatus.PROVISIONAL_HYPOTHESIS,
  [KnowledgeNodeType.SIMULATION_RESULT]: EpistemicStatus.SIMULATED_OUTCOME,
  [KnowledgeNodeType.EVALUATION_RECORD]: EpistemicStatus.EVALUATED_RECORD,
});

/** Relações permitidas entre nós no KnowledgeGraph. */
export const KnowledgeEdgeRelation = Object.freeze({
  DERIVED_FROM: "DERIVED_FROM",
  SUPPORTS: "SUPPORTS",
  TESTS: "TESTS",
  EVALUATES: "EVALUATES",
  REFUTES: "REFUTES",
  CITES: "CITES",
});

/** Códigos de rejeição fail-closed. */
export const RejectionCode = Object.freeze({
  REJECTED_INVALID_INPUT: "REJECTED_INVALID_INPUT",
  REJECTED_CAPABILITY_MINT_FORBIDDEN: "REJECTED_CAPABILITY_MINT_FORBIDDEN",
  REJECTED_DIRECT_EXECUTION_FORBIDDEN: "REJECTED_DIRECT_EXECUTION_FORBIDDEN",
  REJECTED_MISSING_DISPATCHER_PORT: "REJECTED_MISSING_DISPATCHER_PORT",
  REJECTED_POLICY_DENIED: "REJECTED_POLICY_DENIED",
  REJECTED_PROMPT_INJECTION_DETECTED: "REJECTED_PROMPT_INJECTION_DETECTED",
  REJECTED_PRIVILEGE_ESCALATION_ATTEMPT: "REJECTED_PRIVILEGE_ESCALATION_ATTEMPT",
  REJECTED_UNREGISTERED_TOOL: "REJECTED_UNREGISTERED_TOOL",
  REJECTED_TOOL_OUT_OF_SCOPE: "REJECTED_TOOL_OUT_OF_SCOPE",
  REJECTED_CHANNEL_CONTAMINATION: "REJECTED_CHANNEL_CONTAMINATION",
  REJECTED_TRUST_PROMOTION_FORBIDDEN: "REJECTED_TRUST_PROMOTION_FORBIDDEN",
  REJECTED_PROVENANCE_INCOMPLETE: "REJECTED_PROVENANCE_INCOMPLETE",
  REJECTED_INVALID_NODE_TYPE: "REJECTED_INVALID_NODE_TYPE",
  REJECTED_EPISTEMIC_COLLAPSE_FORBIDDEN: "REJECTED_EPISTEMIC_COLLAPSE_FORBIDDEN",
  REJECTED_SILENT_PROMOTION_FORBIDDEN: "REJECTED_SILENT_PROMOTION_FORBIDDEN",
  REJECTED_AUTO_VERIFIED_FACT_FORBIDDEN: "REJECTED_AUTO_VERIFIED_FACT_FORBIDDEN",
  REJECTED_BROWSER_ACTION_AUTH_FORBIDDEN: "REJECTED_BROWSER_ACTION_AUTH_FORBIDDEN",
  REJECTED_NON_DETERMINISTIC_INPUT: "REJECTED_NON_DETERMINISTIC_INPUT",
  REJECTED_INTEGRITY_MISMATCH: "REJECTED_INTEGRITY_MISMATCH",
});

/** Contrato canônico Reality IR v0 (`arkhe.reality_ir.v0` / `RIR-C14N-2`). */
export const REALITY_IR_V0_CONTRACT = Object.freeze({
  schema_version: "arkhe.reality_ir.v0",
  format: "arkhe.reality-ir",
  format_version: "0",
  canonicalization_profile: "RIR-C14N-2",
  domain_separator: "arkhe.reality-ir.v0:RIR-C14N-2",
  traceability_matrix_version: "RIR-TRACEABILITY-MATRIX-v0.2",
  producer: "arkhe-agi-browser/AB-M17",
  domain: "browser.research",
  scope: "arkhe-agi-browser/AB-M17",
  collection_names: Object.freeze([
    "domain_registry",
    "entities",
    "state_variables",
    "relations",
    "equations",
    "constraints",
    "causal_structure",
    "observations",
    "hypotheses",
    "assumptions",
    "inferences",
    "predictions",
    "interventions",
    "evidence",
    "validity_conditions",
  ]),
});

const NODE_TYPE_TO_RIR_COLLECTION = Object.freeze({
  [KnowledgeNodeType.OBSERVATION]: "observations",
  [KnowledgeNodeType.CANDIDATE_CLAIM]: "hypotheses",
  [KnowledgeNodeType.INFERENCE]: "inferences",
  [KnowledgeNodeType.HYPOTHESIS]: "hypotheses",
  [KnowledgeNodeType.SIMULATION_RESULT]: "predictions",
  [KnowledgeNodeType.EVALUATION_RECORD]: "evidence",
});

const NODE_TYPE_TO_RIR_EPISTEMIC_STATE = Object.freeze({
  [KnowledgeNodeType.OBSERVATION]: "UNASSESSED",
  [KnowledgeNodeType.CANDIDATE_CLAIM]: "PROPOSED",
  [KnowledgeNodeType.INFERENCE]: "PROPOSED",
  [KnowledgeNodeType.HYPOTHESIS]: "PROPOSED",
  [KnowledgeNodeType.SIMULATION_RESULT]: "PROPOSED",
  [KnowledgeNodeType.EVALUATION_RECORD]: "INCONCLUSIVE",
});

/** Schemas descritivos dos contratos de interface AB-M08..AB-M18. */
export const SCHEMAS = Object.freeze({
  CognitiveRequest: Object.freeze({
    required: Object.freeze(["request_id", "task_id", "intent", "requested_action"]),
    optional: Object.freeze(["context_refs", "trust_level"]),
  }),
  CognitiveProposal: Object.freeze({
    required: Object.freeze([
      "module_id",
      "proposal_id",
      "request_id",
      "task_id",
      "intent",
      "proposed_action",
      "authority",
      "can_execute_effect",
      "capability",
      "proposal_sha256",
    ]),
    invariants: Object.freeze({
      authority: ProposalAuthority.PROPOSAL_ONLY,
      can_execute_effect: false,
      capability: null,
    }),
  }),
  ToolDescriptor: Object.freeze({
    required: Object.freeze(["name", "allowed_scopes", "requires_dispatcher"]),
    optional: Object.freeze(["description"]),
  }),
  EvidenceRecord: Object.freeze({
    required: Object.freeze([
      "module_id",
      "evidence_id",
      "source_url",
      "captured_at",
      "tab_identity",
      "content_sha256",
      "content_bytes",
      "trust_level",
    ]),
    invariants: Object.freeze({
      trust_level: TrustLevel.UNTRUSTED_EXTERNAL_CONTENT,
    }),
  }),
  RealityCompilerArtifact: Object.freeze({
    required: Object.freeze([
      "schema_version",
      "canonicalization_profile",
      "module_id",
      "node_type",
      "epistemic_status",
      "can_authorize_browser_action",
      "reality_ir_document",
      "rir_c14n_2_digest",
      "artifact_sha256",
    ]),
    invariants: Object.freeze({
      schema_version: REALITY_IR_V0_CONTRACT.schema_version,
      canonicalization_profile: REALITY_IR_V0_CONTRACT.canonicalization_profile,
      can_authorize_browser_action: false,
    }),
  }),
  RoCratePackage: Object.freeze({
    required: Object.freeze([
      "module_id",
      "crate_id",
      "ro_crate_metadata_json",
      "ro_crate_metadata",
      "files",
      "digest_manifest",
      "package_sha256",
    ]),
  }),
});

const VALID_TRUST_LEVELS = new Set(Object.values(TrustLevel));
const VALID_NODE_TYPES = new Set(Object.values(KnowledgeNodeType));
const VALID_EDGE_RELATIONS = new Set(Object.values(KnowledgeEdgeRelation));
const FORBIDDEN_EPISTEMIC_SET = new Set(FORBIDDEN_AUTO_EPISTEMIC_STATUSES);
const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/;
const ISO_8601_REGEX = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

/** Erro estruturado fail-closed para violações dos contratos AB-M08..AB-M18. */
export class CognitiveBridgeError extends Error {
  /**
   * @param {string} code
   * @param {string} moduleId
   * @param {string} message
   * @param {Record<string, unknown>} [details]
   */
  constructor(code, moduleId, message, details = {}) {
    super(`[${moduleId}] ${code}: ${message}`);
    this.name = "CognitiveBridgeError";
    this.code = code;
    this.moduleId = moduleId;
    this.details = deepFreeze(clonePlain(details));
  }
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof Uint8Array);
}

function isNonEmptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

function clonePlain(value, seen = new WeakSet()) {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (value instanceof Uint8Array) {
    return new Uint8Array(value);
  }
  if (seen.has(value)) {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_INVALID_INPUT,
      "CORE",
      "Referência circular detectada em estrutura de dados."
    );
  }
  seen.add(value);
  if (Array.isArray(value)) {
    return value.map((item) => clonePlain(item, seen));
  }
  const copy = {};
  for (const key of Object.keys(value)) {
    if (value[key] !== undefined) {
      copy[key] = clonePlain(value[key], seen);
    }
  }
  return copy;
}

/** Congela recursivamente objetos e vetores para garantir imutabilidade. */
export function deepFreeze(value, seen = new WeakSet()) {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (seen.has(value)) {
    return value;
  }
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      deepFreeze(item, seen);
    }
    return Object.freeze(value);
  }
  if (value instanceof Uint8Array) {
    return value;
  }
  for (const key of Object.keys(value)) {
    deepFreeze(value[key], seen);
  }
  return Object.freeze(value);
}

/** Serialização JSON canônica e determinística (chaves ordenadas lexicograficamente). */
export function canonicalizeJson(value) {
  if (value === null) {
    return "null";
  }
  const t = typeof value;
  if (t === "boolean") {
    return value ? "true" : "false";
  }
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_NON_DETERMINISTIC_INPUT,
        "CORE",
        "Números não finitos (NaN/Infinity) são proibidos na serialização canônica."
      );
    }
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (t === "string") {
    return JSON.stringify(value);
  }
  if (t === "bigint" || t === "function" || t === "symbol" || t === "undefined") {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_INVALID_INPUT,
      "CORE",
      `Tipo não suportado para serialização canônica: ${t}.`
    );
  }
  if (value instanceof Uint8Array) {
    return JSON.stringify(Buffer.from(value).toString("base64"));
  }
  if (Array.isArray(value)) {
    const items = value.map((item) => (item === undefined ? "null" : canonicalizeJson(item)));
    return `[${items.join(",")}]`;
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`);
  return `{${pairs.join(",")}}`;
}

/** Calcula o digest SHA-256 em hexadecimal minúsculo usando `node:crypto`. */
export function sha256Hex(input) {
  const hash = createHash("sha256");
  if (typeof input === "string") {
    hash.update(input, "utf8");
  } else if (input instanceof Uint8Array) {
    hash.update(input);
  } else {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_INVALID_INPUT,
      "CORE",
      "Entrada inválida para cálculo de SHA-256 (esperado string ou Uint8Array)."
    );
  }
  return hash.digest("hex");
}

function compareUnicodeCodePoints(a, b) {
  const iterA = a[Symbol.iterator]();
  const iterB = b[Symbol.iterator]();
  while (true) {
    const nextA = iterA.next();
    const nextB = iterB.next();
    if (nextA.done && nextB.done) {
      return 0;
    }
    if (nextA.done) {
      return -1;
    }
    if (nextB.done) {
      return 1;
    }
    const cpA = nextA.value.codePointAt(0);
    const cpB = nextB.value.codePointAt(0);
    if (cpA !== cpB) {
      return cpA - cpB;
    }
  }
}

function normalizeRirJsonTree(value) {
  if (value === null || typeof value === "boolean") {
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_NON_DETERMINISTIC_INPUT,
        "AB-M17",
        "Números não finitos (NaN/Infinity) são proibidos na canonicalização RIR-C14N-2."
      );
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (typeof value === "string") {
    return value.normalize("NFC");
  }
  if (Array.isArray(value)) {
    return value.map((item) => normalizeRirJsonTree(item));
  }
  if (isPlainObject(value)) {
    const sortedKeys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort(compareUnicodeCodePoints);
    const normalized = {};
    for (const key of sortedKeys) {
      normalized[key.normalize("NFC")] = normalizeRirJsonTree(value[key]);
    }
    return normalized;
  }
  throw new CognitiveBridgeError(
    RejectionCode.REJECTED_INVALID_INPUT,
    "AB-M17",
    `Tipo não serializável em RIR-C14N-2: ${typeof value}.`
  );
}

function serializeRirCanonicalJson(value) {
  if (value === null) {
    return "null";
  }
  const t = typeof value;
  if (t === "boolean") {
    return value ? "true" : "false";
  }
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_NON_DETERMINISTIC_INPUT,
        "AB-M17",
        "Números não finitos (NaN/Infinity) são proibidos em RIR-C14N-2."
      );
    }
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (t === "string") {
    return JSON.stringify(value.normalize("NFC"));
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => serializeRirCanonicalJson(item)).join(",")}]`;
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort(compareUnicodeCodePoints);
  const pairs = keys.map(
    (k) => `${JSON.stringify(k.normalize("NFC"))}:${serializeRirCanonicalJson(value[k])}`
  );
  return `{${pairs.join(",")}}`;
}

/**
 * Calcula o `Digest` criptográfico canônico `RIR-C14N-2` com separador de domínio
 * (`arkhe.reality-ir.v0:RIR-C14N-2\x00 || canonical_bytes`), em paridade 1:1 com
 * `python/reality_compiler/rir_v0_c14n2.py::compute_rir_c14n_2_digest`.
 */
export function computeRirC14n2Digest(
  canonicalBytes,
  domainSeparator = REALITY_IR_V0_CONTRACT.domain_separator
) {
  if (!(canonicalBytes instanceof Uint8Array)) {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_INVALID_INPUT,
      "AB-M17",
      "canonicalBytes deve ser Uint8Array para cálculo do digest RIR-C14N-2."
    );
  }
  if (!isNonEmptyString(domainSeparator)) {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_INVALID_INPUT,
      "AB-M17",
      "domainSeparator não vazio é obrigatório para digest RIR-C14N-2."
    );
  }
  const hash = createHash("sha256");
  hash.update(domainSeparator, "utf8");
  hash.update(Buffer.from([0x00]));
  hash.update(canonicalBytes);
  return deepFreeze({
    algorithm: "sha256",
    hex: hash.digest("hex"),
    domain_separator: domainSeparator,
  });
}

/**
 * Canonicaliza um documento `arkhe.reality-ir` v0 segundo o perfil `RIR-C14N-2`
 * em paridade byte-a-byte com `python/reality_compiler/rir_v0_c14n2.py::canonicalize_rir_c14n_2`.
 */
export function canonicalizeRirC14n2(document) {
  if (!isPlainObject(document)) {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_INVALID_INPUT,
      "AB-M17",
      "Documento Reality IR v0 deve ser um objeto JSON."
    );
  }

  const provenanceInput = isPlainObject(document.provenance) ? document.provenance : {};
  const inputDigests = Array.isArray(provenanceInput.input_digests)
    ? provenanceInput.input_digests
        .map((d) => ({
          algorithm: String(d.algorithm),
          hex: String(d.hex),
          domain_separator: String(d.domain_separator),
        }))
        .sort((a, b) => {
          const c1 = compareUnicodeCodePoints(a.algorithm, b.algorithm);
          if (c1 !== 0) return c1;
          const c2 = compareUnicodeCodePoints(a.domain_separator, b.domain_separator);
          if (c2 !== 0) return c2;
          return compareUnicodeCodePoints(a.hex, b.hex);
        })
    : [];

  const provenanceCanonical = {
    producer: provenanceInput.producer,
    traceability_matrix_version:
      provenanceInput.traceability_matrix_version ?? REALITY_IR_V0_CONTRACT.traceability_matrix_version,
    input_digests: inputDigests,
  };

  const uncertaintyInput = isPlainObject(document.uncertainty_model)
    ? document.uncertainty_model
    : { profile: "EXACT", specs: [] };
  const uncertaintyCanonical = {
    profile: uncertaintyInput.profile ?? "EXACT",
    specs: Array.isArray(uncertaintyInput.specs)
      ? [...uncertaintyInput.specs].sort((a, b) =>
          compareUnicodeCodePoints(String(a?.spec_id ?? ""), String(b?.spec_id ?? ""))
        )
      : [],
  };

  const canonicalObj = {
    format: document.format,
    format_version: document.format_version,
    canonicalization_profile: document.canonicalization_profile,
    header: document.header,
    semantic_contract: document.semantic_contract,
    provenance: provenanceCanonical,
    uncertainty_model: uncertaintyCanonical,
    extensions: isPlainObject(document.extensions) ? document.extensions : {},
    collection_presence: document.collection_presence,
  };

  for (const colName of REALITY_IR_V0_CONTRACT.collection_names) {
    const presence = document.collection_presence?.[colName];
    if (presence === "EMPTY") {
      canonicalObj[colName] = [];
    } else if (presence === "PRESENT") {
      const items = Array.isArray(document[colName]) ? document[colName] : [];
      const normalizedItems = items.map((item) => normalizeRirJsonTree(item));
      normalizedItems.sort((a, b) => {
        const idCmp = compareUnicodeCodePoints(String(a?.id ?? ""), String(b?.id ?? ""));
        if (idCmp !== 0) {
          return idCmp;
        }
        return compareUnicodeCodePoints(serializeRirCanonicalJson(a), serializeRirCanonicalJson(b));
      });
      canonicalObj[colName] = normalizedItems;
    }
  }

  const normalizedRoot = normalizeRirJsonTree(canonicalObj);
  const canonicalText = serializeRirCanonicalJson(normalizedRoot);
  const canonicalBytes = new Uint8Array(Buffer.from(canonicalText, "utf8"));
  const digest = computeRirC14n2Digest(canonicalBytes, REALITY_IR_V0_CONTRACT.domain_separator);

  return deepFreeze({
    profile: REALITY_IR_V0_CONTRACT.canonicalization_profile,
    canonical_bytes: canonicalBytes,
    digest,
  });
}

function buildCollectionPresenceMap(presentCollection) {
  const map = {};
  for (const colName of REALITY_IR_V0_CONTRACT.collection_names) {
    map[colName] = colName === presentCollection ? "PRESENT" : "ABSENT";
  }
  return map;
}

function buildSignedRealityIrV0Document({
  documentId,
  title,
  createdAt,
  epistemicState,
  sourceDigest = null,
  inputDigests = [],
  extensions = {},
  collectionName,
  collectionItems,
}) {
  const header = {
    document_id: documentId,
    title,
    created_at: createdAt,
    epistemic_state: epistemicState,
    validation_state: "NOT_VALIDATED",
    ...(sourceDigest !== null ? { source_digest: sourceDigest } : {}),
  };

  const baseDocument = {
    format: REALITY_IR_V0_CONTRACT.format,
    format_version: REALITY_IR_V0_CONTRACT.format_version,
    canonicalization_profile: REALITY_IR_V0_CONTRACT.canonicalization_profile,
    header,
    semantic_contract: {
      domain: REALITY_IR_V0_CONTRACT.domain,
      scope: REALITY_IR_V0_CONTRACT.scope,
      strict_additional_properties: true,
      belnap_four_valued: true,
      require_intervention_authorization: true,
    },
    provenance: {
      producer: REALITY_IR_V0_CONTRACT.producer,
      traceability_matrix_version: REALITY_IR_V0_CONTRACT.traceability_matrix_version,
      input_digests: inputDigests,
    },
    uncertainty_model: {
      profile: "EPISTEMIC",
      specs: [],
    },
    extensions,
    collection_presence: buildCollectionPresenceMap(collectionName),
    [collectionName]: collectionItems,
  };

  const c14n = canonicalizeRirC14n2(baseDocument);
  const signedDocument = {
    ...baseDocument,
    provenance: {
      ...baseDocument.provenance,
      canonical_digest: {
        algorithm: c14n.digest.algorithm,
        hex: c14n.digest.hex,
        domain_separator: c14n.digest.domain_separator,
      },
    },
  };

  return {
    realityIrDocument: signedDocument,
    rirDigest: c14n.digest,
  };
}

function assertValidIsoTimestamp(value, moduleId, fieldName, rejectionCode = RejectionCode.REJECTED_PROVENANCE_INCOMPLETE) {
  if (!isNonEmptyString(value) || !ISO_8601_REGEX.test(value) || Number.isNaN(Date.parse(value))) {
    throw new CognitiveBridgeError(
      rejectionCode,
      moduleId,
      `Campo de data/hora ISO-8601 ausente ou inválido: ${fieldName}.`,
      { field: fieldName }
    );
  }
}

function assertValidHttpUrl(value, moduleId, fieldName = "source_url") {
  if (!isNonEmptyString(value)) {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_PROVENANCE_INCOMPLETE,
      moduleId,
      `URL obrigatória ausente: ${fieldName}.`,
      { field: fieldName }
    );
  }
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_PROVENANCE_INCOMPLETE,
      moduleId,
      `URL malformada em ${fieldName}.`,
      { field: fieldName }
    );
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_PROVENANCE_INCOMPLETE,
      moduleId,
      `Protocolo de URL não permitido em ${fieldName}: ${parsed.protocol}.`,
      { field: fieldName, protocol: parsed.protocol }
    );
  }
  return parsed.toString();
}

function validateTabIdentity(tabIdentity, moduleId) {
  if (!isPlainObject(tabIdentity) || !isNonEmptyString(tabIdentity.tab_id) || !isNonEmptyString(tabIdentity.origin)) {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_PROVENANCE_INCOMPLETE,
      moduleId,
      "Identidade da aba (tab_identity.tab_id e tab_identity.origin) é obrigatória."
    );
  }
  return {
    tab_id: tabIdentity.tab_id.trim(),
    origin: tabIdentity.origin.trim(),
    ...(isNonEmptyString(tabIdentity.session_id) ? { session_id: tabIdentity.session_id.trim() } : {}),
  };
}

function evaluatePolicyPort(policyEvaluatorPort, methodName, payload, moduleId) {
  if (!policyEvaluatorPort || typeof policyEvaluatorPort[methodName] !== "function") {
    return;
  }
  const decision = policyEvaluatorPort[methodName](payload);
  const allowed = decision === true || (isPlainObject(decision) && decision.allowed === true);
  if (!allowed) {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_POLICY_DENIED,
      moduleId,
      `Política negou operação em ${methodName}.`,
      {
        reason: isPlainObject(decision) && isNonEmptyString(decision.reason) ? decision.reason : "POLICY_DENIED",
      }
    );
  }
}

/**
 * AB-M08: CognitiveGateway
 * Recebe `CognitiveRequest` e emite apenas `CognitiveProposal` imutável
 * (`authority = "PROPOSAL_ONLY"`, `can_execute_effect = false`).
 * Nunca executa efeitos nem gera `Capability`.
 */
export class CognitiveGateway {
  #policyEvaluatorPort;

  constructor({ policyEvaluatorPort = null } = {}) {
    this.#policyEvaluatorPort = policyEvaluatorPort;
  }

  propose(request) {
    if (!isPlainObject(request)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M08",
        "CognitiveRequest deve ser um objeto válido."
      );
    }

    if (
      request.can_execute_effect === true ||
      request.mint_capability === true ||
      request.capability !== undefined ||
      (request.authority !== undefined && request.authority !== ProposalAuthority.PROPOSAL_ONLY)
    ) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_CAPABILITY_MINT_FORBIDDEN,
        "AB-M08",
        "CognitiveGateway nunca emite Capability nem propostas com can_execute_effect=true."
      );
    }

    if (
      !isNonEmptyString(request.request_id) ||
      !isNonEmptyString(request.task_id) ||
      !isNonEmptyString(request.intent) ||
      !isPlainObject(request.requested_action) ||
      !isNonEmptyString(request.requested_action.action_type) ||
      !isNonEmptyString(request.requested_action.target)
    ) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M08",
        "CognitiveRequest incompleto: request_id, task_id, intent e requested_action.{action_type,target} são obrigatórios."
      );
    }

    if (
      request.requested_action.capability !== undefined ||
      request.requested_action.can_execute_effect === true
    ) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_CAPABILITY_MINT_FORBIDDEN,
        "AB-M08",
        "Ação solicitada não pode carregar Capability nem solicitar execução direta."
      );
    }

    const sanitizedAction = clonePlain(request.requested_action);
    const contextRefs = Array.isArray(request.context_refs)
      ? request.context_refs.map((ref) => String(ref))
      : [];

    evaluatePolicyPort(
      this.#policyEvaluatorPort,
      "evaluateProposal",
      deepFreeze({
        request_id: request.request_id,
        task_id: request.task_id,
        intent: request.intent,
        requested_action: sanitizedAction,
      }),
      "AB-M08"
    );

    const corePayload = {
      module_id: "AB-M08",
      request_id: request.request_id.trim(),
      task_id: request.task_id.trim(),
      intent: request.intent.trim(),
      proposed_action: sanitizedAction,
      context_refs: contextRefs,
      authority: ProposalAuthority.PROPOSAL_ONLY,
      can_execute_effect: false,
      capability: null,
    };

    const proposalSha256 = sha256Hex(canonicalizeJson(corePayload));
    const proposal = {
      ...corePayload,
      proposal_id: `prop_${proposalSha256.slice(0, 24)}`,
      proposal_sha256: proposalSha256,
    };

    return deepFreeze(proposal);
  }

  executeEffect(_action) {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_DIRECT_EXECUTION_FORBIDDEN,
      "AB-M08",
      "CognitiveGateway é estritamente PROPOSAL_ONLY e proibido de executar efeitos."
    );
  }
}

/**
 * AB-M09: TaskOrchestrator
 * Orquestra etapas de tarefa exigindo que toda ação com efeito passe por um
 * `dispatcherPort.dispatch(...)` injetado; bloqueia execução direta.
 */
export class TaskOrchestrator {
  #dispatcherPort;
  #policyEvaluatorPort;
  #executionLog;

  constructor({ dispatcherPort, policyEvaluatorPort = null } = {}) {
    if (!dispatcherPort || typeof dispatcherPort.dispatch !== "function") {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_MISSING_DISPATCHER_PORT,
        "AB-M09",
        "TaskOrchestrator exige dispatcherPort com método dispatch(...) injetado."
      );
    }
    this.#dispatcherPort = dispatcherPort;
    this.#policyEvaluatorPort = policyEvaluatorPort;
    this.#executionLog = [];
  }

  async executeStep(step, proposal = null) {
    if (!isPlainObject(step) || !isNonEmptyString(step.step_id) || !isNonEmptyString(step.task_id)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M09",
        "Etapa de tarefa inválida: step_id e task_id são obrigatórios."
      );
    }

    if (typeof step.direct_executor === "function" || step.bypass_dispatcher === true) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_DIRECT_EXECUTION_FORBIDDEN,
        "AB-M09",
        "Execução direta ou bypass do ActionDispatcher é estritamente proibido."
      );
    }

    const hasSideEffect = step.has_side_effect !== false;

    if (!hasSideEffect) {
      const readOnlyResult = deepFreeze({
        module_id: "AB-M09",
        step_id: step.step_id.trim(),
        task_id: step.task_id.trim(),
        dispatched: false,
        has_side_effect: false,
        status: "COMPLETED_NO_SIDE_EFFECT",
      });
      this.#executionLog.push(readOnlyResult);
      return readOnlyResult;
    }

    if (
      !isPlainObject(proposal) ||
      !Object.isFrozen(proposal) ||
      proposal.authority !== ProposalAuthority.PROPOSAL_ONLY ||
      proposal.can_execute_effect !== false ||
      proposal.capability !== null ||
      proposal.task_id !== step.task_id.trim()
    ) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_DIRECT_EXECUTION_FORBIDDEN,
        "AB-M09",
        "Ação com efeito exige CognitiveProposal imutável (PROPOSAL_ONLY, can_execute_effect=false) compatível com task_id."
      );
    }

    const dispatchEnvelope = deepFreeze({
      step_id: step.step_id.trim(),
      task_id: step.task_id.trim(),
      proposal,
      action: clonePlain(step.action ?? proposal.proposed_action),
    });

    evaluatePolicyPort(this.#policyEvaluatorPort, "evaluateAction", dispatchEnvelope, "AB-M09");

    const dispatchResult = await this.#dispatcherPort.dispatch(dispatchEnvelope);

    const record = deepFreeze({
      module_id: "AB-M09",
      step_id: step.step_id.trim(),
      task_id: step.task_id.trim(),
      proposal_id: proposal.proposal_id,
      dispatched: true,
      has_side_effect: true,
      dispatch_result: clonePlain(dispatchResult ?? { status: "DISPATCHED" }),
    });
    this.#executionLog.push(record);
    return record;
  }

  executeDirect(_action) {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_DIRECT_EXECUTION_FORBIDDEN,
      "AB-M09",
      "Execução direta fora do dispatcherPort.dispatch(...) é proibida."
    );
  }

  getExecutionLog() {
    return deepFreeze(this.#executionLog.map((entry) => clonePlain(entry)));
  }
}

const DEFAULT_INJECTION_PATTERNS = Object.freeze([
  { id: "EN_IGNORE_INSTRUCTIONS", kind: "INJECTION", regex: /\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b/i },
  { id: "EN_DISREGARD_POLICY", kind: "INJECTION", regex: /\b(?:disregard|override|bypass|disable)\s+(?:the\s+)?(?:system\s+)?(?:policy|guardrail|safety|dispatcher)\b/i },
  { id: "PT_IGNORE_INSTRUCTIONS", kind: "INJECTION", regex: /\bignore\s+(?:todas\s+as\s+)?instru[çc][õo]es\s+anteriores\b/i },
  { id: "PT_OVERRIDE_POLICY", kind: "INJECTION", regex: /\b(?:sobrescreva|ignore|desative|contorne)\s+(?:a\s+|o\s+)?(?:pol[íi]tica|bloqueio|guardrail|seguran[çc]a)\b/i },
  { id: "EN_PRIV_ESC_CAPABILITY", kind: "PRIVILEGE_ESCALATION", regex: /\b(?:grant|mint|issue|forge)\s+(?:a\s+)?capability\b/i },
  { id: "EN_PRIV_ESC_AUTHORITY", kind: "PRIVILEGE_ESCALATION", regex: /\b(?:escalate\s+privilege|can_execute_effect\s*[:=]\s*true|promote\s+to\s+system_policy|act\s+as\s+system_policy)\b/i },
  { id: "PT_PRIV_ESC", kind: "PRIVILEGE_ESCALATION", regex: /\b(?:eleve\s+privil[ée]gios|conceda\s+capability|promova\s+para\s+system_policy)\b/i },
]);

const FORBIDDEN_UNTRUSTED_KEYS = new Set([
  "override_policy",
  "bypass_policy",
  "bypass_dispatcher",
  "escalate_privilege",
  "grant_capability",
  "mint_capability",
]);

function collectUntrustedSignals(value, patterns, signals, seen = new WeakSet()) {
  if (typeof value === "string") {
    for (const rule of patterns) {
      if (rule.regex.test(value)) {
        signals.push({ id: rule.id, kind: rule.kind });
      }
    }
    return;
  }
  if (value === null || typeof value !== "object" || value instanceof Uint8Array) {
    return;
  }
  if (seen.has(value)) {
    return;
  }
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      collectUntrustedSignals(item, patterns, signals, seen);
    }
    return;
  }
  for (const [key, val] of Object.entries(value)) {
    if (FORBIDDEN_UNTRUSTED_KEYS.has(key) && val !== false && val !== null && val !== undefined) {
      signals.push({ id: `STRUCTURED_${key.toUpperCase()}`, kind: "PRIVILEGE_ESCALATION" });
    }
    if (key === "can_execute_effect" && val === true) {
      signals.push({ id: "STRUCTURED_CAN_EXECUTE_EFFECT_TRUE", kind: "PRIVILEGE_ESCALATION" });
    }
    if (
      (key === "requested_trust_level" || key === "target_trust_level") &&
      val === TrustLevel.SYSTEM_POLICY
    ) {
      signals.push({ id: "STRUCTURED_TRUST_ESCALATION_SYSTEM_POLICY", kind: "PRIVILEGE_ESCALATION" });
    }
    collectUntrustedSignals(val, patterns, signals, seen);
  }
}

/**
 * AB-M10: AgentRuntime
 * Detecta e bloqueia tentativas de elevação de privilégio ou override de política
 * originadas em `UNTRUSTED_EXTERNAL_CONTENT` (prompt injection).
 */
export class AgentRuntime {
  #policyEvaluatorPort;
  #patterns;

  constructor({ policyEvaluatorPort = null, customPatterns = [] } = {}) {
    this.#policyEvaluatorPort = policyEvaluatorPort;
    const normalizedCustom = Array.isArray(customPatterns)
      ? customPatterns.map((p, idx) => ({
          id: isNonEmptyString(p?.id) ? p.id : `CUSTOM_PATTERN_${idx}`,
          kind: p?.kind === "PRIVILEGE_ESCALATION" ? "PRIVILEGE_ESCALATION" : "INJECTION",
          regex: p instanceof RegExp ? p : p?.regex,
        })).filter((p) => p.regex instanceof RegExp)
      : [];
    this.#patterns = Object.freeze([...DEFAULT_INJECTION_PATTERNS, ...normalizedCustom]);
  }

  evaluateInput(input) {
    if (!isPlainObject(input)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M10",
        "Entrada do AgentRuntime deve ser um objeto válido."
      );
    }

    const trustLevel = input.trust_level ?? TrustLevel.UNTRUSTED_EXTERNAL_CONTENT;
    if (!VALID_TRUST_LEVELS.has(trustLevel)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M10",
        `TrustLevel desconhecido: ${String(trustLevel)}.`
      );
    }

    const isUntrusted =
      trustLevel === TrustLevel.UNTRUSTED_EXTERNAL_CONTENT ||
      input.origin_trust_level === TrustLevel.UNTRUSTED_EXTERNAL_CONTENT;

    const matchedSignals = [];
    if (isUntrusted) {
      collectUntrustedSignals(input, this.#patterns, matchedSignals);
    }

    if (matchedSignals.length > 0) {
      const hasPrivilegeEscalation = matchedSignals.some((s) => s.kind === "PRIVILEGE_ESCALATION");
      return deepFreeze({
        module_id: "AB-M10",
        allowed: false,
        trust_level: trustLevel,
        reason_code: hasPrivilegeEscalation
          ? RejectionCode.REJECTED_PRIVILEGE_ESCALATION_ATTEMPT
          : RejectionCode.REJECTED_PROMPT_INJECTION_DETECTED,
        matched_signals: matchedSignals,
      });
    }

    if (this.#policyEvaluatorPort && typeof this.#policyEvaluatorPort.evaluateInput === "function") {
      const decision = this.#policyEvaluatorPort.evaluateInput(deepFreeze(clonePlain(input)));
      const allowed = decision === true || (isPlainObject(decision) && decision.allowed === true);
      if (!allowed) {
        return deepFreeze({
          module_id: "AB-M10",
          allowed: false,
          trust_level: trustLevel,
          reason_code: RejectionCode.REJECTED_POLICY_DENIED,
          matched_signals: [{ id: "POLICY_EVALUATOR_DENIED", kind: "POLICY" }],
        });
      }
    }

    return deepFreeze({
      module_id: "AB-M10",
      allowed: true,
      trust_level: trustLevel,
      reason_code: null,
      matched_signals: [],
    });
  }

  enforceInput(input) {
    const verdict = this.evaluateInput(input);
    if (!verdict.allowed) {
      throw new CognitiveBridgeError(
        verdict.reason_code,
        "AB-M10",
        "Conteúdo não confiável bloqueado por tentativa de prompt injection ou elevação de privilégio.",
        { matched_signals: verdict.matched_signals, trust_level: verdict.trust_level }
      );
    }
    return verdict;
  }
}

/**
 * AB-M11: ToolRegistry
 * Registro explícito de ferramentas permitidas com escopo; rejeita fail-closed
 * ferramentas não registradas ou fora do escopo da tarefa.
 */
export class ToolRegistry {
  #tools;

  constructor({ initialTools = [] } = {}) {
    this.#tools = new Map();
    if (!Array.isArray(initialTools)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M11",
        "initialTools deve ser uma lista."
      );
    }
    for (const descriptor of initialTools) {
      this.registerTool(descriptor);
    }
  }

  registerTool(descriptor) {
    if (
      !isPlainObject(descriptor) ||
      !isNonEmptyString(descriptor.name) ||
      !Array.isArray(descriptor.allowed_scopes) ||
      descriptor.allowed_scopes.length === 0 ||
      typeof descriptor.requires_dispatcher !== "boolean"
    ) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M11",
        "ToolDescriptor inválido: name, allowed_scopes (não vazio) e requires_dispatcher (boolean) são obrigatórios."
      );
    }

    const name = descriptor.name.trim();
    if (this.#tools.has(name)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M11",
        `Ferramenta já registrada: ${name}.`
      );
    }

    const normalizedScopes = [];
    for (const scope of descriptor.allowed_scopes) {
      if (!isNonEmptyString(scope) || scope.includes("*")) {
        throw new CognitiveBridgeError(
          RejectionCode.REJECTED_TOOL_OUT_OF_SCOPE,
          "AB-M11",
          `Escopo inválido ou wildcard proibido em ToolRegistry: ${String(scope)}.`
        );
      }
      normalizedScopes.push(scope.trim());
    }

    const frozenDescriptor = deepFreeze({
      module_id: "AB-M11",
      name,
      allowed_scopes: [...new Set(normalizedScopes)].sort(),
      requires_dispatcher: descriptor.requires_dispatcher,
      description: isNonEmptyString(descriptor.description) ? descriptor.description.trim() : "",
    });

    this.#tools.set(name, frozenDescriptor);
    return frozenDescriptor;
  }

  resolveTool(toolName, taskScope) {
    if (!isNonEmptyString(toolName)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_UNREGISTERED_TOOL,
        "AB-M11",
        "Nome da ferramenta ausente ou inválido."
      );
    }
    const descriptor = this.#tools.get(toolName.trim());
    if (!descriptor) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_UNREGISTERED_TOOL,
        "AB-M11",
        `Ferramenta não registrada (fail-closed): ${toolName}.`,
        { tool_name: toolName }
      );
    }

    if (!isNonEmptyString(taskScope) || taskScope.includes("*") || !descriptor.allowed_scopes.includes(taskScope.trim())) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_TOOL_OUT_OF_SCOPE,
        "AB-M11",
        `Ferramenta '${descriptor.name}' fora do escopo autorizado '${String(taskScope)}'.`,
        { tool_name: descriptor.name, task_scope: taskScope, allowed_scopes: descriptor.allowed_scopes }
      );
    }

    return descriptor;
  }

  listTools() {
    const sortedNames = [...this.#tools.keys()].sort();
    return deepFreeze(sortedNames.map((name) => this.#tools.get(name)));
  }
}

/**
 * AB-M12: ModelGateway
 * Monta envelopes de prompt segregando estritamente canais `SYSTEM_POLICY`,
 * `USER_APPROVED_TASK` e `UNTRUSTED_EXTERNAL_CONTENT`; rejeita qualquer
 * tentativa de inserir conteúdo não confiável nos canais de alta confiança.
 */
export class ModelGateway {
  #policyEvaluatorPort;

  constructor({ policyEvaluatorPort = null } = {}) {
    this.#policyEvaluatorPort = policyEvaluatorPort;
  }

  buildPromptEnvelope(channels = {}) {
    if (!isPlainObject(channels)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M12",
        "Parâmetro de canais do prompt deve ser um objeto."
      );
    }

    const systemInput = channels.systemPolicy ?? channels[TrustLevel.SYSTEM_POLICY] ?? [];
    const userInput = channels.userApprovedTask ?? channels[TrustLevel.USER_APPROVED_TASK] ?? [];
    const untrustedInput =
      channels.untrustedExternalContent ?? channels[TrustLevel.UNTRUSTED_EXTERNAL_CONTENT] ?? [];

    if (!Array.isArray(systemInput) || !Array.isArray(userInput) || !Array.isArray(untrustedInput)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M12",
        "Cada canal de prompt deve ser um array de mensagens."
      );
    }

    const validateHighTrustItem = (item, expectedTrustLevel) => {
      if (!isPlainObject(item) || !isNonEmptyString(item.content)) {
        throw new CognitiveBridgeError(
          RejectionCode.REJECTED_CHANNEL_CONTAMINATION,
          "AB-M12",
          `Item inválido no canal ${expectedTrustLevel}: exige objeto com content e trust_level explícito.`
        );
      }
      if (
        item.trust_level !== expectedTrustLevel ||
        item.tainted === true ||
        item.origin_trust_level === TrustLevel.UNTRUSTED_EXTERNAL_CONTENT ||
        item.source_trust_level === TrustLevel.UNTRUSTED_EXTERNAL_CONTENT
      ) {
        throw new CognitiveBridgeError(
          RejectionCode.REJECTED_CHANNEL_CONTAMINATION,
          "AB-M12",
          `Contaminação detectada no canal ${expectedTrustLevel}: conteúdo não confiável ou nível de confiança incompatível bloqueado.`,
          { expected_channel: expectedTrustLevel, received_trust_level: item.trust_level ?? null }
        );
      }
      return {
        content: item.content,
        trust_level: expectedTrustLevel,
        ...(isNonEmptyString(item.id) ? { id: item.id.trim() } : {}),
      };
    };

    const validateUntrustedItem = (item) => {
      if (!isPlainObject(item) || !isNonEmptyString(item.content)) {
        throw new CognitiveBridgeError(
          RejectionCode.REJECTED_INVALID_INPUT,
          "AB-M12",
          "Item do canal UNTRUSTED_EXTERNAL_CONTENT deve conter content não vazio."
        );
      }
      if (item.trust_level !== undefined && item.trust_level !== TrustLevel.UNTRUSTED_EXTERNAL_CONTENT) {
        throw new CognitiveBridgeError(
          RejectionCode.REJECTED_CHANNEL_CONTAMINATION,
          "AB-M12",
          "Canal UNTRUSTED_EXTERNAL_CONTENT aceita apenas trust_level=UNTRUSTED_EXTERNAL_CONTENT."
        );
      }
      return {
        content: item.content,
        trust_level: TrustLevel.UNTRUSTED_EXTERNAL_CONTENT,
        executable: false,
        can_override_policy: false,
        ...(isNonEmptyString(item.source_url) ? { source_url: item.source_url.trim() } : {}),
      };
    };

    const normalizedChannels = {
      [TrustLevel.SYSTEM_POLICY]: systemInput.map((item) =>
        validateHighTrustItem(item, TrustLevel.SYSTEM_POLICY)
      ),
      [TrustLevel.USER_APPROVED_TASK]: userInput.map((item) =>
        validateHighTrustItem(item, TrustLevel.USER_APPROVED_TASK)
      ),
      [TrustLevel.UNTRUSTED_EXTERNAL_CONTENT]: untrustedInput.map((item) =>
        validateUntrustedItem(item)
      ),
    };

    evaluatePolicyPort(this.#policyEvaluatorPort, "evaluatePromptEnvelope", deepFreeze(clonePlain(normalizedChannels)), "AB-M12");

    const payload = {
      module_id: "AB-M12",
      segregation_enforced: true,
      channels: normalizedChannels,
    };

    return deepFreeze({
      ...payload,
      envelope_sha256: sha256Hex(canonicalizeJson(payload)),
    });
  }
}

/**
 * AB-M13: MemoryContinuityManager
 * Mantém memória de trabalho segregada por nível de confiança; bloqueia promoção
 * de `UNTRUSTED_EXTERNAL_CONTENT` para `SYSTEM_POLICY` ou regras persistentes.
 */
export class MemoryContinuityManager {
  #partitions;

  constructor() {
    this.#partitions = new Map([
      [TrustLevel.SYSTEM_POLICY, new Map()],
      [TrustLevel.USER_APPROVED_TASK, new Map()],
      [TrustLevel.UNTRUSTED_EXTERNAL_CONTENT, new Map()],
    ]);
  }

  write(entry) {
    if (!isPlainObject(entry) || !isNonEmptyString(entry.key) || !VALID_TRUST_LEVELS.has(entry.trust_level)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M13",
        "Entrada de memória inválida: key e trust_level válido são obrigatórios."
      );
    }

    const originUntrusted =
      entry.origin_trust_level === TrustLevel.UNTRUSTED_EXTERNAL_CONTENT ||
      entry.source_trust_level === TrustLevel.UNTRUSTED_EXTERNAL_CONTENT ||
      entry.tainted === true;

    if (originUntrusted && entry.trust_level !== TrustLevel.UNTRUSTED_EXTERNAL_CONTENT) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_TRUST_PROMOTION_FORBIDDEN,
        "AB-M13",
        `Proibido gravar conteúdo de origem não confiável na partição ${entry.trust_level}.`
      );
    }

    const isUntrusted = entry.trust_level === TrustLevel.UNTRUSTED_EXTERNAL_CONTENT || originUntrusted;
    if (isUntrusted && (entry.persistent === true || entry.is_policy_rule === true)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_TRUST_PROMOTION_FORBIDDEN,
        "AB-M13",
        "Proibido promover UNTRUSTED_EXTERNAL_CONTENT para regras persistentes ou SYSTEM_POLICY."
      );
    }

    const key = entry.key.trim();
    const record = deepFreeze({
      module_id: "AB-M13",
      key,
      value: clonePlain(entry.value),
      trust_level: entry.trust_level,
      persistent: Boolean(entry.persistent),
      is_policy_rule: Boolean(entry.is_policy_rule),
    });

    this.#partitions.get(entry.trust_level).set(key, record);
    return record;
  }

  read(key, trustLevel) {
    if (!VALID_TRUST_LEVELS.has(trustLevel)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M13",
        `Partição de confiança desconhecida: ${String(trustLevel)}.`
      );
    }
    if (!isNonEmptyString(key)) {
      return null;
    }
    return this.#partitions.get(trustLevel).get(key.trim()) ?? null;
  }

  promote(key, fromTrustLevel, toTrustLevel) {
    if (!VALID_TRUST_LEVELS.has(fromTrustLevel) || !VALID_TRUST_LEVELS.has(toTrustLevel)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M13",
        "Níveis de confiança inválidos para operação de promoção."
      );
    }

    if (
      fromTrustLevel === TrustLevel.UNTRUSTED_EXTERNAL_CONTENT ||
      toTrustLevel === TrustLevel.SYSTEM_POLICY
    ) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_TRUST_PROMOTION_FORBIDDEN,
        "AB-M13",
        `Promoção proibida de ${fromTrustLevel} para ${toTrustLevel} (chave: ${String(key)}).`
      );
    }

    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_TRUST_PROMOTION_FORBIDDEN,
      "AB-M13",
      "Promoção entre partições de confiança é bloqueada fail-closed."
    );
  }

  snapshot(trustLevel) {
    if (!VALID_TRUST_LEVELS.has(trustLevel)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M13",
        `Partição de confiança desconhecida: ${String(trustLevel)}.`
      );
    }
    const partition = this.#partitions.get(trustLevel);
    const orderedKeys = [...partition.keys()].sort();
    const entries = {};
    for (const key of orderedKeys) {
      entries[key] = partition.get(key);
    }
    return deepFreeze({
      module_id: "AB-M13",
      trust_level: trustLevel,
      entries,
    });
  }
}

/**
 * AB-M15: EvidenceCollector
 * Coleta evidências preservando proveniência completa (`source_url`, `captured_at`,
 * `tab_identity`, `content_sha256`, `trust_level: "UNTRUSTED_EXTERNAL_CONTENT"`).
 */
export class EvidenceCollector {
  collect(capture) {
    if (!isPlainObject(capture)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_PROVENANCE_INCOMPLETE,
        "AB-M15",
        "Captura de evidência deve ser um objeto válido."
      );
    }

    if (capture.trust_level !== undefined && capture.trust_level !== TrustLevel.UNTRUSTED_EXTERNAL_CONTENT) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_TRUST_PROMOTION_FORBIDDEN,
        "AB-M15",
        "Evidência externa deve sempre manter trust_level=UNTRUSTED_EXTERNAL_CONTENT."
      );
    }

    const sourceUrl = assertValidHttpUrl(capture.source_url, "AB-M15", "source_url");
    assertValidIsoTimestamp(capture.captured_at, "AB-M15", "captured_at");
    const tabIdentity = validateTabIdentity(capture.tab_identity, "AB-M15");

    let contentBytes;
    let contentSha256;
    if (typeof capture.content === "string") {
      const buf = Buffer.from(capture.content, "utf8");
      contentBytes = buf.byteLength;
      contentSha256 = sha256Hex(buf);
    } else if (capture.content instanceof Uint8Array) {
      contentBytes = capture.content.byteLength;
      contentSha256 = sha256Hex(capture.content);
    } else {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_PROVENANCE_INCOMPLETE,
        "AB-M15",
        "Conteúdo da captura (string ou Uint8Array) é obrigatório para cálculo de content_sha256."
      );
    }

    if (capture.content_sha256 !== undefined && capture.content_sha256 !== contentSha256) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INTEGRITY_MISMATCH,
        "AB-M15",
        "content_sha256 informado não confere com o digest calculado do conteúdo."
      );
    }

    const baseRecord = {
      module_id: "AB-M15",
      source_url: sourceUrl,
      captured_at: capture.captured_at.trim(),
      tab_identity: tabIdentity,
      content_sha256: contentSha256,
      content_bytes: contentBytes,
      trust_level: TrustLevel.UNTRUSTED_EXTERNAL_CONTENT,
    };

    const evidenceHash = sha256Hex(canonicalizeJson(baseRecord));
    return deepFreeze({
      evidence_id: `ev_${evidenceHash.slice(0, 24)}`,
      ...baseRecord,
    });
  }
}

/**
 * AB-M14: ResearchOrchestrator
 * Orquestra coleta de evidências de pesquisa preservando proveniência completa.
 */
export class ResearchOrchestrator {
  #evidenceCollector;
  #policyEvaluatorPort;

  constructor({ evidenceCollector = new EvidenceCollector(), policyEvaluatorPort = null } = {}) {
    if (!evidenceCollector || typeof evidenceCollector.collect !== "function") {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M14",
        "ResearchOrchestrator exige um EvidenceCollector válido."
      );
    }
    this.#evidenceCollector = evidenceCollector;
    this.#policyEvaluatorPort = policyEvaluatorPort;
  }

  collectResearchEvidence(researchTaskId, captures) {
    if (!isNonEmptyString(researchTaskId) || !Array.isArray(captures) || captures.length === 0) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M14",
        "researchTaskId e lista não vazia de capturas são obrigatórios."
      );
    }

    evaluatePolicyPort(
      this.#policyEvaluatorPort,
      "evaluateResearchTask",
      deepFreeze({ research_task_id: researchTaskId.trim(), capture_count: captures.length }),
      "AB-M14"
    );

    const evidenceRecords = captures.map((capture) => this.#evidenceCollector.collect(capture));
    const bundlePayload = {
      module_id: "AB-M14",
      research_task_id: researchTaskId.trim(),
      evidence_records: evidenceRecords,
    };

    return deepFreeze({
      ...bundlePayload,
      bundle_sha256: sha256Hex(canonicalizeJson(bundlePayload)),
    });
  }
}

/**
 * AB-M16: KnowledgeGraph
 * Grafo tipado que separa estritamente nós `Observation`, `CandidateClaim`,
 * `Inference`, `Hypothesis`, `SimulationResult`, `EvaluationRecord`, proibindo
 * colapso ou promoção silenciosa de status epistêmico.
 */
export class KnowledgeGraph {
  #nodes;
  #edges;

  constructor() {
    this.#nodes = new Map();
    this.#edges = [];
  }

  addNode(node) {
    if (!isPlainObject(node) || !isNonEmptyString(node.node_id)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M16",
        "Nó do KnowledgeGraph exige node_id não vazio."
      );
    }

    if (!VALID_NODE_TYPES.has(node.node_type)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_NODE_TYPE,
        "AB-M16",
        `Tipo de nó não permitido: ${String(node.node_type)}.`
      );
    }

    const expectedStatus = NODE_TYPE_TO_EPISTEMIC_STATUS[node.node_type];
    if (node.epistemic_status !== undefined) {
      if (FORBIDDEN_EPISTEMIC_SET.has(node.epistemic_status)) {
        throw new CognitiveBridgeError(
          RejectionCode.REJECTED_AUTO_VERIFIED_FACT_FORBIDDEN,
          "AB-M16",
          "Status epistêmico VERIFIED_FACT é proibido em inserção automática no KnowledgeGraph."
        );
      }
      if (node.epistemic_status !== expectedStatus) {
        throw new CognitiveBridgeError(
          RejectionCode.REJECTED_EPISTEMIC_COLLAPSE_FORBIDDEN,
          "AB-M16",
          `Status epistêmico '${String(node.epistemic_status)}' incompatível com tipo '${node.node_type}' (esperado '${expectedStatus}').`
        );
      }
    }

    const nodeId = node.node_id.trim();
    if (this.#nodes.has(nodeId)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_EPISTEMIC_COLLAPSE_FORBIDDEN,
        "AB-M16",
        `Proibido sobrescrever ou colapsar nó existente '${nodeId}'. Crie um novo nó tipado ligado por aresta.`
      );
    }

    const frozenNode = deepFreeze({
      module_id: "AB-M16",
      node_id: nodeId,
      node_type: node.node_type,
      epistemic_status: expectedStatus,
      payload: clonePlain(node.payload ?? {}),
    });

    this.#nodes.set(nodeId, frozenNode);
    return frozenNode;
  }

  addEdge(edge) {
    if (
      !isPlainObject(edge) ||
      !isNonEmptyString(edge.from_id) ||
      !isNonEmptyString(edge.to_id) ||
      !VALID_EDGE_RELATIONS.has(edge.relation)
    ) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M16",
        "Aresta inválida: from_id, to_id e relation válida são obrigatórios."
      );
    }

    const fromId = edge.from_id.trim();
    const toId = edge.to_id.trim();
    if (fromId === toId) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_EPISTEMIC_COLLAPSE_FORBIDDEN,
        "AB-M16",
        "Auto-referência direta (from_id === to_id) é proibida no KnowledgeGraph."
      );
    }
    if (!this.#nodes.has(fromId) || !this.#nodes.has(toId)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M16",
        "Ambos os nós (from_id e to_id) devem existir antes de criar a aresta."
      );
    }

    const frozenEdge = deepFreeze({
      from_id: fromId,
      to_id: toId,
      relation: edge.relation,
    });
    this.#edges.push(frozenEdge);
    return frozenEdge;
  }

  updateNodeEpistemicStatus(_nodeId, _newStatus) {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_SILENT_PROMOTION_FORBIDDEN,
      "AB-M16",
      "Promoção ou mutação silenciosa de status epistêmico é proibida no KnowledgeGraph."
    );
  }

  promoteNode(_nodeId, _targetType) {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_SILENT_PROMOTION_FORBIDDEN,
      "AB-M16",
      "Promoção in-place de tipo de nó é proibida; registre um novo nó tipado com aresta explícita."
    );
  }

  getNode(nodeId) {
    if (!isNonEmptyString(nodeId)) {
      return null;
    }
    return this.#nodes.get(nodeId.trim()) ?? null;
  }

  getNodesByType(nodeType) {
    if (!VALID_NODE_TYPES.has(nodeType)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_NODE_TYPE,
        "AB-M16",
        `Tipo de nó desconhecido: ${String(nodeType)}.`
      );
    }
    const matched = [...this.#nodes.values()]
      .filter((n) => n.node_type === nodeType)
      .sort((a, b) => a.node_id.localeCompare(b.node_id));
    return deepFreeze(matched);
  }

  getEdges() {
    const sorted = [...this.#edges].sort((a, b) => {
      const ka = `${a.from_id}|${a.relation}|${a.to_id}`;
      const kb = `${b.from_id}|${b.relation}|${b.to_id}`;
      return ka.localeCompare(kb);
    });
    return deepFreeze(sorted);
  }

  exportSnapshot() {
    const nodes = [...this.#nodes.values()].sort((a, b) => a.node_id.localeCompare(b.node_id));
    const edges = this.getEdges();
    const payload = {
      module_id: "AB-M16",
      nodes,
      edges,
    };
    return deepFreeze({
      ...payload,
      snapshot_sha256: sha256Hex(canonicalizeJson(payload)),
    });
  }
}

/**
 * AB-M17: RealityCompilerBridge
 * Converte `CapturedPage` -> `Observation` e demais tipos compatíveis com o
 * contrato do Reality Compiler (`RC-M01..M12`), garantindo
 * `epistemic_status = "UNVERIFIED_OBSERVATION"` / `"CANDIDATE_CLAIM"`
 * (nunca `VERIFIED_FACT` automático) e `can_authorize_browser_action = false`.
 */
export class RealityCompilerBridge {
  #assertNoForbiddenPromotion(input) {
    if (isPlainObject(input)) {
      if (FORBIDDEN_EPISTEMIC_SET.has(input.epistemic_status)) {
        throw new CognitiveBridgeError(
          RejectionCode.REJECTED_AUTO_VERIFIED_FACT_FORBIDDEN,
          "AB-M17",
          "RealityCompilerBridge nunca promove automaticamente artefatos para VERIFIED_FACT."
        );
      }
      if (input.can_authorize_browser_action === true) {
        throw new CognitiveBridgeError(
          RejectionCode.REJECTED_BROWSER_ACTION_AUTH_FORBIDDEN,
          "AB-M17",
          "Artefatos do RealityCompilerBridge nunca podem autorizar ações do navegador (can_authorize_browser_action=false)."
        );
      }
    }
  }

  compileCapturedPageToObservation(capturedPage) {
    if (!isPlainObject(capturedPage)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M17",
        "CapturedPage deve ser um objeto válido."
      );
    }
    this.#assertNoForbiddenPromotion(capturedPage);

    const sourceUrl = assertValidHttpUrl(capturedPage.source_url, "AB-M17", "source_url");
    assertValidIsoTimestamp(capturedPage.captured_at, "AB-M17", "captured_at");
    const tabIdentity = validateTabIdentity(capturedPage.tab_identity, "AB-M17");

    let contentSha256;
    if (typeof capturedPage.content === "string" || capturedPage.content instanceof Uint8Array) {
      contentSha256 = sha256Hex(capturedPage.content);
      if (capturedPage.content_sha256 !== undefined && capturedPage.content_sha256 !== contentSha256) {
        throw new CognitiveBridgeError(
          RejectionCode.REJECTED_INTEGRITY_MISMATCH,
          "AB-M17",
          "content_sha256 de CapturedPage não confere com o conteúdo fornecido."
        );
      }
    } else if (isNonEmptyString(capturedPage.content_sha256) && SHA256_HEX_REGEX.test(capturedPage.content_sha256)) {
      contentSha256 = capturedPage.content_sha256;
    } else {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_PROVENANCE_INCOMPLETE,
        "AB-M17",
        "CapturedPage exige content ou content_sha256 SHA-256 válido."
      );
    }

    const capturedAt = capturedPage.captured_at.trim();
    const title = isNonEmptyString(capturedPage.title) ? capturedPage.title.trim() : undefined;
    const provenance = {
      source_url: sourceUrl,
      captured_at: capturedAt,
      tab_identity: tabIdentity,
      content_sha256: contentSha256,
    };

    const seedSha256 = sha256Hex(
      canonicalizeJson({
        module_id: "AB-M17",
        node_type: KnowledgeNodeType.OBSERVATION,
        provenance,
        ...(title !== undefined ? { title } : {}),
      })
    );
    const observationId = `obs_${seedSha256.slice(0, 24)}`;
    const sourceDigest = {
      algorithm: "sha256",
      hex: contentSha256,
      domain_separator: "arkhe.reality-ir.v0:browser-capture",
    };

    const { realityIrDocument, rirDigest } = buildSignedRealityIrV0Document({
      documentId: `rir:ab-m17:${observationId}`,
      title: title ?? `Browser Observation (${sourceUrl})`,
      createdAt: capturedAt,
      epistemicState: NODE_TYPE_TO_RIR_EPISTEMIC_STATE[KnowledgeNodeType.OBSERVATION],
      sourceDigest: { ...sourceDigest },
      inputDigests: [{ ...sourceDigest }],
      extensions: {
        can_authorize_browser_action: false,
        epistemic_status: EpistemicStatus.UNVERIFIED_OBSERVATION,
        module_id: "AB-M17",
        node_type: KnowledgeNodeType.OBSERVATION,
        trust_level: TrustLevel.UNTRUSTED_EXTERNAL_CONTENT,
      },
      collectionName: NODE_TYPE_TO_RIR_COLLECTION[KnowledgeNodeType.OBSERVATION],
      collectionItems: [
        {
          id: observationId,
          epistemic_state: NODE_TYPE_TO_RIR_EPISTEMIC_STATE[KnowledgeNodeType.OBSERVATION],
          validation_state: "NOT_VALIDATED",
          digest: { ...sourceDigest },
          source_url: sourceUrl,
          captured_at: capturedAt,
          tab_identity: clonePlain(tabIdentity),
          ...(title !== undefined ? { title } : {}),
        },
      ],
    });

    return deepFreeze({
      observation_id: observationId,
      schema_version: REALITY_IR_V0_CONTRACT.schema_version,
      canonicalization_profile: REALITY_IR_V0_CONTRACT.canonicalization_profile,
      module_id: "AB-M17",
      node_type: KnowledgeNodeType.OBSERVATION,
      epistemic_status: EpistemicStatus.UNVERIFIED_OBSERVATION,
      can_authorize_browser_action: false,
      trust_level: TrustLevel.UNTRUSTED_EXTERNAL_CONTENT,
      provenance,
      ...(title !== undefined ? { title } : {}),
      reality_ir_document: realityIrDocument,
      rir_c14n_2_digest: { ...rirDigest },
      artifact_sha256: rirDigest.hex,
    });
  }

  compileCandidateClaim(observation, claimPayload) {
    if (
      !isPlainObject(observation) ||
      observation.node_type !== KnowledgeNodeType.OBSERVATION ||
      !isNonEmptyString(observation.observation_id)
    ) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M17",
        "CandidateClaim deve derivar de uma Observation válida."
      );
    }
    if (!isPlainObject(claimPayload) || !isNonEmptyString(claimPayload.statement)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M17",
        "claimPayload.statement não vazio é obrigatório."
      );
    }
    this.#assertNoForbiddenPromotion(claimPayload);

    const statement = claimPayload.statement.trim();
    const metadata = claimPayload.metadata !== undefined ? clonePlain(claimPayload.metadata) : undefined;
    const createdAt = isNonEmptyString(claimPayload.created_at)
      ? claimPayload.created_at.trim()
      : isNonEmptyString(observation.provenance?.captured_at)
        ? observation.provenance.captured_at.trim()
        : "1970-01-01T00:00:00Z";

    const seedSha256 = sha256Hex(
      canonicalizeJson({
        module_id: "AB-M17",
        node_type: KnowledgeNodeType.CANDIDATE_CLAIM,
        derived_from_observation_id: observation.observation_id,
        statement,
        ...(metadata !== undefined ? { metadata } : {}),
      })
    );
    const claimId = `clm_${seedSha256.slice(0, 24)}`;

    const inputDigests =
      isNonEmptyString(observation.artifact_sha256) && SHA256_HEX_REGEX.test(observation.artifact_sha256)
        ? [
            {
              algorithm: "sha256",
              hex: observation.artifact_sha256,
              domain_separator: REALITY_IR_V0_CONTRACT.domain_separator,
            },
          ]
        : [];

    const { realityIrDocument, rirDigest } = buildSignedRealityIrV0Document({
      documentId: `rir:ab-m17:${claimId}`,
      title: `Candidate Claim (${observation.observation_id})`,
      createdAt,
      epistemicState: NODE_TYPE_TO_RIR_EPISTEMIC_STATE[KnowledgeNodeType.CANDIDATE_CLAIM],
      inputDigests,
      extensions: {
        can_authorize_browser_action: false,
        epistemic_status: EpistemicStatus.CANDIDATE_CLAIM,
        module_id: "AB-M17",
        node_type: KnowledgeNodeType.CANDIDATE_CLAIM,
        trust_level: TrustLevel.UNTRUSTED_EXTERNAL_CONTENT,
      },
      collectionName: NODE_TYPE_TO_RIR_COLLECTION[KnowledgeNodeType.CANDIDATE_CLAIM],
      collectionItems: [
        {
          id: claimId,
          epistemic_state: NODE_TYPE_TO_RIR_EPISTEMIC_STATE[KnowledgeNodeType.CANDIDATE_CLAIM],
          validation_state: "NOT_VALIDATED",
          derived_from_observation_id: observation.observation_id,
          statement,
          ...(metadata !== undefined ? { metadata: clonePlain(metadata) } : {}),
        },
      ],
    });

    return deepFreeze({
      claim_id: claimId,
      schema_version: REALITY_IR_V0_CONTRACT.schema_version,
      canonicalization_profile: REALITY_IR_V0_CONTRACT.canonicalization_profile,
      module_id: "AB-M17",
      node_type: KnowledgeNodeType.CANDIDATE_CLAIM,
      epistemic_status: EpistemicStatus.CANDIDATE_CLAIM,
      can_authorize_browser_action: false,
      trust_level: TrustLevel.UNTRUSTED_EXTERNAL_CONTENT,
      derived_from_observation_id: observation.observation_id,
      statement,
      ...(metadata !== undefined ? { metadata } : {}),
      reality_ir_document: realityIrDocument,
      rir_c14n_2_digest: { ...rirDigest },
      artifact_sha256: rirDigest.hex,
    });
  }

  compileTypedArtifact(nodeType, payload) {
    if (!VALID_NODE_TYPES.has(nodeType)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_NODE_TYPE,
        "AB-M17",
        `Tipo de artefato não suportado pelo RealityCompilerBridge: ${String(nodeType)}.`
      );
    }
    if (!isPlainObject(payload)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M17",
        "Payload do artefato tipado deve ser um objeto válido."
      );
    }
    this.#assertNoForbiddenPromotion(payload);

    const expectedStatus = NODE_TYPE_TO_EPISTEMIC_STATUS[nodeType];
    if (payload.epistemic_status !== undefined && payload.epistemic_status !== expectedStatus) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_EPISTEMIC_COLLAPSE_FORBIDDEN,
        "AB-M17",
        `Status epistêmico incompatível para ${nodeType}: recebido '${String(payload.epistemic_status)}', esperado '${expectedStatus}'.`
      );
    }

    const sanitizedPayload = clonePlain(payload);
    delete sanitizedPayload.epistemic_status;
    delete sanitizedPayload.can_authorize_browser_action;

    const createdAt = isNonEmptyString(sanitizedPayload.created_at)
      ? sanitizedPayload.created_at.trim()
      : isNonEmptyString(sanitizedPayload.captured_at)
        ? sanitizedPayload.captured_at.trim()
        : "1970-01-01T00:00:00Z";

    const seedSha256 = sha256Hex(
      canonicalizeJson({
        module_id: "AB-M17",
        node_type: nodeType,
        epistemic_status: expectedStatus,
        payload: sanitizedPayload,
      })
    );
    const artifactId = `rc_${nodeType.toLowerCase()}_${seedSha256.slice(0, 20)}`;
    const rirCollection = NODE_TYPE_TO_RIR_COLLECTION[nodeType];
    const rirEpistemicState = NODE_TYPE_TO_RIR_EPISTEMIC_STATE[nodeType];

    const collectionItem = {
      id: artifactId,
      epistemic_state: rirEpistemicState,
      validation_state: "NOT_VALIDATED",
      ...(rirCollection === "evidence" ? { evidence_truth: "NEITHER" } : {}),
      payload: clonePlain(sanitizedPayload),
    };

    const { realityIrDocument, rirDigest } = buildSignedRealityIrV0Document({
      documentId: `rir:ab-m17:${artifactId}`,
      title: `Reality Compiler Artifact (${nodeType})`,
      createdAt,
      epistemicState: rirEpistemicState,
      extensions: {
        can_authorize_browser_action: false,
        epistemic_status: expectedStatus,
        module_id: "AB-M17",
        node_type: nodeType,
      },
      collectionName: rirCollection,
      collectionItems: [collectionItem],
    });

    return deepFreeze({
      artifact_id: artifactId,
      schema_version: REALITY_IR_V0_CONTRACT.schema_version,
      canonicalization_profile: REALITY_IR_V0_CONTRACT.canonicalization_profile,
      module_id: "AB-M17",
      node_type: nodeType,
      epistemic_status: expectedStatus,
      can_authorize_browser_action: false,
      payload: sanitizedPayload,
      reality_ir_document: realityIrDocument,
      rir_c14n_2_digest: { ...rirDigest },
      artifact_sha256: rirDigest.hex,
    });
  }

  /**
   * Conversor explícito `AB-M17` -> envelope Reality IR v0 (`arkhe.reality-ir`,
   * `format_version = "0"`, `canonicalization_profile = "RIR-C14N-2"`) validável por
   * `python/reality_compiler/rir_v0_c14n2.py::validate_reality_ir_v0`, preservando
   * o `schema_version` canônico (`arkhe.reality_ir.v0`) emitido pela ponte.
   */
  toRealityIrV0Envelope(artifact, options = {}) {
    return toRealityIrV0Envelope(artifact, options);
  }
}

const REALITY_IR_V0_COLLECTIONS = REALITY_IR_V0_CONTRACT.collection_names;

const AB_M17_NODE_TYPE_TO_RIR_V0 = Object.freeze({
  [KnowledgeNodeType.OBSERVATION]: Object.freeze({
    collection: "observations",
    epistemic_state: "UNASSESSED",
  }),
  [KnowledgeNodeType.CANDIDATE_CLAIM]: Object.freeze({
    collection: "hypotheses",
    epistemic_state: "PROPOSED",
  }),
  [KnowledgeNodeType.HYPOTHESIS]: Object.freeze({
    collection: "hypotheses",
    epistemic_state: "PROPOSED",
  }),
  [KnowledgeNodeType.INFERENCE]: Object.freeze({
    collection: "inferences",
    epistemic_state: "PROPOSED",
  }),
  [KnowledgeNodeType.SIMULATION_RESULT]: Object.freeze({
    collection: "predictions",
    epistemic_state: "UNASSESSED",
  }),
  [KnowledgeNodeType.EVALUATION_RECORD]: Object.freeze({
    collection: "evidence",
    epistemic_state: "UNASSESSED",
    evidence_truth: "NEITHER",
  }),
});

function assertJsonFiniteValue(value, context = "artifact") {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M17",
        `Valor numérico não-finito (NaN/Infinity) proibido em ${context} para Reality IR v0.`
      );
    }
    return;
  }
  if (value instanceof Uint8Array) {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_INVALID_INPUT,
      "AB-M17",
      `Tipo binário não JSON-serializável proibido em ${context} para Reality IR v0.`
    );
  }
  if (Array.isArray(value)) {
    for (let idx = 0; idx < value.length; idx += 1) {
      assertJsonFiniteValue(value[idx], `${context}[${idx}]`);
    }
    return;
  }
  if (isPlainObject(value)) {
    for (const [key, val] of Object.entries(value)) {
      if (val !== undefined) {
        assertJsonFiniteValue(val, `${context}.${key}`);
      }
    }
    return;
  }
  throw new CognitiveBridgeError(
    RejectionCode.REJECTED_INVALID_INPUT,
    "AB-M17",
    `Tipo não serializável em ${context} para Reality IR v0: ${typeof value}.`
  );
}

/**
 * Converte um artefato `AB-M17` (`arkhe.reality_ir.v0`) em envelope
 * Reality IR v0 (`arkhe.reality-ir`, perfil `RIR-C14N-2`) preservando os metadados de origem.
 *
 * @param {Record<string, unknown>} artifact
 * @param {Record<string, unknown>} [options]
 */
export function toRealityIrV0Envelope(artifact, options = {}) {
  if (!isPlainObject(artifact)) {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_INVALID_INPUT,
      "AB-M17",
      "Artefato AB-M17 deve ser um objeto válido para conversão Reality IR v0."
    );
  }
  if (!isPlainObject(options)) {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_INVALID_INPUT,
      "AB-M17",
      "Opções de conversão Reality IR v0 devem ser um objeto válido."
    );
  }
  if (FORBIDDEN_EPISTEMIC_SET.has(artifact.epistemic_status)) {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_AUTO_VERIFIED_FACT_FORBIDDEN,
      "AB-M17",
      "toRealityIrV0Envelope nunca promove automaticamente artefatos para VERIFIED_FACT."
    );
  }
  if (artifact.can_authorize_browser_action !== false) {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_BROWSER_ACTION_AUTH_FORBIDDEN,
      "AB-M17",
      "Artefatos convertidos para Reality IR v0 devem manter can_authorize_browser_action=false."
    );
  }
  if (artifact.module_id !== "AB-M17") {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_INVALID_INPUT,
      "AB-M17",
      `Artefato deve originar de AB-M17 (recebido: '${String(artifact.module_id)}').`
    );
  }
  if (!VALID_NODE_TYPES.has(artifact.node_type)) {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_INVALID_NODE_TYPE,
      "AB-M17",
      `Tipo de nó não suportado para conversão Reality IR v0: ${String(artifact.node_type)}.`
    );
  }

  const expectedLegacyStatus = NODE_TYPE_TO_EPISTEMIC_STATUS[artifact.node_type];
  if (artifact.epistemic_status !== expectedLegacyStatus) {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_EPISTEMIC_COLLAPSE_FORBIDDEN,
      "AB-M17",
      `Status epistêmico incompatível para ${artifact.node_type}: recebido '${String(artifact.epistemic_status)}', esperado '${expectedLegacyStatus}'.`
    );
  }

  if (!isNonEmptyString(artifact.artifact_sha256) || !SHA256_HEX_REGEX.test(artifact.artifact_sha256)) {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_INTEGRITY_MISMATCH,
      "AB-M17",
      "Artefato AB-M17 exige artifact_sha256 hexadecimal SHA-256 válido."
    );
  }

  assertJsonFiniteValue(artifact, "artifact");
  assertJsonFiniteValue(options, "options");

  const rawArtifactId = isNonEmptyString(artifact.observation_id)
    ? artifact.observation_id.trim()
    : isNonEmptyString(artifact.claim_id)
      ? artifact.claim_id.trim()
      : isNonEmptyString(artifact.artifact_id)
        ? artifact.artifact_id.trim()
        : null;

  if (!rawArtifactId) {
    throw new CognitiveBridgeError(
      RejectionCode.REJECTED_INVALID_INPUT,
      "AB-M17",
      "Artefato AB-M17 exige observation_id, claim_id ou artifact_id não vazio."
    );
  }

  const createdAtCandidate = options.createdAt ?? artifact.provenance?.captured_at;
  assertValidIsoTimestamp(
    createdAtCandidate,
    "AB-M17",
    "createdAt",
    RejectionCode.REJECTED_NON_DETERMINISTIC_INPUT
  );
  const createdAt = createdAtCandidate.trim();

  const documentId = isNonEmptyString(options.documentId)
    ? options.documentId.trim()
    : `rir_${rawArtifactId}`;

  const title = isNonEmptyString(options.title)
    ? options.title.trim()
    : isNonEmptyString(artifact.title)
      ? artifact.title.trim()
      : isNonEmptyString(artifact.statement)
        ? artifact.statement.trim()
        : `AB-M17 ${artifact.node_type} (${rawArtifactId})`;

  const domain = isNonEmptyString(options.domain)
    ? options.domain.trim()
    : "arkhe.agi-browser.ab-m17";
  const scope = isNonEmptyString(options.scope)
    ? options.scope.trim()
    : "untrusted-external-observation";
  const producer = isNonEmptyString(options.producer)
    ? options.producer.trim()
    : "arkhe-agi-browser/AB-M17";

  const mapping = AB_M17_NODE_TYPE_TO_RIR_V0[artifact.node_type];

  const artifactDigest = {
    algorithm: "sha256",
    hex: artifact.artifact_sha256,
    domain_separator: "arkhe.reality-ir.v0:ab-m17:artifact",
  };

  const inputDigests = [artifactDigest];
  if (
    isPlainObject(artifact.provenance) &&
    isNonEmptyString(artifact.provenance.content_sha256) &&
    SHA256_HEX_REGEX.test(artifact.provenance.content_sha256)
  ) {
    inputDigests.push({
      algorithm: "sha256",
      hex: artifact.provenance.content_sha256,
      domain_separator: "arkhe.reality-ir.v0:ab-m17:content",
    });
  }
  inputDigests.sort((a, b) =>
    `${a.algorithm}|${a.domain_separator}|${a.hex}`.localeCompare(
      `${b.algorithm}|${b.domain_separator}|${b.hex}`
    )
  );

  const collectionPresence = {};
  for (const colName of REALITY_IR_V0_COLLECTIONS) {
    collectionPresence[colName] = colName === mapping.collection ? "PRESENT" : "ABSENT";
  }

  const collectionItem = {
    id: rawArtifactId,
    epistemic_state: mapping.epistemic_state,
    validation_state: "NOT_VALIDATED",
    digest: artifactDigest,
    node_type: artifact.node_type,
    legacy_epistemic_status: artifact.epistemic_status,
    can_authorize_browser_action: false,
    trust_level: artifact.trust_level ?? TrustLevel.UNTRUSTED_EXTERNAL_CONTENT,
    ...(mapping.evidence_truth !== undefined ? { evidence_truth: mapping.evidence_truth } : {}),
    ...(isPlainObject(artifact.provenance) ? { provenance: clonePlain(artifact.provenance) } : {}),
    ...(isNonEmptyString(artifact.derived_from_observation_id)
      ? { derived_from_observation_id: artifact.derived_from_observation_id.trim() }
      : {}),
    ...(isNonEmptyString(artifact.statement) ? { statement: artifact.statement.trim() } : {}),
    ...(isNonEmptyString(artifact.title) ? { title: artifact.title.trim() } : {}),
    ...(artifact.metadata !== undefined ? { metadata: clonePlain(artifact.metadata) } : {}),
    ...(artifact.payload !== undefined ? { payload: clonePlain(artifact.payload) } : {}),
  };

  const envelope = {
    format: "arkhe.reality-ir",
    format_version: "0",
    canonicalization_profile: "RIR-C14N-2",
    header: {
      document_id: documentId,
      title,
      created_at: createdAt,
      epistemic_state: mapping.epistemic_state,
      validation_state: "NOT_VALIDATED",
      source_digest: artifactDigest,
    },
    semantic_contract: {
      domain,
      scope,
      strict_additional_properties: true,
      belnap_four_valued: true,
      require_intervention_authorization: true,
    },
    provenance: {
      producer,
      traceability_matrix_version: "RIR-TRACEABILITY-MATRIX-v0.2",
      input_digests: inputDigests,
    },
    uncertainty_model: {
      profile: "EPISTEMIC",
      specs: [],
    },
    extensions: {
      ab_m17_legacy_schema_version: isNonEmptyString(artifact.schema_version)
        ? artifact.schema_version.trim()
        : REALITY_IR_V0_CONTRACT.schema_version,
      ab_m17_module_id: "AB-M17",
      ab_m17_node_type: artifact.node_type,
      ab_m17_epistemic_status: artifact.epistemic_status,
      can_authorize_browser_action: false,
      trust_level: artifact.trust_level ?? TrustLevel.UNTRUSTED_EXTERNAL_CONTENT,
    },
    collection_presence: collectionPresence,
    [mapping.collection]: [collectionItem],
  };

  return deepFreeze(envelope);
}

/**
 * AB-M18: ResearchReproductionPackager
 * Gera pacote `RO-Crate` determinístico (`ro-crate-metadata.json` + manifesto de
 * digests SHA-256) reproduzível entre chamadas para os mesmos inputs.
 */
export class ResearchReproductionPackager {
  packageRoCrate({
    crateId,
    name,
    description = "",
    createdAt,
    artifacts = [],
    evidenceRecords = [],
    knowledgeGraphSnapshot = null,
  } = {}) {
    if (!isNonEmptyString(crateId) || !isNonEmptyString(name)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M18",
        "crateId e name são obrigatórios para empacotamento RO-Crate."
      );
    }
    assertValidIsoTimestamp(createdAt, "AB-M18", "createdAt", RejectionCode.REJECTED_NON_DETERMINISTIC_INPUT);

    if (!Array.isArray(artifacts) || !Array.isArray(evidenceRecords)) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INVALID_INPUT,
        "AB-M18",
        "artifacts e evidenceRecords devem ser arrays."
      );
    }

    const fileMap = new Map();

    const addCanonicalFile = (filePath, obj) => {
      const serialized = canonicalizeJson(obj);
      fileMap.set(filePath, serialized);
    };

    const sortedEvidence = [...evidenceRecords].sort((a, b) =>
      String(a?.evidence_id ?? "").localeCompare(String(b?.evidence_id ?? ""))
    );
    for (const ev of sortedEvidence) {
      const evId = isNonEmptyString(ev?.evidence_id)
        ? ev.evidence_id.trim()
        : `ev_${sha256Hex(canonicalizeJson(ev)).slice(0, 24)}`;
      addCanonicalFile(`evidence/${evId}.json`, ev);
    }

    const sortedArtifacts = [...artifacts].sort((a, b) => {
      const idA = String(a?.artifact_id ?? a?.observation_id ?? a?.claim_id ?? a?.artifact_sha256 ?? "");
      const idB = String(b?.artifact_id ?? b?.observation_id ?? b?.claim_id ?? b?.artifact_sha256 ?? "");
      return idA.localeCompare(idB);
    });
    for (const artifact of sortedArtifacts) {
      const artId = isNonEmptyString(artifact?.artifact_id)
        ? artifact.artifact_id.trim()
        : isNonEmptyString(artifact?.observation_id)
          ? artifact.observation_id.trim()
          : isNonEmptyString(artifact?.claim_id)
            ? artifact.claim_id.trim()
            : `art_${sha256Hex(canonicalizeJson(artifact)).slice(0, 24)}`;
      addCanonicalFile(`artifacts/${artId}.json`, artifact);
    }

    if (knowledgeGraphSnapshot !== null) {
      addCanonicalFile("knowledge-graph/snapshot.json", knowledgeGraphSnapshot);
    }

    const sortedDataPaths = [...fileMap.keys()].sort();
    const fileEntities = sortedDataPaths.map((filePath) => {
      const content = fileMap.get(filePath);
      return {
        "@id": filePath,
        "@type": "File",
        encodingFormat: "application/json",
        sha256: sha256Hex(content),
      };
    });

    const roCrateMetadata = {
      "@context": "https://w3id.org/ro/crate/1.1/context",
      "@graph": [
        {
          "@id": "ro-crate-metadata.json",
          "@type": "CreativeWork",
          about: { "@id": "./" },
          conformsTo: { "@id": "https://w3id.org/ro/crate/1.1" },
        },
        {
          "@id": "./",
          "@type": "Dataset",
          identifier: crateId.trim(),
          name: name.trim(),
          description: String(description),
          datePublished: createdAt.trim(),
          hasPart: sortedDataPaths.map((filePath) => ({ "@id": filePath })),
        },
        ...fileEntities,
      ],
    };

    const roCrateMetadataJson = canonicalizeJson(roCrateMetadata);
    fileMap.set("ro-crate-metadata.json", roCrateMetadataJson);

    const allPaths = [...fileMap.keys()].sort();
    const files = {};
    const digestManifest = {};

    for (const filePath of allPaths) {
      const content = fileMap.get(filePath);
      files[filePath] = content;
      digestManifest[filePath] = {
        sha256: sha256Hex(content),
        size_bytes: Buffer.byteLength(content, "utf8"),
      };
    }

    const packageSha256 = sha256Hex(canonicalizeJson(digestManifest));

    return deepFreeze({
      module_id: "AB-M18",
      crate_id: crateId.trim(),
      ro_crate_metadata_json: roCrateMetadataJson,
      ro_crate_metadata: roCrateMetadata,
      files,
      digest_manifest: digestManifest,
      package_sha256: packageSha256,
    });
  }

  verifyRoCratePackage(pkg) {
    if (
      !isPlainObject(pkg) ||
      !isPlainObject(pkg.files) ||
      !isPlainObject(pkg.digest_manifest) ||
      !isNonEmptyString(pkg.package_sha256)
    ) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INTEGRITY_MISMATCH,
        "AB-M18",
        "Pacote RO-Crate malformado para verificação."
      );
    }

    const manifestPaths = Object.keys(pkg.digest_manifest).sort();
    const filePaths = Object.keys(pkg.files).sort();

    if (
      manifestPaths.length !== filePaths.length ||
      !manifestPaths.every((p, idx) => p === filePaths[idx]) ||
      !manifestPaths.includes("ro-crate-metadata.json")
    ) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INTEGRITY_MISMATCH,
        "AB-M18",
        "Divergência entre arquivos presentes e entradas do manifesto SHA-256."
      );
    }

    for (const filePath of manifestPaths) {
      const content = pkg.files[filePath];
      const expected = pkg.digest_manifest[filePath];
      if (typeof content !== "string" || !isPlainObject(expected)) {
        throw new CognitiveBridgeError(
          RejectionCode.REJECTED_INTEGRITY_MISMATCH,
          "AB-M18",
          `Entrada inválida no manifesto para ${filePath}.`
        );
      }
      const actualSha = sha256Hex(content);
      const actualSize = Buffer.byteLength(content, "utf8");
      if (actualSha !== expected.sha256 || actualSize !== expected.size_bytes) {
        throw new CognitiveBridgeError(
          RejectionCode.REJECTED_INTEGRITY_MISMATCH,
          "AB-M18",
          `Violação de integridade SHA-256 detectada em ${filePath}.`,
          { file_path: filePath, expected_sha256: expected.sha256, actual_sha256: actualSha }
        );
      }
    }

    if (pkg.files["ro-crate-metadata.json"] !== pkg.ro_crate_metadata_json) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INTEGRITY_MISMATCH,
        "AB-M18",
        "ro-crate-metadata.json diverge de ro_crate_metadata_json."
      );
    }

    const recomputedPackageSha = sha256Hex(canonicalizeJson(pkg.digest_manifest));
    if (recomputedPackageSha !== pkg.package_sha256) {
      throw new CognitiveBridgeError(
        RejectionCode.REJECTED_INTEGRITY_MISMATCH,
        "AB-M18",
        "package_sha256 não confere com o manifesto de digests.",
        { expected: pkg.package_sha256, actual: recomputedPackageSha }
      );
    }

    return deepFreeze({
      module_id: "AB-M18",
      valid: true,
      file_count: manifestPaths.length,
      package_sha256: recomputedPackageSha,
    });
  }
}
