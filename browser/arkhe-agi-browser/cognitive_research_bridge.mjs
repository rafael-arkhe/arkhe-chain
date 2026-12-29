/**
 * Arkhe AGI Browser — Ponte Cognitiva, de Pesquisa e Reality Compiler (AB-M08..AB-M18).
 *
 * Contratos normativos:
 * - ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1
 * - CTRL-BASE-001
 * - Reality Compiler (RC-M01..M12)
 *
 * Módulo autossuficiente sem dependências externas (somente módulos nativos do Node).
 */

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
      "module_id",
      "node_type",
      "epistemic_status",
      "can_authorize_browser_action",
      "artifact_sha256",
    ]),
    invariants: Object.freeze({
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
    this.details = Object.freeze({ ...details });
  }
}

export function deepFreeze(_value) {
  throw new Error("NOT_IMPLEMENTED");
}

export function canonicalizeJson(_value) {
  throw new Error("NOT_IMPLEMENTED");
}

export function sha256Hex(_input) {
  throw new Error("NOT_IMPLEMENTED");
}

/** AB-M08: Gateway Cognitivo (somente propostas imutáveis, sem execução nem Capability). */
export class CognitiveGateway {
  constructor(_options = {}) {
    throw new Error("NOT_IMPLEMENTED");
  }

  propose(_request) {
    throw new Error("NOT_IMPLEMENTED");
  }

  executeEffect(_action) {
    throw new Error("NOT_IMPLEMENTED");
  }
}

/** AB-M09: Orquestrador de Tarefas (exige dispatcherPort injetado para ações com efeito). */
export class TaskOrchestrator {
  constructor(_options = {}) {
    throw new Error("NOT_IMPLEMENTED");
  }

  async executeStep(_step, _proposal) {
    throw new Error("NOT_IMPLEMENTED");
  }

  executeDirect(_action) {
    throw new Error("NOT_IMPLEMENTED");
  }

  getExecutionLog() {
    throw new Error("NOT_IMPLEMENTED");
  }
}

/** AB-M10: Runtime de Agente (bloqueia prompt injection e elevação de privilégio). */
export class AgentRuntime {
  constructor(_options = {}) {
    throw new Error("NOT_IMPLEMENTED");
  }

  evaluateInput(_input) {
    throw new Error("NOT_IMPLEMENTED");
  }

  enforceInput(_input) {
    throw new Error("NOT_IMPLEMENTED");
  }
}

/** AB-M11: Registro Explícito de Ferramentas (fail-closed fora de registro ou escopo). */
export class ToolRegistry {
  constructor(_options = {}) {
    throw new Error("NOT_IMPLEMENTED");
  }

  registerTool(_descriptor) {
    throw new Error("NOT_IMPLEMENTED");
  }

  resolveTool(_toolName, _taskScope) {
    throw new Error("NOT_IMPLEMENTED");
  }

  listTools() {
    throw new Error("NOT_IMPLEMENTED");
  }
}

/** AB-M12: Gateway de Modelo (segregação estrita de canais de prompt). */
export class ModelGateway {
  constructor(_options = {}) {
    throw new Error("NOT_IMPLEMENTED");
  }

  buildPromptEnvelope(_channels) {
    throw new Error("NOT_IMPLEMENTED");
  }
}

/** AB-M13: Gerenciador de Continuidade de Memória (segregado por TrustLevel). */
export class MemoryContinuityManager {
  constructor(_options = {}) {
    throw new Error("NOT_IMPLEMENTED");
  }

  write(_entry) {
    throw new Error("NOT_IMPLEMENTED");
  }

  read(_key, _trustLevel) {
    throw new Error("NOT_IMPLEMENTED");
  }

  promote(_key, _fromTrustLevel, _toTrustLevel) {
    throw new Error("NOT_IMPLEMENTED");
  }

  snapshot(_trustLevel) {
    throw new Error("NOT_IMPLEMENTED");
  }
}

/** AB-M15: Coletor de Evidências com proveniência completa e TrustLevel não confiável. */
export class EvidenceCollector {
  constructor(_options = {}) {
    throw new Error("NOT_IMPLEMENTED");
  }

  collect(_capture) {
    throw new Error("NOT_IMPLEMENTED");
  }
}

/** AB-M14: Orquestrador de Pesquisa (coordena coleta de evidências com proveniência). */
export class ResearchOrchestrator {
  constructor(_options = {}) {
    throw new Error("NOT_IMPLEMENTED");
  }

  collectResearchEvidence(_researchTaskId, _captures) {
    throw new Error("NOT_IMPLEMENTED");
  }
}

/** AB-M16: Grafo de Conhecimento Tipado (proíbe colapso e promoção epistêmica silenciosa). */
export class KnowledgeGraph {
  constructor(_options = {}) {
    throw new Error("NOT_IMPLEMENTED");
  }

  addNode(_node) {
    throw new Error("NOT_IMPLEMENTED");
  }

  addEdge(_edge) {
    throw new Error("NOT_IMPLEMENTED");
  }

  updateNodeEpistemicStatus(_nodeId, _newStatus) {
    throw new Error("NOT_IMPLEMENTED");
  }

  promoteNode(_nodeId, _targetType) {
    throw new Error("NOT_IMPLEMENTED");
  }

  getNode(_nodeId) {
    throw new Error("NOT_IMPLEMENTED");
  }

  getNodesByType(_nodeType) {
    throw new Error("NOT_IMPLEMENTED");
  }

  getEdges() {
    throw new Error("NOT_IMPLEMENTED");
  }

  exportSnapshot() {
    throw new Error("NOT_IMPLEMENTED");
  }
}

/** AB-M17: Ponte para o Reality Compiler (RC-M01..M12). */
export class RealityCompilerBridge {
  constructor(_options = {}) {
    throw new Error("NOT_IMPLEMENTED");
  }

  compileCapturedPageToObservation(_capturedPage) {
    throw new Error("NOT_IMPLEMENTED");
  }

  compileCandidateClaim(_observation, _claimPayload) {
    throw new Error("NOT_IMPLEMENTED");
  }

  compileTypedArtifact(_nodeType, _payload) {
    throw new Error("NOT_IMPLEMENTED");
  }
}

/** AB-M18: Empacotador Determinístico RO-Crate para reprodução científica. */
export class ResearchReproductionPackager {
  constructor(_options = {}) {
    throw new Error("NOT_IMPLEMENTED");
  }

  packageRoCrate(_input) {
    throw new Error("NOT_IMPLEMENTED");
  }

  verifyRoCratePackage(_pkg) {
    throw new Error("NOT_IMPLEMENTED");
  }
}
