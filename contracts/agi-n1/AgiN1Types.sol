// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title AgiN1ReasonCodes
/// @notice Códigos canônicos de decisão do pipeline fail-closed G1 -> G2 -> G3 -> G4 da AGI-N1 (Stage 0..3 + M6).
library AgiN1ReasonCodes {
    bytes32 internal constant APPROVED = keccak256("APPROVED");
    bytes32 internal constant REJECTED_INVALID_SIGNATURE = keccak256("REJECTED_INVALID_SIGNATURE");
    bytes32 internal constant REJECTED_SAFETY_VETO = keccak256("REJECTED_SAFETY_VETO");
    bytes32 internal constant REJECTED_POLICY_VIOLATION = keccak256("REJECTED_POLICY_VIOLATION");
    bytes32 internal constant REJECTED_INSUFFICIENT_EVIDENCE =
        keccak256("REJECTED_INSUFFICIENT_EVIDENCE");
    bytes32 internal constant REJECTED_INDETERMINATE = keccak256("REJECTED_INDETERMINATE");
    bytes32 internal constant REJECTED_MODEL_NOT_PINNED = keccak256("REJECTED_MODEL_NOT_PINNED");
    bytes32 internal constant REJECTED_COMPLIANCE_VIOLATION =
        keccak256("REJECTED_COMPLIANCE_VIOLATION");
}

/// @notice Proposta submetida ao portão de governança AGI-N1.
struct Proposal {
    string model_name;
    string model_version;
    bytes32 context_hash;
    bytes payload;
    bytes32 action_type;
    bool is_write_action;
    uint16 risk_score;
    bytes32[] evidence_refs;
    uint16 evidence_coverage;
    bool pii_exposed;
    bytes32 consent_scope;
    bytes pubkey;
    bytes32 signature_scheme;
}

/// @notice Contexto de conformidade M6 (LGPD + Decreto 13.135/2026) anexado à proposta N1.
/// @dev A flag `lgpd_anonymization_opinion` nunca constitui aprovação legal automática.
struct ComplianceContext {
    bytes32 pii_commitment;
    bytes32 regulatory_trail_hash;
    bool pii_sanitized;
    bool decree_13135_human_oversight;
    bool lgpd_anonymization_opinion;
}

/// @notice Decisão assinada e não sobrescrevível emitida pelo SafetyPlane (G2).
struct SafetyDecision {
    bool approved;
    bytes32 reason_code;
    bytes32 veto_hash;
    bytes signature;
    address safety_signer;
}

/// @notice Recibo único N1 selado emitido pelo ActionGate contendo metadados exatos de auditoria,
///         vínculo imutável a `consent_scope`, compromisso de PII sanitizado, trilha do Decreto 13.135/2026
///         e identificador da versão de modelo fixada (`pinned_model_id`).
struct SealedReceipt {
    string model_name;
    string model_version;
    bytes32 policy_id;
    string policy_version;
    bytes32 context_hash;
    uint16 evidence_coverage;
    uint16 risk_score;
    SafetyDecision safety_plane_decision;
    bytes32 decision_code;
    bytes32 receipt_hash;
    bytes32 consent_scope;
    bytes32 pii_commitment;
    bytes32 regulatory_trail_hash;
    bytes32 pinned_model_id;
}

/// @notice Retorno estruturado de `AgiN1ActionGate.evaluate` e `evaluateWithCompliance`.
struct GateDecision {
    bool approved;
    bytes32 reason_code;
    SealedReceipt receipt;
}

/// @notice Episódio `HumanDecision` ancorado no WormGraph N1 sob autoridade exclusiva do atendente humano.
struct HumanDecisionRecord {
    bytes32 decision_hash;
    bytes32 receipt_hash;
    address attendant;
    bytes32 decision_kind;
    bytes32 final_action_hash;
    uint32 handle_time_ms;
    uint64 sequence;
    bytes32 mmr_root;
}

/// @title IModelVersionRegistry
/// @notice Interface de resolução exata (model_name + model_version) sobre o ModelRegistry canônico da AGIEVM.
interface IModelVersionRegistry {
    function resolve(string calldata modelName, string calldata modelVersion)
        external
        view
        returns (address modelAddress, string memory exactVersion, bool promoted);
}

/// @title IAgiN1SafetyPlane
/// @notice Interface do plano de segurança independente (G2) da AGI-N1.
interface IAgiN1SafetyPlane {
    function evaluate(Proposal calldata proposal) external returns (SafetyDecision memory decision);
}

/// @title IAgiN1SafetyPlaneCompliance
/// @notice Extensão N1/M6 do plano de segurança com guarda de PII sanitizado, consent_scope e Decreto 13.135/2026.
interface IAgiN1SafetyPlaneCompliance is IAgiN1SafetyPlane {
    function evaluateCompliance(Proposal calldata proposal, ComplianceContext calldata compliance)
        external
        returns (SafetyDecision memory decision);

    function isConsentScopeActive(bytes32 scope) external view returns (bool);
}

/// @notice Classificação canônica da decisão humana no atendimento assistido AGI-N1 (Estágio 1).
enum HumanDecisionType {
    APPROVE,
    EDIT_AND_APPROVE,
    ESCALATE,
    REJECT
}

/// @notice Entrada assinada para registro de decisão humana vinculada a uma proposta N1.
/// @dev Contém exclusivamente hashes e metadados (nunca dados pessoais brutos on-chain).
struct HumanDecisionInput {
    HumanDecisionType decision_type;
    bytes32 operator_id_hash;
    bytes32 rationale_hash;
    uint64 decided_at;
    bytes operator_pubkey;
    bytes32 signature_scheme;
    bytes signature;
}

/// @notice Registro on-chain imutável de decisão humana vinculada a um episódio N1 (N1EpisodeAnchor).
struct N1HumanDecisionRecord {
    bytes32 proposal_hash;
    bytes32 receipt_hash;
    HumanDecisionType decision_type;
    bytes32 operator_id_hash;
    bytes32 rationale_hash;
    bytes32 consent_scope;
    uint64 decided_at;
    bytes signature;
    bool finalized;
}

/// @notice Episódio N1 ancorado em MMR via WormGraphReceiptAnchor com finalização on-chain.
struct N1EpisodeRecord {
    uint64 sequence;
    bytes32 receipt_hash;
    bytes32 proposal_hash;
    bytes32 parent_hash;
    bytes32 model_id;
    bytes32 chat_seed;
    bytes32 mmr_root;
    bytes32 consent_scope;
    uint64 block_number;
    bool finalized;
    N1HumanDecisionRecord human_decision;
}

/// @title IN1EpisodeAnchor
/// @notice Interface de ancoragem e verificação fail-closed de episódios N1 finalizados on-chain.
interface IN1EpisodeAnchor {
    function anchorN1Episode(
        bytes32 receiptHash,
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 chatSeed,
        bytes32 consentScope,
        HumanDecisionInput calldata humanDecision
    ) external returns (uint64 sequence, bytes32 parentHash, bytes32 mmrRoot);

    function isEpisodeFinalized(bytes32 receiptHash) external view returns (bool);

    function verifyFinalizedEpisode(bytes32 receiptHash)
        external
        view
        returns (
            bool finalized,
            bytes32 mmrRoot,
            bytes32 proposalHash,
            HumanDecisionType decisionType
        );
}
