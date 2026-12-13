// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title AgiN1ReasonCodes
/// @notice Códigos canônicos de decisão do pipeline fail-closed G1 -> G2 -> G3 -> G4 da AGI-N1 (Stage 0).
library AgiN1ReasonCodes {
    bytes32 internal constant APPROVED = keccak256("APPROVED");
    bytes32 internal constant REJECTED_INVALID_SIGNATURE = keccak256("REJECTED_INVALID_SIGNATURE");
    bytes32 internal constant REJECTED_SAFETY_VETO = keccak256("REJECTED_SAFETY_VETO");
    bytes32 internal constant REJECTED_POLICY_VIOLATION = keccak256("REJECTED_POLICY_VIOLATION");
    bytes32 internal constant REJECTED_INSUFFICIENT_EVIDENCE =
        keccak256("REJECTED_INSUFFICIENT_EVIDENCE");
    bytes32 internal constant REJECTED_INDETERMINATE = keccak256("REJECTED_INDETERMINATE");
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

/// @notice Decisão assinada e não sobrescrevível emitida pelo SafetyPlane (G2).
struct SafetyDecision {
    bool approved;
    bytes32 reason_code;
    bytes32 veto_hash;
    bytes signature;
    address safety_signer;
}

/// @notice Recibo selado emitido pelo ActionGate contendo metadados exatos de auditoria.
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
}

/// @notice Retorno estruturado de `AgiN1ActionGate.evaluate`.
struct GateDecision {
    bool approved;
    bytes32 reason_code;
    SealedReceipt receipt;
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
