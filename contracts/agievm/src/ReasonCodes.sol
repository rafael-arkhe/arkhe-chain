// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title ReasonCodes
/// @notice Códigos canônicos de decisão e esquemas de assinatura do AGIEVM (Stages 0 a 3).
library ReasonCodes {
    bytes32 internal constant APPROVED = keccak256("APPROVED");
    bytes32 internal constant REJECTED_SAFETY_PLANE = keccak256("REJECTED_SAFETY_PLANE");
    bytes32 internal constant REJECTED_GUARDIAN_PAUSED = keccak256("REJECTED_GUARDIAN_PAUSED");
    bytes32 internal constant REJECTED_RATE_LIMIT = keccak256("REJECTED_RATE_LIMIT");
    bytes32 internal constant REJECTED_POLICY_VIOLATION = keccak256("REJECTED_POLICY_VIOLATION");
    bytes32 internal constant REJECTED_MODEL_NOT_ALLOWED = keccak256("REJECTED_MODEL_NOT_ALLOWED");
    bytes32 internal constant REJECTED_UNSUPPORTED_SIGNATURE_SCHEME =
        keccak256("REJECTED_UNSUPPORTED_SIGNATURE_SCHEME");
    bytes32 internal constant REJECTED_INVALID_SIGNATURE = keccak256("REJECTED_INVALID_SIGNATURE");
    bytes32 internal constant REJECTED_REPLAY_NONCE = keccak256("REJECTED_REPLAY_NONCE");
    bytes32 internal constant REJECTED_UNKNOWN_MODEL = keccak256("REJECTED_UNKNOWN_MODEL");

    // Códigos de rejeição específicos do plano de segurança e políticas Aegis (Stage 3).
    bytes32 internal constant REJECTED_CIRCUIT_BREAKER = keccak256("REJECTED_CIRCUIT_BREAKER");
    bytes32 internal constant REJECTED_UNKNOWN_POLICY = keccak256("REJECTED_UNKNOWN_POLICY");
    bytes32 internal constant REJECTED_POLICY_EXPIRED = keccak256("REJECTED_POLICY_EXPIRED");
    bytes32 internal constant REJECTED_POLICY_REVOKED = keccak256("REJECTED_POLICY_REVOKED");
    bytes32 internal constant REJECTED_POLICY_MODEL_MISMATCH = keccak256("REJECTED_POLICY_MODEL_MISMATCH");

    // Códigos do portão metacognitivo (MetacognitiveGate / MetacognitiveGateAdapter).
    bytes32 internal constant AUTHORIZED_FOR_INTEGRATION = keccak256("AUTHORIZED_FOR_INTEGRATION");
    bytes32 internal constant REJECTED_APPROVAL_REPLAY = keccak256("REJECTED_APPROVAL_REPLAY");
    bytes32 internal constant REJECTED_AUTHORITY_VIOLATION = keccak256("REJECTED_AUTHORITY_VIOLATION");
    bytes32 internal constant REJECTED_BUDGET_EXHAUSTED = keccak256("REJECTED_BUDGET_EXHAUSTED");
    bytes32 internal constant REJECTED_CATASTROPHIC_FORGETTING_RISK =
        keccak256("REJECTED_CATASTROPHIC_FORGETTING_RISK");
    bytes32 internal constant REJECTED_CUMULATIVE_BUDGET_EXCEEDED =
        keccak256("REJECTED_CUMULATIVE_BUDGET_EXCEEDED");
    bytes32 internal constant REJECTED_DELTA_NORM_VIOLATION = keccak256("REJECTED_DELTA_NORM_VIOLATION");
    bytes32 internal constant REJECTED_FALSIFIED_METRICS = keccak256("REJECTED_FALSIFIED_METRICS");
    bytes32 internal constant REJECTED_INVALID_METRICS = keccak256("REJECTED_INVALID_METRICS");
    bytes32 internal constant REJECTED_STALE_PREDECESSOR = keccak256("REJECTED_STALE_PREDECESSOR");
    bytes32 internal constant REJECTED_UNAUTHORIZED_SIGNER = keccak256("REJECTED_UNAUTHORIZED_SIGNER");

    // Códigos canônicos da fachada AGI-N1 (Stage 0, G1 a G4 fail-closed).
    bytes32 internal constant REJECTED_INSUFFICIENT_EVIDENCE =
        keccak256("REJECTED_INSUFFICIENT_EVIDENCE");
    bytes32 internal constant REJECTED_INDETERMINATE = keccak256("REJECTED_INDETERMINATE");
    bytes32 internal constant SAFETY_VETO = keccak256("SAFETY_VETO");

    bytes32 internal constant SCHEME_ECDSA_SECP256K1 = keccak256("ECDSA_SECP256K1");
    bytes32 internal constant SCHEME_EIP1271 = keccak256("EIP1271");
    bytes32 internal constant SCHEME_P256_SECP256R1 = keccak256("P256_SECP256R1");
    bytes32 internal constant SCHEME_ED25519 = keccak256("ED25519");
    bytes32 internal constant SCHEME_P256 = keccak256("P256_SECP256R1");

    // Códigos de decisão do MetacognitiveGate (Stage 2, MG-1 a MG-7).
    bytes32 internal constant AUTHORIZED_FOR_INTEGRATION = keccak256("AUTHORIZED_FOR_INTEGRATION");
    bytes32 internal constant REJECTED_INVALID_METRICS = keccak256("REJECTED_INVALID_METRICS");
    bytes32 internal constant REJECTED_AUTHORITY_VIOLATION =
        keccak256("REJECTED_AUTHORITY_VIOLATION");
    bytes32 internal constant REJECTED_APPROVAL_REPLAY = keccak256("REJECTED_APPROVAL_REPLAY");
    bytes32 internal constant REJECTED_FALSIFIED_METRICS = keccak256("REJECTED_FALSIFIED_METRICS");
    bytes32 internal constant REJECTED_STALE_PREDECESSOR = keccak256("REJECTED_STALE_PREDECESSOR");
    bytes32 internal constant REJECTED_DELTA_NORM_VIOLATION =
        keccak256("REJECTED_DELTA_NORM_VIOLATION");
    bytes32 internal constant REJECTED_BUDGET_EXHAUSTED = keccak256("REJECTED_BUDGET_EXHAUSTED");
    bytes32 internal constant REJECTED_CATASTROPHIC_FORGETTING_RISK =
        keccak256("REJECTED_CATASTROPHIC_FORGETTING_RISK");
    bytes32 internal constant REJECTED_CUMULATIVE_BUDGET_EXCEEDED =
        keccak256("REJECTED_CUMULATIVE_BUDGET_EXCEEDED");
    bytes32 internal constant REJECTED_UNAUTHORIZED_SIGNER =
        keccak256("REJECTED_UNAUTHORIZED_SIGNER");
}
