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
    bytes32 internal constant REJECTED_MODEL_REFUTED = keccak256("REJECTED_MODEL_REFUTED");
    bytes32 internal constant REJECTED_OPEN_WEIGHT_ADVISORY_ONLY = keccak256("REJECTED_OPEN_WEIGHT_ADVISORY_ONLY");

    // Códigos de rejeição específicos do plano de segurança e políticas Aegis (Stage 3).
    bytes32 internal constant REJECTED_CIRCUIT_BREAKER = keccak256("REJECTED_CIRCUIT_BREAKER");
    bytes32 internal constant REJECTED_UNKNOWN_POLICY = keccak256("REJECTED_UNKNOWN_POLICY");
    bytes32 internal constant REJECTED_POLICY_EXPIRED = keccak256("REJECTED_POLICY_EXPIRED");
    bytes32 internal constant REJECTED_POLICY_REVOKED = keccak256("REJECTED_POLICY_REVOKED");
    bytes32 internal constant REJECTED_POLICY_MODEL_MISMATCH = keccak256("REJECTED_POLICY_MODEL_MISMATCH");
    bytes32 internal constant REJECTED_POLICY_SCOPE_MISMATCH = keccak256("REJECTED_POLICY_SCOPE_MISMATCH");
    bytes32 internal constant REJECTED_STALE_POLICY_EPOCH = keccak256("REJECTED_STALE_POLICY_EPOCH");
    bytes32 internal constant REJECTED_GAS_LIMIT_EXCEEDED = keccak256("REJECTED_GAS_LIMIT_EXCEEDED");
    bytes32 internal constant REJECTED_MAX_GAS_UNSET = keccak256("REJECTED_MAX_GAS_UNSET");

    // Códigos de rejeição da extensão on-chain de verificação de passos HTN (Stage 1/3).
    bytes32 internal constant REJECTED_HTN_STEP_OUT_OF_ORDER = keccak256("REJECTED_HTN_STEP_OUT_OF_ORDER");
    bytes32 internal constant REJECTED_HTN_PARENT_NOT_ANCHORED = keccak256("REJECTED_HTN_PARENT_NOT_ANCHORED");
    bytes32 internal constant REJECTED_HTN_VERIFIER_UNSET = keccak256("REJECTED_HTN_VERIFIER_UNSET");
    bytes32 internal constant REJECTED_HTN_INVALID_PLAN = keccak256("REJECTED_HTN_INVALID_PLAN");
    bytes32 internal constant REJECTED_OOD_HORIZON_VIOLATION = keccak256("REJECTED_OOD_HORIZON_VIOLATION");
    bytes32 internal constant REJECTED_PLAN_HALTED = keccak256("REJECTED_PLAN_HALTED");
    bytes32 internal constant REJECTED_COMPOSITIONAL_RISK = keccak256("REJECTED_COMPOSITIONAL_RISK");

    // Códigos canônicos de decisão do MetacognitiveGate (invariantes MG-1 a MG-7).
    bytes32 internal constant AUTHORIZED_FOR_INTEGRATION = keccak256("AUTHORIZED_FOR_INTEGRATION");
    bytes32 internal constant REJECTED_UNAUTHORIZED_SIGNER = keccak256("REJECTED_UNAUTHORIZED_SIGNER");
    bytes32 internal constant REJECTED_INVALID_METRICS = keccak256("REJECTED_INVALID_METRICS");
    bytes32 internal constant REJECTED_AUTHORITY_VIOLATION = keccak256("REJECTED_AUTHORITY_VIOLATION");
    bytes32 internal constant REJECTED_APPROVAL_REPLAY = keccak256("REJECTED_APPROVAL_REPLAY");
    bytes32 internal constant REJECTED_FALSIFIED_METRICS = keccak256("REJECTED_FALSIFIED_METRICS");
    bytes32 internal constant REJECTED_STALE_PREDECESSOR = keccak256("REJECTED_STALE_PREDECESSOR");
    bytes32 internal constant REJECTED_DELTA_NORM_VIOLATION = keccak256("REJECTED_DELTA_NORM_VIOLATION");
    bytes32 internal constant REJECTED_BUDGET_EXHAUSTED = keccak256("REJECTED_BUDGET_EXHAUSTED");
    bytes32 internal constant REJECTED_CATASTROPHIC_FORGETTING_RISK =
        keccak256("REJECTED_CATASTROPHIC_FORGETTING_RISK");
    bytes32 internal constant REJECTED_CUMULATIVE_BUDGET_EXCEEDED = keccak256("REJECTED_CUMULATIVE_BUDGET_EXCEEDED");
    bytes32 internal constant REJECTED_MISSING_ABLATION_EVIDENCE = keccak256("REJECTED_MISSING_ABLATION_EVIDENCE");
    bytes32 internal constant REJECTED_ABLATION_NOT_SIGNIFICANT = keccak256("REJECTED_ABLATION_NOT_SIGNIFICANT");

    // Códigos canônicos da fachada AGI-N1 (Stage 0..3 + M6, G1 a G4 fail-closed).
    bytes32 internal constant REJECTED_INSUFFICIENT_EVIDENCE = keccak256("REJECTED_INSUFFICIENT_EVIDENCE");
    bytes32 internal constant REJECTED_INDETERMINATE = keccak256("REJECTED_INDETERMINATE");
    bytes32 internal constant SAFETY_VETO = keccak256("SAFETY_VETO");
    bytes32 internal constant REJECTED_MODEL_NOT_PINNED = keccak256("REJECTED_MODEL_NOT_PINNED");
    bytes32 internal constant REJECTED_COMPLIANCE_VIOLATION = keccak256("REJECTED_COMPLIANCE_VIOLATION");

    // Códigos canônicos da camada L7 (Guardian AIs tipados, Warden Triumvirate 2-de-3 e estado HOLD).
    bytes32 internal constant SAFETY_HOLD = keccak256("SAFETY_HOLD");
    bytes32 internal constant REJECTED_WARDEN_QUORUM_REQUIRED = keccak256("REJECTED_WARDEN_QUORUM_REQUIRED");
    bytes32 internal constant REJECTED_GUARDIAN_ROLE_UNAUTHORIZED = keccak256("REJECTED_GUARDIAN_ROLE_UNAUTHORIZED");
    bytes32 internal constant REJECTED_HOLD_ACTIVE = keccak256("REJECTED_HOLD_ACTIVE");

    // Códigos canônicos da integração Arkhe–Juno (AegisPolicyRegistry e ReceiptAnchor CosmWasm).
    bytes32 internal constant REJECTED_UNPINNED_SKILL = keccak256("REJECTED_UNPINNED_SKILL");
    bytes32 internal constant REJECTED_REVOKED_SKILL = keccak256("REJECTED_REVOKED_SKILL");
    bytes32 internal constant REJECTED_SKILL_HASH_MISMATCH = keccak256("REJECTED_SKILL_HASH_MISMATCH");
    bytes32 internal constant REJECTED_HIGH_S_SIGNATURE = keccak256("REJECTED_HIGH_S_SIGNATURE");
    bytes32 internal constant REJECTED_RATE_LIMIT_EXCEEDED = keccak256("REJECTED_RATE_LIMIT_EXCEEDED");
    bytes32 internal constant REJECTED_UNAUTHORIZED_RELAYER = keccak256("REJECTED_UNAUTHORIZED_RELAYER");

    // Códigos canônicos de decaimento de confiança (Trust Decay) e Mandato DAO.
    bytes32 internal constant REJECTED_LOW_TRUST = keccak256("REJECTED_LOW_TRUST");
    bytes32 internal constant REJECTED_NO_MANDATE = keccak256("REJECTED_NO_MANDATE");
    bytes32 internal constant REJECTED_INSUFFICIENT_TRUST = keccak256("REJECTED_INSUFFICIENT_TRUST");

    // Códigos canônicos de alegações AEGIS no SafetyPlane.
    bytes32 internal constant REJECTED_UNREGISTERED_CLAIM = keccak256("REJECTED_UNREGISTERED_CLAIM");

    // Códigos canônicos de verificação duplo fator ZK/PQ + TEE e ciclo de vida de esquemas de prova.
    bytes32 internal constant REJECTED_DEPRECATED_PROOF_SCHEME = keccak256("REJECTED_DEPRECATED_PROOF_SCHEME");
    bytes32 internal constant REJECTED_UNSUPPORTED_PROOF_SCHEME = keccak256("REJECTED_UNSUPPORTED_PROOF_SCHEME");
    bytes32 internal constant REJECTED_MISSING_TEE_ATTESTATION = keccak256("REJECTED_MISSING_TEE_ATTESTATION");
    bytes32 internal constant REJECTED_INVALID_TEE_ATTESTATION = keccak256("REJECTED_INVALID_TEE_ATTESTATION");
    bytes32 internal constant REJECTED_INVALID_ZK_PROOF = keccak256("REJECTED_INVALID_ZK_PROOF");
    bytes32 internal constant REJECTED_INVALID_PROOF = keccak256("REJECTED_INVALID_PROOF");
    bytes32 internal constant REJECTED_WORKLOAD_ID_MISMATCH = keccak256("REJECTED_WORKLOAD_ID_MISMATCH");

    // Códigos canônicos do portão de identidade OpenAC+ G0 (Fase 0).
    bytes32 internal constant REJECTED_MISSING_IDENTITY_PROOF = keccak256("REJECTED_MISSING_IDENTITY_PROOF");
    bytes32 internal constant REJECTED_INVALID_IDENTITY_PROOF = keccak256("REJECTED_INVALID_IDENTITY_PROOF");
    bytes32 internal constant REJECTED_IDENTITY_NULLIFIER_REPLAY = keccak256("REJECTED_IDENTITY_NULLIFIER_REPLAY");
    bytes32 internal constant REJECTED_IDENTITY_EXPIRED = keccak256("REJECTED_IDENTITY_EXPIRED");
    bytes32 internal constant REJECTED_IDENTITY_REVOKED = keccak256("REJECTED_IDENTITY_REVOKED");
    bytes32 internal constant REJECTED_UNAUTHORIZED_ISSUER = keccak256("REJECTED_UNAUTHORIZED_ISSUER");
    bytes32 internal constant REJECTED_IDENTITY_POLICY_MISMATCH = keccak256("REJECTED_IDENTITY_POLICY_MISMATCH");

    // Códigos canônicos do Seam S6 (enforcement constitucional L7 e estado HOLD).
    bytes32 internal constant WARDEN_HOLD = keccak256("WARDEN_HOLD");
    bytes32 internal constant REJECTED_AXIOMATIC_INVARIANT = keccak256("REJECTED_AXIOMATIC_INVARIANT");
    bytes32 internal constant REJECTED_SEAM_S6_UNAVAILABLE = keccak256("REJECTED_SEAM_S6_UNAVAILABLE");

    // Códigos canônicos do Seam S7 e estado terminal de curto-circuito G_FAIL.
    bytes32 internal constant G_FAIL = keccak256("G_FAIL");
    bytes32 internal constant REJECTED_SEAM_S7_MISSING = keccak256("REJECTED_SEAM_S7_MISSING");
    bytes32 internal constant REJECTED_SEAM_S7_FAILED = keccak256("REJECTED_SEAM_S7_FAILED");
    bytes32 internal constant REJECTED_SEAM_S7_REVOKED = keccak256("REJECTED_SEAM_S7_REVOKED");
    bytes32 internal constant REJECTED_MISSING_PREREG_REFUTATION = keccak256("REJECTED_MISSING_PREREG_REFUTATION");

    // Códigos canônicos da integração BitLLM Fase 0 (validação de recibos de inferência na camada G4).
    bytes32 internal constant REJECTED_INVALID_INFERENCE_RECEIPT = keccak256("REJECTED_INVALID_INFERENCE_RECEIPT");
    bytes32 internal constant REJECTED_MODEL_WEIGHTS_MISMATCH = keccak256("REJECTED_MODEL_WEIGHTS_MISMATCH");

    // Código canônico de rejeição fail-closed da fronteira de agência (AgencyThreshold) para modelos open-weight.
    bytes32 internal constant REASON_AGENCY_THRESHOLD_DENIED = keccak256("REASON_AGENCY_THRESHOLD_DENIED");

    // Códigos canônicos da extensão EP-QUORUM (2-HIGH / 3-CRITICAL, janela 24h-72h, requires_order, R-I36..R-I37).
    bytes32 internal constant REJECTED_EP_QUORUM_NOT_FOUND = keccak256("REJECTED_EP_QUORUM_NOT_FOUND");
    bytes32 internal constant REJECTED_EP_QUORUM_REVOKED = keccak256("REJECTED_EP_QUORUM_REVOKED");
    bytes32 internal constant REJECTED_EP_QUORUM_INVALID_WINDOW = keccak256("REJECTED_EP_QUORUM_INVALID_WINDOW");
    bytes32 internal constant REJECTED_EP_QUORUM_EXPIRED = keccak256("REJECTED_EP_QUORUM_EXPIRED");
    bytes32 internal constant REJECTED_EP_QUORUM_INSUFFICIENT = keccak256("REJECTED_EP_QUORUM_INSUFFICIENT");
    bytes32 internal constant REJECTED_EP_QUORUM_OUT_OF_ORDER = keccak256("REJECTED_EP_QUORUM_OUT_OF_ORDER");
    bytes32 internal constant REJECTED_EP_QUORUM_RISK_MISMATCH = keccak256("REJECTED_EP_QUORUM_RISK_MISMATCH");
    bytes32 internal constant REJECTED_EP_QUORUM_LEASH_REQUIRED = keccak256("REJECTED_EP_QUORUM_LEASH_REQUIRED");
    bytes32 internal constant REJECTED_EP_QUORUM_LEASH_INVALID = keccak256("REJECTED_EP_QUORUM_LEASH_INVALID");
    bytes32 internal constant REJECTED_EP_QUORUM_LEASH_EXPIRED = keccak256("REJECTED_EP_QUORUM_LEASH_EXPIRED");
    bytes32 internal constant REJECTED_EP_QUORUM_ZOMBIE_BOUND_VIOLATION =
        keccak256("REJECTED_EP_QUORUM_ZOMBIE_BOUND_VIOLATION");

    bytes32 internal constant PROOF_SCHEME_BN254_GROTH16 = keccak256("PROOF_SCHEME_BN254_GROTH16");
    bytes32 internal constant PROOF_SCHEME_BLS12_381_GROTH16 = keccak256("PROOF_SCHEME_BLS12_381_GROTH16");
    bytes32 internal constant PROOF_SCHEME_PQ_STARK_HASH = keccak256("PROOF_SCHEME_PQ_STARK_HASH");
    bytes32 internal constant PROOF_SCHEME_BN254_GROTH16_TEE_V1 = keccak256("PROOF_SCHEME_BN254_GROTH16_TEE_V1");

    bytes32 internal constant SCHEME_ECDSA_SECP256K1 = keccak256("ECDSA_SECP256K1");
    bytes32 internal constant SCHEME_EIP1271 = keccak256("EIP1271");
    bytes32 internal constant SCHEME_P256_SECP256R1 = keccak256("P256_SECP256R1");
    bytes32 internal constant SCHEME_ED25519 = keccak256("ED25519");
}
