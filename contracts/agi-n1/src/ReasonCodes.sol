// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title ReasonCodes
/// @notice Códigos canônicos de decisão fail-closed (G1 a G4) e esquemas de assinatura do AGI-N1 (Stage 0).
/// @dev Nenhuma constante é duplicada; todos os identificadores possuem hash keccak256 distinto.
library ReasonCodes {
    // Aprovação integral do pipeline G1 -> G2 -> G3 -> G4.
    bytes32 internal constant APPROVED = keccak256("APPROVED");

    // Falha fechada (fail-closed) quando qualquer dependência externa (G1, G2 ou G4) reverte ou está indisponível.
    bytes32 internal constant REJECTED_INDETERMINATE = keccak256("REJECTED_INDETERMINATE");

    // G1: Plano de segurança (veto assinado permanente e rejeição geral do plano de segurança).
    bytes32 internal constant SAFETY_VETO = keccak256("SAFETY_VETO");
    bytes32 internal constant REJECTED_SAFETY_PLANE = keccak256("REJECTED_SAFETY_PLANE");

    // G2: Verificação criptográfica via ISignatureVerifier.
    bytes32 internal constant REJECTED_INVALID_SIGNATURE = keccak256("REJECTED_INVALID_SIGNATURE");
    bytes32 internal constant REJECTED_UNSUPPORTED_SIGNATURE_SCHEME =
        keccak256("REJECTED_UNSUPPORTED_SIGNATURE_SCHEME");

    // G3: Proteção contra replay por nonce monotônico.
    bytes32 internal constant REJECTED_REPLAY_NONCE = keccak256("REJECTED_REPLAY_NONCE");

    // G4: Resolução de modelo via ModelRegistry.
    bytes32 internal constant REJECTED_UNKNOWN_MODEL = keccak256("REJECTED_UNKNOWN_MODEL");

    // Esquema de assinatura canônico suportado no Stage 0.
    bytes32 internal constant SCHEME_ECDSA_SECP256K1 = keccak256("ECDSA_SECP256K1");
}
