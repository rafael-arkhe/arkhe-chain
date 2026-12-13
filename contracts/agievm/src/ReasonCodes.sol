// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title ReasonCodes
/// @notice Códigos canônicos de decisão e esquemas de assinatura do AGIEVM Stage 0.
library ReasonCodes {
    bytes32 internal constant APPROVED = keccak256("APPROVED");
    bytes32 internal constant REJECTED_SAFETY_PLANE = keccak256("REJECTED_SAFETY_PLANE");
    bytes32 internal constant REJECTED_UNSUPPORTED_SIGNATURE_SCHEME =
        keccak256("REJECTED_UNSUPPORTED_SIGNATURE_SCHEME");
    bytes32 internal constant REJECTED_INVALID_SIGNATURE = keccak256("REJECTED_INVALID_SIGNATURE");
    bytes32 internal constant REJECTED_REPLAY_NONCE = keccak256("REJECTED_REPLAY_NONCE");
    bytes32 internal constant REJECTED_UNKNOWN_MODEL = keccak256("REJECTED_UNKNOWN_MODEL");

    bytes32 internal constant SCHEME_ECDSA_SECP256K1 = keccak256("ECDSA_SECP256K1");
    bytes32 internal constant SCHEME_ED25519 = keccak256("ED25519");
}
