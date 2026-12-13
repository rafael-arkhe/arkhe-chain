// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title ISafetyPlane
/// @notice Interface canônica do plano de segurança on-chain do AGIEVM (Stage 0 -> Stage 3).
/// @dev Implementada por SafetyPlaneStub (Stage 0), SafetyPlane e AegisSafetyPlane (Stage 3).
interface ISafetyPlane {
    /// @notice Avaliação somente leitura para inspeção prévia de política, vetos e pausa.
    /// @param proposalHash Hash canônico da proposta de ação.
    /// @param modelId Identificador imutável do modelo no ModelRegistry.
    /// @return allowed Verdadeiro se a ação estiver autorizada pelo plano de segurança.
    /// @return reasonCode Código canônico APPROVED, SAFETY_VETO ou REJECTED_*.
    function isActionAllowed(bytes32 proposalHash, bytes32 modelId)
        external
        view
        returns (bool allowed, bytes32 reasonCode);

    /// @notice Avaliação transacional única (M1) que valida política Aegis, pausa, allowlist e teto de taxa.
    /// @dev Deve ser chamada pelo ActionGate antes de qualquer verificador de assinatura ou IChatModel.chat().
    /// @param proposalHash Hash canônico da proposta de ação.
    /// @param modelId Identificador imutável do modelo no ModelRegistry.
    /// @param signerKey Chave derivada do esquema e chave pública do signatário.
    /// @return allowed Verdadeiro se a ação estiver autorizada pelo plano de segurança.
    /// @return reasonCode Código canônico APPROVED ou REJECTED_*.
    function evaluateAction(bytes32 proposalHash, bytes32 modelId, bytes32 signerKey)
        external
        returns (bool allowed, bytes32 reasonCode);

    /// @notice Avaliação transacional única (M1) que valida política Aegis, pausa, vetos, allowlist e teto de taxa.
    /// @dev Chamada pelo ActionGate antes de qualquer verificador de assinatura ou IChatModel.chat().
    function evaluateAction(bytes32 proposalHash, bytes32 modelId, bytes32 signerKey)
        external
        returns (bool allowed, bytes32 reasonCode);
}
