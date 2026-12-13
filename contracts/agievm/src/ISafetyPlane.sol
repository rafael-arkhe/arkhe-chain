// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title ISafetyPlane
/// @notice Interface canônica do plano de segurança on-chain do AGIEVM (Stage 0 -> Stage 3).
/// @dev Permite substituir SafetyPlaneStub por AegisSafetyPlane sem alterar o fluxo M1 do ActionGate.
interface ISafetyPlane {
    /// @notice Avaliação somente leitura para inspeção prévia de política, vetos e pausa.
    function isActionAllowed(bytes32 proposalHash, bytes32 modelId)
        external
        view
        returns (bool allowed, bytes32 reasonCode);

    /// @notice Avaliação transacional única (M1) que valida política Aegis, pausa, allowlist e teto de taxa.
    /// @dev Deve ser chamada pelo ActionGate antes de qualquer verificador de assinatura ou IChatModel.chat().
    function evaluateAction(bytes32 proposalHash, bytes32 modelId, bytes32 signerKey)
        external
        returns (bool allowed, bytes32 reasonCode);
}
