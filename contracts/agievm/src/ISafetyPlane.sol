// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title ISafetyPlane
/// @notice Interface canônica do plano de segurança on-chain do AGIEVM.
/// @dev Implementada por SafetyPlaneStub (Stage 0) e SafetyPlane (Stage 3).
interface ISafetyPlane {
    /// @notice Avalia se a ação proposta é permitida para o modelo informado.
    /// @param proposalHash Hash canônico da proposta de ação.
    /// @param modelId Identificador imutável do modelo no ModelRegistry.
    /// @return allowed Verdadeiro se a ação estiver autorizada pelo plano de segurança.
    /// @return reasonCode Código canônico APPROVED ou REJECTED_*.
    function isActionAllowed(bytes32 proposalHash, bytes32 modelId)
        external
        returns (bool allowed, bytes32 reasonCode);

    /// @notice Avalia se a ação proposta é permitida para o modelo e signatário informados.
    /// @param proposalHash Hash canônico da proposta de ação.
    /// @param modelId Identificador imutável do modelo no ModelRegistry.
    /// @param signerKey Chave/identificador canônico do signatário da ação.
    /// @return allowed Verdadeiro se a ação estiver autorizada pelo plano de segurança.
    /// @return reasonCode Código canônico APPROVED ou REJECTED_*.
    function evaluateAction(bytes32 proposalHash, bytes32 modelId, bytes32 signerKey)
        external
        returns (bool allowed, bytes32 reasonCode);
}
