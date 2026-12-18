// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title ISeamS6
/// @notice Interface canônica do Seam S6 para enforcement constitucional L7 e âncora axiomática on-chain.
/// @dev Implementada por `SeamS6AxiomaticCore` e invocada em modo fail-closed por `ActionGate._preflightAndExecute`
///      imediatamente após G0 (`IOpenACVerifier`) e antes de M1 (`ISafetyPlane.evaluateAction`).
interface ISeamS6 {
    /// @notice Veredito discreto do quórum L7 para uma proposta submetida ao Seam S6.
    enum Verdict {
        APPROVED,
        HOLD,
        VETOED
    }

    /// @notice Resultado estruturado da avaliação constitucional L7 no Seam S6.
    /// @param allowed Verdadeiro apenas quando o veredito é `APPROVED` sob raiz constitucional válida e quórum não nulo.
    /// @param reasonCode Código canônico (`APPROVED`, `WARDEN_HOLD`, `REJECTED_AXIOMATIC_INVARIANT`, etc.).
    /// @param constitutionalRoot Hash imutável derivado de `formal/constitutional_invariants.json` (`INV-ARKHE-01..18`).
    /// @param quorumDigest Digest criptográfico do quórum L7 que autorizou ou suspendeu a proposta.
    struct SeamS6Evaluation {
        bool allowed;
        bytes32 reasonCode;
        bytes32 constitutionalRoot;
        bytes32 quorumDigest;
    }

    /// @notice Retorna a raiz constitucional imutável ancorada neste núcleo Seam S6.
    function constitutionalRoot() external view returns (bytes32);

    /// @notice Avalia o veredito L7 e a âncora constitucional para uma ação em modo fail-closed.
    /// @param proposalHash Hash canônico da proposta de ação.
    /// @param modelId Identificador imutável do modelo no `ModelRegistry`.
    /// @param signerKey Chave derivada do esquema e chave pública do signatário.
    /// @return evaluation Resultado discreto contendo `allowed`, `reasonCode`, `constitutionalRoot` e `quorumDigest`.
    function evaluateSeamS6(bytes32 proposalHash, bytes32 modelId, bytes32 signerKey)
        external
        returns (SeamS6Evaluation memory evaluation);
}
