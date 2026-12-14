// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title ISafetyPlane
/// @notice Interface canônica do plano de segurança on-chain do AGIEVM (Stage 0 -> Stage 3, v1.5).
/// @dev Implementada por SafetyPlaneStub (Stage 0), SafetyPlane e AegisSafetyPlane (Stage 3).
interface ISafetyPlane {
    /// @notice Registro imutável de um `SAFETY_VETO` assinado e irreversível (v1.5).
    struct SignedSafetyVeto {
        bool active;
        bytes32 vetoHash;
        address guardian;
        bytes32 reasonCode;
        bytes32 signatureScheme;
        bytes signature;
        uint64 recordedAt;
    }

    /// @notice Emitido quando um `SAFETY_VETO` assinado irreversível é gravado on-chain.
    event SignedSafetyVetoRecorded(
        bytes32 indexed proposalHash,
        bytes32 indexed vetoHash,
        address indexed guardian,
        bytes32 reasonCode,
        bytes32 signatureScheme
    );

    /// @notice Avaliação somente leitura para inspeção prévia de política, vetos e pausa.
    /// @param proposalHash Hash canônico da proposta de ação.
    /// @param modelId Identificador imutável do modelo no ModelRegistry.
    /// @return allowed Verdadeiro se a ação estiver autorizada pelo plano de segurança.
    /// @return reasonCode Código canônico APPROVED, SAFETY_VETO ou REJECTED_*.
    function isActionAllowed(bytes32 proposalHash, bytes32 modelId)
        external
        view
        returns (bool allowed, bytes32 reasonCode);

    /// @notice Avaliação transacional única (M1) que valida política Aegis, pausa, vetos, allowlist e teto de taxa.
    /// @dev Deve ser chamada pelo ActionGate antes de qualquer verificador de assinatura ou IChatModel.chat().
    /// @param proposalHash Hash canônico da proposta de ação.
    /// @param modelId Identificador imutável do modelo no ModelRegistry.
    /// @param signerKey Chave derivada do esquema e chave pública do signatário.
    /// @return allowed Verdadeiro se a ação estiver autorizada pelo plano de segurança.
    /// @return reasonCode Código canônico APPROVED, SAFETY_VETO ou REJECTED_*.
    function evaluateAction(bytes32 proposalHash, bytes32 modelId, bytes32 signerKey)
        external
        returns (bool allowed, bytes32 reasonCode);

    /// @notice Registra um `SAFETY_VETO` assinado irreversível para uma proposta específica (append-only).
    /// @param proposalHash Hash canônico da proposta de ação vetada.
    /// @param reasonCode Código de razão do veto (zero assume `ReasonCodes.SAFETY_VETO`).
    /// @param signature Assinatura criptográfica do guardião sobre o digest do veto.
    /// @param pubkey Chave pública ou endereço codificado do guardião signatário.
    /// @param signatureScheme Identificador do esquema de assinatura utilizado.
    /// @return vetoHash Hash canônico separado por domínio que identifica o veto assinado.
    function recordSignedSafetyVeto(
        bytes32 proposalHash,
        bytes32 reasonCode,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme
    ) external returns (bytes32 vetoHash);

    /// @notice Retorna o registro imutável do `SAFETY_VETO` assinado associado a uma proposta.
    /// @param proposalHash Hash canônico da proposta consultada.
    /// @return Registro `SignedSafetyVeto` contendo `vetoHash`, guardião e metadados do veto.
    function getSignedSafetyVeto(bytes32 proposalHash)
        external
        view
        returns (SignedSafetyVeto memory);
}
