// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title ISeamS7
/// @notice Interface canônica do Seam S7 exigida em conjunção lógica `S3 && S7 -> E_EXEC`.
/// @dev Qualquer ausência de verificador, falha de verificação ou reversão deve fazer
///      curto-circuito fail-closed para o estado terminal `ReasonCodes.G_FAIL`.
interface ISeamS7 {
    /// @notice Concessão canônica de autoridade L8/L9 no Seam S7 vinculada ao protocolo
    ///         de refutação pré-registrado (`preregRefutationHash != bytes32(0)`).
    /// @dev `expiresAt` exige TTL finito estritamente no futuro (`expiresAt > block.timestamp`);
    ///      `expiresAt == 0` é inválido (sem sentinela de token perpétuo) e falha fechado.
    struct AuthorityGrant {
        bytes32 proposalHash;
        bytes32 modelId;
        bytes32 messageHash;
        bytes32 signerKey;
        bytes32 tokenDigest;
        uint64 expiresAt;
        bytes32 preregRefutationHash;
    }

    error ZeroAddress();
    error Unauthorized();
    error InvalidAuthorityBinding();
    error AuthorityAlreadyRevoked(bytes32 bindingKey);
    error MissingPreregRefutationHash();

    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    event GlobalPauseUpdated(bool paused);
    event AuthorityRegistered(
        bytes32 indexed bindingKey,
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        bytes32 messageHash,
        bytes32 signerKey,
        bytes32 tokenDigest,
        uint64 expiresAt
    );
    event AuthorityRevoked(bytes32 indexed bindingKey, bytes32 indexed proposalHash, bytes32 reasonCode);

    /// @notice Emitido quando um atestado de `AuthorityToken` L9 é ancorado para o contexto S7.
    event AuthorityTokenRegistered(
        bytes32 indexed authorityDigest,
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        bytes32 messageHash,
        bytes32 signerKey,
        bytes32 commitCertificateDigest,
        uint64 expiresAt
    );

    /// @notice Emitido quando um atestado ou digest de `AuthorityToken` L9 é revogado em modo fail-closed.
    event AuthorityTokenRevoked(bytes32 indexed authorityDigest, bytes32 indexed proposalHash);

    /// @notice Emitido quando o digest do protocolo de refutação pré-registrado é vinculado ao registro S7.
    event PreregRefutationBound(
        bytes32 indexed bindingKey, bytes32 indexed proposalHash, bytes32 indexed preregRefutationHash
    );

    /// @notice Valida o Seam S7 vinculado ao contexto da proposta antes da transição para `E_EXEC`.
    /// @param proposalHash Hash canônico da proposta em avaliação.
    /// @param modelId Identificador do modelo resolvido em S3.
    /// @param messageHash Digest canônico da requisição ou proposta.
    /// @param signerKey Chave canônica do signatário autorizado.
    /// @return approved Verdadeiro somente quando o Seam S7 aprova a transição para `E_EXEC`.
    /// @return reasonCode `ReasonCodes.APPROVED` em sucesso ou código S7 de rejeição em falha.
    /// @return seamDigest Digest determinístico do atestado S7 vinculado ao recibo de execução.
    function verifySeamS7(bytes32 proposalHash, bytes32 modelId, bytes32 messageHash, bytes32 signerKey)
        external
        view
        returns (bool approved, bytes32 reasonCode, bytes32 seamDigest);
}
