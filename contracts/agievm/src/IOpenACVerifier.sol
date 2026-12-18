// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title IOpenACVerifier
/// @notice Interface canônica da camada G0 (OpenAC+) para verificação de identidade
///         anônima ou atribuível executada antes dos gates G1–G5 no `ActionGate`.
/// @dev Qualquer implementação deve operar em modo fail-closed para nullifier anti-replay,
///      TTL/expiração, vínculo de política/ação, emissores autorizados, status de revogação
///      e prova criptográfica tipada no campo `IdentityProof.proof`:
///      `abi.encode(bytes32 proofSchemeId, bytes proofEnvelope, bytes teeAttestation)`.
interface IOpenACVerifier {
    /// @notice Prova estruturada de identidade OpenAC+ G0 vinculada à política, ação, TTL,
    ///         nullifier anti-replay, inclusão na árvore `LeanIMT+` de emissores/credenciais
    ///         e envelope criptográfico tipado `abi.encode(proofSchemeId, proofEnvelope, teeAttestation)`.
    struct IdentityProof {
        bytes32 nullifier;
        bytes32 policyId;
        bytes32 actionHash;
        bytes32 issuerId;
        bytes32 credentialLeaf;
        bytes32 merkleRoot;
        uint256 leafIndex;
        bytes32[] merkleSiblings;
        uint64 issuedAt;
        uint64 expiresAt;
        /// @dev Envelope criptográfico codificado como `abi.encode(bytes32 proofSchemeId, bytes proofEnvelope, bytes teeAttestation)`.
        bytes proof;
    }

    /// @notice Verifica uma prova `IdentityProof` em modo somente leitura (fail-closed),
    ///         sem consumir o `nullifier`.
    /// @param proof Prova de identidade OpenAC+ G0.
    /// @param expectedPolicyId Identificador canônico da política vinculada ao gate.
    /// @param expectedActionHash Digest canônico da ação/proposta vinculada ao gate.
    /// @return valid Verdadeiro somente se todos os invariantes G0 passarem.
    /// @return reasonCode `ReasonCodes.APPROVED` em caso de sucesso ou código `REJECTED_*`.
    function verifyIdentity(IdentityProof calldata proof, bytes32 expectedPolicyId, bytes32 expectedActionHash)
        external
        view
        returns (bool valid, bytes32 reasonCode);

    /// @notice Verifica uma prova `IdentityProof` em modo fail-closed e consome atomicamente
    ///         o `nullifier` no escopo `(msg.sender, expectedPolicyId)` em caso de sucesso.
    /// @param proof Prova de identidade OpenAC+ G0.
    /// @param expectedPolicyId Identificador canônico da política vinculada ao gate.
    /// @param expectedActionHash Digest canônico da ação/proposta vinculada ao gate.
    /// @return valid Verdadeiro somente se todos os invariantes G0 passarem e o nullifier for consumido.
    /// @return reasonCode `ReasonCodes.APPROVED` em caso de sucesso ou código `REJECTED_*`.
    function verifyAndConsumeIdentity(
        IdentityProof calldata proof,
        bytes32 expectedPolicyId,
        bytes32 expectedActionHash
    ) external returns (bool valid, bytes32 reasonCode);

    /// @notice Retorna verdadeiro se o `nullifier` já foi consumido para `(scope, policyId)`.
    function isNullifierConsumed(address scope, bytes32 policyId, bytes32 nullifier) external view returns (bool);

    /// @notice Retorna a raiz ativa atual do registro de emissores/credenciais (`LeanIMT+`).
    function currentRoot() external view returns (bytes32);

    /// @notice Retorna verdadeiro se `root` estiver dentro da janela de raízes aceitas.
    function isKnownRoot(bytes32 root) external view returns (bool);

    /// @notice Retorna verdadeiro apenas para verificadores criptográficos de produção (não-mock / não-Fase-0).
    /// @dev `ActionGate.setOpenACVerifier` consulta esta função em modo fail-closed.
    function isProductionVerifier() external view returns (bool);
}
