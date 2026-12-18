// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ISeamS7} from "./ISeamS7.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title SeamS7AuthorityVerifier
/// @notice Verificador on-chain canônico do Seam S7 (`ISeamS7`) ancorando atestados de `AuthorityToken` L9
///         exigidos pela conjunção obrigatória `S3 && S7 -> E_EXEC`.
/// @dev Opera estritamente em modo fail-closed: qualquer ausência de registro explícito, campo nulo,
///      divergência de contexto (`proposalHash`, `modelId`, `messageHash`, `signerKey`,
///      `commitCertificateDigest`), expiração ou revogação retorna `false` com
///      `ReasonCodes.REJECTED_SEAM_S7_FAILED` ou `ReasonCodes.REJECTED_SEAM_S7_REVOKED`.
contract SeamS7AuthorityVerifier is ISeamS7 {
    error ZeroAddress();
    error Unauthorized();
    error ZeroField();
    error InvalidExpiration();
    error TokenAlreadyRevoked();
    error TokenNotFound();

    struct AuthorityTokenAttestation {
        bool registered;
        bool revoked;
        bytes32 proposalHash;
        bytes32 modelId;
        bytes32 messageHash;
        bytes32 signerKey;
        bytes32 commitCertificateDigest;
        uint64 issuedAt;
        uint64 expiresAt;
    }

    /// @notice Endereço de governança L9 autorizado a registrar e revogar atestados de `AuthorityToken`.
    address public governance;

    /// @notice Atestados registrados indexados por `computeContextKey(proposalHash, modelId, messageHash, signerKey)`.
    mapping(bytes32 => AuthorityTokenAttestation) public attestations;

    /// @notice Digest determinístico do `AuthorityToken` L9 vinculado a cada chave de contexto.
    mapping(bytes32 => bytes32) public contextDigest;

    /// @notice Conjunto permanente de digests de `AuthorityToken` revogados (fail-closed irreversível).
    mapping(bytes32 => bool) public revokedDigests;

    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);

    constructor(address governance_) {
        if (governance_ == address(0)) revert ZeroAddress();
        governance = governance_;
        emit GovernanceUpdated(address(0), governance_);
    }

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    /// @notice Transfere a autoridade de governança L9 do verificador Seam S7.
    function setGovernance(address newGovernance) external onlyGovernance {
        if (newGovernance == address(0)) revert ZeroAddress();
        address previous = governance;
        governance = newGovernance;
        emit GovernanceUpdated(previous, newGovernance);
    }

    /// @notice Calcula a chave canônica de contexto do Seam S7.
    function computeContextKey(bytes32 proposalHash, bytes32 modelId, bytes32 messageHash, bytes32 signerKey)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode("SEAM_S7_CONTEXT_V1", proposalHash, modelId, messageHash, signerKey));
    }

    /// @notice Calcula o digest determinístico do atestado de `AuthorityToken` L9.
    function computeAuthorityDigest(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 messageHash,
        bytes32 signerKey,
        bytes32 commitCertificateDigest,
        uint64 expiresAt
    ) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                "SEAM_S7_AUTHORITY_TOKEN_V1",
                proposalHash,
                modelId,
                messageHash,
                signerKey,
                commitCertificateDigest,
                expiresAt
            )
        );
    }

    /// @notice Registra explicitamente o atestado de um `AuthorityToken` L9 para o contexto da ação.
    function registerAuthorityToken(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 messageHash,
        bytes32 signerKey,
        bytes32 commitCertificateDigest,
        uint64 expiresAt
    ) external onlyGovernance returns (bytes32 authorityDigest) {
        if (
            proposalHash == bytes32(0) || modelId == bytes32(0) || messageHash == bytes32(0) || signerKey == bytes32(0)
                || commitCertificateDigest == bytes32(0)
        ) {
            revert ZeroField();
        }
        if (expiresAt <= block.timestamp) {
            revert InvalidExpiration();
        }

        bytes32 contextKey = computeContextKey(proposalHash, modelId, messageHash, signerKey);
        authorityDigest =
            computeAuthorityDigest(proposalHash, modelId, messageHash, signerKey, commitCertificateDigest, expiresAt);
        if (revokedDigests[authorityDigest]) {
            revert TokenAlreadyRevoked();
        }

        // Conversão segura para uint64 (timestamp Unix cabe até o ano 584942417355).
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 issuedAt = uint64(block.timestamp);
        attestations[contextKey] = AuthorityTokenAttestation({
            registered: true,
            revoked: false,
            proposalHash: proposalHash,
            modelId: modelId,
            messageHash: messageHash,
            signerKey: signerKey,
            commitCertificateDigest: commitCertificateDigest,
            issuedAt: issuedAt,
            expiresAt: expiresAt
        });
        contextDigest[contextKey] = authorityDigest;

        emit AuthorityTokenRegistered(
            authorityDigest, proposalHash, modelId, messageHash, signerKey, commitCertificateDigest, expiresAt
        );
    }

    /// @notice Revoga o atestado de `AuthorityToken` L9 registrado para um contexto específico.
    function revokeAuthorityToken(bytes32 proposalHash, bytes32 modelId, bytes32 messageHash, bytes32 signerKey)
        external
        onlyGovernance
        returns (bytes32 authorityDigest)
    {
        bytes32 contextKey = computeContextKey(proposalHash, modelId, messageHash, signerKey);
        AuthorityTokenAttestation storage att = attestations[contextKey];
        if (!att.registered) {
            revert TokenNotFound();
        }
        authorityDigest = contextDigest[contextKey];
        att.revoked = true;
        if (authorityDigest != bytes32(0)) {
            revokedDigests[authorityDigest] = true;
        }
        emit AuthorityTokenRevoked(authorityDigest, proposalHash);
    }

    /// @notice Revoga diretamente um digest de `AuthorityToken` L9 de forma permanente.
    function revokeAuthorityDigest(bytes32 authorityDigest) external onlyGovernance {
        if (authorityDigest == bytes32(0)) {
            revert ZeroField();
        }
        revokedDigests[authorityDigest] = true;
        emit AuthorityTokenRevoked(authorityDigest, bytes32(0));
    }

    /// @inheritdoc ISeamS7
    function verifySeamS7(bytes32 proposalHash, bytes32 modelId, bytes32 messageHash, bytes32 signerKey)
        external
        view
        override
        returns (bool approved, bytes32 reasonCode, bytes32 seamDigest)
    {
        if (proposalHash == bytes32(0) || modelId == bytes32(0) || messageHash == bytes32(0) || signerKey == bytes32(0))
        {
            return (false, ReasonCodes.REJECTED_SEAM_S7_FAILED, bytes32(0));
        }

        bytes32 contextKey = computeContextKey(proposalHash, modelId, messageHash, signerKey);
        AuthorityTokenAttestation memory att = attestations[contextKey];
        bytes32 digest = contextDigest[contextKey];

        if (!att.registered || digest == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_SEAM_S7_FAILED, bytes32(0));
        }

        if (att.revoked || revokedDigests[digest]) {
            return (false, ReasonCodes.REJECTED_SEAM_S7_REVOKED, bytes32(0));
        }

        if (
            att.proposalHash != proposalHash || att.modelId != modelId || att.messageHash != messageHash
                || att.signerKey != signerKey || att.commitCertificateDigest == bytes32(0)
        ) {
            return (false, ReasonCodes.REJECTED_SEAM_S7_FAILED, bytes32(0));
        }

        bytes32 expectedDigest = computeAuthorityDigest(
            proposalHash, modelId, messageHash, signerKey, att.commitCertificateDigest, att.expiresAt
        );
        if (digest != expectedDigest) {
            return (false, ReasonCodes.REJECTED_SEAM_S7_FAILED, bytes32(0));
        }

        if (att.expiresAt == 0 || block.timestamp >= att.expiresAt) {
            return (false, ReasonCodes.REJECTED_SEAM_S7_FAILED, bytes32(0));
        }

        return (true, ReasonCodes.APPROVED, digest);
    }
}
