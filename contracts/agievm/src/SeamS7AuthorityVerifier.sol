// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ISeamS7} from "./ISeamS7.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title SeamS7AuthorityVerifier
/// @notice Verificador on-chain canônico do Seam S7 (`ISeamS7`) para atestados `AuthorityToken` L9
///         vinculados à tupla `(proposalHash, modelId, messageHash, signerKey)`.
/// @dev Opera estritamente em modo fail-closed: qualquer proposta sem atestado registrado, revogada,
///      expirada, com pausa global ativa ou com campos nulos falha fechado, fazendo curto-circuito no
///      `ActionGate` para `ReasonCodes.G_FAIL` antes de `IChatModel.chat`.
contract SeamS7AuthorityVerifier is ISeamS7 {
    /// @notice Domínio criptográfico canônico de separação dos vínculos `AuthorityToken` L9.
    bytes32 public constant AUTHORITY_DOMAIN = keccak256("ARKHE_SEAM_S7_AUTHORITY_TOKEN_L9_V1");

    struct AuthorityRecord {
        bool registered;
        bool revoked;
        uint64 registeredAt;
        uint64 expiresAt;
        bytes32 tokenDigest;
        bytes32 revokeReason;
    }

    /// @notice Endereço de governança L9 autorizado a registrar e revogar atestados `AuthorityToken`.
    address public governance;

    /// @notice Quarentena global fail-closed (L10) bloqueando todas as verificações S7 quando ativa.
    bool public globalPaused;

    /// @notice Registro determinístico de atestados `AuthorityToken` indexado por `bindingKey`.
    mapping(bytes32 => AuthorityRecord) public attestations;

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

    /// @notice Ativa ou desativa a quarentena global fail-closed do verificador Seam S7.
    function setGlobalPaused(bool paused) external onlyGovernance {
        globalPaused = paused;
        emit GlobalPauseUpdated(paused);
    }

    /// @notice Calcula a chave canônica de vínculo separada por domínio e cadeia para a tupla S7.
    function computeBindingKey(bytes32 proposalHash, bytes32 modelId, bytes32 messageHash, bytes32 signerKey)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(AUTHORITY_DOMAIN, block.chainid, address(this), proposalHash, modelId, messageHash, signerKey)
        );
    }

    /// @notice Registra um atestado `AuthorityToken` L9 vinculado a `(proposalHash, modelId, messageHash, signerKey)`.
    /// @dev Rejeita campos nulos, timestamps já expirados e re-registro de vínculos previamente revogados.
    function registerAuthority(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 messageHash,
        bytes32 signerKey,
        bytes32 tokenDigest,
        uint64 expiresAt
    ) external onlyGovernance returns (bytes32 bindingKey) {
        if (
            proposalHash == bytes32(0) || modelId == bytes32(0) || messageHash == bytes32(0) || signerKey == bytes32(0)
                || tokenDigest == bytes32(0)
        ) {
            revert InvalidAuthorityBinding();
        }
        if (expiresAt != 0 && expiresAt <= block.timestamp) {
            revert InvalidAuthorityBinding();
        }

        bindingKey = computeBindingKey(proposalHash, modelId, messageHash, signerKey);
        if (attestations[bindingKey].revoked) {
            revert AuthorityAlreadyRevoked(bindingKey);
        }

        attestations[bindingKey] = AuthorityRecord({
            registered: true,
            revoked: false,
            // Conversão segura para uint64 (timestamp Unix cabe até o ano 584942417355).
            // forge-lint: disable-next-line(unsafe-typecast)
            registeredAt: uint64(block.timestamp),
            expiresAt: expiresAt,
            tokenDigest: tokenDigest,
            revokeReason: bytes32(0)
        });

        emit AuthorityRegistered(bindingKey, proposalHash, modelId, messageHash, signerKey, tokenDigest, expiresAt);
    }

    /// @notice Revoga de forma irreversível e fail-closed um atestado `AuthorityToken` L9.
    /// @dev Permite revogação preventiva mesmo antes do registro; vínculos revogados não podem ser reativados.
    function revokeAuthority(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 messageHash,
        bytes32 signerKey,
        bytes32 reasonCode
    ) external onlyGovernance returns (bytes32 bindingKey) {
        if (proposalHash == bytes32(0) || modelId == bytes32(0) || messageHash == bytes32(0) || signerKey == bytes32(0))
        {
            revert InvalidAuthorityBinding();
        }

        bindingKey = computeBindingKey(proposalHash, modelId, messageHash, signerKey);
        AuthorityRecord storage record = attestations[bindingKey];
        bytes32 effectiveReason = reasonCode == bytes32(0) ? ReasonCodes.REJECTED_SEAM_S7_FAILED : reasonCode;
        record.revoked = true;
        record.revokeReason = effectiveReason;

        emit AuthorityRevoked(bindingKey, proposalHash, effectiveReason);
    }

    /// @inheritdoc ISeamS7
    function verifySeamS7(bytes32 proposalHash, bytes32 modelId, bytes32 messageHash, bytes32 signerKey)
        external
        view
        override
        returns (bool approved, bytes32 reasonCode, bytes32 seamDigest)
    {
        if (globalPaused) {
            return (false, ReasonCodes.REJECTED_SEAM_S7_FAILED, bytes32(0));
        }
        if (proposalHash == bytes32(0) || modelId == bytes32(0) || messageHash == bytes32(0) || signerKey == bytes32(0))
        {
            return (false, ReasonCodes.REJECTED_SEAM_S7_FAILED, bytes32(0));
        }

        bytes32 bindingKey = computeBindingKey(proposalHash, modelId, messageHash, signerKey);
        AuthorityRecord memory record = attestations[bindingKey];

        if (record.revoked) {
            bytes32 code = record.revokeReason == bytes32(0) ? ReasonCodes.REJECTED_SEAM_S7_FAILED : record.revokeReason;
            return (false, code, bytes32(0));
        }
        if (!record.registered || record.tokenDigest == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_SEAM_S7_FAILED, bytes32(0));
        }
        if (record.expiresAt != 0 && block.timestamp > record.expiresAt) {
            return (false, ReasonCodes.REJECTED_SEAM_S7_FAILED, bytes32(0));
        }

        seamDigest = keccak256(abi.encode(bindingKey, record.tokenDigest));
        return (true, ReasonCodes.APPROVED, seamDigest);
    }
}
