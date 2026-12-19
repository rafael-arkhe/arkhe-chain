// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ISeamS7} from "./ISeamS7.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title ISeamS7OperationalEnvelope
/// @notice Contrato de interface do envelope operacional (`OperationalEnvelope`) vinculado aos
///         atestados `AuthorityToken` L8/L9 no Seam S7, com suporte a `REVOKE` e `HOLD` automáticos.
interface ISeamS7OperationalEnvelope {
    /// @notice Veredito determinístico da avaliação de contexto operacional do Seam S7.
    enum EnvelopeVerdict {
        APPROVED,
        HOLD,
        REVOKE
    }

    /// @notice Envelope operacional imutável declarado no registro de um atestado `AuthorityToken`.
    struct OperationalEnvelope {
        bytes32 modelId;
        uint256 chainId;
        uint64 maxLatencyMs;
        bytes32 hardwareProfileHash;
    }

    /// @notice Contexto operacional observado no momento da apresentação do token L8/L9.
    struct OperationalContext {
        bytes32 modelId;
        uint256 chainId;
        uint64 observedLatencyMs;
        bytes32 hardwareProfileHash;
    }

    error InvalidOperationalEnvelope();

    event OperationalEnvelopeBound(
        bytes32 indexed bindingKey,
        bytes32 indexed envelopeDigest,
        bytes32 indexed modelId,
        uint256 chainId,
        uint64 maxLatencyMs,
        bytes32 hardwareProfileHash
    );

    event OperationalEnvelopeAutoAction(
        bytes32 indexed bindingKey,
        bytes32 indexed proposalHash,
        EnvelopeVerdict indexed verdict,
        bytes32 reasonCode,
        bytes32 expectedEnvelopeDigest,
        bytes32 observedContextDigest
    );

    event AuthorityHoldUpdated(
        bytes32 indexed bindingKey, bytes32 indexed proposalHash, bool held, bytes32 reasonCode
    );

    event AuthorizedEnforcerUpdated(address indexed enforcer, bool allowed);

    /// @notice Calcula o digest determinístico de um `OperationalEnvelope`.
    function computeEnvelopeDigest(OperationalEnvelope calldata envelope) external pure returns (bytes32);

    /// @notice Calcula o digest determinístico do atestado `AuthorityToken` vinculado ao `envelopeDigest`.
    function computeAuthorityDigestWithEnvelope(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 messageHash,
        bytes32 signerKey,
        bytes32 commitCertificateDigest,
        uint64 expiresAt,
        bytes32 envelopeDigest
    ) external pure returns (bytes32);

    /// @notice Autoriza ou remove um contrato/serviço enforcer apto a executar `enforceSeamS7WithEnvelope`.
    function setAuthorizedEnforcer(address enforcer, bool allowed) external;

    /// @notice Registra um atestado de autoridade vinculado explicitamente a um `OperationalEnvelope`.
    function registerAuthorityWithEnvelope(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 messageHash,
        bytes32 signerKey,
        bytes32 tokenDigest,
        uint64 expiresAt,
        OperationalEnvelope calldata envelope
    ) external returns (bytes32 bindingKey);

    /// @notice Registra um `AuthorityToken` com expiração obrigatória e `OperationalEnvelope` declarado.
    function registerAuthorityTokenWithEnvelope(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 messageHash,
        bytes32 signerKey,
        bytes32 commitCertificateDigest,
        uint64 expiresAt,
        OperationalEnvelope calldata envelope
    ) external returns (bytes32 authorityDigest);

    /// @notice Avalia em modo `view` se o token e o contexto observado satisfazem o `OperationalEnvelope`.
    function verifySeamS7WithEnvelope(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 messageHash,
        bytes32 signerKey,
        OperationalContext calldata context
    ) external view returns (bool approved, EnvelopeVerdict verdict, bytes32 reasonCode, bytes32 seamDigest);

    /// @notice Avalia o contexto operacional e dispara `REVOKE` ou `HOLD` automático fail-closed fora do envelope.
    function enforceSeamS7WithEnvelope(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 messageHash,
        bytes32 signerKey,
        OperationalContext calldata context
    ) external returns (bool approved, EnvelopeVerdict verdict, bytes32 reasonCode, bytes32 seamDigest);

    /// @notice Consulta o `OperationalEnvelope` vinculado a uma `bindingKey`.
    function getOperationalEnvelope(bytes32 bindingKey)
        external
        view
        returns (OperationalEnvelope memory envelope, bytes32 envelopeDigest, bool bound);

    /// @notice Libera um estado `HOLD` pela governança após remediação operacional (nunca desfaz `REVOKE`).
    function releaseAuthorityHold(bytes32 proposalHash, bytes32 modelId, bytes32 messageHash, bytes32 signerKey)
        external
        returns (bytes32 bindingKey);
}

/// @title SeamS7AuthorityVerifier
/// @notice Verificador on-chain canônico do Seam S7 (`ISeamS7`) para atestados `AuthorityToken` L9
///         vinculados à tupla `(proposalHash, modelId, messageHash, signerKey)`.
/// @dev Opera estritamente em modo fail-closed: qualquer proposta sem atestado registrado, revogada,
///      expirada, com pausa global ativa ou com campos nulos falha fechado, fazendo curto-circuito no
///      `ActionGate` para `ReasonCodes.G_FAIL` antes de `IChatModel.chat`.
contract SeamS7AuthorityVerifier is ISeamS7 {
    error ZeroField();
    error InvalidExpiration();
    error TokenAlreadyRevoked();
    error TokenNotFound();

    /// @notice Domínio criptográfico canônico de separação dos vínculos `AuthorityToken` L9.
    bytes32 public constant AUTHORITY_DOMAIN = keccak256("ARKHE_SEAM_S7_AUTHORITY_TOKEN_L9_V1");

    struct AuthorityRecord {
        bool registered;
        bool revoked;
        uint64 registeredAt;
        uint64 expiresAt;
        bytes32 tokenDigest;
        bytes32 seamDigest;
        bytes32 revokeReason;
    }

    /// @notice Endereço de governança L9 autorizado a registrar e revogar atestados `AuthorityToken`.
    address public governance;

    /// @notice Quarentena global fail-closed (L10) bloqueando todas as verificações S7 quando ativa.
    bool public globalPaused;

    /// @notice Registro determinístico de atestados `AuthorityToken` indexado por `bindingKey`.
    mapping(bytes32 => AuthorityRecord) public attestations;

    /// @notice Conjunto permanente de digests de `AuthorityToken` revogados (fail-closed irreversível).
    mapping(bytes32 => bool) public revokedDigests;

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

    /// @notice Calcula a chave canônica de contexto do Seam S7 (independente de cadeia).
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
        bytes32 computedSeamDigest = keccak256(abi.encode(bindingKey, tokenDigest));
        if (attestations[bindingKey].revoked || revokedDigests[tokenDigest] || revokedDigests[computedSeamDigest]) {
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
            seamDigest: computedSeamDigest,
            revokeReason: bytes32(0)
        });

        emit AuthorityRegistered(bindingKey, proposalHash, modelId, messageHash, signerKey, tokenDigest, expiresAt);
    }

    /// @notice Registra explicitamente o atestado de um `AuthorityToken` L9 com `commitCertificateDigest` e expiração obrigatória.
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

        bytes32 bindingKey = computeBindingKey(proposalHash, modelId, messageHash, signerKey);
        authorityDigest =
            computeAuthorityDigest(proposalHash, modelId, messageHash, signerKey, commitCertificateDigest, expiresAt);
        if (attestations[bindingKey].revoked || revokedDigests[authorityDigest]) {
            revert TokenAlreadyRevoked();
        }

        attestations[bindingKey] = AuthorityRecord({
            registered: true,
            revoked: false,
            // Conversão segura para uint64 (timestamp Unix cabe até o ano 584942417355).
            // forge-lint: disable-next-line(unsafe-typecast)
            registeredAt: uint64(block.timestamp),
            expiresAt: expiresAt,
            tokenDigest: commitCertificateDigest,
            seamDigest: authorityDigest,
            revokeReason: bytes32(0)
        });

        emit AuthorityRegistered(
            bindingKey, proposalHash, modelId, messageHash, signerKey, commitCertificateDigest, expiresAt
        );
        emit AuthorityTokenRegistered(
            authorityDigest, proposalHash, modelId, messageHash, signerKey, commitCertificateDigest, expiresAt
        );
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
        if (record.seamDigest != bytes32(0)) {
            revokedDigests[record.seamDigest] = true;
        }

        emit AuthorityRevoked(bindingKey, proposalHash, effectiveReason);
    }

    /// @notice Revoga o atestado de `AuthorityToken` L9 registrado para um contexto específico com `REJECTED_SEAM_S7_REVOKED`.
    function revokeAuthorityToken(bytes32 proposalHash, bytes32 modelId, bytes32 messageHash, bytes32 signerKey)
        external
        onlyGovernance
        returns (bytes32 authorityDigest)
    {
        bytes32 bindingKey = computeBindingKey(proposalHash, modelId, messageHash, signerKey);
        AuthorityRecord storage record = attestations[bindingKey];
        if (!record.registered) {
            revert TokenNotFound();
        }
        authorityDigest = record.seamDigest;
        record.revoked = true;
        record.revokeReason = ReasonCodes.REJECTED_SEAM_S7_REVOKED;
        if (authorityDigest != bytes32(0)) {
            revokedDigests[authorityDigest] = true;
        }
        emit AuthorityRevoked(bindingKey, proposalHash, ReasonCodes.REJECTED_SEAM_S7_REVOKED);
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
        if (!record.registered || record.tokenDigest == bytes32(0) || record.seamDigest == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_SEAM_S7_FAILED, bytes32(0));
        }
        if (revokedDigests[record.seamDigest] || revokedDigests[record.tokenDigest]) {
            return (false, ReasonCodes.REJECTED_SEAM_S7_REVOKED, bytes32(0));
        }
        if (record.expiresAt != 0 && block.timestamp >= record.expiresAt) {
            return (false, ReasonCodes.REJECTED_SEAM_S7_FAILED, bytes32(0));
        }

        return (true, ReasonCodes.APPROVED, record.seamDigest);
    }
}
