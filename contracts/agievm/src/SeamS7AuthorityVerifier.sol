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

    event AuthorityHoldUpdated(bytes32 indexed bindingKey, bytes32 indexed proposalHash, bool held, bytes32 reasonCode);

    event AuthorizedEnforcerUpdated(address indexed enforcer, bool allowed);

    /// @notice Calcula o digest determinístico de um `OperationalEnvelope`.
    function computeEnvelopeDigest(OperationalEnvelope calldata envelope) external pure returns (bytes32);

    /// @notice Calcula o digest determinístico do atestado `AuthorityToken` vinculado ao `envelopeDigest` e ao `preregRefutationHash`.
    function computeAuthorityDigestWithEnvelope(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 messageHash,
        bytes32 signerKey,
        bytes32 commitCertificateDigest,
        uint64 expiresAt,
        bytes32 envelopeDigest,
        bytes32 preregRefutationHash
    ) external pure returns (bytes32);

    /// @notice Autoriza ou remove um contrato/serviço enforcer apto a executar `enforceSeamS7WithEnvelope`.
    function setAuthorizedEnforcer(address enforcer, bool allowed) external;

    /// @notice Registra um atestado de autoridade vinculado a um `AuthorityGrant` com expiração obrigatória
    ///         (`expiresAt > block.timestamp`, rejeitando `expiresAt == 0` sem sentinela perpétua),
    ///         `preregRefutationHash` e `OperationalEnvelope`.
    function registerAuthorityWithEnvelope(ISeamS7.AuthorityGrant calldata grant, OperationalEnvelope calldata envelope)
        external
        returns (bytes32 bindingKey);

    /// @notice Registra um `AuthorityToken` com expiração obrigatória, `preregRefutationHash` e `OperationalEnvelope` declarado.
    function registerAuthorityTokenWithEnvelope(
        ISeamS7.AuthorityGrant calldata grant,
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
/// @notice Verificador on-chain canônico do Seam S7 (`ISeamS7`) para atestados `AuthorityToken` L8/L9
///         vinculados à tupla `(proposalHash, modelId, messageHash, signerKey)` e a um
///         `OperationalEnvelope` declarado (`modelId`, `chainId`, `maxLatencyMs`, `hardwareProfileHash`).
/// @dev Opera estritamente em modo fail-closed: qualquer proposta sem atestado registrado, revogada,
///      em `HOLD`, expirada, com pausa global ativa, com campos nulos ou fora do `OperationalEnvelope`
///      falha fechado, fazendo curto-circuito no `ActionGate` para `ReasonCodes.G_FAIL` antes de
///      `IChatModel.chat`.
contract SeamS7AuthorityVerifier is ISeamS7, ISeamS7OperationalEnvelope {
    error ZeroField();
    error InvalidExpiration();
    error TokenAlreadyRevoked();
    error TokenNotFound();

    /// @notice Domínio criptográfico canônico de separação dos vínculos `AuthorityToken` L9.
    bytes32 public constant AUTHORITY_DOMAIN = keccak256("ARKHE_SEAM_S7_AUTHORITY_TOKEN_L9_V1");

    /// @notice Domínio criptográfico canônico do digest de `OperationalEnvelope`.
    bytes32 public constant OPERATIONAL_ENVELOPE_DOMAIN = keccak256("ARKHE_SEAM_S7_OPERATIONAL_ENVELOPE_V1");

    /// @notice Perfil de hardware canônico padrão aplicado aos registros legados sem envelope explícito.
    bytes32 public constant DEFAULT_HARDWARE_PROFILE_HASH = keccak256("ARKHE_SEAM_S7_DEFAULT_HARDWARE_PROFILE_V1");

    /// @notice Teto de latência padrão (em ms) aplicado aos registros legados sem envelope explícito.
    uint64 public constant DEFAULT_MAX_LATENCY_MS = 5_000;

    /// @notice Códigos canônicos de rejeição/HOLD para violações do `OperationalEnvelope` e protocolo pré-registrado.
    bytes32 public constant REASON_ENVELOPE_UNBOUND = keccak256("REJECTED_SEAM_S7_ENVELOPE_UNBOUND");
    bytes32 public constant REASON_ENVELOPE_MODEL_MISMATCH = keccak256("REJECTED_SEAM_S7_ENVELOPE_MODEL_MISMATCH");
    bytes32 public constant REASON_ENVELOPE_CHAIN_MISMATCH = keccak256("REJECTED_SEAM_S7_ENVELOPE_CHAIN_MISMATCH");
    bytes32 public constant REASON_ENVELOPE_LATENCY_EXCEEDED = keccak256("HOLD_SEAM_S7_ENVELOPE_LATENCY_EXCEEDED");
    bytes32 public constant REASON_ENVELOPE_HARDWARE_MISMATCH =
        keccak256("REJECTED_SEAM_S7_ENVELOPE_HARDWARE_MISMATCH");
    bytes32 public constant REASON_MISSING_PREREG_REFUTATION = ReasonCodes.REJECTED_MISSING_PREREG_REFUTATION;

    struct AuthorityRecord {
        bool registered;
        bool revoked;
        bool held;
        bool envelopeBound;
        uint64 registeredAt;
        uint64 expiresAt;
        bytes32 tokenDigest;
        bytes32 preregRefutationHash;
        bytes32 seamDigest;
        bytes32 revokeReason;
        bytes32 holdReason;
        bytes32 envelopeDigest;
        OperationalEnvelope envelope;
    }

    /// @notice Endereço de governança L9 autorizado a registrar e revogar atestados `AuthorityToken`.
    address public governance;

    /// @notice Quarentena global fail-closed (L10) bloqueando todas as verificações S7 quando ativa.
    bool public globalPaused;

    /// @notice Registro determinístico de atestados `AuthorityToken` indexado por `bindingKey`.
    mapping(bytes32 => AuthorityRecord) public attestations;

    /// @notice Conjunto permanente de digests de `AuthorityToken` revogados (fail-closed irreversível).
    mapping(bytes32 => bool) public revokedDigests;

    /// @notice Enforcers autorizados pela governança a acionar `enforceSeamS7WithEnvelope`.
    mapping(address => bool) public authorizedEnforcers;

    constructor(address governance_) {
        if (governance_ == address(0)) revert ZeroAddress();
        governance = governance_;
        emit GovernanceUpdated(address(0), governance_);
    }

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    modifier onlyGovernanceOrEnforcer() {
        if (msg.sender != governance && !authorizedEnforcers[msg.sender]) revert Unauthorized();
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

    /// @inheritdoc ISeamS7OperationalEnvelope
    function setAuthorizedEnforcer(address enforcer, bool allowed) external override onlyGovernance {
        if (enforcer == address(0)) revert ZeroAddress();
        authorizedEnforcers[enforcer] = allowed;
        emit AuthorizedEnforcerUpdated(enforcer, allowed);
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

    /// @inheritdoc ISeamS7OperationalEnvelope
    function computeEnvelopeDigest(OperationalEnvelope calldata envelope) external pure override returns (bytes32) {
        return _computeEnvelopeDigest(envelope);
    }

    /// @notice Calcula o digest determinístico do atestado de `AuthorityToken` L9 vinculado ao `preregRefutationHash`.
    function computeAuthorityDigest(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 messageHash,
        bytes32 signerKey,
        bytes32 commitCertificateDigest,
        uint64 expiresAt,
        bytes32 preregRefutationHash
    ) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                "SEAM_S7_AUTHORITY_TOKEN_V2",
                proposalHash,
                modelId,
                messageHash,
                signerKey,
                commitCertificateDigest,
                expiresAt,
                preregRefutationHash
            )
        );
    }

    /// @inheritdoc ISeamS7OperationalEnvelope
    function computeAuthorityDigestWithEnvelope(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 messageHash,
        bytes32 signerKey,
        bytes32 commitCertificateDigest,
        uint64 expiresAt,
        bytes32 envelopeDigest,
        bytes32 preregRefutationHash
    ) public pure override returns (bytes32) {
        return keccak256(
            abi.encode(
                "SEAM_S7_AUTHORITY_TOKEN_ENVELOPE_V2",
                proposalHash,
                modelId,
                messageHash,
                signerKey,
                commitCertificateDigest,
                expiresAt,
                envelopeDigest,
                preregRefutationHash
            )
        );
    }

    /// @notice Registra um atestado `AuthorityToken` L9 com expiração finita obrigatória, `preregRefutationHash` e envelope operacional padrão.
    /// @dev Rejeita `preregRefutationHash == bytes32(0)`, campos nulos, `expiresAt == 0` (sem sentinela perpétua) ou
    ///      `expiresAt <= block.timestamp` (`InvalidExpiration`), e vínculos revogados.
    function registerAuthority(AuthorityGrant calldata grant) external onlyGovernance returns (bytes32 bindingKey) {
        OperationalEnvelope memory defaultEnvelope = OperationalEnvelope({
            modelId: grant.modelId,
            chainId: block.chainid,
            maxLatencyMs: DEFAULT_MAX_LATENCY_MS,
            hardwareProfileHash: DEFAULT_HARDWARE_PROFILE_HASH
        });
        return _registerAuthorityInternal(grant, defaultEnvelope);
    }

    /// @inheritdoc ISeamS7OperationalEnvelope
    function registerAuthorityWithEnvelope(AuthorityGrant calldata grant, OperationalEnvelope calldata envelope)
        external
        override
        onlyGovernance
        returns (bytes32 bindingKey)
    {
        return _registerAuthorityInternal(grant, envelope);
    }

    /// @notice Registra explicitamente o atestado de um `AuthorityToken` L9 com expiração e `preregRefutationHash` obrigatórios.
    function registerAuthorityToken(AuthorityGrant calldata grant)
        external
        onlyGovernance
        returns (bytes32 authorityDigest)
    {
        OperationalEnvelope memory defaultEnvelope = OperationalEnvelope({
            modelId: grant.modelId,
            chainId: block.chainid,
            maxLatencyMs: DEFAULT_MAX_LATENCY_MS,
            hardwareProfileHash: DEFAULT_HARDWARE_PROFILE_HASH
        });
        return _registerAuthorityTokenInternal(grant, defaultEnvelope, false);
    }

    /// @inheritdoc ISeamS7OperationalEnvelope
    function registerAuthorityTokenWithEnvelope(AuthorityGrant calldata grant, OperationalEnvelope calldata envelope)
        external
        override
        onlyGovernance
        returns (bytes32 authorityDigest)
    {
        return _registerAuthorityTokenInternal(grant, envelope, true);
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
        if (record.tokenDigest != bytes32(0)) {
            revokedDigests[record.tokenDigest] = true;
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
        if (record.tokenDigest != bytes32(0)) {
            revokedDigests[record.tokenDigest] = true;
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

    /// @inheritdoc ISeamS7OperationalEnvelope
    function releaseAuthorityHold(bytes32 proposalHash, bytes32 modelId, bytes32 messageHash, bytes32 signerKey)
        external
        override
        onlyGovernance
        returns (bytes32 bindingKey)
    {
        if (proposalHash == bytes32(0) || modelId == bytes32(0) || messageHash == bytes32(0) || signerKey == bytes32(0))
        {
            revert InvalidAuthorityBinding();
        }

        bindingKey = computeBindingKey(proposalHash, modelId, messageHash, signerKey);
        AuthorityRecord storage record = attestations[bindingKey];
        if (!record.registered) {
            revert TokenNotFound();
        }
        if (record.revoked || revokedDigests[record.seamDigest] || revokedDigests[record.tokenDigest]) {
            revert AuthorityAlreadyRevoked(bindingKey);
        }

        record.held = false;
        record.holdReason = bytes32(0);
        emit AuthorityHoldUpdated(bindingKey, proposalHash, false, ReasonCodes.APPROVED);
    }

    /// @inheritdoc ISeamS7OperationalEnvelope
    function getOperationalEnvelope(bytes32 bindingKey)
        external
        view
        override
        returns (OperationalEnvelope memory envelope, bytes32 envelopeDigest, bool bound)
    {
        AuthorityRecord storage record = attestations[bindingKey];
        return (record.envelope, record.envelopeDigest, record.envelopeBound);
    }

    /// @notice Consulta o `preregRefutationHash` vinculado a uma `bindingKey`.
    function getPreregRefutationHash(bytes32 bindingKey) external view returns (bytes32) {
        return attestations[bindingKey].preregRefutationHash;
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

        bytes32 bindingKey = computeBindingKey(proposalHash, modelId, messageHash, signerKey);
        AuthorityRecord storage record = attestations[bindingKey];
        OperationalContext memory onChainContext = OperationalContext({
            modelId: modelId,
            chainId: block.chainid,
            observedLatencyMs: 0,
            hardwareProfileHash: record.envelope.hardwareProfileHash
        });

        (bool ok,, bytes32 code, bytes32 digest) =
            _evaluateAuthority(proposalHash, modelId, messageHash, signerKey, onChainContext);
        return (ok, code, digest);
    }

    /// @inheritdoc ISeamS7OperationalEnvelope
    function verifySeamS7WithEnvelope(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 messageHash,
        bytes32 signerKey,
        OperationalContext calldata context
    ) external view override returns (bool approved, EnvelopeVerdict verdict, bytes32 reasonCode, bytes32 seamDigest) {
        return _evaluateAuthority(proposalHash, modelId, messageHash, signerKey, context);
    }

    /// @inheritdoc ISeamS7OperationalEnvelope
    function enforceSeamS7WithEnvelope(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 messageHash,
        bytes32 signerKey,
        OperationalContext calldata context
    )
        external
        override
        onlyGovernanceOrEnforcer
        returns (bool approved, EnvelopeVerdict verdict, bytes32 reasonCode, bytes32 seamDigest)
    {
        (approved, verdict, reasonCode, seamDigest) =
            _evaluateAuthority(proposalHash, modelId, messageHash, signerKey, context);
        if (approved) {
            return (true, EnvelopeVerdict.APPROVED, ReasonCodes.APPROVED, seamDigest);
        }

        if (proposalHash == bytes32(0) || modelId == bytes32(0) || messageHash == bytes32(0) || signerKey == bytes32(0))
        {
            return (false, verdict, reasonCode, bytes32(0));
        }

        bytes32 bindingKey = computeBindingKey(proposalHash, modelId, messageHash, signerKey);
        AuthorityRecord storage record = attestations[bindingKey];
        if (!record.registered || record.revoked || globalPaused) {
            return (false, verdict, reasonCode, bytes32(0));
        }

        bytes32 observedContextDigest = _computeContextDigest(context);
        if (verdict == EnvelopeVerdict.REVOKE && _isEnvelopeViolationReason(reasonCode)) {
            record.revoked = true;
            record.revokeReason = reasonCode;
            if (record.seamDigest != bytes32(0)) {
                revokedDigests[record.seamDigest] = true;
            }
            if (record.tokenDigest != bytes32(0)) {
                revokedDigests[record.tokenDigest] = true;
            }
            emit AuthorityRevoked(bindingKey, proposalHash, reasonCode);
            emit AuthorityTokenRevoked(record.seamDigest, proposalHash);
            emit OperationalEnvelopeAutoAction(
                bindingKey,
                proposalHash,
                EnvelopeVerdict.REVOKE,
                reasonCode,
                record.envelopeDigest,
                observedContextDigest
            );
        } else if (verdict == EnvelopeVerdict.HOLD && !record.held && reasonCode == REASON_ENVELOPE_LATENCY_EXCEEDED) {
            record.held = true;
            record.holdReason = reasonCode;
            emit AuthorityHoldUpdated(bindingKey, proposalHash, true, reasonCode);
            emit OperationalEnvelopeAutoAction(
                bindingKey, proposalHash, EnvelopeVerdict.HOLD, reasonCode, record.envelopeDigest, observedContextDigest
            );
        }

        return (false, verdict, reasonCode, bytes32(0));
    }

    function _registerAuthorityInternal(AuthorityGrant calldata grant, OperationalEnvelope memory envelope)
        internal
        returns (bytes32 bindingKey)
    {
        if (grant.preregRefutationHash == bytes32(0)) {
            revert MissingPreregRefutationHash();
        }
        if (
            grant.proposalHash == bytes32(0) || grant.modelId == bytes32(0) || grant.messageHash == bytes32(0)
                || grant.signerKey == bytes32(0) || grant.tokenDigest == bytes32(0)
        ) {
            revert InvalidAuthorityBinding();
        }
        if (grant.expiresAt != 0 && grant.expiresAt <= block.timestamp) {
            revert InvalidAuthorityBinding();
        }
        _validateOperationalEnvelope(grant.modelId, envelope);

        bindingKey = computeBindingKey(grant.proposalHash, grant.modelId, grant.messageHash, grant.signerKey);
        bytes32 envelopeDigest = _computeEnvelopeDigest(envelope);
        bytes32 computedSeamDigest =
            keccak256(abi.encode(bindingKey, grant.tokenDigest, envelopeDigest, grant.preregRefutationHash));
        if (attestations[bindingKey].revoked || revokedDigests[grant.tokenDigest] || revokedDigests[computedSeamDigest])
        {
            revert AuthorityAlreadyRevoked(bindingKey);
        }

        attestations[bindingKey] = AuthorityRecord({
            registered: true,
            revoked: false,
            held: false,
            envelopeBound: true,
            // Conversão segura para uint64 (timestamp Unix cabe até o ano 584942417355).
            // forge-lint: disable-next-line(unsafe-typecast)
            registeredAt: uint64(block.timestamp),
            expiresAt: grant.expiresAt,
            tokenDigest: grant.tokenDigest,
            preregRefutationHash: grant.preregRefutationHash,
            seamDigest: computedSeamDigest,
            revokeReason: bytes32(0),
            holdReason: bytes32(0),
            envelopeDigest: envelopeDigest,
            envelope: envelope
        });

        emit AuthorityRegistered(
            bindingKey,
            grant.proposalHash,
            grant.modelId,
            grant.messageHash,
            grant.signerKey,
            grant.tokenDigest,
            grant.expiresAt
        );
        emit OperationalEnvelopeBound(
            bindingKey,
            envelopeDigest,
            envelope.modelId,
            envelope.chainId,
            envelope.maxLatencyMs,
            envelope.hardwareProfileHash
        );
        emit PreregRefutationBound(bindingKey, grant.proposalHash, grant.preregRefutationHash);
    }

    function _registerAuthorityTokenInternal(
        AuthorityGrant calldata grant,
        OperationalEnvelope memory envelope,
        bool commitEnvelopeInDigest
    ) internal returns (bytes32 authorityDigest) {
        if (grant.preregRefutationHash == bytes32(0)) {
            revert MissingPreregRefutationHash();
        }
        if (
            grant.proposalHash == bytes32(0) || grant.modelId == bytes32(0) || grant.messageHash == bytes32(0)
                || grant.signerKey == bytes32(0) || grant.tokenDigest == bytes32(0)
        ) {
            revert ZeroField();
        }
        if (grant.expiresAt <= block.timestamp) {
            revert InvalidExpiration();
        }
        _validateOperationalEnvelope(grant.modelId, envelope);

        bytes32 bindingKey = computeBindingKey(grant.proposalHash, grant.modelId, grant.messageHash, grant.signerKey);
        bytes32 envelopeDigest = _computeEnvelopeDigest(envelope);
        authorityDigest = commitEnvelopeInDigest
            ? computeAuthorityDigestWithEnvelope(
                grant.proposalHash,
                grant.modelId,
                grant.messageHash,
                grant.signerKey,
                grant.tokenDigest,
                grant.expiresAt,
                envelopeDigest,
                grant.preregRefutationHash
            )
            : computeAuthorityDigest(
                grant.proposalHash,
                grant.modelId,
                grant.messageHash,
                grant.signerKey,
                grant.tokenDigest,
                grant.expiresAt,
                grant.preregRefutationHash
            );

        if (attestations[bindingKey].revoked || revokedDigests[authorityDigest] || revokedDigests[grant.tokenDigest]) {
            revert TokenAlreadyRevoked();
        }

        attestations[bindingKey] = AuthorityRecord({
            registered: true,
            revoked: false,
            held: false,
            envelopeBound: true,
            // Conversão segura para uint64 (timestamp Unix cabe até o ano 584942417355).
            // forge-lint: disable-next-line(unsafe-typecast)
            registeredAt: uint64(block.timestamp),
            expiresAt: grant.expiresAt,
            tokenDigest: grant.tokenDigest,
            preregRefutationHash: grant.preregRefutationHash,
            seamDigest: authorityDigest,
            revokeReason: bytes32(0),
            holdReason: bytes32(0),
            envelopeDigest: envelopeDigest,
            envelope: envelope
        });

        emit AuthorityRegistered(
            bindingKey,
            grant.proposalHash,
            grant.modelId,
            grant.messageHash,
            grant.signerKey,
            grant.tokenDigest,
            grant.expiresAt
        );
        emit AuthorityTokenRegistered(
            authorityDigest,
            grant.proposalHash,
            grant.modelId,
            grant.messageHash,
            grant.signerKey,
            grant.tokenDigest,
            grant.expiresAt
        );
        emit OperationalEnvelopeBound(
            bindingKey,
            envelopeDigest,
            envelope.modelId,
            envelope.chainId,
            envelope.maxLatencyMs,
            envelope.hardwareProfileHash
        );
        emit PreregRefutationBound(bindingKey, grant.proposalHash, grant.preregRefutationHash);
    }

    function _evaluateAuthority(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 messageHash,
        bytes32 signerKey,
        OperationalContext memory context
    ) internal view returns (bool approved, EnvelopeVerdict verdict, bytes32 reasonCode, bytes32 seamDigest) {
        if (globalPaused) {
            return (false, EnvelopeVerdict.HOLD, ReasonCodes.REJECTED_SEAM_S7_FAILED, bytes32(0));
        }
        if (proposalHash == bytes32(0) || modelId == bytes32(0) || messageHash == bytes32(0) || signerKey == bytes32(0))
        {
            return (false, EnvelopeVerdict.REVOKE, ReasonCodes.REJECTED_SEAM_S7_FAILED, bytes32(0));
        }

        bytes32 bindingKey = computeBindingKey(proposalHash, modelId, messageHash, signerKey);
        AuthorityRecord memory record = attestations[bindingKey];

        if (record.revoked) {
            bytes32 code = record.revokeReason == bytes32(0) ? ReasonCodes.REJECTED_SEAM_S7_FAILED : record.revokeReason;
            return (false, EnvelopeVerdict.REVOKE, code, bytes32(0));
        }
        if (!record.registered || record.tokenDigest == bytes32(0) || record.seamDigest == bytes32(0)) {
            return (false, EnvelopeVerdict.REVOKE, ReasonCodes.REJECTED_SEAM_S7_FAILED, bytes32(0));
        }
        if (revokedDigests[record.seamDigest] || revokedDigests[record.tokenDigest]) {
            return (false, EnvelopeVerdict.REVOKE, ReasonCodes.REJECTED_SEAM_S7_REVOKED, bytes32(0));
        }
        if (record.expiresAt != 0 && block.timestamp >= record.expiresAt) {
            return (false, EnvelopeVerdict.REVOKE, ReasonCodes.REJECTED_SEAM_S7_FAILED, bytes32(0));
        }
        // Fail-closed para registros legados sem digest válido de protocolo de refutação pré-registrado.
        if (record.preregRefutationHash == bytes32(0)) {
            return (false, EnvelopeVerdict.REVOKE, ReasonCodes.REJECTED_MISSING_PREREG_REFUTATION, bytes32(0));
        }

        // Checagem unificada e obrigatória do OperationalEnvelope (fail-closed).
        if (!record.envelopeBound || record.envelopeDigest == bytes32(0)) {
            return (false, EnvelopeVerdict.REVOKE, REASON_ENVELOPE_UNBOUND, bytes32(0));
        }
        if (
            context.modelId == bytes32(0) || context.modelId != record.envelope.modelId
                || record.envelope.modelId != modelId
        ) {
            return (false, EnvelopeVerdict.REVOKE, REASON_ENVELOPE_MODEL_MISMATCH, bytes32(0));
        }
        if (
            record.envelope.chainId == 0 || record.envelope.chainId != block.chainid
                || context.chainId != record.envelope.chainId
        ) {
            return (false, EnvelopeVerdict.REVOKE, REASON_ENVELOPE_CHAIN_MISMATCH, bytes32(0));
        }
        if (
            context.hardwareProfileHash == bytes32(0)
                || context.hardwareProfileHash != record.envelope.hardwareProfileHash
        ) {
            return (false, EnvelopeVerdict.REVOKE, REASON_ENVELOPE_HARDWARE_MISMATCH, bytes32(0));
        }
        if (record.held) {
            bytes32 holdCode = record.holdReason == bytes32(0) ? REASON_ENVELOPE_LATENCY_EXCEEDED : record.holdReason;
            return (false, EnvelopeVerdict.HOLD, holdCode, bytes32(0));
        }
        if (context.observedLatencyMs > record.envelope.maxLatencyMs) {
            return (false, EnvelopeVerdict.HOLD, REASON_ENVELOPE_LATENCY_EXCEEDED, bytes32(0));
        }

        return (true, EnvelopeVerdict.APPROVED, ReasonCodes.APPROVED, record.seamDigest);
    }

    function _validateOperationalEnvelope(bytes32 modelId, OperationalEnvelope memory envelope) internal view {
        if (
            envelope.modelId == bytes32(0) || envelope.modelId != modelId || envelope.chainId == 0
                || envelope.chainId != block.chainid || envelope.maxLatencyMs == 0
                || envelope.hardwareProfileHash == bytes32(0)
        ) {
            revert InvalidOperationalEnvelope();
        }
    }

    function _computeEnvelopeDigest(OperationalEnvelope memory envelope) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                OPERATIONAL_ENVELOPE_DOMAIN,
                envelope.modelId,
                envelope.chainId,
                envelope.maxLatencyMs,
                envelope.hardwareProfileHash
            )
        );
    }

    function _computeContextDigest(OperationalContext memory context) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                OPERATIONAL_ENVELOPE_DOMAIN,
                context.modelId,
                context.chainId,
                context.observedLatencyMs,
                context.hardwareProfileHash
            )
        );
    }

    function _isEnvelopeViolationReason(bytes32 reasonCode) internal pure returns (bool) {
        return reasonCode == REASON_ENVELOPE_UNBOUND || reasonCode == REASON_ENVELOPE_MODEL_MISMATCH
            || reasonCode == REASON_ENVELOPE_CHAIN_MISMATCH || reasonCode == REASON_ENVELOPE_HARDWARE_MISMATCH;
    }
}
