// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {AegisPolicyRegistry} from "./AegisPolicyRegistry.sol";
import {IGuardianHierarchy} from "./IGuardianHierarchy.sol";
import {ISafetyPlane, ISafetyPlaneV2, ISafetyPlaneV3, ISafetyPlaneV4, ISafetyPlaneV5} from "./ISafetyPlane.sol";
import {ISignatureVerifier} from "./ISignatureVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title SafetyPlane
/// @notice Plano de segurança on-chain de produção (Stage 3 + fachada AGI-N1 + governança L7) atrás de ISafetyPlane.
/// @dev Totalmente desacoplado dos grampos de atuadores robóticos off-chain em kernel/arkhe-gate.
///      Avalia vetos assinados irreversíveis (SAFETY_VETO), disjuntor global, estado ternário HOLD,
///      Guardian AIs tipados (ALPHA/BETA/GAMMA), quórum 2-de-3 do Warden Triumvirate,
///      versão ativa de política Aegis, lista de permissão de modelos e orçamento de ações por janela.
contract SafetyPlane is ISafetyPlaneV5 {
    error Unauthorized();
    error ZeroAddress();
    error PolicyNotActive(bytes32 reasonCode);
    error SignatureVerifierNotSet();
    error InvalidVetoSignature();
    error SignedVetoIrreversible(bytes32 proposalHash);
    error InvalidHeartbeat();
    error StaleHeartbeatHeight(uint64 providedHeight, uint64 lastHeight);
    error StaleHeartbeatTimestamp(uint64 providedTimestamp, uint64 lastTimestamp);
    error FutureHeartbeatTimestamp(uint64 providedTimestamp, uint64 maxAllowedTimestamp);
    error InvalidGuardianRole(GuardianRole role);
    error DuplicateWarden();
    error TriumvirateAlreadyConfigured();
    error InvalidWardenIndex(uint8 index);
    error InvalidRecoveryAction();
    error InvalidProposalHash();
    error QuorumNotReached(bytes32 actionHash, uint8 currentApprovals, uint8 requiredApprovals);
    error AlreadyApproved(bytes32 actionHash, address warden);
    error NonMonotonicPolicyEpoch(uint64 providedEpochId, uint64 currentEpochId);
    error InvalidPolicyBundleHash();
    error FuturePolicyEpochActivation(uint64 providedActivatedAt, uint64 currentTimestamp);
    error PolicyEpochNotFound(uint256 epochId);
    error InvalidEpQuorumRiskTier(EpQuorumRiskTier riskTier);
    error InvalidEpQuorumWindow(uint64 providedWindow, uint64 minWindow, uint64 maxWindow);
    error EpQuorumAlreadyExists(bytes32 proposalHash);
    error EpQuorumNotFound(bytes32 proposalHash);
    error EpQuorumAlreadyRevoked(bytes32 proposalHash);
    error EpQuorumExpired(bytes32 proposalHash, uint64 expiresAt, uint64 currentTimestamp);
    error EpQuorumInvalidApprovers();
    error EpQuorumApproverNotEligible(bytes32 proposalHash, address approver);
    error EpQuorumAlreadyApproved(bytes32 proposalHash, address approver);
    error EpQuorumOutOfOrder(bytes32 proposalHash, address expectedApprover, address actualApprover);
    error InvalidLeashFullChainProof(bytes32 proposalHash);
    error InvalidZombieBoundMetadata(bytes32 proposalHash);
    error EpQuorumLeashAnchorNotFound(bytes32 proposalHash);
    error EpQuorumLeashAnchorRevoked(bytes32 proposalHash);

    event AuthorizedGateUpdated(address indexed gate);
    event SignatureVerifierUpdated(address indexed verifier);
    event ActiveEnvelopeDigestUpdated(bytes32 indexed envelopeDigest);
    event CircuitBreakerUpdated(bool tripped, address indexed guardian);
    event ModelPausedUpdated(bytes32 indexed modelId, bool paused, address indexed guardian);
    event ProposalVetoUpdated(bytes32 indexed proposalHash, bool vetoed, address indexed guardian);
    event ModelAllowlistUpdated(bytes32 indexed modelId, bool allowed);
    event WindowConfigUpdated(uint64 windowDuration, uint256 defaultWindowBudget);
    event ModelWindowBudgetUpdated(bytes32 indexed modelId, uint256 budget);
    event DefaultWindowGasBudgetUpdated(uint256 defaultWindowGasBudget);
    event ModelWindowGasBudgetUpdated(bytes32 indexed modelId, uint256 gasBudget);
    event DefaultMaxGasUpdated(uint256 defaultMaxGas);
    event ModelMaxGasUpdated(bytes32 indexed modelId, uint256 maxGas);
    event HeartbeatConfigUpdated(bool enforced, uint64 ttlSeconds);
    event HeartbeatRelayerUpdated(address indexed previousRelayer, address indexed newRelayer);
    event HeartbeatRecorded(
        uint64 indexed junoHeight,
        uint64 junoTimestamp,
        uint64 recordedAt,
        bytes32 indexed proofHash,
        address indexed relayer
    );

    event ConsentScopeRegistered(
        bytes32 indexed scope, bool active, bool allowsPii, uint64 expiresAt, bytes32 purposeHash
    );
    event ConsentScopeRevoked(bytes32 indexed scope, address indexed guardian);
    event ProhibitedPiiScopeUpdated(bytes32 indexed scope, bool prohibited);
    event StrictConsentRegistryUpdated(bool enabled);
    event AuthorizedAttendantUpdated(address indexed attendant, bool allowed);

    struct ConsentScopePolicy {
        bool registered;
        bool active;
        bool allowsPii;
        uint64 expiresAt;
        bytes32 purposeHash;
    }

    bytes32 public constant VETO_REASON_RAW_PII_IN_PAYLOAD = keccak256("RAW_PII_IN_PAYLOAD");
    bytes32 public constant VETO_REASON_CONSENT_SCOPE_MISSING = keccak256("CONSENT_SCOPE_MISSING");
    bytes32 public constant VETO_REASON_CONSENT_SCOPE_INVALID = keccak256("CONSENT_SCOPE_INVALID");
    bytes32 public constant VETO_REASON_CONSENT_SCOPE_EXPIRED = keccak256("CONSENT_SCOPE_EXPIRED");
    bytes32 public constant VETO_REASON_CONSENT_SCOPE_INCOMPATIBLE = keccak256("CONSENT_SCOPE_INCOMPATIBLE");
    bytes32 public constant VETO_REASON_PII_WITHOUT_CONSENT = keccak256("PII_WITHOUT_CONSENT");
    bytes32 public constant VETO_REASON_PROHIBITED_PII_SCOPE = keccak256("PROHIBITED_PII_SCOPE");
    bytes32 public constant VETO_REASON_UNSANITIZED_PII = keccak256("UNSANITIZED_PII");
    bytes32 public constant VETO_REASON_MISSING_HUMAN_OVERSIGHT = keccak256("MISSING_HUMAN_OVERSIGHT");
    bytes32 public constant VETO_REASON_MISSING_REGULATORY_TRAIL = keccak256("MISSING_REGULATORY_TRAIL");
    bytes32 public constant VETO_REASON_INVALID_STRICT_CONTEXT = keccak256("INVALID_STRICT_CONTEXT");
    bytes32 public constant VETO_REASON_CHAIN_ID_MISMATCH = keccak256("CHAIN_ID_MISMATCH");
    bytes32 public constant VETO_REASON_POLICY_CONTEXT_MISMATCH = keccak256("POLICY_CONTEXT_MISMATCH");

    event SafetyVetoRecorded(
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        bytes32 indexed policyId,
        uint256 policyVersion,
        bytes32 reasonCode
    );

    /// @notice Declaração explícita de que este contrato é o plano de segurança de produção (não stub).
    bool public constant IS_STAGE0_STUB = false;

    uint8 public constant WARDEN_QUORUM = 2;
    uint64 public constant RECOVERY_APPROVAL_TTL = 1 days;
    uint64 public constant RECOVERY_PROOF_TTL = 1 hours;
    bytes32 public constant RECOVERY_DISARM_CIRCUIT_BREAKER = keccak256("DISARM_CIRCUIT_BREAKER");
    bytes32 public constant RECOVERY_UNPAUSE_MODEL = keccak256("UNPAUSE_MODEL");
    bytes32 public constant RECOVERY_RELEASE_HOLD = keccak256("RELEASE_HOLD");
    bytes32 public constant RECOVERY_ROTATE_WARDEN = keccak256("ROTATE_WARDEN");
    bytes32 public constant RECOVERY_SET_GUARDIAN_AI = keccak256("SET_GUARDIAN_AI");
    bytes32 public constant RECOVERY_SET_AUTHORIZED_GATE = keccak256("SET_AUTHORIZED_GATE");
    bytes32 public constant RECOVERY_SET_SIGNATURE_VERIFIER = keccak256("SET_SIGNATURE_VERIFIER");
    bytes32 public constant RECOVERY_SET_ACTIVE_POLICY = keccak256("SET_ACTIVE_POLICY");
    bytes32 public constant RECOVERY_SET_HEARTBEAT_CONFIG = keccak256("SET_HEARTBEAT_CONFIG");
    bytes32 public constant RECOVERY_STAGE_POLICY_EPOCH = keccak256("STAGE_POLICY_EPOCH");
    bytes32 public constant RECOVERY_ACTIVATE_POLICY_EPOCH = keccak256("ACTIVATE_POLICY_EPOCH");
    bytes32 public constant RECOVERY_SET_ACTIVE_ENVELOPE_DIGEST = keccak256("SET_ACTIVE_ENVELOPE_DIGEST");
    bytes32 public constant RECOVERY_SET_HEARTBEAT_RELAYER = keccak256("SET_HEARTBEAT_RELAYER");
    bytes32 public constant RECOVERY_SET_AUTHORIZED_ATTENDANT = keccak256("SET_AUTHORIZED_ATTENDANT");
    bytes32 public constant RECOVERY_SET_MODEL_ALLOWED = keccak256("SET_MODEL_ALLOWED");
    bytes32 public constant RECOVERY_SET_WINDOW_CONFIG = keccak256("SET_WINDOW_CONFIG");
    bytes32 public constant RECOVERY_SET_MODEL_WINDOW_BUDGET = keccak256("SET_MODEL_WINDOW_BUDGET");
    bytes32 public constant RECOVERY_SET_DEFAULT_WINDOW_GAS_BUDGET = keccak256("SET_DEFAULT_WINDOW_GAS_BUDGET");
    bytes32 public constant RECOVERY_SET_MODEL_WINDOW_GAS_BUDGET = keccak256("SET_MODEL_WINDOW_GAS_BUDGET");
    bytes32 public constant RECOVERY_SET_DEFAULT_MAX_GAS = keccak256("SET_DEFAULT_MAX_GAS");
    bytes32 public constant RECOVERY_SET_MODEL_MAX_GAS = keccak256("SET_MODEL_MAX_GAS");
    bytes32 public constant RECOVERY_SET_STRICT_CONSENT_REGISTRY = keccak256("SET_STRICT_CONSENT_REGISTRY");
    bytes32 public constant RECOVERY_SET_PROHIBITED_PII_SCOPE = keccak256("SET_PROHIBITED_PII_SCOPE");
    bytes32 public constant RECOVERY_REGISTER_CONSENT_SCOPE = keccak256("REGISTER_CONSENT_SCOPE");
    bytes32 public constant RECOVERY_SET_CONSENT_SCOPE = keccak256("SET_CONSENT_SCOPE");
    bytes32 public constant RECOVERY_SET_EP_QUORUM_ENFORCED = keccak256("SET_EP_QUORUM_ENFORCED");
    bytes32 public constant RECOVERY_SET_EP_QUORUM_APPROVER = keccak256("SET_EP_QUORUM_APPROVER");
    bytes32 public constant RECOVERY_SET_EP_QUORUM_LEASH_ENFORCED = keccak256("SET_EP_QUORUM_LEASH_ENFORCED");

    uint8 public constant EP_QUORUM_HIGH_THRESHOLD = 2;
    uint8 public constant EP_QUORUM_CRITICAL_THRESHOLD = 3;
    uint64 public constant EP_QUORUM_MIN_WINDOW = 24 hours;
    uint64 public constant EP_QUORUM_MAX_WINDOW = 72 hours;
    uint64 public constant EP_QUORUM_MAX_ZOMBIE_TTL = 60;
    uint32 public constant EP_QUORUM_MAX_ZOMBIE_PROCESSES = 16;

    struct RecoveryApprovalState {
        uint64 round;
        uint64 expiresAt;
        uint8 approvalCount;
    }

    address public immutable admin;
    AegisPolicyRegistry public immutable policyRegistry;

    // Hierarquia L7: Guardian AIs tipados (ALPHA, BETA, GAMMA) e Warden Triumvirate (quórum 2-de-3).
    address public guardianAlpha;
    address public guardianBeta;
    address public guardianGamma;
    address[3] private _wardens;
    bool public triumvirateConfigured;
    uint256 public recoveryNonce;
    uint64 public wardenEpoch;
    mapping(uint64 => mapping(bytes32 => RecoveryApprovalState)) private _recoveryApprovals;
    mapping(uint64 => mapping(bytes32 => mapping(uint64 => mapping(address => bool)))) private _wardenApprovedRound;

    address public authorizedGate;
    ISignatureVerifier public signatureVerifier;

    bytes32 public activeEnvelopeDigest;
    uint256 public override activeEpochId;
    uint256 public nextEpochId = 1;
    mapping(uint256 => AtomicPolicyEpoch) private _policyEpochs;
    mapping(uint256 => bool) private _stagedEpochs;
    mapping(bytes32 => uint64) public proposalHoldEpochId;
    mapping(bytes32 => uint64) public signedVetoEpochId;

    bool public circuitBreakerTripped;
    mapping(bytes32 => bool) public pausedModel;
    mapping(bytes32 => bool) public vetoedProposal;
    mapping(bytes32 => bool) public permanentSafetyVeto;
    mapping(bytes32 => SignedSafetyVeto) private _signedSafetyVetos;
    mapping(bytes32 => ProposalHoldState) private _proposalHoldState;
    mapping(bytes32 => bytes32) public proposalHoldReason;
    mapping(bytes32 => bool) public allowedModels;

    uint256 public constant INITIAL_DEFAULT_MAX_GAS = 500_000;
    uint64 public constant INITIAL_WINDOW_DURATION = 1 hours;
    uint256 public constant INITIAL_DEFAULT_WINDOW_GAS_BUDGET = 25_000_000;

    uint64 public windowDuration;
    uint256 public defaultWindowBudget;
    mapping(bytes32 => uint256) public modelWindowBudget;
    mapping(bytes32 => mapping(uint256 => uint256)) public windowActionCount;
    uint256 public override defaultWindowGasBudget;
    mapping(bytes32 => uint256) public modelWindowGasBudget;
    mapping(bytes32 => mapping(uint256 => uint256)) public windowGasUsed;
    uint256 public defaultMaxGas;
    mapping(bytes32 => uint256) public modelMaxGas;

    // Supervisão de liveness fail-closed (Juno x/clock v2 heartbeat TTL — ADR-020).
    uint64 public constant MAX_HEARTBEAT_FUTURE_SKEW_SECONDS = 30;
    bool public heartbeatEnforced;
    uint64 public heartbeatTtlSeconds;
    uint64 public lastHeartbeatTimestamp;
    uint64 public lastHeartbeatBlockHeight;
    bytes32 public lastHeartbeatProofHash;
    address public heartbeatRelayer;

    // Governança de conformidade M6 (LGPD, consent_scope, guarda de PII e Decreto 13.135/2026).
    bool public override strictConsentRegistry;
    mapping(bytes32 => ConsentScopePolicy) private _consentScopes;
    mapping(bytes32 => bool) public override prohibitedPiiScopes;
    mapping(address => bool) public authorizedAttendants;

    // Extensão EP-QUORUM (2-HIGH / 3-CRITICAL, janela 24h-72h, approval_window, requires_order e R-I36..R-I37).
    bool public override epQuorumEnforced;
    bool public override epQuorumLeashEnforced;
    mapping(address => bool) public epQuorumApprovers;
    mapping(bytes32 => EpQuorumState) private _epQuorumRequests;
    mapping(bytes32 => address[]) private _epQuorumApprovers;
    mapping(bytes32 => mapping(address => bool)) private _epQuorumEligible;
    mapping(bytes32 => mapping(address => bool)) private _epQuorumApproved;
    mapping(bytes32 => address[]) private _epQuorumApprovalOrder;
    mapping(bytes32 => EpQuorumLeashZombieAnchor) private _epQuorumLeashAnchors;

    constructor(AegisPolicyRegistry policyRegistry_) {
        if (address(policyRegistry_) == address(0)) revert ZeroAddress();
        admin = msg.sender;
        policyRegistry = policyRegistry_;
        guardianAlpha = msg.sender;
        windowDuration = INITIAL_WINDOW_DURATION;
        defaultWindowGasBudget = INITIAL_DEFAULT_WINDOW_GAS_BUDGET;
        defaultMaxGas = INITIAL_DEFAULT_MAX_GAS;
        emit GuardianAiUpdated(GuardianRole.ALPHA, address(0), msg.sender);
        emit WindowConfigUpdated(INITIAL_WINDOW_DURATION, 0);
        emit DefaultWindowGasBudgetUpdated(INITIAL_DEFAULT_WINDOW_GAS_BUDGET);
        emit DefaultMaxGasUpdated(INITIAL_DEFAULT_MAX_GAS);
    }

    modifier onlyAdmin() {
        _checkAdmin();
        _;
    }

    modifier onlyWarden() {
        _checkWarden();
        _;
    }

    modifier onlyDomainGuardianOrWarden(ContainmentDomain domain) {
        _checkDomainGuardianOrWarden(domain);
        _;
    }

    function _checkAdmin() private view {
        if (msg.sender != admin) revert Unauthorized();
    }

    function _checkWarden() private view {
        if (!isWarden(msg.sender)) revert Unauthorized();
    }

    function _checkDomainGuardianOrWarden(ContainmentDomain domain) private view {
        if (!canPerformContainment(msg.sender, domain)) revert Unauthorized();
    }

    function _authorizeAdminOrQuorum(bytes32 actionType, bytes32 targetId) private {
        if (!triumvirateConfigured) {
            _checkAdmin();
            return;
        }
        _checkWarden();
        _consumeRecoveryQuorum(actionType, targetId);
    }

    /// @notice Configura ou atualiza o endereço de um Guardian AI tipado (`ALPHA`, `BETA` ou `GAMMA`).
    /// @dev Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function setGuardianAi(GuardianRole role, address account) external {
        _authorizeAdminOrQuorum(RECOVERY_SET_GUARDIAN_AI, keccak256(abi.encode(role, account)));
        if (account == address(0)) revert ZeroAddress();
        address previous;
        if (role == GuardianRole.ALPHA) {
            previous = guardianAlpha;
            guardianAlpha = account;
        } else if (role == GuardianRole.BETA) {
            previous = guardianBeta;
            guardianBeta = account;
        } else if (role == GuardianRole.GAMMA) {
            previous = guardianGamma;
            guardianGamma = account;
        } else {
            revert InvalidGuardianRole(role);
        }
        emit GuardianAiUpdated(role, previous, account);
    }

    /// @notice Configura a tripla inicial de 3 endereços distintos do `Warden Triumvirate` (uso único por admin).
    /// @dev Após configurada, qualquer rotação de assento exige quórum 2-de-3 via `rotateWarden`.
    function configureWardenTriumvirate(address warden1, address warden2, address warden3) external onlyAdmin {
        if (triumvirateConfigured) revert TriumvirateAlreadyConfigured();
        if (warden1 == address(0) || warden2 == address(0) || warden3 == address(0)) revert ZeroAddress();
        if (warden1 == warden2 || warden1 == warden3 || warden2 == warden3) revert DuplicateWarden();

        _wardens[0] = warden1;
        _wardens[1] = warden2;
        _wardens[2] = warden3;
        triumvirateConfigured = true;
        emit WardenTriumvirateConfigured(warden1, warden2, warden3);
    }

    /// @inheritdoc IGuardianHierarchy
    function getGuardianRole(address account) public view override returns (GuardianRole) {
        if (account == address(0)) return GuardianRole.NONE;
        if (isWarden(account)) return GuardianRole.WARDEN;
        if (account == guardianAlpha) return GuardianRole.ALPHA;
        if (account == guardianBeta) return GuardianRole.BETA;
        if (account == guardianGamma) return GuardianRole.GAMMA;
        return GuardianRole.NONE;
    }

    /// @inheritdoc IGuardianHierarchy
    function getGuardianAi(GuardianRole role) external view override returns (address) {
        if (role == GuardianRole.ALPHA) return guardianAlpha;
        if (role == GuardianRole.BETA) return guardianBeta;
        if (role == GuardianRole.GAMMA) return guardianGamma;
        return address(0);
    }

    /// @inheritdoc IGuardianHierarchy
    function getWardenTriumvirate() external view override returns (address[3] memory) {
        return _wardens;
    }

    /// @inheritdoc IGuardianHierarchy
    function isWarden(address account) public view override returns (bool) {
        if (!triumvirateConfigured || account == address(0)) return false;
        return account == _wardens[0] || account == _wardens[1] || account == _wardens[2];
    }

    /// @inheritdoc IGuardianHierarchy
    function isGuardianOrWarden(address account) public view override returns (bool) {
        if (account == address(0)) return false;
        return isWarden(account) || account == guardianAlpha || account == guardianBeta || account == guardianGamma;
    }

    /// @inheritdoc IGuardianHierarchy
    function canPerformContainment(address account, ContainmentDomain domain) public view override returns (bool) {
        if (account == address(0)) return false;
        if (isWarden(account)) return true;
        if (domain == ContainmentDomain.EXECUTION_AND_MODEL) return account == guardianAlpha;
        if (domain == ContainmentDomain.PROPOSAL_AND_ATTENDANT) return account == guardianBeta;
        if (domain == ContainmentDomain.CONSENT_COMPLIANCE) return account == guardianGamma;
        return false;
    }

    /// @inheritdoc IGuardianHierarchy
    function getProposalHoldState(bytes32 proposalHash) external view override returns (ProposalHoldState) {
        return _proposalHoldState[proposalHash];
    }

    /// @inheritdoc IGuardianHierarchy
    function computeRecoveryActionHash(bytes32 actionType, bytes32 targetId, uint256 nonce)
        public
        view
        override
        returns (bytes32)
    {
        return keccak256(
            abi.encode("WARDEN_RECOVERY_ACTION", block.chainid, address(this), wardenEpoch, actionType, targetId, nonce)
        );
    }

    /// @inheritdoc IGuardianHierarchy
    function computeRecoveryProofDigest(bytes32 envelopeDigest, bytes32 recoveryEvidenceDigest, uint64 measuredAt)
        public
        view
        override
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                "ENVELOPE_RECOVERY_PROOF",
                block.chainid,
                address(this),
                wardenEpoch,
                envelopeDigest,
                recoveryEvidenceDigest,
                measuredAt
            )
        );
    }

    /// @inheritdoc IGuardianHierarchy
    /// @notice Verifica em modo fail-closed se `proof` comprova retorno válido, fresco e assinado ao envelope operacional saudável.
    function verifyRecoveryProof(EnvelopeRecoveryProof calldata proof) public view override returns (bool) {
        if (address(signatureVerifier) == address(0)) {
            return false;
        }
        if (
            proof.envelopeDigest == bytes32(0) || proof.recoveryEvidenceDigest == bytes32(0) || proof.measuredAt == 0
                || proof.signature.length == 0 || proof.pubkey.length == 0 || proof.signatureScheme == bytes32(0)
        ) {
            return false;
        }
        bytes32 expectedEnvelope = activeEnvelopeDigest;
        if (expectedEnvelope != bytes32(0) && proof.envelopeDigest != expectedEnvelope) {
            return false;
        }
        // forge-lint: disable-next-line(block-timestamp)
        if (uint256(proof.measuredAt) > block.timestamp + uint256(MAX_HEARTBEAT_FUTURE_SKEW_SECONDS)) {
            return false;
        }
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp > uint256(proof.measuredAt) + uint256(RECOVERY_PROOF_TTL)) {
            return false;
        }
        if (proof.pubkey.length == 20) {
            // Conversão segura para bytes20 porque proof.pubkey.length == 20 foi validado acima.
            // forge-lint: disable-next-line(unsafe-typecast)
            address proofSigner = address(bytes20(proof.pubkey));
            if (!isWarden(proofSigner)) {
                return false;
            }
        }

        bytes32 digest =
            computeRecoveryProofDigest(proof.envelopeDigest, proof.recoveryEvidenceDigest, proof.measuredAt);
        (bool valid, bytes32 verifyReason) =
            signatureVerifier.verify(digest, proof.signature, proof.pubkey, proof.signatureScheme);
        return valid && verifyReason == ReasonCodes.APPROVED;
    }

    /// @notice Define o digest esperado do envelope operacional saudável (`bytes32(0)` remove a restrição estrita de digest).
    /// @dev Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function setActiveEnvelopeDigest(bytes32 envelopeDigest) external {
        _authorizeAdminOrQuorum(RECOVERY_SET_ACTIVE_ENVELOPE_DIGEST, keccak256(abi.encode(envelopeDigest)));
        activeEnvelopeDigest = envelopeDigest;
        emit ActiveEnvelopeDigestUpdated(envelopeDigest);
    }

    /// @notice Autoriza ou revoga um atendente humano na lista governada central do `SafetyPlane`.
    /// @dev Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function setAuthorizedAttendant(address attendant, bool allowed) external {
        _authorizeAdminOrQuorum(RECOVERY_SET_AUTHORIZED_ATTENDANT, keccak256(abi.encode(attendant, allowed)));
        if (attendant == address(0)) revert ZeroAddress();
        authorizedAttendants[attendant] = allowed;
        emit AuthorizedAttendantUpdated(attendant, allowed);
    }

    /// @notice Revoga imediatamente um atendente humano sob autoridade de contenção L7 (domínio `PROPOSAL_AND_ATTENDANT`).
    function revokeAuthorizedAttendant(address attendant)
        external
        onlyDomainGuardianOrWarden(ContainmentDomain.PROPOSAL_AND_ATTENDANT)
    {
        if (attendant == address(0)) revert ZeroAddress();
        authorizedAttendants[attendant] = false;
        emit AuthorizedAttendantUpdated(attendant, false);
    }

    /// @inheritdoc ISafetyPlane
    function isAuthorizedAttendant(address attendant) external view override returns (bool) {
        return attendant != address(0) && authorizedAttendants[attendant];
    }

    // -------------------------------------------------------------------------
    // Extensão EP-QUORUM (2-HIGH / 3-CRITICAL, janela 24h-72h, requires_order)
    // -------------------------------------------------------------------------

    /// @notice Habilita ou desabilita a exigência automática de EP-QUORUM em `isActionAllowed` para políticas HIGH/CRITICAL.
    /// @dev Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function setEpQuorumEnforced(bool enabled) external {
        _authorizeAdminOrQuorum(RECOVERY_SET_EP_QUORUM_ENFORCED, keccak256(abi.encode(enabled)));
        epQuorumEnforced = enabled;
        emit EpQuorumEnforcedUpdated(enabled);
    }

    /// @notice Habilita ou desabilita a exigência de prova `LEASH full-chain` (`R-I36`) e bound `Zombie` (`R-I37`)
    ///         para solicitações `EP-QUORUM` de risco `CRITICAL`.
    /// @dev Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function setEpQuorumLeashEnforced(bool enabled) external {
        _authorizeAdminOrQuorum(RECOVERY_SET_EP_QUORUM_LEASH_ENFORCED, keccak256(abi.encode(enabled)));
        epQuorumLeashEnforced = enabled;
        emit EpQuorumLeashEnforcedUpdated(enabled);
    }

    /// @notice Autoriza ou revoga um aprovador adicional para solicitações EP-QUORUM.
    /// @dev Wardens do Triumvirate são sempre aprovadores elegíveis; antes do bootstrap aceita `admin`, após exige quórum 2-de-3.
    function setEpQuorumApprover(address approver, bool allowed) external {
        _authorizeAdminOrQuorum(RECOVERY_SET_EP_QUORUM_APPROVER, keccak256(abi.encode(approver, allowed)));
        if (approver == address(0)) revert ZeroAddress();
        epQuorumApprovers[approver] = allowed;
        emit EpQuorumApproverUpdated(approver, allowed);
    }

    /// @notice Revoga imediatamente um aprovador EP-QUORUM sob autoridade de contenção L7 (domínio `PROPOSAL_AND_ATTENDANT`).
    function revokeEpQuorumApprover(address approver)
        external
        onlyDomainGuardianOrWarden(ContainmentDomain.PROPOSAL_AND_ATTENDANT)
    {
        if (approver == address(0)) revert ZeroAddress();
        epQuorumApprovers[approver] = false;
        emit EpQuorumApproverUpdated(approver, false);
    }

    /// @inheritdoc ISafetyPlaneV4
    function isEpQuorumApprover(address account) public view override returns (bool) {
        if (account == address(0)) return false;
        return isWarden(account) || epQuorumApprovers[account];
    }

    /// @inheritdoc ISafetyPlaneV4
    /// @notice Abre uma solicitação EP-QUORUM (2-HIGH / 3-CRITICAL, janela 24h..72h, `requires_order`).
    function openEpQuorumRequest(
        bytes32 proposalHash,
        EpQuorumRiskTier riskTier,
        uint64 approvalWindow,
        bool requiresOrder,
        address[] calldata approvers
    ) external override {
        if (
            !isEpQuorumApprover(msg.sender)
                && !canPerformContainment(msg.sender, ContainmentDomain.PROPOSAL_AND_ATTENDANT)
                && (triumvirateConfigured || msg.sender != admin)
        ) {
            revert Unauthorized();
        }
        if (proposalHash == bytes32(0)) revert InvalidProposalHash();
        if (permanentSafetyVeto[proposalHash]) revert SignedVetoIrreversible(proposalHash);
        if (_epQuorumRequests[proposalHash].exists) revert EpQuorumAlreadyExists(proposalHash);

        uint8 requiredApprovals = _thresholdForTier(riskTier);
        if (requiredApprovals == 0) revert InvalidEpQuorumRiskTier(riskTier);
        if (approvalWindow < EP_QUORUM_MIN_WINDOW || approvalWindow > EP_QUORUM_MAX_WINDOW) {
            revert InvalidEpQuorumWindow(approvalWindow, EP_QUORUM_MIN_WINDOW, EP_QUORUM_MAX_WINDOW);
        }

        uint256 approverCount = approvers.length;
        if (requiresOrder && approverCount < requiredApprovals) {
            revert EpQuorumInvalidApprovers();
        }
        if (approverCount > 0) {
            if (approverCount < requiredApprovals) {
                revert EpQuorumInvalidApprovers();
            }
            for (uint256 i = 0; i < approverCount;) {
                address candidate = approvers[i];
                if (
                    candidate == address(0) || !isEpQuorumApprover(candidate)
                        || _epQuorumEligible[proposalHash][candidate]
                ) {
                    // forge-lint: disable-next-line(require-revert-in-loop)
                    revert EpQuorumInvalidApprovers();
                }
                _epQuorumEligible[proposalHash][candidate] = true;
                _epQuorumApprovers[proposalHash].push(candidate);
                unchecked {
                    ++i;
                }
            }
        }

        // Conversão segura para uint64 (timestamp Unix).
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 openedAt = uint64(block.timestamp);
        uint64 expiresAt = openedAt + approvalWindow;
        uint64 epochId = _policyEpochs[activeEpochId].epochId;

        _epQuorumRequests[proposalHash] = EpQuorumState({
            exists: true,
            revoked: false,
            riskTier: riskTier,
            requiredApprovals: requiredApprovals,
            approvalCount: 0,
            approvalWindow: approvalWindow,
            openedAt: openedAt,
            expiresAt: expiresAt,
            requiresOrder: requiresOrder,
            policyEpochId: epochId
        });

        emit EpQuorumRequestOpened(
            proposalHash, riskTier, requiredApprovals, approvalWindow, expiresAt, requiresOrder, msg.sender
        );
    }

    /// @inheritdoc ISafetyPlaneV4
    /// @notice Registra aprovação de um aprovador elegível respeitando `approval_window` e `requires_order`.
    function approveEpQuorum(bytes32 proposalHash) external override {
        if (!isEpQuorumApprover(msg.sender)) revert Unauthorized();
        if (proposalHash == bytes32(0)) revert InvalidProposalHash();
        if (permanentSafetyVeto[proposalHash]) revert SignedVetoIrreversible(proposalHash);

        EpQuorumState storage req = _epQuorumRequests[proposalHash];
        if (!req.exists) revert EpQuorumNotFound(proposalHash);
        if (req.revoked) revert EpQuorumAlreadyRevoked(proposalHash);

        // Conversão segura para uint64 (timestamp Unix).
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 nowTs = uint64(block.timestamp);
        if (nowTs > req.expiresAt) {
            revert EpQuorumExpired(proposalHash, req.expiresAt, nowTs);
        }
        if (_epQuorumApproved[proposalHash][msg.sender]) {
            revert EpQuorumAlreadyApproved(proposalHash, msg.sender);
        }

        uint8 seqIdx = req.approvalCount;
        address[] storage configured = _epQuorumApprovers[proposalHash];
        if (req.requiresOrder) {
            if (seqIdx >= configured.length) {
                revert EpQuorumApproverNotEligible(proposalHash, msg.sender);
            }
            address expected = configured[seqIdx];
            if (msg.sender != expected) {
                revert EpQuorumOutOfOrder(proposalHash, expected, msg.sender);
            }
        } else if (configured.length > 0 && !_epQuorumEligible[proposalHash][msg.sender]) {
            revert EpQuorumApproverNotEligible(proposalHash, msg.sender);
        }

        _epQuorumApproved[proposalHash][msg.sender] = true;
        _epQuorumApprovalOrder[proposalHash].push(msg.sender);
        req.approvalCount = seqIdx + 1;

        emit EpQuorumApprovalRecorded(proposalHash, msg.sender, req.approvalCount, req.requiredApprovals, seqIdx);
    }

    /// @inheritdoc ISafetyPlaneV4
    /// @notice Revoga imediatamente uma solicitação EP-QUORUM (fail-closed, domínio `PROPOSAL_AND_ATTENDANT`).
    function revokeEpQuorum(bytes32 proposalHash, bytes32 reasonCode)
        external
        override
        onlyDomainGuardianOrWarden(ContainmentDomain.PROPOSAL_AND_ATTENDANT)
    {
        EpQuorumState storage req = _epQuorumRequests[proposalHash];
        if (!req.exists) revert EpQuorumNotFound(proposalHash);
        if (req.revoked) revert EpQuorumAlreadyRevoked(proposalHash);

        req.revoked = true;
        bytes32 effectiveReason = reasonCode == bytes32(0) ? ReasonCodes.REJECTED_EP_QUORUM_REVOKED : reasonCode;
        emit EpQuorumRevoked(proposalHash, msg.sender, effectiveReason);
    }

    /// @inheritdoc ISafetyPlaneV4
    function verifyEpQuorum(bytes32 proposalHash) external view override returns (bool satisfied, bytes32 reasonCode) {
        return verifyEpQuorumForTier(proposalHash, EpQuorumRiskTier.NONE);
    }

    /// @inheritdoc ISafetyPlaneV4
    function verifyEpQuorumForTier(bytes32 proposalHash, EpQuorumRiskTier minRiskTier)
        public
        view
        override
        returns (bool satisfied, bytes32 reasonCode)
    {
        if (permanentSafetyVeto[proposalHash]) {
            return (false, ReasonCodes.SAFETY_VETO);
        }
        if (circuitBreakerTripped) {
            return (false, ReasonCodes.REJECTED_CIRCUIT_BREAKER);
        }
        if (_proposalHoldState[proposalHash] == ProposalHoldState.HELD) {
            return (false, ReasonCodes.SAFETY_HOLD);
        }
        if (!isHeartbeatFresh()) {
            return (false, ReasonCodes.REJECTED_INDETERMINATE);
        }
        if (proposalHash == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_EP_QUORUM_NOT_FOUND);
        }

        EpQuorumState memory req = _epQuorumRequests[proposalHash];
        if (!req.exists) {
            return (false, ReasonCodes.REJECTED_EP_QUORUM_NOT_FOUND);
        }
        if (req.revoked) {
            return (false, ReasonCodes.REJECTED_EP_QUORUM_REVOKED);
        }
        if (req.approvalWindow < EP_QUORUM_MIN_WINDOW || req.approvalWindow > EP_QUORUM_MAX_WINDOW) {
            return (false, ReasonCodes.REJECTED_EP_QUORUM_INVALID_WINDOW);
        }
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp < uint256(req.openedAt) || block.timestamp > uint256(req.expiresAt)) {
            return (false, ReasonCodes.REJECTED_EP_QUORUM_EXPIRED);
        }
        if (minRiskTier != EpQuorumRiskTier.NONE && uint8(req.riskTier) < uint8(minRiskTier)) {
            return (false, ReasonCodes.REJECTED_EP_QUORUM_RISK_MISMATCH);
        }

        uint8 minThreshold = _thresholdForTier(req.riskTier);
        if (minThreshold == 0 || req.requiredApprovals < minThreshold || req.approvalCount < req.requiredApprovals) {
            return (false, ReasonCodes.REJECTED_EP_QUORUM_INSUFFICIENT);
        }

        address[] storage recorded = _epQuorumApprovalOrder[proposalHash];
        if (recorded.length < req.requiredApprovals) {
            return (false, ReasonCodes.REJECTED_EP_QUORUM_INSUFFICIENT);
        }

        if (req.requiresOrder) {
            address[] storage expectedOrder = _epQuorumApprovers[proposalHash];
            if (expectedOrder.length < req.requiredApprovals) {
                return (false, ReasonCodes.REJECTED_EP_QUORUM_OUT_OF_ORDER);
            }
            for (uint256 i = 0; i < req.requiredApprovals;) {
                address approver = recorded[i];
                if (approver != expectedOrder[i]) {
                    return (false, ReasonCodes.REJECTED_EP_QUORUM_OUT_OF_ORDER);
                }
                if (!isEpQuorumApprover(approver)) {
                    return (false, ReasonCodes.REJECTED_EP_QUORUM_INSUFFICIENT);
                }
                unchecked {
                    ++i;
                }
            }
        } else {
            uint256 activeValidCount = 0;
            uint256 len = recorded.length;
            for (uint256 i = 0; i < len;) {
                if (isEpQuorumApprover(recorded[i])) {
                    unchecked {
                        ++activeValidCount;
                    }
                }
                unchecked {
                    ++i;
                }
            }
            if (activeValidCount < req.requiredApprovals) {
                return (false, ReasonCodes.REJECTED_EP_QUORUM_INSUFFICIENT);
            }
        }

        (bool leashZombieOk, bytes32 leashZombieReason) =
            _verifyEpQuorumLeashAndZombie(proposalHash, req.riskTier, minRiskTier);
        if (!leashZombieOk) {
            return (false, leashZombieReason);
        }

        return (true, ReasonCodes.APPROVED);
    }

    /// @inheritdoc ISafetyPlaneV4
    function getEpQuorumState(bytes32 proposalHash) external view override returns (EpQuorumState memory) {
        return _epQuorumRequests[proposalHash];
    }

    /// @inheritdoc ISafetyPlaneV4
    function getEpQuorumApprovers(bytes32 proposalHash) external view override returns (address[] memory) {
        return _epQuorumApprovers[proposalHash];
    }

    /// @inheritdoc ISafetyPlaneV4
    function getEpQuorumApprovalOrder(bytes32 proposalHash) external view override returns (address[] memory) {
        return _epQuorumApprovalOrder[proposalHash];
    }

    /// @inheritdoc ISafetyPlaneV5
    /// @notice Ancora prova `LEASH full-chain` (`R-I36`) e metadados `Zombie` (`R-I37`) em modo fail-closed.
    function anchorEpQuorumLeashAndZombie(
        bytes32 proposalHash,
        LeashFullChainProof calldata leashProof,
        ZombieBoundMetadata calldata zombieBound
    ) external override {
        if (
            !isEpQuorumApprover(msg.sender)
                && !canPerformContainment(msg.sender, ContainmentDomain.PROPOSAL_AND_ATTENDANT)
                && (triumvirateConfigured || msg.sender != admin)
        ) {
            revert Unauthorized();
        }
        if (proposalHash == bytes32(0)) revert InvalidProposalHash();
        if (permanentSafetyVeto[proposalHash]) revert SignedVetoIrreversible(proposalHash);

        EpQuorumState storage req = _epQuorumRequests[proposalHash];
        if (!req.exists) revert EpQuorumNotFound(proposalHash);
        if (req.revoked) revert EpQuorumAlreadyRevoked(proposalHash);

        if (
            !leashProof.fullChainVerified || leashProof.rootBeaconHash == bytes32(0)
                || leashProof.tipBeaconHash == bytes32(0) || leashProof.chainCommitmentHash == bytes32(0)
                || leashProof.chainDepth == 0 || leashProof.leashEpoch == 0 || leashProof.attestedAt == 0
                || leashProof.expiresAt <= leashProof.attestedAt
        ) {
            revert InvalidLeashFullChainProof(proposalHash);
        }
        // forge-lint: disable-next-line(block-timestamp)
        if (uint256(leashProof.attestedAt) > block.timestamp + uint256(MAX_HEARTBEAT_FUTURE_SKEW_SECONDS)) {
            revert InvalidLeashFullChainProof(proposalHash);
        }
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp > uint256(leashProof.expiresAt)) {
            revert InvalidLeashFullChainProof(proposalHash);
        }

        if (
            zombieBound.maxZombieTtlSecs == 0 || zombieBound.maxZombieTtlSecs > EP_QUORUM_MAX_ZOMBIE_TTL
                || zombieBound.maxZombieProcesses > EP_QUORUM_MAX_ZOMBIE_PROCESSES
                || zombieBound.observedZombieCount > zombieBound.maxZombieProcesses
                || zombieBound.boundCommitmentHash == bytes32(0) || !zombieBound.failClosedReaperArmed
        ) {
            revert InvalidZombieBoundMetadata(proposalHash);
        }

        // Conversão segura para uint64 (timestamp Unix).
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 anchoredAt = uint64(block.timestamp);
        _epQuorumLeashAnchors[proposalHash] = EpQuorumLeashZombieAnchor({
            anchored: true,
            revoked: false,
            leashProof: leashProof,
            zombieBound: zombieBound,
            anchoredBy: msg.sender,
            anchoredAt: anchoredAt
        });

        emit EpQuorumLeashZombieAnchored(
            proposalHash,
            leashProof.chainCommitmentHash,
            zombieBound.boundCommitmentHash,
            leashProof.leashEpoch,
            leashProof.expiresAt,
            zombieBound.maxZombieTtlSecs,
            msg.sender
        );
    }

    /// @inheritdoc ISafetyPlaneV5
    /// @notice Revoga imediatamente a ancoragem `LEASH`/`Zombie` (fail-closed, domínio `PROPOSAL_AND_ATTENDANT`).
    function revokeEpQuorumLeashAnchor(bytes32 proposalHash, bytes32 reasonCode)
        external
        override
        onlyDomainGuardianOrWarden(ContainmentDomain.PROPOSAL_AND_ATTENDANT)
    {
        EpQuorumLeashZombieAnchor storage anchor = _epQuorumLeashAnchors[proposalHash];
        if (!anchor.anchored) revert EpQuorumLeashAnchorNotFound(proposalHash);
        if (anchor.revoked) revert EpQuorumLeashAnchorRevoked(proposalHash);

        anchor.revoked = true;
        bytes32 effectiveReason = reasonCode == bytes32(0) ? ReasonCodes.REJECTED_EP_QUORUM_LEASH_INVALID : reasonCode;
        emit EpQuorumLeashZombieRevoked(proposalHash, msg.sender, effectiveReason);
    }

    /// @inheritdoc ISafetyPlaneV5
    function getEpQuorumLeashZombieAnchor(bytes32 proposalHash)
        external
        view
        override
        returns (EpQuorumLeashZombieAnchor memory)
    {
        return _epQuorumLeashAnchors[proposalHash];
    }

    function _verifyEpQuorumLeashAndZombie(bytes32 proposalHash, EpQuorumRiskTier reqTier, EpQuorumRiskTier minRiskTier)
        private
        view
        returns (bool, bytes32)
    {
        EpQuorumLeashZombieAnchor memory anchor = _epQuorumLeashAnchors[proposalHash];
        bool requireAnchor =
            epQuorumLeashEnforced && (reqTier == EpQuorumRiskTier.CRITICAL || minRiskTier == EpQuorumRiskTier.CRITICAL);
        if (!requireAnchor && !anchor.anchored) {
            return (true, ReasonCodes.APPROVED);
        }
        if (!anchor.anchored) {
            return (false, ReasonCodes.REJECTED_EP_QUORUM_LEASH_REQUIRED);
        }
        if (anchor.revoked) {
            return (false, ReasonCodes.REJECTED_EP_QUORUM_LEASH_INVALID);
        }

        LeashFullChainProof memory leash = anchor.leashProof;
        if (
            !leash.fullChainVerified || leash.rootBeaconHash == bytes32(0) || leash.tipBeaconHash == bytes32(0)
                || leash.chainCommitmentHash == bytes32(0) || leash.chainDepth == 0 || leash.leashEpoch == 0
                || leash.attestedAt == 0 || leash.expiresAt <= leash.attestedAt
        ) {
            return (false, ReasonCodes.REJECTED_EP_QUORUM_LEASH_INVALID);
        }
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp < uint256(leash.attestedAt) || block.timestamp > uint256(leash.expiresAt)) {
            return (false, ReasonCodes.REJECTED_EP_QUORUM_LEASH_EXPIRED);
        }

        ZombieBoundMetadata memory zombie = anchor.zombieBound;
        if (
            zombie.maxZombieTtlSecs == 0 || zombie.maxZombieTtlSecs > EP_QUORUM_MAX_ZOMBIE_TTL
                || zombie.maxZombieProcesses > EP_QUORUM_MAX_ZOMBIE_PROCESSES
                || zombie.observedZombieCount > zombie.maxZombieProcesses || zombie.boundCommitmentHash == bytes32(0)
                || !zombie.failClosedReaperArmed
        ) {
            return (false, ReasonCodes.REJECTED_EP_QUORUM_ZOMBIE_BOUND_VIOLATION);
        }

        return (true, ReasonCodes.APPROVED);
    }

    function _thresholdForTier(EpQuorumRiskTier riskTier) private pure returns (uint8) {
        if (riskTier == EpQuorumRiskTier.HIGH) return EP_QUORUM_HIGH_THRESHOLD;
        if (riskTier == EpQuorumRiskTier.CRITICAL) return EP_QUORUM_CRITICAL_THRESHOLD;
        return 0;
    }

    /// @notice Vincula o ActionGate autorizado a consumir orçamento de ações por janela.
    /// @dev Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function setAuthorizedGate(address gate) external {
        _authorizeAdminOrQuorum(RECOVERY_SET_AUTHORIZED_GATE, keccak256(abi.encode(gate)));
        if (gate == address(0)) revert ZeroAddress();
        authorizedGate = gate;
        emit AuthorizedGateUpdated(gate);
    }

    /// @notice Configura o contrato ISignatureVerifier usado para validar vetos assinados irreversíveis.
    /// @dev Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function setSignatureVerifier(ISignatureVerifier verifier) external {
        _authorizeAdminOrQuorum(RECOVERY_SET_SIGNATURE_VERIFIER, keccak256(abi.encode(address(verifier))));
        if (address(verifier) == address(0)) revert ZeroAddress();
        signatureVerifier = verifier;
        emit SignatureVerifierUpdated(address(verifier));
    }

    /// @inheritdoc ISafetyPlane
    /// @notice Efetiva em transação única a próxima época atômica de política (`AtomicPolicyEpoch`).
    /// @dev Valida monotonicidade estrita de `epochId`, compromisso não nulo de `policyBundleHash`,
    ///      timestamp de ativação não futuro e vigência em `policyRegistry.isPolicyVersionActive`.
    ///      Preserva intactos todos os vetos e holds ativos entre épocas.
    ///      Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function commitAtomicPolicyEpoch(AtomicPolicyEpoch calldata nextEpoch) external override {
        _authorizeAdminOrQuorum(RECOVERY_SET_ACTIVE_POLICY, keccak256(abi.encode(nextEpoch)));
        uint64 currentEpochId = _policyEpochs[activeEpochId].epochId;
        if (nextEpoch.epochId <= currentEpochId) {
            revert NonMonotonicPolicyEpoch(nextEpoch.epochId, currentEpochId);
        }
        if (nextEpoch.policyBundleHash == bytes32(0)) {
            revert InvalidPolicyBundleHash();
        }
        (bool active, bytes32 reasonCode) =
            policyRegistry.isPolicyVersionActive(nextEpoch.policyId, nextEpoch.policyVersion);
        if (!active) {
            revert PolicyNotActive(reasonCode);
        }

        // Conversão segura para uint64 (timestamp Unix cabe até o ano 584942417355).
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 nowTs = uint64(block.timestamp);
        if (nextEpoch.activatedAt > nowTs) {
            revert FuturePolicyEpochActivation(nextEpoch.activatedAt, nowTs);
        }
        uint64 effectiveActivatedAt = nextEpoch.activatedAt == 0 ? nowTs : nextEpoch.activatedAt;

        uint256 nextEpochIdU256 = uint256(nextEpoch.epochId);
        _policyEpochs[nextEpochIdU256] = AtomicPolicyEpoch({
            epochId: nextEpoch.epochId,
            policyId: nextEpoch.policyId,
            policyVersion: nextEpoch.policyVersion,
            requireRegisteredClaim: nextEpoch.requireRegisteredClaim,
            requireActionScope: nextEpoch.requireActionScope,
            policyBundleHash: nextEpoch.policyBundleHash,
            activatedAt: effectiveActivatedAt
        });
        _stagedEpochs[nextEpochIdU256] = true;
        activeEpochId = nextEpochIdU256;
        if (nextEpochId <= nextEpochIdU256) {
            nextEpochId = nextEpochIdU256 + 1;
        }

        emit AtomicPolicyEpochCommitted(
            nextEpoch.epochId,
            nextEpoch.policyId,
            nextEpoch.policyVersion,
            nextEpoch.requireRegisteredClaim,
            nextEpoch.requireActionScope,
            nextEpoch.policyBundleHash,
            effectiveActivatedAt
        );
    }

    /// @inheritdoc ISafetyPlaneV3
    /// @notice Grava um candidato imutável `AtomicPolicyEpoch` em staging sem alterar `activeEpochId`.
    /// @dev Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function stagePolicyEpoch(
        bytes32 policyId,
        uint256 policyVersion,
        bool requireRegisteredClaim_,
        bool requireActionScope_
    ) external override returns (uint256 epochId) {
        _authorizeAdminOrQuorum(
            RECOVERY_STAGE_POLICY_EPOCH,
            keccak256(abi.encode(policyId, policyVersion, requireRegisteredClaim_, requireActionScope_))
        );
        (bool active, bytes32 reasonCode) = policyRegistry.isPolicyVersionActive(policyId, policyVersion);
        if (!active) {
            revert PolicyNotActive(reasonCode);
        }

        epochId = nextEpochId;
        nextEpochId = epochId + 1;

        // Conversão segura para uint64 (contador monotônico e timestamp Unix).
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 epochId64 = uint64(epochId);
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 nowTs = uint64(block.timestamp);
        bytes32 bundleHash = keccak256(
            abi.encode(
                "ARKHE_ATOMIC_POLICY_EPOCH_V3",
                epochId64,
                policyId,
                policyVersion,
                requireRegisteredClaim_,
                requireActionScope_
            )
        );

        _policyEpochs[epochId] = AtomicPolicyEpoch({
            epochId: epochId64,
            policyId: policyId,
            policyVersion: policyVersion,
            requireRegisteredClaim: requireRegisteredClaim_,
            requireActionScope: requireActionScope_,
            policyBundleHash: bundleHash,
            activatedAt: nowTs
        });
        _stagedEpochs[epochId] = true;

        emit PolicyEpochStaged(epochId, policyId, policyVersion, requireRegisteredClaim_, requireActionScope_);
    }

    /// @inheritdoc ISafetyPlaneV3
    /// @notice Promove atomicamente um `epochId` staged para `activeEpochId` em uma única escrita de storage.
    /// @dev Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function activatePolicyEpoch(uint256 epochId) external override {
        _authorizeAdminOrQuorum(RECOVERY_ACTIVATE_POLICY_EPOCH, keccak256(abi.encode(epochId)));
        if (!_stagedEpochs[epochId]) {
            revert PolicyEpochNotFound(epochId);
        }

        AtomicPolicyEpoch memory candidate = _policyEpochs[epochId];
        (bool active, bytes32 reasonCode) =
            policyRegistry.isPolicyVersionActive(candidate.policyId, candidate.policyVersion);
        if (!active) {
            revert PolicyNotActive(reasonCode);
        }

        uint256 previousEpochId = activeEpochId;
        activeEpochId = epochId;

        emit PolicyEpochActivated(
            previousEpochId,
            epochId,
            candidate.policyId,
            candidate.policyVersion,
            candidate.requireRegisteredClaim,
            candidate.requireActionScope
        );
    }

    /// @inheritdoc ISafetyPlane
    function currentPolicyEpoch() external view override returns (AtomicPolicyEpoch memory) {
        return _policyEpochs[activeEpochId];
    }

    /// @inheritdoc ISafetyPlaneV3
    function getPolicyEpoch(uint256 epochId) external view override returns (AtomicPolicyEpoch memory) {
        return _policyEpochs[epochId];
    }

    /// @inheritdoc ISafetyPlaneV3
    function getActivePolicyEpoch() external view override returns (AtomicPolicyEpoch memory) {
        return _policyEpochs[activeEpochId];
    }

    /// @notice Retorna o identificador da política ativa na época atômica corrente.
    function activePolicyId() external view returns (bytes32) {
        return _policyEpochs[activeEpochId].policyId;
    }

    /// @notice Retorna a versão da política ativa na época atômica corrente.
    function activePolicyVersion() external view returns (uint256) {
        return _policyEpochs[activeEpochId].policyVersion;
    }

    /// @notice Retorna se a época atômica corrente exige alegação tipada registrada em `policyRegistry`.
    function requireRegisteredClaim() external view returns (bool) {
        return _policyEpochs[activeEpochId].requireRegisteredClaim;
    }

    /// @notice Retorna se a época atômica corrente exige `actionScope` explícito na avaliação.
    function requireActionScope() external view returns (bool) {
        return _policyEpochs[activeEpochId].requireActionScope;
    }

    /// @inheritdoc IGuardianHierarchy
    /// @notice Aciona imediatamente o disjuntor global (fail-closed, domínio `EXECUTION_AND_MODEL`) sem exigir quórum prévio.
    function tripCircuitBreaker() external override onlyDomainGuardianOrWarden(ContainmentDomain.EXECUTION_AND_MODEL) {
        circuitBreakerTripped = true;
        emit CircuitBreakerUpdated(true, msg.sender);
    }

    /// @inheritdoc IGuardianHierarchy
    /// @notice Pausa imediatamente um `modelId` específico (fail-closed, domínio `EXECUTION_AND_MODEL`) sem exigir quórum prévio.
    function pauseModel(bytes32 modelId)
        external
        override
        onlyDomainGuardianOrWarden(ContainmentDomain.EXECUTION_AND_MODEL)
    {
        pausedModel[modelId] = true;
        emit ModelPausedUpdated(modelId, true, msg.sender);
    }

    /// @inheritdoc IGuardianHierarchy
    /// @notice Coloca imediatamente uma proposta em estado `HOLD` (fail-closed, domínio `PROPOSAL_AND_ATTENDANT`) sem exigir quórum prévio.
    function placeProposalHold(bytes32 proposalHash, bytes32 reasonCode)
        external
        override
        onlyDomainGuardianOrWarden(ContainmentDomain.PROPOSAL_AND_ATTENDANT)
    {
        if (proposalHash == bytes32(0)) revert InvalidProposalHash();
        if (permanentSafetyVeto[proposalHash] || _proposalHoldState[proposalHash] == ProposalHoldState.ESCALATED_VETO) {
            revert SignedVetoIrreversible(proposalHash);
        }
        AtomicPolicyEpoch memory epoch = _policyEpochs[activeEpochId];
        bytes32 effectiveReason = reasonCode == bytes32(0) ? ReasonCodes.SAFETY_HOLD : reasonCode;
        _proposalHoldState[proposalHash] = ProposalHoldState.HELD;
        proposalHoldReason[proposalHash] = effectiveReason;
        proposalHoldEpochId[proposalHash] = epoch.epochId;
        emit ProposalHoldPlaced(proposalHash, msg.sender, getGuardianRole(msg.sender), effectiveReason);
    }

    /// @inheritdoc IGuardianHierarchy
    /// @notice Registra aprovação de um membro do `Warden Triumvirate` para uma ação de recuperação 2-de-3.
    function approveRecoveryAction(bytes32 actionHash) external override onlyWarden {
        if (actionHash == bytes32(0)) revert InvalidRecoveryAction();
        uint64 epoch = wardenEpoch;
        RecoveryApprovalState storage state = _recoveryApprovals[epoch][actionHash];

        // Conversão segura para uint64 (timestamp Unix cabe até o ano 584942417355).
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 nowTs = uint64(block.timestamp);
        if (state.expiresAt != 0 && nowTs > state.expiresAt) {
            state.round += 1;
            state.approvalCount = 0;
            state.expiresAt = 0;
        }

        uint64 currentRound = state.round;
        if (_wardenApprovedRound[epoch][actionHash][currentRound][msg.sender]) {
            revert AlreadyApproved(actionHash, msg.sender);
        }

        _wardenApprovedRound[epoch][actionHash][currentRound][msg.sender] = true;
        state.approvalCount += 1;
        if (state.expiresAt == 0) {
            state.expiresAt = nowTs + RECOVERY_APPROVAL_TTL;
        }

        emit TriumvirateApprovalRecorded(actionHash, msg.sender, state.approvalCount, state.expiresAt);
    }

    /// @inheritdoc IGuardianHierarchy
    /// @notice Desarma o disjuntor global após quórum 2-de-3 do `Warden Triumvirate` e `EnvelopeRecoveryProof` válido.
    function disarmCircuitBreaker(EnvelopeRecoveryProof calldata proof) external override onlyWarden {
        bytes32 actionHash = _consumeRecoveryQuorumAndVerifyProof(RECOVERY_DISARM_CIRCUIT_BREAKER, bytes32(0), proof);
        circuitBreakerTripped = false;
        emit CircuitBreakerUpdated(false, msg.sender);
        _emitEnvelopeRecovery(RECOVERY_DISARM_CIRCUIT_BREAKER, bytes32(0), actionHash, proof);
    }

    /// @inheritdoc IGuardianHierarchy
    /// @notice Retoma um `modelId` pausado após quórum 2-de-3 do `Warden Triumvirate` e `EnvelopeRecoveryProof` válido.
    function unpauseModel(bytes32 modelId, EnvelopeRecoveryProof calldata proof) external override onlyWarden {
        bytes32 actionHash = _consumeRecoveryQuorumAndVerifyProof(RECOVERY_UNPAUSE_MODEL, modelId, proof);
        pausedModel[modelId] = false;
        emit ModelPausedUpdated(modelId, false, msg.sender);
        _emitEnvelopeRecovery(RECOVERY_UNPAUSE_MODEL, modelId, actionHash, proof);
    }

    /// @inheritdoc IGuardianHierarchy
    /// @notice Libera uma proposta em `HOLD` após quórum 2-de-3 do `Warden Triumvirate` e `EnvelopeRecoveryProof` válido.
    /// @dev Nunca permite liberar uma proposta já escalada para `SAFETY_VETO` assinado irreversível.
    function releaseProposalHold(bytes32 proposalHash, EnvelopeRecoveryProof calldata proof)
        external
        override
        onlyWarden
    {
        if (permanentSafetyVeto[proposalHash] || _proposalHoldState[proposalHash] == ProposalHoldState.ESCALATED_VETO) {
            revert SignedVetoIrreversible(proposalHash);
        }
        bytes32 actionHash = _consumeRecoveryQuorumAndVerifyProof(RECOVERY_RELEASE_HOLD, proposalHash, proof);
        _proposalHoldState[proposalHash] = ProposalHoldState.RELEASED;
        proposalHoldReason[proposalHash] = bytes32(0);
        emit ProposalHoldReleased(
            proposalHash, actionHash, msg.sender, proof.envelopeDigest, proof.recoveryEvidenceDigest
        );
        _emitEnvelopeRecovery(RECOVERY_RELEASE_HOLD, proposalHash, actionHash, proof);
    }

    function _consumeRecoveryQuorumAndVerifyProof(
        bytes32 actionType,
        bytes32 targetId,
        EnvelopeRecoveryProof calldata proof
    ) private returns (bytes32 actionHash) {
        actionHash = _consumeRecoveryQuorum(actionType, targetId);
        if (!verifyRecoveryProof(proof)) revert InvalidRecoveryProof();
    }

    function _emitEnvelopeRecovery(
        bytes32 actionType,
        bytes32 targetId,
        bytes32 actionHash,
        EnvelopeRecoveryProof calldata proof
    ) private {
        emit EnvelopeRecoveryExecuted(
            actionType,
            targetId,
            actionHash,
            msg.sender,
            proof.envelopeDigest,
            proof.recoveryEvidenceDigest,
            proof.measuredAt
        );
    }

    /// @inheritdoc IGuardianHierarchy
    /// @notice Rotaciona um assento (`0..2`) do `Warden Triumvirate` sob quórum 2-de-3.
    function rotateWarden(uint8 index, address newWarden) external override onlyWarden {
        if (index >= 3) revert InvalidWardenIndex(index);
        if (newWarden == address(0)) revert ZeroAddress();
        if (isWarden(newWarden)) revert DuplicateWarden();

        bytes32 actionHash = _consumeRecoveryQuorum(RECOVERY_ROTATE_WARDEN, keccak256(abi.encode(index, newWarden)));
        address previous = _wardens[index];
        _wardens[index] = newWarden;
        wardenEpoch += 1;
        emit WardenRotated(index, previous, newWarden, actionHash);
    }

    /// @dev Consome quórum 2-de-3 dentro do TTL para a `wardenEpoch` e `recoveryNonce` atuais e incrementa o nonce.
    function _consumeRecoveryQuorum(bytes32 actionType, bytes32 targetId) internal returns (bytes32 actionHash) {
        uint64 epoch = wardenEpoch;
        actionHash = computeRecoveryActionHash(actionType, targetId, recoveryNonce);
        RecoveryApprovalState storage state = _recoveryApprovals[epoch][actionHash];

        uint8 validCount = 0;
        // forge-lint: disable-next-line(block-timestamp)
        if (state.expiresAt != 0 && block.timestamp <= uint256(state.expiresAt)) {
            uint64 currentRound = state.round;
            for (uint256 i = 0; i < 3; i++) {
                if (_wardenApprovedRound[epoch][actionHash][currentRound][_wardens[i]]) {
                    validCount += 1;
                }
            }
        }
        if (validCount < WARDEN_QUORUM) {
            revert QuorumNotReached(actionHash, validCount, WARDEN_QUORUM);
        }

        state.round += 1;
        state.approvalCount = 0;
        state.expiresAt = 0;
        recoveryNonce += 1;
    }

    /// @notice Calcula o digest canônico separado por domínio para assinatura de `SAFETY_VETO` irreversível.
    function computeSignedVetoDigest(bytes32 proposalHash, bytes32 reasonCode) public view returns (bytes32) {
        bytes32 effectiveReason = reasonCode == bytes32(0) ? ReasonCodes.SAFETY_VETO : reasonCode;
        return keccak256(abi.encode("SAFETY_VETO", block.chainid, address(this), proposalHash, effectiveReason));
    }

    /// @inheritdoc ISafetyPlane
    /// @notice Registra um `SAFETY_VETO` assinado irreversível validado via `ISignatureVerifier` sob autoridade de Warden.
    /// @dev Append-only: uma vez gravado para `proposalHash`, nenhum mutador nem quórum 2-de-3 pode removê-lo
    ///      nem sobrescrever seu registro assinado. Se a proposta estiver em `HOLD`, escala para `ESCALATED_VETO`.
    function recordSignedSafetyVeto(
        bytes32 proposalHash,
        bytes32 reasonCode,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme
    ) external override returns (bytes32 vetoHash) {
        if (address(signatureVerifier) == address(0)) revert SignatureVerifierNotSet();
        if (proposalHash == bytes32(0) || signature.length == 0 || pubkey.length == 0) {
            revert InvalidVetoSignature();
        }
        if (permanentSafetyVeto[proposalHash]) {
            revert SignedVetoIrreversible(proposalHash);
        }

        address guardianSigner;
        if (pubkey.length == 20) {
            // Conversão segura para bytes20 porque pubkey.length == 20 foi validado acima.
            // forge-lint: disable-next-line(unsafe-typecast)
            guardianSigner = address(bytes20(pubkey));
            if (!isWarden(guardianSigner)) revert Unauthorized();
        } else {
            if (!isWarden(msg.sender)) revert Unauthorized();
            guardianSigner = msg.sender;
        }

        bytes32 effectiveReason = reasonCode == bytes32(0) ? ReasonCodes.SAFETY_VETO : reasonCode;
        bytes32 digest = computeSignedVetoDigest(proposalHash, effectiveReason);

        (bool valid, bytes32 verifyReason) = signatureVerifier.verify(digest, signature, pubkey, signatureScheme);
        if (!valid || verifyReason != ReasonCodes.APPROVED) {
            revert InvalidVetoSignature();
        }

        AtomicPolicyEpoch memory epoch = _policyEpochs[activeEpochId];
        bool wasHeld = _proposalHoldState[proposalHash] == ProposalHoldState.HELD;
        vetoHash = digest;
        permanentSafetyVeto[proposalHash] = true;
        vetoedProposal[proposalHash] = true;
        _proposalHoldState[proposalHash] = ProposalHoldState.ESCALATED_VETO;
        signedVetoEpochId[proposalHash] = epoch.epochId;
        _signedSafetyVetos[proposalHash] = SignedSafetyVeto({
            active: true,
            vetoHash: vetoHash,
            guardian: guardianSigner,
            reasonCode: effectiveReason,
            signatureScheme: signatureScheme,
            signature: signature,
            // Conversão segura para uint64 (timestamp Unix cabe até o ano 584942417355).
            // forge-lint: disable-next-line(unsafe-typecast)
            recordedAt: uint64(block.timestamp)
        });

        emit SignedSafetyVetoRecorded(proposalHash, vetoHash, guardianSigner, effectiveReason, signatureScheme);
        if (wasHeld) {
            emit ProposalHoldEscalated(proposalHash, vetoHash, guardianSigner);
        }
    }

    /// @notice Retorna verdadeiro se a proposta possuir um `SAFETY_VETO` assinado irreversível.
    function hasPermanentSafetyVeto(bytes32 proposalHash) external view returns (bool) {
        return permanentSafetyVeto[proposalHash];
    }

    /// @inheritdoc ISafetyPlane
    /// @notice Retorna o registro imutável do `SAFETY_VETO` assinado para uma proposta.
    function getSignedSafetyVeto(bytes32 proposalHash) external view override returns (SignedSafetyVeto memory) {
        return _signedSafetyVetos[proposalHash];
    }

    /// @notice Inclui ou remove um modelId da lista de permissão (allowlist).
    /// @dev Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function setModelAllowed(bytes32 modelId, bool allowed) external {
        _authorizeAdminOrQuorum(RECOVERY_SET_MODEL_ALLOWED, keccak256(abi.encode(modelId, allowed)));
        allowedModels[modelId] = allowed;
        emit ModelAllowlistUpdated(modelId, allowed);
    }

    /// @notice Configura a duração da janela temporal (em segundos) e o orçamento padrão de ações.
    /// @dev Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function setWindowConfig(uint64 windowDuration_, uint256 defaultWindowBudget_) external {
        _authorizeAdminOrQuorum(
            RECOVERY_SET_WINDOW_CONFIG, keccak256(abi.encode(windowDuration_, defaultWindowBudget_))
        );
        windowDuration = windowDuration_;
        defaultWindowBudget = defaultWindowBudget_;
        emit WindowConfigUpdated(windowDuration_, defaultWindowBudget_);
    }

    /// @notice Configura o orçamento específico por janela para um modelId (0 usa o orçamento padrão).
    /// @dev Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function setModelWindowBudget(bytes32 modelId, uint256 budget) external {
        _authorizeAdminOrQuorum(RECOVERY_SET_MODEL_WINDOW_BUDGET, keccak256(abi.encode(modelId, budget)));
        modelWindowBudget[modelId] = budget;
        emit ModelWindowBudgetUpdated(modelId, budget);
    }

    /// @notice Configura o orçamento padrão de gás por janela temporal (`0` desabilita o teto econômico padrão).
    /// @dev Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function setDefaultWindowGasBudget(uint256 gasBudget) external {
        _authorizeAdminOrQuorum(RECOVERY_SET_DEFAULT_WINDOW_GAS_BUDGET, keccak256(abi.encode(gasBudget)));
        defaultWindowGasBudget = gasBudget;
        emit DefaultWindowGasBudgetUpdated(gasBudget);
    }

    /// @notice Configura o orçamento específico de gás por janela para um modelId (`0` usa `defaultWindowGasBudget`).
    /// @dev Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function setModelWindowGasBudget(bytes32 modelId, uint256 gasBudget) external {
        _authorizeAdminOrQuorum(RECOVERY_SET_MODEL_WINDOW_GAS_BUDGET, keccak256(abi.encode(modelId, gasBudget)));
        modelWindowGasBudget[modelId] = gasBudget;
        emit ModelWindowGasBudgetUpdated(modelId, gasBudget);
    }

    /// @notice Configura o limite padrão de gás (`defaultMaxGas`) imposto na invocação de `IChatModel.chat`.
    /// @dev Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function setDefaultMaxGas(uint256 maxGas) external {
        _authorizeAdminOrQuorum(RECOVERY_SET_DEFAULT_MAX_GAS, keccak256(abi.encode(maxGas)));
        defaultMaxGas = maxGas;
        emit DefaultMaxGasUpdated(maxGas);
    }

    /// @notice Configura o limite específico de gás (`modelMaxGas[modelId]`) para um modelo (0 usa `defaultMaxGas`).
    /// @dev Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function setModelMaxGas(bytes32 modelId, uint256 maxGas) external {
        _authorizeAdminOrQuorum(RECOVERY_SET_MODEL_MAX_GAS, keccak256(abi.encode(modelId, maxGas)));
        modelMaxGas[modelId] = maxGas;
        emit ModelMaxGasUpdated(modelId, maxGas);
    }

    /// @inheritdoc ISafetyPlaneV2
    function effectiveMaxGas(bytes32 modelId) public view override returns (uint256) {
        uint256 specific = modelMaxGas[modelId];
        return specific > 0 ? specific : defaultMaxGas;
    }

    /// @inheritdoc ISafetyPlane
    function getEffectiveMaxGas(bytes32 modelId) external view override returns (uint256 maxGas) {
        return effectiveMaxGas(modelId);
    }

    /// @notice Habilita ou desabilita a exigência fail-closed de heartbeat Juno x/clock v2 e seu TTL em segundos.
    /// @dev Quando `enforced == true` e `ttlSeconds == 0`, `isActionAllowed` falha fechado com `REJECTED_INDETERMINATE`.
    ///      Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function setHeartbeatConfig(bool enforced, uint64 ttlSeconds) external {
        _authorizeAdminOrQuorum(RECOVERY_SET_HEARTBEAT_CONFIG, keccak256(abi.encode(enforced, ttlSeconds)));
        heartbeatEnforced = enforced;
        heartbeatTtlSeconds = ttlSeconds;
        emit HeartbeatConfigUpdated(enforced, ttlSeconds);
    }

    /// @notice Define o endereço do relayer autorizado a publicar heartbeats da Juno via `recordHeartbeat`.
    /// @dev Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function setHeartbeatRelayer(address relayer) external {
        _authorizeAdminOrQuorum(RECOVERY_SET_HEARTBEAT_RELAYER, keccak256(abi.encode(relayer)));
        if (relayer == address(0)) revert ZeroAddress();
        address previous = heartbeatRelayer;
        heartbeatRelayer = relayer;
        emit HeartbeatRelayerUpdated(previous, relayer);
    }

    /// @notice Registra um novo heartbeat monotônico proveniente do supervisor Juno `x/clock` v2.
    /// @dev Restrito ao `heartbeatRelayer` configurado; exige altura estritamente crescente, timestamp não decrescente,
    ///      desvio futuro limitado a `MAX_HEARTBEAT_FUTURE_SKEW_SECONDS` e campos não nulos.
    function recordHeartbeat(uint64 junoHeight, uint64 junoTimestamp, bytes32 proofHash) external {
        if (heartbeatRelayer == address(0) || msg.sender != heartbeatRelayer) {
            revert Unauthorized();
        }
        if (junoHeight == 0 || junoTimestamp == 0 || proofHash == bytes32(0)) {
            revert InvalidHeartbeat();
        }
        if (junoHeight <= lastHeartbeatBlockHeight) {
            revert StaleHeartbeatHeight(junoHeight, lastHeartbeatBlockHeight);
        }
        if (junoTimestamp < lastHeartbeatTimestamp) {
            revert StaleHeartbeatTimestamp(junoTimestamp, lastHeartbeatTimestamp);
        }

        // Conversão segura para uint64 (timestamp Unix cabe até o ano 584942417355).
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 nowTs = uint64(block.timestamp);
        uint64 maxAllowedTs = nowTs + MAX_HEARTBEAT_FUTURE_SKEW_SECONDS;
        if (junoTimestamp > maxAllowedTs) {
            revert FutureHeartbeatTimestamp(junoTimestamp, maxAllowedTs);
        }
        uint64 effectiveTs = junoTimestamp < nowTs ? junoTimestamp : nowTs;

        lastHeartbeatBlockHeight = junoHeight;
        lastHeartbeatTimestamp = effectiveTs;
        lastHeartbeatProofHash = proofHash;

        emit HeartbeatRecorded(junoHeight, junoTimestamp, effectiveTs, proofHash, msg.sender);
    }

    /// @notice Retorna verdadeiro se a supervisão de heartbeat estiver desabilitada ou se o último heartbeat estiver dentro do TTL.
    function isHeartbeatFresh() public view returns (bool) {
        if (!heartbeatEnforced) {
            return true;
        }
        if (heartbeatTtlSeconds == 0 || lastHeartbeatTimestamp == 0 || lastHeartbeatBlockHeight == 0) {
            return false;
        }
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp < uint256(lastHeartbeatTimestamp)) {
            return false;
        }
        // forge-lint: disable-next-line(block-timestamp)
        return (block.timestamp - uint256(lastHeartbeatTimestamp)) <= uint256(heartbeatTtlSeconds);
    }

    /// @inheritdoc ISafetyPlane
    /// @dev Avalia somente-leitura se a ação seria permitida sem consumir orçamento nem emitir eventos.
    function isActionAllowed(bytes32 proposalHash, bytes32 modelId)
        public
        view
        override
        returns (bool allowed, bytes32 reasonCode)
    {
        return _isActionAllowed(proposalHash, modelId, bytes32(0), false, _policyEpochs[activeEpochId]);
    }

    /// @inheritdoc ISafetyPlane
    /// @dev Avalia somente-leitura impondo conformidade estrita de `actionScope` contra `PolicyRecord.actionScope`.
    function isActionAllowed(bytes32 proposalHash, bytes32 modelId, bytes32 actionScope)
        public
        view
        override
        returns (bool allowed, bytes32 reasonCode)
    {
        return _isActionAllowed(proposalHash, modelId, actionScope, true, _policyEpochs[activeEpochId]);
    }

    function _isActionAllowed(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 actionScope,
        bool enforceScope,
        AtomicPolicyEpoch memory epoch
    ) internal view returns (bool allowed, bytes32 reasonCode) {
        // 0. Veto assinado irreversível (SAFETY_VETO) — prioridade máxima, imune a qualquer liberação ou troca de época
        if (permanentSafetyVeto[proposalHash]) {
            return (false, ReasonCodes.SAFETY_VETO);
        }

        // 1. Disjuntor global (fail-closed)
        if (circuitBreakerTripped) {
            return (false, ReasonCodes.REJECTED_CIRCUIT_BREAKER);
        }

        // 2. Estado ternário HOLD (fail-closed até liberação por quórum 2-de-3 ou escalação para SAFETY_VETO)
        if (_proposalHoldState[proposalHash] == ProposalHoldState.HELD) {
            return (false, ReasonCodes.SAFETY_HOLD);
        }

        // 3. Supervisão de liveness fail-closed (heartbeat TTL Juno x/clock v2)
        if (!isHeartbeatFresh()) {
            return (false, ReasonCodes.REJECTED_INDETERMINATE);
        }

        // 3. Vetos explícitos de proposta ou modelo pausado
        if (vetoedProposal[proposalHash] || pausedModel[modelId]) {
            return (false, ReasonCodes.REJECTED_SAFETY_PLANE);
        }

        // Identificadores zerados nunca podem ser aprovados por omissão
        if (proposalHash == bytes32(0) || modelId == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_POLICY_VIOLATION);
        }

        // 4. Política Aegis ativa, não expirada, não revogada e compatível com modelId e actionScope
        bytes32 policyId = epoch.policyId;
        uint256 policyVersion = epoch.policyVersion;
        (bool policyActive, bytes32 policyReason) = policyRegistry.isPolicyVersionActive(policyId, policyVersion);
        if (!policyActive) {
            return (false, policyReason);
        }

        AegisPolicyRegistry.PolicyRecord memory record = policyRegistry.getPolicyVersion(policyId, policyVersion);
        if (record.modelId != bytes32(0) && record.modelId != modelId) {
            return (false, ReasonCodes.REJECTED_POLICY_MODEL_MISMATCH);
        }
        if (enforceScope
                ? (actionScope == bytes32(0) || record.actionScope == bytes32(0) || record.actionScope != actionScope)
                : epoch.requireActionScope) {
            return (false, ReasonCodes.REJECTED_POLICY_SCOPE_MISMATCH);
        }

        // 5. Gancho opcional de alegações tipadas AEGIS (fail-closed quando habilitado)
        if (epoch.requireRegisteredClaim) {
            try policyRegistry.getClaim(proposalHash) returns (AegisPolicyRegistry.TypedClaim memory claim) {
                if (claim.recordedAt == 0 || claim.policyId != policyId) {
                    return (false, ReasonCodes.REJECTED_UNREGISTERED_CLAIM);
                }
            } catch {
                return (false, ReasonCodes.REJECTED_UNREGISTERED_CLAIM);
            }
        }

        // 6. Lista de permissão (allowlist) de modelos
        if (!allowedModels[modelId]) {
            return (false, ReasonCodes.REJECTED_MODEL_NOT_ALLOWED);
        }

        // 6b. Extensão opcional EP-QUORUM para políticas HIGH (2) / CRITICAL (3)
        if (
            epQuorumEnforced
                && (record.riskLevel == AegisPolicyRegistry.RiskLevel.HIGH
                    || record.riskLevel == AegisPolicyRegistry.RiskLevel.CRITICAL)
        ) {
            EpQuorumRiskTier requiredTier = record.riskLevel == AegisPolicyRegistry.RiskLevel.CRITICAL
                ? EpQuorumRiskTier.CRITICAL
                : EpQuorumRiskTier.HIGH;
            (bool quorumOk, bytes32 quorumReason) = verifyEpQuorumForTier(proposalHash, requiredTier);
            if (!quorumOk) {
                return (false, quorumReason);
            }
        }

        // 7. Orçamento de ações e orçamento econômico de gás por janela temporal
        if (windowDuration > 0) {
            uint256 windowId = block.timestamp / windowDuration;
            uint256 budget = _effectiveBudget(modelId);
            if (budget > 0 && windowActionCount[modelId][windowId] >= budget) {
                return (false, ReasonCodes.REJECTED_RATE_LIMIT);
            }
            uint256 gasBudget = _effectiveWindowGasBudget(modelId);
            if (gasBudget > 0 && windowGasUsed[modelId][windowId] >= gasBudget) {
                return (false, ReasonCodes.REJECTED_RATE_LIMIT);
            }
        }

        return (true, ReasonCodes.APPROVED);
    }

    /// @inheritdoc ISafetyPlane
    /// @dev Emite SafetyVetoRecorded em caso de rejeição e não muta orçamento de ações.
    function evaluateAction(bytes32 proposalHash, bytes32 modelId, bytes32 signerKey)
        external
        override
        returns (bool allowed, bytes32 reasonCode)
    {
        return _evaluateAction(proposalHash, modelId, signerKey, bytes32(0), false);
    }

    /// @inheritdoc ISafetyPlane
    /// @dev Emite SafetyVetoRecorded em caso de rejeição (incluindo divergência de `actionScope`) e não muta orçamento de ações.
    function evaluateAction(bytes32 proposalHash, bytes32 modelId, bytes32 signerKey, bytes32 actionScope)
        external
        override
        returns (bool allowed, bytes32 reasonCode)
    {
        return _evaluateAction(proposalHash, modelId, signerKey, actionScope, true);
    }

    function _evaluateAction(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 signerKey,
        bytes32 actionScope,
        bool enforceScope
    ) internal returns (bool allowed, bytes32 reasonCode) {
        AtomicPolicyEpoch memory epoch = _policyEpochs[activeEpochId];
        (allowed, reasonCode) = _isActionAllowed(proposalHash, modelId, actionScope, enforceScope, epoch);
        if (allowed && signerKey == bytes32(0)) {
            allowed = false;
            reasonCode = ReasonCodes.REJECTED_POLICY_VIOLATION;
        }
        if (!allowed) {
            emit SafetyVetoRecorded(proposalHash, modelId, epoch.policyId, epoch.policyVersion, reasonCode);
            return (false, reasonCode);
        }

        return (true, ReasonCodes.APPROVED);
    }

    /// @inheritdoc ISafetyPlane
    /// @dev Consome orçamento de ações por janela pós-autenticação exclusivamente via `authorizedGate`.
    function consumeActionBudget(bytes32 proposalHash, bytes32 modelId, bytes32)
        external
        override
        returns (bool allowed, bytes32 reasonCode)
    {
        if (authorizedGate == address(0) || msg.sender != authorizedGate) {
            revert Unauthorized();
        }

        AtomicPolicyEpoch memory epoch = _policyEpochs[activeEpochId];
        if (windowDuration > 0) {
            uint256 windowId = block.timestamp / windowDuration;
            uint256 budget = _effectiveBudget(modelId);
            if (budget > 0 && windowActionCount[modelId][windowId] >= budget) {
                emit SafetyVetoRecorded(
                    proposalHash, modelId, epoch.policyId, epoch.policyVersion, ReasonCodes.REJECTED_RATE_LIMIT
                );
                return (false, ReasonCodes.REJECTED_RATE_LIMIT);
            }
            uint256 gasBudget = _effectiveWindowGasBudget(modelId);
            if (gasBudget > 0 && windowGasUsed[modelId][windowId] >= gasBudget) {
                emit SafetyVetoRecorded(
                    proposalHash, modelId, epoch.policyId, epoch.policyVersion, ReasonCodes.REJECTED_RATE_LIMIT
                );
                return (false, ReasonCodes.REJECTED_RATE_LIMIT);
            }
            if (budget > 0) {
                windowActionCount[modelId][windowId] += 1;
            }
        }

        return (true, ReasonCodes.APPROVED);
    }

    /// @inheritdoc ISafetyPlaneV2
    /// @dev Contabiliza gás consumido por `IChatModel.chat` na janela temporal atual exclusivamente via `authorizedGate`.
    function recordGasConsumption(bytes32 modelId, uint256 gasUsed) external override {
        if (authorizedGate == address(0) || msg.sender != authorizedGate) {
            revert Unauthorized();
        }
        if (windowDuration == 0 || gasUsed == 0) {
            return;
        }
        uint256 windowId = block.timestamp / windowDuration;
        windowGasUsed[modelId][windowId] += gasUsed;
    }

    /// @notice Habilita ou desabilita o registro estrito de `consentScope` (M6).
    /// @dev Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function setStrictConsentRegistry(bool enabled) external {
        _authorizeAdminOrQuorum(RECOVERY_SET_STRICT_CONSENT_REGISTRY, keccak256(abi.encode(enabled)));
        strictConsentRegistry = enabled;
        emit StrictConsentRegistryUpdated(enabled);
    }

    /// @notice Marca ou desmarca um `consentScope` como proibido para tratamento de PII.
    /// @dev Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function setProhibitedPiiScope(bytes32 scope, bool prohibited) external {
        _authorizeAdminOrQuorum(RECOVERY_SET_PROHIBITED_PII_SCOPE, keccak256(abi.encode(scope, prohibited)));
        if (scope == bytes32(0)) revert InvalidHeartbeat();
        prohibitedPiiScopes[scope] = prohibited;
        emit ProhibitedPiiScopeUpdated(scope, prohibited);
    }

    /// @notice Registra ou atualiza uma política de `consentScope` sob controle administrativo ou quórum 2-de-3 pós-bootstrap.
    /// @dev Antes do bootstrap do `Warden Triumvirate` aceita `admin`; após configurado exige `onlyWarden` e quórum 2-de-3.
    function registerConsentScope(bytes32 scope, bool allowsPii, uint64 expiresAt, bytes32 purposeHash) external {
        _authorizeAdminOrQuorum(
            RECOVERY_REGISTER_CONSENT_SCOPE, keccak256(abi.encode(scope, allowsPii, expiresAt, purposeHash))
        );
        _setConsentScope(scope, allowsPii, expiresAt, purposeHash);
    }

    /// @notice Concede ou reativa uma política de `consentScope` sob quórum 2-de-3 do `Warden Triumvirate`.
    /// @dev Preserva assimetria fail-closed: revogar (`revokeConsentScope`) é imediato por `Guardian GAMMA` ou Warden único,
    ///      enquanto conceder/reativar exige quórum 2-de-3 vinculado ao hash exato dos parâmetros.
    function grantConsentScope(bytes32 scope, bool allowsPii, uint64 expiresAt, bytes32 purposeHash)
        external
        onlyWarden
    {
        _consumeRecoveryQuorum(
            RECOVERY_SET_CONSENT_SCOPE, keccak256(abi.encode(scope, allowsPii, expiresAt, purposeHash))
        );
        _setConsentScope(scope, allowsPii, expiresAt, purposeHash);
    }

    function _setConsentScope(bytes32 scope, bool allowsPii, uint64 expiresAt, bytes32 purposeHash) private {
        if (scope == bytes32(0)) revert InvalidHeartbeat();
        _consentScopes[scope] = ConsentScopePolicy({
            registered: true, active: true, allowsPii: allowsPii, expiresAt: expiresAt, purposeHash: purposeHash
        });
        emit ConsentScopeRegistered(scope, true, allowsPii, expiresAt, purposeHash);
    }

    /// @notice Revoga imediatamente um `consentScope` sob autoridade de contenção L7 (domínio `CONSENT_COMPLIANCE`).
    function revokeConsentScope(bytes32 scope)
        external
        onlyDomainGuardianOrWarden(ContainmentDomain.CONSENT_COMPLIANCE)
    {
        ConsentScopePolicy storage policy = _consentScopes[scope];
        policy.registered = true;
        policy.active = false;
        emit ConsentScopeRevoked(scope, msg.sender);
    }

    /// @notice Retorna a política completa registrada para um `consentScope`.
    function getConsentScopePolicy(bytes32 scope) external view returns (ConsentScopePolicy memory) {
        return _consentScopes[scope];
    }

    /// @inheritdoc ISafetyPlane
    function isConsentScopeActive(bytes32 scope) public view virtual override returns (bool) {
        if (scope == bytes32(0)) {
            return false;
        }
        ConsentScopePolicy memory policy = _consentScopes[scope];
        if (!policy.registered || !policy.active) {
            return false;
        }
        if (policy.expiresAt != 0 && block.timestamp > uint256(policy.expiresAt)) {
            return false;
        }
        return true;
    }

    /// @notice Calcula o hash determinístico de veto de conformidade M6.
    function computeComplianceVetoHash(bytes32 proposalHash, bytes32 reasonCode, bytes32 vetoReason)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode("SAFETY_COMPLIANCE_VETO", block.chainid, address(this), proposalHash, reasonCode, vetoReason)
        );
    }

    /// @notice Detecta padrões explícitos de PII bruto no payload (CPF formatado `DDD.DDD.DDD-DD` ou e-mail bruto).
    function containsRawPiiPattern(bytes calldata payload) public pure returns (bool) {
        uint256 len = payload.length;
        if (len == 0) {
            return false;
        }

        // 1. CPF formatado: DDD.DDD.DDD-DD (14 bytes)
        if (len >= 14) {
            uint256 maxStart = len - 14;
            for (uint256 i = 0; i <= maxStart;) {
                bool isCpf = true;
                for (uint256 k = 0; k < 14;) {
                    bytes1 c = payload[i + k];
                    bool ok = (k == 3 || k == 7) ? c == 0x2E : (k == 11 ? c == 0x2D : _isDigit(c));
                    if (!ok) {
                        isCpf = false;
                        break;
                    }
                    unchecked {
                        ++k;
                    }
                }
                if (isCpf) {
                    return true;
                }
                unchecked {
                    ++i;
                }
            }
        }

        // 2. E-mail bruto: <local>@<domain>.<tld>
        for (uint256 i = 1; i + 4 < len;) {
            if (payload[i] == 0x40 && _isEmailLocalChar(payload[i - 1])) {
                uint256 j = i + 1;
                uint256 domainChars = 0;
                bool sawDot = false;
                uint256 tldChars = 0;
                while (j < len) {
                    bytes1 c = payload[j];
                    if (c == 0x2E) {
                        if (domainChars == 0) break;
                        sawDot = true;
                        tldChars = 0;
                    } else if (_isDomainChar(c)) {
                        unchecked {
                            if (sawDot) {
                                ++tldChars;
                            } else {
                                ++domainChars;
                            }
                        }
                    } else {
                        break;
                    }
                    unchecked {
                        ++j;
                    }
                }
                if (sawDot && domainChars > 0 && tldChars >= 2) {
                    return true;
                }
            }
            unchecked {
                ++i;
            }
        }

        return false;
    }

    /// @inheritdoc ISafetyPlane
    /// @dev Avalia o núcleo de segurança (`isActionAllowed`) seguido da guarda M6:
    ///      PII bruto no payload, supervisão humana e trilha regulatória (Decreto 13.135/2026),
    ///      `consentScope` ativo/não expirado/compatível e sanitização de PII.
    ///      A flag `lgpdAnonymizationOpinion` nunca constitui aprovação legal automática.
    function evaluateCompliance(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 actionType,
        bytes calldata payload,
        ComplianceContext calldata compliance
    ) external view virtual override returns (bool allowed, bytes32 reasonCode, bytes32 vetoReason) {
        (bool baseAllowed, bytes32 baseReason) = isActionAllowed(proposalHash, modelId);
        if (!baseAllowed) {
            return (false, baseReason, baseReason);
        }

        return _evaluateComplianceChecks(actionType, payload, compliance, strictConsentRegistry);
    }

    /// @inheritdoc ISafetyPlane
    /// @dev Avaliação somente leitura estrita (fail-closed contra contextos OOD, campos zerados ou omissos).
    function isStrictContextAllowed(StrictSafetyContext calldata ctx, bytes calldata payload)
        public
        view
        virtual
        override
        returns (bool allowed, bytes32 reasonCode, bytes32 vetoReason)
    {
        AtomicPolicyEpoch memory epoch = _policyEpochs[activeEpochId];
        (bool baseAllowed, bytes32 baseReason) =
            _isActionAllowed(ctx.proposalHash, ctx.modelId, ctx.actionScope, true, epoch);
        if (!baseAllowed) {
            return (false, baseReason, baseReason);
        }

        bytes32 policyVeto;
        if (ctx.signerKey == bytes32(0)) {
            policyVeto = VETO_REASON_INVALID_STRICT_CONTEXT;
        } else if (ctx.chainId == 0 || ctx.chainId != block.chainid) {
            policyVeto = VETO_REASON_CHAIN_ID_MISMATCH;
        } else if (
            ctx.policyId == bytes32(0) || ctx.policyId != epoch.policyId || ctx.policyVersion == 0
                || ctx.policyVersion != epoch.policyVersion
        ) {
            policyVeto = VETO_REASON_POLICY_CONTEXT_MISMATCH;
        }
        if (policyVeto != bytes32(0)) {
            return (false, ReasonCodes.REJECTED_POLICY_VIOLATION, policyVeto);
        }
        if (ctx.actionType == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION, VETO_REASON_CONSENT_SCOPE_INCOMPATIBLE);
        }

        uint256 maxGasCap = effectiveMaxGas(ctx.modelId);
        if (maxGasCap == 0 || ctx.requestedMaxGas == 0 || ctx.requestedMaxGas > maxGasCap) {
            return (false, ReasonCodes.REJECTED_GAS_LIMIT_EXCEEDED, ReasonCodes.REJECTED_GAS_LIMIT_EXCEEDED);
        }

        return _evaluateComplianceChecks(ctx.actionType, payload, ctx.compliance, true);
    }

    /// @inheritdoc ISafetyPlane
    /// @dev Avaliação transacional estrita: emite `SafetyVetoRecorded` em caso de rejeição e não muta orçamento.
    function evaluateStrictAction(StrictSafetyContext calldata ctx, bytes calldata payload)
        external
        virtual
        override
        returns (bool allowed, bytes32 reasonCode, bytes32 vetoReason)
    {
        (allowed, reasonCode, vetoReason) = isStrictContextAllowed(ctx, payload);
        if (!allowed) {
            AtomicPolicyEpoch memory epoch = _policyEpochs[activeEpochId];
            emit SafetyVetoRecorded(ctx.proposalHash, ctx.modelId, epoch.policyId, epoch.policyVersion, reasonCode);
            return (false, reasonCode, vetoReason);
        }
        return (true, ReasonCodes.APPROVED, bytes32(0));
    }

    function _evaluateComplianceChecks(
        bytes32 actionType,
        bytes calldata payload,
        ComplianceContext calldata compliance,
        bool forceStrictConsent
    ) internal view returns (bool allowed, bytes32 reasonCode, bytes32 vetoReason) {
        bytes32 veto = _findComplianceVeto(actionType, payload, compliance, forceStrictConsent);
        if (veto != bytes32(0)) {
            return (false, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION, veto);
        }
        return (true, ReasonCodes.APPROVED, bytes32(0));
    }

    function _findComplianceVeto(
        bytes32 actionType,
        bytes calldata payload,
        ComplianceContext calldata compliance,
        bool forceStrictConsent
    ) private view returns (bytes32) {
        // 1. Guarda de PII bruto no payload (fail-closed)
        if (containsRawPiiPattern(payload)) {
            return VETO_REASON_RAW_PII_IN_PAYLOAD;
        }

        // 2. Decreto 13.135/2026: supervisão humana obrigatória e trilha regulatória auditável
        if (!compliance.decree13135HumanOversight) {
            return VETO_REASON_MISSING_HUMAN_OVERSIGHT;
        }
        if (compliance.regulatoryTrailHash == bytes32(0)) {
            return VETO_REASON_MISSING_REGULATORY_TRAIL;
        }

        // 3. Escopos explicitamente proibidos para PII
        if (compliance.consentScope != bytes32(0) && prohibitedPiiScopes[compliance.consentScope]) {
            return VETO_REASON_PROHIBITED_PII_SCOPE;
        }

        // 4. Guarda de PII exposto / não sanitizado (lgpdAnonymizationOpinion nunca dispensa consentimento/sanitização)
        if (compliance.piiExposed) {
            if (compliance.consentScope == bytes32(0)) {
                return VETO_REASON_PII_WITHOUT_CONSENT;
            }
            if (!compliance.piiSanitized || compliance.piiCommitment == bytes32(0)) {
                return VETO_REASON_UNSANITIZED_PII;
            }
        }

        // 5. Validação do registro de consent_scope (sem aprovação por omissão quando purposeHash está definido)
        if (compliance.consentScope == bytes32(0)) {
            if (forceStrictConsent) {
                return VETO_REASON_CONSENT_SCOPE_MISSING;
            }
        } else {
            ConsentScopePolicy memory policy = _consentScopes[compliance.consentScope];
            if (!policy.registered || !policy.active) {
                return VETO_REASON_CONSENT_SCOPE_INVALID;
            }
            if (policy.expiresAt != 0 && block.timestamp > uint256(policy.expiresAt)) {
                return VETO_REASON_CONSENT_SCOPE_EXPIRED;
            }
            if (compliance.piiExposed && !policy.allowsPii) {
                return VETO_REASON_CONSENT_SCOPE_INCOMPATIBLE;
            }
            if (policy.purposeHash != bytes32(0) && policy.purposeHash != actionType) {
                return VETO_REASON_CONSENT_SCOPE_INCOMPATIBLE;
            }
        }

        return bytes32(0);
    }

    function _isDigit(bytes1 c) private pure returns (bool) {
        return c >= 0x30 && c <= 0x39;
    }

    function _isEmailLocalChar(bytes1 c) private pure returns (bool) {
        return _isDomainChar(c) || c == 0x2E || c == 0x5F || c == 0x2B;
    }

    function _isDomainChar(bytes1 c) private pure returns (bool) {
        return _isDigit(c) || (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A) || c == 0x2D;
    }

    function _effectiveBudget(bytes32 modelId) private view returns (uint256) {
        uint256 specific = modelWindowBudget[modelId];
        return specific > 0 ? specific : defaultWindowBudget;
    }

    function _effectiveWindowGasBudget(bytes32 modelId) private view returns (uint256) {
        uint256 specific = modelWindowGasBudget[modelId];
        return specific > 0 ? specific : defaultWindowGasBudget;
    }
}
