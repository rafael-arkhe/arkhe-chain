// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {AegisPolicyRegistry} from "./AegisPolicyRegistry.sol";
import {ISafetyPlane} from "./ISafetyPlane.sol";
import {ISignatureVerifier} from "./ISignatureVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title SafetyPlane
/// @notice Plano de segurança on-chain de produção (Stage 3 + fachada AGI-N1) atrás de ISafetyPlane.
/// @dev Totalmente desacoplado dos grampos de atuadores robóticos off-chain em kernel/arkhe-gate.
///      Avalia vetos assinados irreversíveis (SAFETY_VETO), disjuntor de guardiões, vetos legados,
///      versão ativa de política Aegis, lista de permissão de modelos e orçamento de ações por janela.
contract SafetyPlane is ISafetyPlane {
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

    event GuardianUpdated(address indexed guardian, bool enabled);
    event AuthorizedGateUpdated(address indexed gate);
    event SignatureVerifierUpdated(address indexed verifier);
    event ActivePolicyUpdated(bytes32 indexed policyId, uint256 indexed version);
    event CircuitBreakerUpdated(bool tripped, address indexed guardian);
    event ModelPausedUpdated(bytes32 indexed modelId, bool paused, address indexed guardian);
    event ProposalVetoUpdated(bytes32 indexed proposalHash, bool vetoed, address indexed guardian);
    event ModelAllowlistUpdated(bytes32 indexed modelId, bool allowed);
    event WindowConfigUpdated(uint64 windowDuration, uint256 defaultWindowBudget);
    event ModelWindowBudgetUpdated(bytes32 indexed modelId, uint256 budget);
    event DefaultMaxGasUpdated(uint256 defaultMaxGas);
    event ModelMaxGasUpdated(bytes32 indexed modelId, uint256 maxGas);
    event RequireActionScopeUpdated(bool required);
    event HeartbeatConfigUpdated(bool enforced, uint64 ttlSeconds);
    event HeartbeatRelayerUpdated(address indexed previousRelayer, address indexed newRelayer);
    event HeartbeatRecorded(
        uint64 indexed junoHeight,
        uint64 junoTimestamp,
        uint64 recordedAt,
        bytes32 indexed proofHash,
        address indexed relayer
    );
    event RequireRegisteredClaimUpdated(bool required);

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

    event SafetyVetoRecorded(
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        bytes32 indexed policyId,
        uint256 policyVersion,
        bytes32 reasonCode
    );

    /// @notice Declaração explícita de que este contrato é o plano de segurança de produção (não stub).
    bool public constant IS_STAGE0_STUB = false;

    address public immutable admin;
    AegisPolicyRegistry public immutable policyRegistry;

    mapping(address => bool) public guardians;
    address public authorizedGate;
    ISignatureVerifier public signatureVerifier;

    bytes32 public activePolicyId;
    uint256 public activePolicyVersion;
    bool public requireRegisteredClaim;
    bool public requireActionScope;

    bool public circuitBreakerTripped;
    mapping(bytes32 => bool) public pausedModel;
    mapping(bytes32 => bool) public vetoedProposal;
    mapping(bytes32 => bool) public permanentSafetyVeto;
    mapping(bytes32 => SignedSafetyVeto) private _signedSafetyVetos;
    mapping(bytes32 => bool) public allowedModels;

    uint64 public windowDuration;
    uint256 public defaultWindowBudget;
    mapping(bytes32 => uint256) public modelWindowBudget;
    mapping(bytes32 => mapping(uint256 => uint256)) public windowActionCount;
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

    constructor(AegisPolicyRegistry policyRegistry_) {
        if (address(policyRegistry_) == address(0)) revert ZeroAddress();
        admin = msg.sender;
        policyRegistry = policyRegistry_;
        guardians[msg.sender] = true;
        emit GuardianUpdated(msg.sender, true);
    }

    modifier onlyAdmin() {
        if (msg.sender != admin) revert Unauthorized();
        _;
    }

    modifier onlyGuardian() {
        if (!guardians[msg.sender]) revert Unauthorized();
        _;
    }

    /// @notice Adiciona ou remove um guardião de segurança autorizado a acionar vetos e disjuntor.
    function setGuardian(address guardian, bool enabled) external onlyAdmin {
        if (guardian == address(0)) revert ZeroAddress();
        guardians[guardian] = enabled;
        emit GuardianUpdated(guardian, enabled);
    }

    /// @notice Autoriza ou revoga um atendente humano na lista governada central do `SafetyPlane`.
    function setAuthorizedAttendant(address attendant, bool allowed) external onlyAdmin {
        if (attendant == address(0)) revert ZeroAddress();
        authorizedAttendants[attendant] = allowed;
        emit AuthorizedAttendantUpdated(attendant, allowed);
    }

    /// @notice Revoga imediatamente um atendente humano sob autoridade de guardião (fail-closed).
    function revokeAuthorizedAttendant(address attendant) external onlyGuardian {
        if (attendant == address(0)) revert ZeroAddress();
        authorizedAttendants[attendant] = false;
        emit AuthorizedAttendantUpdated(attendant, false);
    }

    /// @inheritdoc ISafetyPlane
    function isAuthorizedAttendant(address attendant) external view override returns (bool) {
        return attendant != address(0) && authorizedAttendants[attendant];
    }

    /// @notice Vincula o ActionGate autorizado a consumir orçamento de ações por janela.
    function setAuthorizedGate(address gate) external onlyAdmin {
        authorizedGate = gate;
        emit AuthorizedGateUpdated(gate);
    }

    /// @notice Configura o contrato ISignatureVerifier usado para validar vetos assinados irreversíveis.
    function setSignatureVerifier(ISignatureVerifier verifier) external onlyAdmin {
        if (address(verifier) == address(0)) revert ZeroAddress();
        signatureVerifier = verifier;
        emit SignatureVerifierUpdated(address(verifier));
    }

    /// @notice Define a versão ativa de política Aegis exigida para aprovar ações.
    function setActivePolicy(bytes32 policyId, uint256 version) external onlyAdmin {
        (bool active, bytes32 reasonCode) = policyRegistry.isPolicyVersionActive(policyId, version);
        if (!active) {
            revert PolicyNotActive(reasonCode);
        }
        activePolicyId = policyId;
        activePolicyVersion = version;
        emit ActivePolicyUpdated(policyId, version);
    }

    /// @notice Ativa ou desativa o gancho opcional de verificação de alegação tipada AEGIS em `policyRegistry`.
    function setRequireRegisteredClaim(bool required) external onlyAdmin {
        requireRegisteredClaim = required;
        emit RequireRegisteredClaimUpdated(required);
    }

    /// @notice Ativa ou desativa a exigência estrita de `actionScope != bytes32(0)` quando a política ativa define escopo.
    function setRequireActionScope(bool required) external onlyAdmin {
        requireActionScope = required;
        emit RequireActionScopeUpdated(required);
    }

    /// @notice Aciona ou desarma o disjuntor global (circuit breaker) de emergência.
    function setCircuitBreaker(bool tripped) external onlyGuardian {
        circuitBreakerTripped = tripped;
        emit CircuitBreakerUpdated(tripped, msg.sender);
    }

    /// @notice Pausa ou retoma um modelId específico sob controle de guardião.
    function setModelPaused(bytes32 modelId, bool paused) external onlyGuardian {
        pausedModel[modelId] = paused;
        emit ModelPausedUpdated(modelId, paused, msg.sender);
    }

    /// @notice Veta ou libera uma proposta específica sob controle de guardião.
    /// @dev Nunca permite remover um `SAFETY_VETO` assinado já gravado no mapeamento append-only.
    function setProposalVeto(bytes32 proposalHash, bool vetoed) external onlyGuardian {
        if (!vetoed && permanentSafetyVeto[proposalHash]) {
            revert SignedVetoIrreversible(proposalHash);
        }
        vetoedProposal[proposalHash] = vetoed;
        emit ProposalVetoUpdated(proposalHash, vetoed, msg.sender);
    }

    /// @notice Calcula o digest canônico separado por domínio para assinatura de `SAFETY_VETO` irreversível.
    function computeSignedVetoDigest(bytes32 proposalHash, bytes32 reasonCode) public view returns (bytes32) {
        bytes32 effectiveReason = reasonCode == bytes32(0) ? ReasonCodes.SAFETY_VETO : reasonCode;
        return keccak256(abi.encode("SAFETY_VETO", block.chainid, address(this), proposalHash, effectiveReason));
    }

    /// @inheritdoc ISafetyPlane
    /// @notice Registra um `SAFETY_VETO` assinado irreversível validado via `ISignatureVerifier`.
    /// @dev Append-only: uma vez gravado para `proposalHash`, nenhum mutador `onlyGuardian` pode removê-lo
    ///      nem sobrescrever seu registro assinado.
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
            if (!guardians[guardianSigner]) revert Unauthorized();
        } else {
            if (!guardians[msg.sender]) revert Unauthorized();
            guardianSigner = msg.sender;
        }

        bytes32 effectiveReason = reasonCode == bytes32(0) ? ReasonCodes.SAFETY_VETO : reasonCode;
        bytes32 digest = computeSignedVetoDigest(proposalHash, effectiveReason);

        (bool valid, bytes32 verifyReason) = signatureVerifier.verify(digest, signature, pubkey, signatureScheme);
        if (!valid || verifyReason != ReasonCodes.APPROVED) {
            revert InvalidVetoSignature();
        }

        vetoHash = digest;
        permanentSafetyVeto[proposalHash] = true;
        vetoedProposal[proposalHash] = true;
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
    function setModelAllowed(bytes32 modelId, bool allowed) external onlyAdmin {
        allowedModels[modelId] = allowed;
        emit ModelAllowlistUpdated(modelId, allowed);
    }

    /// @notice Configura a duração da janela temporal (em segundos) e o orçamento padrão de ações.
    function setWindowConfig(uint64 windowDuration_, uint256 defaultWindowBudget_) external onlyAdmin {
        windowDuration = windowDuration_;
        defaultWindowBudget = defaultWindowBudget_;
        emit WindowConfigUpdated(windowDuration_, defaultWindowBudget_);
    }

    /// @notice Configura o orçamento específico por janela para um modelId (0 usa o orçamento padrão).
    function setModelWindowBudget(bytes32 modelId, uint256 budget) external onlyAdmin {
        modelWindowBudget[modelId] = budget;
        emit ModelWindowBudgetUpdated(modelId, budget);
    }

    /// @notice Configura o teto padrão de gás para chamadas `IChatModel.chat` (0 desabilita o teto padrão).
    function setDefaultMaxGas(uint256 maxGas) external onlyAdmin {
        defaultMaxGas = maxGas;
        emit DefaultMaxGasUpdated(maxGas);
    }

    /// @notice Configura o teto específico de gás para um `modelId` (0 recorre a `defaultMaxGas`).
    function setModelMaxGas(bytes32 modelId, uint256 maxGas) external onlyAdmin {
        modelMaxGas[modelId] = maxGas;
        emit ModelMaxGasUpdated(modelId, maxGas);
    }

    /// @inheritdoc ISafetyPlane
    function getEffectiveMaxGas(bytes32 modelId) external view override returns (uint256 maxGas) {
        uint256 specific = modelMaxGas[modelId];
        return specific > 0 ? specific : defaultMaxGas;
    }

    /// @notice Habilita ou desabilita a exigência fail-closed de heartbeat Juno x/clock v2 e seu TTL em segundos.
    /// @dev Quando `enforced == true` e `ttlSeconds == 0`, `isActionAllowed` falha fechado com `REJECTED_INDETERMINATE`.
    function setHeartbeatConfig(bool enforced, uint64 ttlSeconds) external onlyAdmin {
        heartbeatEnforced = enforced;
        heartbeatTtlSeconds = ttlSeconds;
        emit HeartbeatConfigUpdated(enforced, ttlSeconds);
    }

    /// @notice Define o endereço do relayer autorizado a publicar heartbeats da Juno via `recordHeartbeat`.
    function setHeartbeatRelayer(address relayer) external onlyAdmin {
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
        return _isActionAllowed(proposalHash, modelId, bytes32(0));
    }

    /// @inheritdoc ISafetyPlane
    /// @dev Avalia somente-leitura impondo também `actionScope` contra `PolicyRecord.actionScope`.
    function isActionAllowed(bytes32 proposalHash, bytes32 modelId, bytes32 actionScope)
        public
        view
        override
        returns (bool allowed, bytes32 reasonCode)
    {
        return _isActionAllowed(proposalHash, modelId, actionScope);
    }

    function _isActionAllowed(bytes32 proposalHash, bytes32 modelId, bytes32 actionScope)
        internal
        view
        returns (bool allowed, bytes32 reasonCode)
    {
        // 0. Veto assinado irreversível (SAFETY_VETO) — prioridade máxima, imune a setProposalVeto
        if (permanentSafetyVeto[proposalHash]) {
            return (false, ReasonCodes.SAFETY_VETO);
        }

        // 1. Disjuntor global de guardiões (fail-closed)
        if (circuitBreakerTripped) {
            return (false, ReasonCodes.REJECTED_CIRCUIT_BREAKER);
        }

        // 2. Supervisão de liveness fail-closed (heartbeat TTL Juno x/clock v2)
        if (!isHeartbeatFresh()) {
            return (false, ReasonCodes.REJECTED_INDETERMINATE);
        }

        // 3. Vetos explícitos de proposta ou modelo pausado
        if (vetoedProposal[proposalHash] || pausedModel[modelId]) {
            return (false, ReasonCodes.REJECTED_SAFETY_PLANE);
        }

        // 4. Política Aegis ativa, não expirada, não revogada e compatível com modelId e actionScope
        bytes32 policyId = activePolicyId;
        uint256 policyVersion = activePolicyVersion;
        (bool policyActive, bytes32 policyReason) = policyRegistry.isPolicyVersionActive(policyId, policyVersion);
        if (!policyActive) {
            return (false, policyReason);
        }

        AegisPolicyRegistry.PolicyRecord memory record = policyRegistry.getPolicyVersion(policyId, policyVersion);
        if (record.modelId != bytes32(0) && record.modelId != modelId) {
            return (false, ReasonCodes.REJECTED_POLICY_MODEL_MISMATCH);
        }
        if (record.actionScope != bytes32(0)) {
            if (actionScope == bytes32(0)) {
                if (requireActionScope) {
                    return (false, ReasonCodes.REJECTED_POLICY_SCOPE_MISMATCH);
                }
            } else if (record.actionScope != actionScope) {
                return (false, ReasonCodes.REJECTED_POLICY_SCOPE_MISMATCH);
            }
        }

        // 5. Gancho opcional de alegações tipadas AEGIS (fail-closed quando habilitado)
        if (requireRegisteredClaim) {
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

        // 7. Orçamento de ações por janela temporal
        uint256 budget = _effectiveBudget(modelId);
        if (windowDuration > 0 && budget > 0) {
            uint256 windowId = block.timestamp / windowDuration;
            if (windowActionCount[modelId][windowId] >= budget) {
                return (false, ReasonCodes.REJECTED_RATE_LIMIT);
            }
        }

        return (true, ReasonCodes.APPROVED);
    }

    /// @inheritdoc ISafetyPlane
    /// @dev Emite SafetyVetoRecorded em caso de rejeição e contabiliza orçamento quando aprovada.
    function evaluateAction(bytes32 proposalHash, bytes32 modelId, bytes32 signerKey)
        external
        override
        returns (bool allowed, bytes32 reasonCode)
    {
        return _evaluateAction(proposalHash, modelId, signerKey, bytes32(0));
    }

    /// @inheritdoc ISafetyPlane
    /// @dev Emite SafetyVetoRecorded em caso de rejeição impondo `actionScope` e contabiliza orçamento quando aprovada.
    function evaluateAction(bytes32 proposalHash, bytes32 modelId, bytes32 signerKey, bytes32 actionScope)
        external
        override
        returns (bool allowed, bytes32 reasonCode)
    {
        return _evaluateAction(proposalHash, modelId, signerKey, actionScope);
    }

    function _evaluateAction(bytes32 proposalHash, bytes32 modelId, bytes32, bytes32 actionScope)
        internal
        returns (bool allowed, bytes32 reasonCode)
    {
        (allowed, reasonCode) = _isActionAllowed(proposalHash, modelId, actionScope);
        if (!allowed) {
            emit SafetyVetoRecorded(proposalHash, modelId, activePolicyId, activePolicyVersion, reasonCode);
            return (false, reasonCode);
        }

        uint256 budget = _effectiveBudget(modelId);
        if (windowDuration > 0 && budget > 0 && (authorizedGate == address(0) || msg.sender == authorizedGate)) {
            uint256 windowId = block.timestamp / windowDuration;
            windowActionCount[modelId][windowId] += 1;
        }

        return (true, ReasonCodes.APPROVED);
    }

    /// @notice Habilita ou desabilita o registro estrito de `consentScope` (M6).
    function setStrictConsentRegistry(bool enabled) external onlyAdmin {
        strictConsentRegistry = enabled;
        emit StrictConsentRegistryUpdated(enabled);
    }

    /// @notice Marca ou desmarca um `consentScope` como proibido para tratamento de PII.
    function setProhibitedPiiScope(bytes32 scope, bool prohibited) external onlyAdmin {
        if (scope == bytes32(0)) revert InvalidHeartbeat();
        prohibitedPiiScopes[scope] = prohibited;
        emit ProhibitedPiiScopeUpdated(scope, prohibited);
    }

    /// @notice Registra ou atualiza uma política de `consentScope` sob controle administrativo.
    function registerConsentScope(bytes32 scope, bool allowsPii, uint64 expiresAt, bytes32 purposeHash)
        external
        onlyAdmin
    {
        if (scope == bytes32(0)) revert InvalidHeartbeat();
        _consentScopes[scope] = ConsentScopePolicy({
            registered: true, active: true, allowsPii: allowsPii, expiresAt: expiresAt, purposeHash: purposeHash
        });
        emit ConsentScopeRegistered(scope, true, allowsPii, expiresAt, purposeHash);
    }

    /// @notice Concede ou reativa uma política de `consentScope` sob autoridade de guardião.
    function grantConsentScope(bytes32 scope, bool allowsPii, uint64 expiresAt, bytes32 purposeHash)
        external
        onlyGuardian
    {
        if (scope == bytes32(0)) revert InvalidHeartbeat();
        _consentScopes[scope] = ConsentScopePolicy({
            registered: true, active: true, allowsPii: allowsPii, expiresAt: expiresAt, purposeHash: purposeHash
        });
        emit ConsentScopeRegistered(scope, true, allowsPii, expiresAt, purposeHash);
    }

    /// @notice Revoga imediatamente um `consentScope` sob autoridade de guardião (fail-closed).
    function revokeConsentScope(bytes32 scope) external onlyGuardian {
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
            for (uint256 i = 0; i + 14 <= len; i++) {
                if (
                    _isDigit(payload[i]) && _isDigit(payload[i + 1]) && _isDigit(payload[i + 2])
                        && payload[i + 3] == 0x2E && _isDigit(payload[i + 4]) && _isDigit(payload[i + 5])
                        && _isDigit(payload[i + 6]) && payload[i + 7] == 0x2E && _isDigit(payload[i + 8])
                        && _isDigit(payload[i + 9]) && _isDigit(payload[i + 10]) && payload[i + 11] == 0x2D
                        && _isDigit(payload[i + 12]) && _isDigit(payload[i + 13])
                ) {
                    return true;
                }
            }
        }

        // 2. E-mail bruto: <local>@<domain>.<tld>
        for (uint256 i = 1; i + 4 < len; i++) {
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
                        if (sawDot) {
                            tldChars++;
                        } else {
                            domainChars++;
                        }
                    } else {
                        break;
                    }
                    j++;
                }
                if (sawDot && domainChars > 0 && tldChars >= 2) {
                    return true;
                }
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

        // 1. Guarda de PII bruto no payload (fail-closed)
        if (containsRawPiiPattern(payload)) {
            return (false, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION, VETO_REASON_RAW_PII_IN_PAYLOAD);
        }

        // 2. Decreto 13.135/2026: supervisão humana obrigatória e trilha regulatória auditável
        if (!compliance.decree13135HumanOversight) {
            return (false, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION, VETO_REASON_MISSING_HUMAN_OVERSIGHT);
        }
        if (compliance.regulatoryTrailHash == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION, VETO_REASON_MISSING_REGULATORY_TRAIL);
        }

        // 3. Escopos explicitamente proibidos para PII
        if (compliance.consentScope != bytes32(0) && prohibitedPiiScopes[compliance.consentScope]) {
            return (false, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION, VETO_REASON_PROHIBITED_PII_SCOPE);
        }

        // 4. Guarda de PII exposto / não sanitizado (lgpdAnonymizationOpinion nunca dispensa consentimento/sanitização)
        if (compliance.piiExposed) {
            if (compliance.consentScope == bytes32(0)) {
                return (false, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION, VETO_REASON_PII_WITHOUT_CONSENT);
            }
            if (!compliance.piiSanitized || compliance.piiCommitment == bytes32(0)) {
                return (false, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION, VETO_REASON_UNSANITIZED_PII);
            }
        }

        // 5. Validação do registro de consent_scope
        if (compliance.consentScope == bytes32(0)) {
            if (strictConsentRegistry) {
                return (false, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION, VETO_REASON_CONSENT_SCOPE_MISSING);
            }
        } else {
            ConsentScopePolicy memory policy = _consentScopes[compliance.consentScope];
            if (!policy.registered || !policy.active) {
                return (false, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION, VETO_REASON_CONSENT_SCOPE_INVALID);
            }
            if (policy.expiresAt != 0 && block.timestamp > uint256(policy.expiresAt)) {
                return (false, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION, VETO_REASON_CONSENT_SCOPE_EXPIRED);
            }
            if (compliance.piiExposed && !policy.allowsPii) {
                return (false, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION, VETO_REASON_CONSENT_SCOPE_INCOMPATIBLE);
            }
            if (policy.purposeHash != bytes32(0) && actionType != bytes32(0) && policy.purposeHash != actionType) {
                return (false, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION, VETO_REASON_CONSENT_SCOPE_INCOMPATIBLE);
            }
        }

        return (true, ReasonCodes.APPROVED, bytes32(0));
    }

    function _isDigit(bytes1 c) private pure returns (bool) {
        return c >= 0x30 && c <= 0x39;
    }

    function _isEmailLocalChar(bytes1 c) private pure returns (bool) {
        return (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A) || c == 0x2E
            || c == 0x5F || c == 0x2D || c == 0x2B;
    }

    function _isDomainChar(bytes1 c) private pure returns (bool) {
        return (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A) || c == 0x2D;
    }

    function _effectiveBudget(bytes32 modelId) private view returns (uint256) {
        uint256 specific = modelWindowBudget[modelId];
        return specific > 0 ? specific : defaultWindowBudget;
    }
}
