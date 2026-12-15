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

    // Supervisão de liveness fail-closed (Juno x/clock v2 heartbeat TTL — ADR-020).
    uint64 public constant MAX_HEARTBEAT_FUTURE_SKEW_SECONDS = 30;
    bool public heartbeatEnforced;
    uint64 public heartbeatTtlSeconds;
    uint64 public lastHeartbeatTimestamp;
    uint64 public lastHeartbeatBlockHeight;
    bytes32 public lastHeartbeatProofHash;
    address public heartbeatRelayer;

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

        // 3. Política Aegis ativa, não expirada, não revogada e compatível com modelId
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

        // 4. Gancho opcional de alegações tipadas AEGIS (fail-closed quando habilitado)
        if (requireRegisteredClaim) {
            try policyRegistry.getClaim(proposalHash) returns (AegisPolicyRegistry.TypedClaim memory claim) {
                if (claim.recordedAt == 0 || claim.policyId != policyId) {
                    return (false, ReasonCodes.REJECTED_UNREGISTERED_CLAIM);
                }
            } catch {
                return (false, ReasonCodes.REJECTED_UNREGISTERED_CLAIM);
            }
        }

        // 5. Lista de permissão (allowlist) de modelos
        if (!allowedModels[modelId]) {
            return (false, ReasonCodes.REJECTED_MODEL_NOT_ALLOWED);
        }

        // 5. Orçamento de ações por janela temporal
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
    function evaluateAction(bytes32 proposalHash, bytes32 modelId, bytes32)
        external
        override
        returns (bool allowed, bytes32 reasonCode)
    {
        (allowed, reasonCode) = isActionAllowed(proposalHash, modelId);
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

    function _effectiveBudget(bytes32 modelId) private view returns (uint256) {
        uint256 specific = modelWindowBudget[modelId];
        return specific > 0 ? specific : defaultWindowBudget;
    }
}
