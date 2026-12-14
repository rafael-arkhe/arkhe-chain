// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ISafetyPlane} from "./ISafetyPlane.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title AegisSafetyPlane
/// @notice Plano de segurança unificado on-chain do AGIEVM Stage 3 (sem proxy).
/// @dev Incorpora a ontologia operacional AEGIS (alegações tipadas, arestas tipadas, histórico
///      somente-acréscimo e vacuidade explícita do whitepaper Part V §25), versões imutáveis de
///      política, tetos de taxa por janela, allowlist de modelos e controles de pausa do guardião.
contract AegisSafetyPlane is ISafetyPlane {
    error Unauthorized();
    error ZeroAddress();
    error InvalidPolicy();
    error InvalidClaim();
    error ClaimAlreadyExists();
    error ClaimNotFound();
    error InvalidEdge();
    error InvalidHeartbeat();
    error StaleHeartbeatHeight(uint64 providedHeight, uint64 lastHeight);
    error InvalidVetoSignature();
    error SignedVetoIrreversible(bytes32 proposalHash);

    /// @notice Quatro fases operacionais do shell AEGIS (whitepaper §25.2).
    enum AegisPhase {
        COLLECTION,
        PROCESSING,
        ONTOLOGY,
        APPLICATION
    }

    /// @notice Tipos canônicos de alegação do hipergrafo AEGIS (whitepaper §25.1-§25.4).
    enum ClaimType {
        PREDICTION,
        EQUATION,
        CONCEPT,
        REGIME,
        FALSIFICATION_TREE,
        VERIFICATION_STACK,
        INFRASTRUCTURE,
        PRINCIPIO_EMERGENTE
    }

    /// @notice Ciclo de vida append-only de uma alegação tipada (whitepaper §25.3).
    enum ClaimStatus {
        DRAFT,
        ACTIVE,
        FALSIFIED,
        REVOKED
    }

    /// @notice Tipos canônicos de arestas entre objetos do hipergrafo AEGIS (whitepaper §25.3).
    enum EdgeKind {
        DERIVATION,
        DEPENDENCY,
        EVIDENCE,
        FALSIFICATION,
        INTERPRETATION,
        ANALOGY,
        GOVERNANCE,
        VISUALIZATION,
        CLASSIFICATION
    }

    /// @notice Objeto de alegação tipada (uma linha por alegação, com vacuidade explícita).
    struct TypedClaim {
        bytes32 claimId;
        ClaimType claimType;
        AegisPhase phase;
        uint8 riskLevel;
        ClaimStatus status;
        bytes32 formulaHash;
        bytes32 experimentRef;
        bool isEmpty;
        bytes32 emptyReason;
        bool exists;
    }

    /// @notice Aresta tipada entre duas alegações registradas (append-only).
    struct TypedEdge {
        bytes32 edgeId;
        bytes32 fromClaimId;
        bytes32 toClaimId;
        EdgeKind kind;
        uint64 createdAt;
    }

    /// @notice Versão imutável de política de segurança do AegisSafetyPlane.
    struct PolicyVersion {
        uint256 version;
        bytes32 policyHash;
        uint64 windowSeconds;
        uint32 maxActionsPerWindow;
        uint32 maxActionsPerModelPerWindow;
        uint8 maxAllowedRiskLevel;
        bool enforceModelAllowlist;
        bool requireRegisteredClaim;
        uint64 publishedAt;
    }

    event PolicyVersionPublished(
        uint256 indexed version,
        bytes32 indexed policyHash,
        uint64 windowSeconds,
        uint32 maxActionsPerWindow,
        uint32 maxActionsPerModelPerWindow,
        uint8 maxAllowedRiskLevel,
        bool enforceModelAllowlist,
        bool requireRegisteredClaim
    );
    event GuardianUpdated(address indexed previousGuardian, address indexed newGuardian);
    event AuthorizedGateUpdated(address indexed previousGate, address indexed newGate);
    event GuardianPauseUpdated(bool paused, address indexed triggeredBy);
    event ModelAllowlistUpdated(bytes32 indexed modelId, bool allowed);
    event ProposalVetoUpdated(bytes32 indexed proposalHash, bool vetoed, address indexed triggeredBy);
    event ModelVetoUpdated(bytes32 indexed modelId, bool vetoed, address indexed triggeredBy);
    event HeartbeatConfigUpdated(bool enforced, uint64 ttlSeconds);
    event HeartbeatRelayerUpdated(address indexed previousRelayer, address indexed newRelayer);
    event HeartbeatRecorded(
        uint64 indexed junoHeight,
        uint64 junoTimestamp,
        uint64 recordedAt,
        bytes32 indexed proofHash,
        address indexed relayer
    );
    event ClaimRegistered(
        bytes32 indexed claimId,
        ClaimType claimType,
        AegisPhase phase,
        uint8 riskLevel,
        ClaimStatus status,
        bool isEmpty,
        bytes32 emptyReason
    );
    event ClaimStatusAppended(
        bytes32 indexed claimId,
        ClaimStatus previousStatus,
        ClaimStatus newStatus,
        bytes32 reasonHash
    );
    event TypedEdgeAppended(
        bytes32 indexed edgeId,
        bytes32 indexed fromClaimId,
        bytes32 indexed toClaimId,
        EdgeKind kind
    );
    event SafetyEvaluationRecorded(
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        bytes32 indexed signerKey,
        uint256 policyVersion,
        uint256 windowId,
        uint32 globalCount,
        uint32 modelCount
    );

    /// @notice Indica que este contrato é o plano de segurança de produção Stage 3 (não stub).
    bool public constant IS_STAGE0_STUB = false;

    address public immutable admin;
    address public guardian;
    address public authorizedGate;
    bool public paused;

    uint256 public latestPolicyVersion;
    uint256 public activePolicyVersion;

    mapping(uint256 => PolicyVersion) private _policyVersions;
    mapping(bytes32 => bool) public allowedModels;
    mapping(bytes32 => bool) public vetoedProposal;
    mapping(bytes32 => bool) public vetoedModel;
    mapping(bytes32 => bool) public permanentSafetyVeto;
    mapping(bytes32 => SignedSafetyVeto) private _signedSafetyVetos;

    mapping(bytes32 => TypedClaim) private _claims;
    mapping(bytes32 => TypedEdge) private _edges;
    uint256 public edgeCount;

    // Contadores de janela fixa: windowId = block.timestamp / windowSeconds.
    mapping(uint256 => uint32) public globalWindowCount;
    mapping(bytes32 => mapping(uint256 => uint32)) public modelWindowCount;

    // Supervisão de liveness fail-closed (Juno x/clock v2 heartbeat TTL — ADR-020).
    bool public heartbeatEnforced;
    uint64 public heartbeatTtlSeconds;
    uint64 public lastHeartbeatTimestamp;
    uint64 public lastHeartbeatBlockHeight;
    bytes32 public lastHeartbeatProofHash;
    address public heartbeatRelayer;

    modifier onlyAdmin() {
        if (msg.sender != admin) revert Unauthorized();
        _;
    }

    modifier onlyAdminOrGuardian() {
        if (msg.sender != admin && msg.sender != guardian) revert Unauthorized();
        _;
    }

    /// @notice Implanta o AegisSafetyPlane (não-proxy) e publica a versão inicial de política (v1).
    constructor(
        address guardian_,
        bytes32 initialPolicyHash,
        uint64 windowSeconds,
        uint32 maxActionsPerWindow,
        uint32 maxActionsPerModelPerWindow,
        uint8 maxAllowedRiskLevel,
        bool enforceModelAllowlist,
        bool requireRegisteredClaim
    ) {
        if (guardian_ == address(0)) revert ZeroAddress();
        admin = msg.sender;
        guardian = guardian_;

        _publishPolicyVersion(
            initialPolicyHash,
            windowSeconds,
            maxActionsPerWindow,
            maxActionsPerModelPerWindow,
            maxAllowedRiskLevel,
            enforceModelAllowlist,
            requireRegisteredClaim
        );
    }

    /// @notice Publica uma nova versão imutável de política (append-only) e a torna ativa.
    function publishPolicyVersion(
        bytes32 policyHash,
        uint64 windowSeconds,
        uint32 maxActionsPerWindow,
        uint32 maxActionsPerModelPerWindow,
        uint8 maxAllowedRiskLevel,
        bool enforceModelAllowlist,
        bool requireRegisteredClaim
    ) external onlyAdmin returns (uint256 version) {
        return _publishPolicyVersion(
            policyHash,
            windowSeconds,
            maxActionsPerWindow,
            maxActionsPerModelPerWindow,
            maxAllowedRiskLevel,
            enforceModelAllowlist,
            requireRegisteredClaim
        );
    }

    /// @notice Retorna os parâmetros imutáveis de uma versão específica de política.
    function getPolicyVersion(uint256 version) external view returns (PolicyVersion memory) {
        return _policyVersions[version];
    }

    /// @notice Atualiza o endereço do guardião de emergência.
    function setGuardian(address newGuardian) external onlyAdmin {
        if (newGuardian == address(0)) revert ZeroAddress();
        address previous = guardian;
        guardian = newGuardian;
        emit GuardianUpdated(previous, newGuardian);
    }

    /// @notice Vincula o ActionGate autorizado a consumir orçamento de taxa via evaluateAction.
    function setAuthorizedGate(address gate_) external onlyAdmin {
        if (gate_ == address(0)) revert ZeroAddress();
        address previous = authorizedGate;
        authorizedGate = gate_;
        emit AuthorizedGateUpdated(previous, gate_);
    }

    /// @notice Aciona o disjuntor de emergência (pausa imediata), acessível por admin ou guardião.
    function pause() external onlyAdminOrGuardian {
        paused = true;
        emit GuardianPauseUpdated(true, msg.sender);
    }

    /// @notice Retoma a operação normal; restrito ao administrador.
    function unpause() external onlyAdmin {
        paused = false;
        emit GuardianPauseUpdated(false, msg.sender);
    }

    /// @notice Configura a allowlist de modelos permitidos pelo plano de segurança.
    function setModelAllowed(bytes32 modelId, bool allowed) external onlyAdmin {
        allowedModels[modelId] = allowed;
        emit ModelAllowlistUpdated(modelId, allowed);
    }

    /// @notice Veta ou desbloqueia uma proposta específica (admin ou guardião).
    /// @dev Nunca permite remover um `SAFETY_VETO` assinado já gravado no mapeamento append-only.
    function setProposalVeto(bytes32 proposalHash, bool veto) external onlyAdminOrGuardian {
        if (!veto && permanentSafetyVeto[proposalHash]) {
            revert SignedVetoIrreversible(proposalHash);
        }
        vetoedProposal[proposalHash] = veto;
        emit ProposalVetoUpdated(proposalHash, veto, msg.sender);
    }

    /// @notice Calcula o digest canônico separado por domínio para assinatura de `SAFETY_VETO` irreversível.
    function computeSignedVetoDigest(bytes32 proposalHash, bytes32 reasonCode)
        public
        view
        returns (bytes32)
    {
        bytes32 effectiveReason = reasonCode == bytes32(0) ? ReasonCodes.SAFETY_VETO : reasonCode;
        return keccak256(
            abi.encode("SAFETY_VETO", block.chainid, address(this), proposalHash, effectiveReason)
        );
    }

    /// @inheritdoc ISafetyPlane
    /// @notice Registra um `SAFETY_VETO` assinado irreversível autorizado por admin ou guardião.
    /// @dev Append-only: uma vez gravado para `proposalHash`, nenhum mutador pode removê-lo nem sobrescrevê-lo.
    function recordSignedSafetyVeto(
        bytes32 proposalHash,
        bytes32 reasonCode,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme
    ) external onlyAdminOrGuardian override returns (bytes32 vetoHash) {
        if (proposalHash == bytes32(0) || signature.length == 0 || pubkey.length == 0) {
            revert InvalidVetoSignature();
        }
        if (permanentSafetyVeto[proposalHash]) {
            revert SignedVetoIrreversible(proposalHash);
        }

        bytes32 effectiveReason = reasonCode == bytes32(0) ? ReasonCodes.SAFETY_VETO : reasonCode;
        vetoHash = computeSignedVetoDigest(proposalHash, effectiveReason);

        permanentSafetyVeto[proposalHash] = true;
        vetoedProposal[proposalHash] = true;
        _signedSafetyVetos[proposalHash] = SignedSafetyVeto({
            active: true,
            vetoHash: vetoHash,
            guardian: msg.sender,
            reasonCode: effectiveReason,
            signatureScheme: signatureScheme,
            signature: signature,
            // Conversão segura para uint64 (timestamp Unix cabe até o ano 584942417355).
            // forge-lint: disable-next-line(unsafe-typecast)
            recordedAt: uint64(block.timestamp)
        });

        emit SignedSafetyVetoRecorded(
            proposalHash, vetoHash, msg.sender, effectiveReason, signatureScheme
        );
    }

    /// @inheritdoc ISafetyPlane
    /// @notice Retorna o registro imutável do `SAFETY_VETO` assinado para uma proposta.
    function getSignedSafetyVeto(bytes32 proposalHash)
        external
        view
        override
        returns (SignedSafetyVeto memory)
    {
        return _signedSafetyVetos[proposalHash];
    }

    /// @notice Veta ou desbloqueia um modelo específico (admin ou guardião).
    function setModelVeto(bytes32 modelId, bool veto) external onlyAdminOrGuardian {
        vetoedModel[modelId] = veto;
        emit ModelVetoUpdated(modelId, veto, msg.sender);
    }

    /// @notice Habilita ou desabilita a exigência fail-closed de heartbeat Juno x/clock v2 e seu TTL em segundos.
    /// @dev Quando `enforced == true` e `ttlSeconds == 0`, `_checkAction` falha fechado com `REJECTED_INDETERMINATE`.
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
    /// @dev Restrito ao `heartbeatRelayer` configurado; exige altura estritamente crescente e campos não nulos.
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

        // Conversão segura: timestamps Unix cabem em uint64 por centenas de bilhões de anos.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 nowTs = uint64(block.timestamp);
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

    /// @notice Registra uma alegação tipada no hipergrafo AEGIS (whitepaper §25.3-§25.4).
    /// @dev PRINCIPIO_EMERGENTE não possui camada epistêmica e exige riskLevel == 0.
    function registerClaim(
        bytes32 claimId,
        ClaimType claimType,
        AegisPhase phase,
        uint8 riskLevel,
        ClaimStatus initialStatus,
        bytes32 formulaHash,
        bytes32 experimentRef,
        bool isEmpty,
        bytes32 emptyReason
    ) external onlyAdmin {
        if (claimId == bytes32(0)) revert InvalidClaim();
        if (_claims[claimId].exists) revert ClaimAlreadyExists();
        if (claimType == ClaimType.PRINCIPIO_EMERGENTE && riskLevel != 0) {
            revert InvalidClaim();
        }
        if (isEmpty && emptyReason == bytes32(0)) {
            revert InvalidClaim();
        }

        _claims[claimId] = TypedClaim({
            claimId: claimId,
            claimType: claimType,
            phase: phase,
            riskLevel: riskLevel,
            status: initialStatus,
            formulaHash: formulaHash,
            experimentRef: experimentRef,
            isEmpty: isEmpty,
            emptyReason: emptyReason,
            exists: true
        });

        emit ClaimRegistered(claimId, claimType, phase, riskLevel, initialStatus, isEmpty, emptyReason);
    }

    /// @notice Acrescenta uma transição de status no log append-only da alegação.
    function appendClaimStatus(bytes32 claimId, ClaimStatus newStatus, bytes32 reasonHash)
        external
        onlyAdminOrGuardian
    {
        TypedClaim storage claim = _claims[claimId];
        if (!claim.exists) revert ClaimNotFound();
        ClaimStatus previous = claim.status;
        claim.status = newStatus;
        emit ClaimStatusAppended(claimId, previous, newStatus, reasonHash);
    }

    /// @notice Acrescenta uma aresta tipada entre duas alegações existentes.
    /// @dev Conforme whitepaper §25.4, PRINCIPIO_EMERGENTE não pode ser citado como aresta de EVIDENCE.
    function appendTypedEdge(bytes32 fromClaimId, bytes32 toClaimId, EdgeKind kind)
        external
        onlyAdmin
        returns (bytes32 edgeId)
    {
        TypedClaim storage fromClaim = _claims[fromClaimId];
        TypedClaim storage toClaim = _claims[toClaimId];
        if (!fromClaim.exists || !toClaim.exists) revert ClaimNotFound();
        if (fromClaimId == toClaimId) revert InvalidEdge();
        if (
            kind == EdgeKind.EVIDENCE
                && (
                    fromClaim.claimType == ClaimType.PRINCIPIO_EMERGENTE
                        || toClaim.claimType == ClaimType.PRINCIPIO_EMERGENTE
                )
        ) {
            revert InvalidEdge();
        }

        uint256 nextIndex = ++edgeCount;
        edgeId = keccak256(abi.encode(nextIndex, fromClaimId, toClaimId, kind));
        _edges[edgeId] = TypedEdge({
            edgeId: edgeId,
            fromClaimId: fromClaimId,
            toClaimId: toClaimId,
            kind: kind,
            // Conversão segura: timestamps Unix cabem em uint64 por centenas de bilhões de anos.
            // forge-lint: disable-next-line(unsafe-typecast)
            createdAt: uint64(block.timestamp)
        });

        emit TypedEdgeAppended(edgeId, fromClaimId, toClaimId, kind);
    }

    /// @notice Consulta uma alegação tipada registrada.
    function getClaim(bytes32 claimId) external view returns (TypedClaim memory) {
        return _claims[claimId];
    }

    /// @notice Consulta uma aresta tipada registrada.
    function getEdge(bytes32 edgeId) external view returns (TypedEdge memory) {
        return _edges[edgeId];
    }

    /// @inheritdoc ISafetyPlane
    function isActionAllowed(bytes32 proposalHash, bytes32 modelId)
        public
        view
        override
        returns (bool allowed, bytes32 reasonCode)
    {
        (bool ok, bytes32 code,) = _checkAction(proposalHash, modelId);
        return (ok, code);
    }

    /// @inheritdoc ISafetyPlane
    function evaluateAction(bytes32 proposalHash, bytes32 modelId, bytes32 signerKey)
        external
        override
        returns (bool allowed, bytes32 reasonCode)
    {
        if (authorizedGate != address(0) && msg.sender != authorizedGate) {
            revert Unauthorized();
        }

        uint256 windowId;
        (allowed, reasonCode, windowId) = _checkAction(proposalHash, modelId);
        if (!allowed) {
            return (false, reasonCode);
        }

        uint32 newGlobal = ++globalWindowCount[windowId];
        uint32 newModel = ++modelWindowCount[modelId][windowId];

        emit SafetyEvaluationRecorded(
            proposalHash, modelId, signerKey, activePolicyVersion, windowId, newGlobal, newModel
        );

        return (true, ReasonCodes.APPROVED);
    }

    function _checkAction(bytes32 proposalHash, bytes32 modelId)
        private
        view
        returns (bool allowed, bytes32 reasonCode, uint256 windowId)
    {
        if (permanentSafetyVeto[proposalHash]) {
            return (false, ReasonCodes.SAFETY_VETO, 0);
        }

        if (paused) {
            return (false, ReasonCodes.REJECTED_GUARDIAN_PAUSED, 0);
        }

        if (!isHeartbeatFresh()) {
            return (false, ReasonCodes.REJECTED_INDETERMINATE, 0);
        }

        if (vetoedProposal[proposalHash] || vetoedModel[modelId]) {
            return (false, ReasonCodes.REJECTED_SAFETY_PLANE, 0);
        }

        PolicyVersion storage policy = _policyVersions[activePolicyVersion];
        if (policy.version == 0 || policy.windowSeconds == 0) {
            return (false, ReasonCodes.REJECTED_POLICY_VIOLATION, 0);
        }

        if (policy.enforceModelAllowlist && !allowedModels[modelId]) {
            return (false, ReasonCodes.REJECTED_MODEL_NOT_ALLOWED, 0);
        }

        if (policy.requireRegisteredClaim) {
            TypedClaim storage claim = _claims[proposalHash];
            if (
                !claim.exists || claim.isEmpty || claim.status != ClaimStatus.ACTIVE
                    || claim.claimType == ClaimType.PRINCIPIO_EMERGENTE
                    || claim.riskLevel > policy.maxAllowedRiskLevel
            ) {
                return (false, ReasonCodes.REJECTED_POLICY_VIOLATION, 0);
            }
        }

        windowId = block.timestamp / uint256(policy.windowSeconds);
        // Janela agregada de limitação de taxa tolerante a pequenas variações de timestamp do bloco.
        // forge-lint: disable-next-line(block-timestamp)
        if (policy.maxActionsPerWindow > 0 && globalWindowCount[windowId] >= policy.maxActionsPerWindow) {
            return (false, ReasonCodes.REJECTED_RATE_LIMIT, windowId);
        }
        // forge-lint: disable-next-line(block-timestamp)
        if (
            policy.maxActionsPerModelPerWindow > 0
                && modelWindowCount[modelId][windowId] >= policy.maxActionsPerModelPerWindow
        ) {
            return (false, ReasonCodes.REJECTED_RATE_LIMIT, windowId);
        }

        return (true, ReasonCodes.APPROVED, windowId);
    }

    function _publishPolicyVersion(
        bytes32 policyHash,
        uint64 windowSeconds,
        uint32 maxActionsPerWindow,
        uint32 maxActionsPerModelPerWindow,
        uint8 maxAllowedRiskLevel,
        bool enforceModelAllowlist,
        bool requireRegisteredClaim
    ) private returns (uint256 version) {
        if (policyHash == bytes32(0) || windowSeconds == 0) revert InvalidPolicy();

        version = ++latestPolicyVersion;
        _policyVersions[version] = PolicyVersion({
            version: version,
            policyHash: policyHash,
            windowSeconds: windowSeconds,
            maxActionsPerWindow: maxActionsPerWindow,
            maxActionsPerModelPerWindow: maxActionsPerModelPerWindow,
            maxAllowedRiskLevel: maxAllowedRiskLevel,
            enforceModelAllowlist: enforceModelAllowlist,
            requireRegisteredClaim: requireRegisteredClaim,
            // Conversão segura: timestamps Unix cabem em uint64 por centenas de bilhões de anos.
            // forge-lint: disable-next-line(unsafe-typecast)
            publishedAt: uint64(block.timestamp)
        });
        activePolicyVersion = version;

        emit PolicyVersionPublished(
            version,
            policyHash,
            windowSeconds,
            maxActionsPerWindow,
            maxActionsPerModelPerWindow,
            maxAllowedRiskLevel,
            enforceModelAllowlist,
            requireRegisteredClaim
        );
    }
}
