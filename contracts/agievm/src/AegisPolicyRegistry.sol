// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IFleetOodDemotionHook} from "./IFleetOodDemotionHook.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title AegisPolicyRegistry
/// @notice Registro imutável e versionado de políticas, afirmações tipadas e arestas tipadas AEGIS (Stage 3).
/// @dev Modela o hipergrafo operacional do whitepaper Cathedral-Arkhe (Part V, Cap. 25):
///      um objeto por afirmação (TypedClaim), arestas tipadas (EdgeKind) e histórico somente-acréscimo.
contract AegisPolicyRegistry is IFleetOodDemotionHook {
    error Unauthorized();
    error ZeroAddress();
    error InvalidPolicy();
    error PolicyExpired();
    error PolicyVersionNotFound();
    error PolicyAlreadyRevoked();
    error InvalidClaim();
    error ClaimAlreadyExists();
    error ClaimNotFound();
    error EdgeAlreadyExists();
    error RoleConflict();
    error InvalidSkill();
    error SkillNotFound();
    error SkillAlreadyRevoked();
    error EmergencyRevokeAlreadyPending();
    error EmergencyRevokeNotPending();
    error InvalidOodReport();
    error InvalidOodQuorum();
    error InvalidStageTransition();
    error InsufficientReplicatorQuorum();
    error DuplicateReplicatorAttestation();
    error StalePolicyEpoch(uint64 provided, uint64 current);

    /// @notice Janela de timelock de 48 horas (172800 segundos) para revogação emergencial por relayer.
    uint64 public constant EMERGENCY_REVOKE_TIMELOCK = 48 hours;

    /// @notice Estágio máximo da resposta gradual (0 = NOMINAL, 1 = THROTTLED, 2 = SANDBOX_HOLD, 3 = ROLLBACK_ONLY, 4 = HALT).
    uint8 public constant MAX_GRADUATED_STAGE = 4;

    /// @notice Quórum mínimo de instâncias distintas da frota L10 para acionar rebaixamento OOD.
    uint256 public constant MIN_OOD_DEMOTION_QUORUM = 2;

    /// @notice Quórum padrão de instâncias distintas da frota L10 para acionar rebaixamento OOD.
    uint256 public constant DEFAULT_OOD_DEMOTION_QUORUM = 2;

    /// @notice Quórum mínimo absoluto de replicadores distintos e independentes para vereditos de consenso.
    uint256 public constant MIN_REPLICATOR_QUORUM_FLOOR = 2;

    /// @notice Níveis canônicos de risco operacional de políticas e afirmações AEGIS.
    enum RiskLevel {
        LOW,
        MEDIUM,
        HIGH,
        CRITICAL
    }

    /// @notice Tipos de afirmação (objetos do hipergrafo AEGIS).
    enum ClaimKind {
        PREDICTION,
        EQUATION,
        CONCEPT,
        REGIME,
        POLICY,
        EVIDENCE_BUNDLE,
        GOVERNANCE_RULE
    }

    /// @notice Tipos canônicos de arestas conforme cathedral-arkhe-whitepaper-v1.1.tex (Seção 25.3).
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

    /// @notice Registro imutável de uma versão de política AEGIS para auditoria de recibos.
    struct PolicyRecord {
        bytes32 policyId;
        uint256 version;
        bytes32 modelId;
        RiskLevel riskLevel;
        bytes32 actionScope;
        uint64 createdAt;
        uint64 expiresAt;
        address issuer;
        bytes32 metadataHash;
    }

    /// @notice Objeto imutável de afirmação tipada no hipergrafo AEGIS.
    struct TypedClaim {
        bytes32 claimId;
        ClaimKind kind;
        bytes32 policyId;
        uint256 policyVersion;
        RiskLevel riskLevel;
        bytes32 contentHash;
        uint64 recordedAt;
        address issuer;
    }

    /// @notice Aresta tipada imutável relacionando duas afirmações AEGIS.
    struct TypedEdge {
        bytes32 edgeId;
        bytes32 fromClaimId;
        bytes32 toClaimId;
        EdgeKind kind;
        uint64 recordedAt;
        address issuer;
    }

    /// @notice Registro auditável de pin e revogação de skill governado no `AegisPolicyRegistry`.
    struct SkillPinRecord {
        bytes32 skillId;
        bytes32 skillHash;
        uint64 pinnedAt;
        address pinnedBy;
        bool revoked;
        uint64 revokedAt;
        uint64 emergencyRevokeEffectiveAt;
        bytes32 emergencyRevokeReasonHash;
        address emergencyRevokeInitiator;
    }

    /// @notice Estado da máquina de quórum para vereditos de consenso replicados (fail-closed em HOLD até quórum).
    enum VerdictStatus {
        NONE,
        HOLD,
        ACTIVE
    }

    /// @notice Registro de um veredito de consenso sujeito a quórum mínimo de replicadores distintos.
    struct ConsensusVerdict {
        bytes32 verdictHash;
        bytes32 policyId;
        uint256 policyVersion;
        VerdictStatus status;
        uint256 attestationCount;
        uint64 firstAttestedAt;
        uint64 activatedAt;
    }

    event IssuerAuthorizationUpdated(address indexed issuer, bool authorized);
    event MinReplicatorQuorumUpdated(uint256 previousQuorum, uint256 newQuorum);
    event ReplicationAttestationSubmitted(
        bytes32 indexed verdictHash,
        bytes32 indexed policyId,
        uint256 policyVersion,
        address indexed replicator,
        uint256 attestationCount,
        uint256 requiredQuorum,
        VerdictStatus status
    );
    event ConsensusVerdictActivated(
        bytes32 indexed verdictHash,
        bytes32 indexed policyId,
        uint256 policyVersion,
        uint256 attestationCount,
        uint64 activatedAt
    );
    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    event RelayerUpdated(address indexed previousRelayer, address indexed newRelayer);
    event SkillPinned(bytes32 indexed skillId, bytes32 indexed skillHash, address indexed governance);
    event SkillRevoked(bytes32 indexed skillId, bytes32 indexed skillHash, address indexed revoker);
    event EmergencySkillRevokeScheduled(
        bytes32 indexed skillId, bytes32 indexed reasonHash, uint64 effectiveAt, address indexed relayer
    );
    event EmergencySkillRevokeCancelled(bytes32 indexed skillId, address indexed governance);

    event PolicyRegistered(
        bytes32 indexed policyId,
        uint256 indexed version,
        bytes32 indexed modelId,
        RiskLevel riskLevel,
        bytes32 actionScope,
        uint64 expiresAt,
        bytes32 metadataHash,
        address issuer
    );

    event PolicyRevoked(bytes32 indexed policyId, uint256 indexed version, bytes32 reasonCode, address indexed revoker);
    event PolicyEpochAdvanced(bytes32 indexed policyId, uint64 newEpoch, uint256 sourceChainId);

    event ClaimRegistered(
        bytes32 indexed claimId,
        ClaimKind indexed kind,
        bytes32 indexed policyId,
        uint256 policyVersion,
        RiskLevel riskLevel,
        bytes32 contentHash,
        address issuer
    );

    event EdgeRegistered(
        bytes32 indexed edgeId, bytes32 indexed fromClaimId, bytes32 indexed toClaimId, EdgeKind kind, address issuer
    );
    event OodDemotionQuorumUpdated(uint256 previousQuorum, uint256 newQuorum, address indexed actor);
    event PolicyStagePromoted(bytes32 indexed policyId, uint8 previousStage, uint8 newStage, address indexed actor);

    address public immutable admin;
    mapping(address => bool) public authorizedIssuers;
    uint256 public minReplicatorQuorum;
    address public governance;
    address public relayer;

    /// @notice Contador monotônico global de época de política sincronizado a cada transição de regra.
    uint64 public policyEpoch;
    /// @notice Última época monotônica registrada por identificador de política.
    mapping(bytes32 => uint64) public policyEpochById;

    mapping(bytes32 => uint256) public latestVersion;
    mapping(bytes32 => mapping(uint256 => PolicyRecord)) private _policies;
    mapping(bytes32 => mapping(uint256 => bool)) private _revoked;

    mapping(bytes32 => TypedClaim) private _claims;
    mapping(bytes32 => TypedEdge) private _edges;
    mapping(bytes32 => SkillPinRecord) private _skills;
    mapping(bytes32 => mapping(address => bool)) public hasAttested;
    mapping(bytes32 => ConsensusVerdict) private _verdicts;

    uint256 public override oodDemotionQuorum;
    mapping(bytes32 => uint8) private _policyStage;
    mapping(bytes32 => mapping(uint64 => uint256)) private _oodEpochReportCount;
    mapping(bytes32 => mapping(uint64 => mapping(bytes32 => bool))) private _oodEpochInstanceReported;
    mapping(bytes32 => mapping(uint64 => bool)) private _oodEpochDemoted;

    constructor() {
        admin = msg.sender;
        authorizedIssuers[msg.sender] = true;
        oodDemotionQuorum = DEFAULT_OOD_DEMOTION_QUORUM;
        minReplicatorQuorum = MIN_REPLICATOR_QUORUM_FLOOR;
        emit IssuerAuthorizationUpdated(msg.sender, true);
        emit MinReplicatorQuorumUpdated(0, MIN_REPLICATOR_QUORUM_FLOOR);
    }

    modifier onlyAdmin() {
        if (msg.sender != admin) revert Unauthorized();
        _;
    }

    modifier onlyAuthorizedIssuer() {
        if (!authorizedIssuers[msg.sender]) revert Unauthorized();
        _;
    }

    modifier onlyGovernance() {
        if (governance == address(0) || msg.sender != governance) revert Unauthorized();
        _;
    }

    /// @dev Quando `governance` está definida, exige `msg.sender == governance`;
    ///      antes da inicialização de `governance` (`address(0)`), permite `msg.sender == admin` para bootstrap.
    modifier onlyGovernanceOrBootstrapAdmin() {
        if (governance != address(0)) {
            if (msg.sender != governance) revert Unauthorized();
        } else {
            if (msg.sender != admin) revert Unauthorized();
        }
        _;
    }

    modifier onlyRelayer() {
        if (relayer == address(0) || msg.sender != relayer) revert Unauthorized();
        _;
    }

    /// @notice Autoriza ou revoga um emissor de políticas, afirmações e arestas AEGIS.
    /// @dev Quando `governance` está definida, somente `governance` pode alterar emissores autorizados;
    ///      antes da inicialização de `governance`, `admin` pode configurá-los no bootstrap.
    function setAuthorizedIssuer(address issuer, bool authorized) external onlyAdmin {
        if (issuer == address(0)) revert ZeroAddress();
        if (authorized && (issuer == governance || issuer == relayer)) {
            revert RoleConflict();
        }
        authorizedIssuers[issuer] = authorized;
        emit IssuerAuthorizationUpdated(issuer, authorized);
    }

    /// @notice Define o quórum mínimo de replicadores distintos para ativação de vereditos de consenso (>= 2).
    /// @dev Quando `governance` está definida, somente `governance` pode ajustar o quórum;
    ///      antes da inicialização de `governance`, `admin` pode configurá-lo no bootstrap.
    function setMinReplicatorQuorum(uint256 newQuorum) external onlyAdmin {
        if (newQuorum < MIN_REPLICATOR_QUORUM_FLOOR) {
            revert InsufficientReplicatorQuorum();
        }
        uint256 previous = minReplicatorQuorum;
        minReplicatorQuorum = newQuorum;
        emit MinReplicatorQuorumUpdated(previous, newQuorum);
    }

    /// @notice Define o endereço de governança responsável por pinar e revogar skills.
    /// @dev Na configuração inicial (`governance == address(0)`), somente `admin` pode inicializar;
    ///      após inicializada, apenas a própria `governance` pode rotacionar o papel.
    function setGovernance(address newGovernance) external {
        if (governance == address(0)) {
            if (msg.sender != admin) revert Unauthorized();
        } else {
            if (msg.sender != governance) revert Unauthorized();
        }
        if (newGovernance == address(0)) revert ZeroAddress();
        if (newGovernance == admin || authorizedIssuers[newGovernance] || newGovernance == relayer) {
            revert RoleConflict();
        }
        address previous = governance;
        governance = newGovernance;
        emit GovernanceUpdated(previous, newGovernance);
    }

    /// @notice Define o endereço do relayer autorizado a agendar revogações emergenciais com timelock de 48h.
    /// @dev Quando `governance` está definida, somente `governance` pode atualizar o relayer;
    ///      antes da inicialização de `governance`, `admin` pode definir o relayer inicial uma única vez.
    function setRelayer(address newRelayer) external {
        if (governance != address(0)) {
            if (msg.sender != governance) revert Unauthorized();
        } else {
            if (msg.sender != admin || relayer != address(0)) revert Unauthorized();
        }
        if (newRelayer == address(0)) revert ZeroAddress();
        if (newRelayer == admin || authorizedIssuers[newRelayer] || newRelayer == governance) {
            revert RoleConflict();
        }
        address previous = relayer;
        relayer = newRelayer;
        emit RelayerUpdated(previous, newRelayer);
    }

    /// @notice Pina ou atualiza o hash SHA-256 de um skill sob autoridade exclusiva de `governance`.
    function pinSkill(bytes32 skillId, bytes32 skillHash) external onlyGovernance {
        if (skillId == bytes32(0) || skillHash == bytes32(0)) {
            revert InvalidSkill();
        }

        _skills[skillId] = SkillPinRecord({
            skillId: skillId,
            skillHash: skillHash,
            pinnedAt: uint64(block.timestamp),
            pinnedBy: msg.sender,
            revoked: false,
            revokedAt: 0,
            emergencyRevokeEffectiveAt: 0,
            emergencyRevokeReasonHash: bytes32(0),
            emergencyRevokeInitiator: address(0)
        });

        emit SkillPinned(skillId, skillHash, msg.sender);
    }

    /// @notice Revoga imediatamente um skill pinado sob autoridade exclusiva de `governance`.
    function revokeSkill(bytes32 skillId) external onlyGovernance {
        SkillPinRecord storage record = _skills[skillId];
        if (record.pinnedAt == 0) {
            revert SkillNotFound();
        }
        if (record.revoked) {
            revert SkillAlreadyRevoked();
        }

        record.revoked = true;
        record.revokedAt = uint64(block.timestamp);
        record.emergencyRevokeEffectiveAt = 0;

        emit SkillRevoked(skillId, record.skillHash, msg.sender);
    }

    /// @notice Agenda revogação emergencial de um skill com timelock de 48 horas sob autoridade de `relayer`.
    function emergencyRevokeSkill(bytes32 skillId, bytes32 reasonHash) external onlyRelayer {
        SkillPinRecord storage record = _skills[skillId];
        if (record.pinnedAt == 0) {
            revert SkillNotFound();
        }
        if (
            record.revoked
                || (record.emergencyRevokeEffectiveAt != 0 && block.timestamp >= record.emergencyRevokeEffectiveAt)
        ) {
            revert SkillAlreadyRevoked();
        }
        if (record.emergencyRevokeEffectiveAt != 0) {
            revert EmergencyRevokeAlreadyPending();
        }

        uint64 effectiveAt = uint64(block.timestamp) + EMERGENCY_REVOKE_TIMELOCK;
        record.emergencyRevokeEffectiveAt = effectiveAt;
        record.emergencyRevokeReasonHash = reasonHash;
        record.emergencyRevokeInitiator = msg.sender;

        emit EmergencySkillRevokeScheduled(skillId, reasonHash, effectiveAt, msg.sender);
    }

    /// @notice Cancela uma revogação emergencial pendente antes do término da janela de 48 horas.
    function cancelEmergencyRevokeSkill(bytes32 skillId) external onlyGovernance {
        SkillPinRecord storage record = _skills[skillId];
        if (record.pinnedAt == 0) {
            revert SkillNotFound();
        }
        if (record.revoked) {
            revert SkillAlreadyRevoked();
        }
        if (record.emergencyRevokeEffectiveAt == 0) {
            revert EmergencyRevokeNotPending();
        }
        if (block.timestamp >= record.emergencyRevokeEffectiveAt) {
            revert SkillAlreadyRevoked();
        }

        record.emergencyRevokeEffectiveAt = 0;
        record.emergencyRevokeReasonHash = bytes32(0);
        record.emergencyRevokeInitiator = address(0);

        emit EmergencySkillRevokeCancelled(skillId, msg.sender);
    }

    /// @notice Registra uma nova versão imutável de política AEGIS (nunca sobrescreve versões anteriores).
    function registerPolicy(
        bytes32 policyId,
        bytes32 modelId,
        RiskLevel riskLevel,
        bytes32 actionScope,
        uint64 expiresAt,
        bytes32 metadataHash
    ) external onlyAuthorizedIssuer returns (uint256 version) {
        if (policyId == bytes32(0) || actionScope == bytes32(0)) {
            revert InvalidPolicy();
        }
        if (expiresAt <= block.timestamp) {
            revert PolicyExpired();
        }

        version = latestVersion[policyId] + 1;
        latestVersion[policyId] = version;

        _policies[policyId][version] = PolicyRecord({
            policyId: policyId,
            version: version,
            modelId: modelId,
            riskLevel: riskLevel,
            actionScope: actionScope,
            createdAt: uint64(block.timestamp),
            expiresAt: expiresAt,
            issuer: msg.sender,
            metadataHash: metadataHash
        });

        emit PolicyRegistered(policyId, version, modelId, riskLevel, actionScope, expiresAt, metadataHash, msg.sender);
        _advancePolicyEpoch(policyId);
    }

    /// @notice Revoga uma versão de política sem alterar o registro histórico imutável.
    function revokePolicyVersion(bytes32 policyId, uint256 version, bytes32 reasonCode) external onlyAuthorizedIssuer {
        if (version == 0 || version > latestVersion[policyId]) {
            revert PolicyVersionNotFound();
        }
        if (_revoked[policyId][version]) {
            revert PolicyAlreadyRevoked();
        }
        _revoked[policyId][version] = true;
        emit PolicyRevoked(policyId, version, reasonCode, msg.sender);
        _advancePolicyEpoch(policyId);
    }

    /// @notice Registra uma afirmação tipada imutável vinculada a uma versão de política AEGIS.
    /// @dev Bloqueia ativação direta por emissor único para `ClaimKind.GOVERNANCE_RULE`,
    ///      exigindo o fluxo de quórum de replicadores via `submitReplicationAttestation`.
    function registerClaim(
        bytes32 claimId,
        ClaimKind kind,
        bytes32 policyId,
        uint256 policyVersion,
        RiskLevel riskLevel,
        bytes32 contentHash
    ) external onlyAuthorizedIssuer {
        if (kind == ClaimKind.GOVERNANCE_RULE) {
            revert InsufficientReplicatorQuorum();
        }
        if (claimId == bytes32(0) || contentHash == bytes32(0)) {
            revert InvalidClaim();
        }
        if (_claims[claimId].recordedAt != 0) {
            revert ClaimAlreadyExists();
        }
        if (policyVersion == 0 || policyVersion > latestVersion[policyId]) {
            revert PolicyVersionNotFound();
        }

        _claims[claimId] = TypedClaim({
            claimId: claimId,
            kind: kind,
            policyId: policyId,
            policyVersion: policyVersion,
            riskLevel: riskLevel,
            contentHash: contentHash,
            recordedAt: uint64(block.timestamp),
            issuer: msg.sender
        });

        emit ClaimRegistered(claimId, kind, policyId, policyVersion, riskLevel, contentHash, msg.sender);
    }

    /// @notice Submete atestação de replicação independente para um veredito de consenso.
    /// @dev Mantém o veredito em `HOLD` até atingir `minReplicatorQuorum` replicadores autorizados distintos.
    ///      Bloqueia votos duplicados do mesmo replicador e exige consistência de `(policyId, policyVersion)`.
    function submitReplicationAttestation(bytes32 verdictHash, bytes32 policyId, uint256 policyVersion)
        external
        onlyAuthorizedIssuer
        returns (VerdictStatus status, uint256 attestationCount)
    {
        if (verdictHash == bytes32(0) || policyId == bytes32(0)) {
            revert InvalidClaim();
        }
        if (policyVersion == 0 || policyVersion > latestVersion[policyId]) {
            revert PolicyVersionNotFound();
        }
        if (minReplicatorQuorum < MIN_REPLICATOR_QUORUM_FLOOR) {
            revert InsufficientReplicatorQuorum();
        }
        if (hasAttested[verdictHash][msg.sender]) {
            revert DuplicateReplicatorAttestation();
        }

        ConsensusVerdict storage verdict = _verdicts[verdictHash];
        if (verdict.firstAttestedAt == 0) {
            verdict.verdictHash = verdictHash;
            verdict.policyId = policyId;
            verdict.policyVersion = policyVersion;
            verdict.status = VerdictStatus.HOLD;
            verdict.firstAttestedAt = uint64(block.timestamp);
        } else if (verdict.policyId != policyId || verdict.policyVersion != policyVersion) {
            revert InvalidClaim();
        }

        hasAttested[verdictHash][msg.sender] = true;
        attestationCount = verdict.attestationCount + 1;
        verdict.attestationCount = attestationCount;

        if (attestationCount >= minReplicatorQuorum) {
            if (verdict.status != VerdictStatus.ACTIVE) {
                verdict.status = VerdictStatus.ACTIVE;
                verdict.activatedAt = uint64(block.timestamp);
                emit ConsensusVerdictActivated(
                    verdictHash, policyId, policyVersion, attestationCount, verdict.activatedAt
                );
            }
        } else {
            verdict.status = VerdictStatus.HOLD;
        }

        status = verdict.status;
        emit ReplicationAttestationSubmitted(
            verdictHash, policyId, policyVersion, msg.sender, attestationCount, minReplicatorQuorum, status
        );
    }

    /// @notice Exige em modo fail-closed que um veredito de consenso tenha atingido o quórum ativo.
    function assertConsensusVerdictActive(bytes32 verdictHash) external view {
        ConsensusVerdict storage verdict = _verdicts[verdictHash];
        if (verdict.status != VerdictStatus.ACTIVE || verdict.attestationCount < minReplicatorQuorum) {
            revert InsufficientReplicatorQuorum();
        }
    }

    /// @notice Consulta em modo fail-closed se um veredito de consenso atingiu o quórum ativo.
    function isConsensusVerdictActive(bytes32 verdictHash) external view returns (bool active, bytes32 reasonCode) {
        ConsensusVerdict storage verdict = _verdicts[verdictHash];
        if (verdict.firstAttestedAt == 0) {
            return (false, ReasonCodes.REJECTED_UNREGISTERED_CLAIM);
        }
        if (verdict.status == VerdictStatus.ACTIVE && verdict.attestationCount >= minReplicatorQuorum) {
            return (true, ReasonCodes.APPROVED);
        }
        return (false, ReasonCodes.SAFETY_HOLD);
    }

    /// @notice Retorna o registro completo de um veredito de consenso replicado.
    function getConsensusVerdict(bytes32 verdictHash) external view returns (ConsensusVerdict memory) {
        return _verdicts[verdictHash];
    }

    /// @notice Registra uma aresta tipada imutável entre duas afirmações previamente registradas.
    function registerEdge(bytes32 fromClaimId, bytes32 toClaimId, EdgeKind kind)
        external
        onlyAuthorizedIssuer
        returns (bytes32 edgeId)
    {
        if (_claims[fromClaimId].recordedAt == 0 || _claims[toClaimId].recordedAt == 0) {
            revert ClaimNotFound();
        }

        edgeId = keccak256(abi.encode(fromClaimId, toClaimId, kind));
        if (_edges[edgeId].recordedAt != 0) {
            revert EdgeAlreadyExists();
        }

        _edges[edgeId] = TypedEdge({
            edgeId: edgeId,
            fromClaimId: fromClaimId,
            toClaimId: toClaimId,
            kind: kind,
            recordedAt: uint64(block.timestamp),
            issuer: msg.sender
        });

        emit EdgeRegistered(edgeId, fromClaimId, toClaimId, kind, msg.sender);
    }

    /// @notice Retorna o registro imutável de uma versão específica de política para auditoria.
    function getPolicyVersion(bytes32 policyId, uint256 version) external view returns (PolicyRecord memory) {
        if (version == 0 || version > latestVersion[policyId]) {
            revert PolicyVersionNotFound();
        }
        return _policies[policyId][version];
    }

    /// @notice Retorna a versão mais recente registrada de uma política.
    function getLatestPolicy(bytes32 policyId) external view returns (PolicyRecord memory) {
        uint256 version = latestVersion[policyId];
        if (version == 0) {
            revert PolicyVersionNotFound();
        }
        return _policies[policyId][version];
    }

    /// @notice Indica se uma versão específica de política foi revogada.
    function isPolicyVersionRevoked(bytes32 policyId, uint256 version) external view returns (bool) {
        return _revoked[policyId][version];
    }

    /// @notice Atualiza o quórum mínimo de instâncias distintas da frota L10 para rebaixamento OOD.
    /// @dev Quando `governance` está definida, somente `governance` pode ajustar o quórum;
    ///      antes da inicialização de `governance`, `admin` pode configurá-lo.
    function setOodDemotionQuorum(uint256 newQuorum) external {
        if (governance != address(0)) {
            if (msg.sender != governance) revert Unauthorized();
        } else {
            if (msg.sender != admin) revert Unauthorized();
        }
        if (newQuorum < MIN_OOD_DEMOTION_QUORUM) {
            revert InvalidOodQuorum();
        }
        uint256 previousQuorum = oodDemotionQuorum;
        oodDemotionQuorum = newQuorum;
        emit OodDemotionQuorumUpdated(previousQuorum, newQuorum, msg.sender);
    }

    /// @inheritdoc IFleetOodDemotionHook
    function reportFleetOodShift(bytes32 policyId, bytes32 instanceId, bytes32 oodEvidenceDigest, uint64 epoch)
        external
        override
    {
        if (!authorizedIssuers[msg.sender] && (relayer == address(0) || msg.sender != relayer)) {
            revert Unauthorized();
        }
        if (policyId == bytes32(0) || latestVersion[policyId] == 0) {
            revert PolicyVersionNotFound();
        }
        if (instanceId == bytes32(0) || oodEvidenceDigest == bytes32(0)) {
            revert InvalidOodReport();
        }

        // Reportes duplicados da mesma instância na mesma janela de época são idempotentes e não inflam o quórum.
        if (_oodEpochInstanceReported[policyId][epoch][instanceId]) {
            return;
        }

        _oodEpochInstanceReported[policyId][epoch][instanceId] = true;
        uint256 distinctInstances = _oodEpochReportCount[policyId][epoch] + 1;
        _oodEpochReportCount[policyId][epoch] = distinctInstances;

        emit FleetOodReportRecorded(policyId, instanceId, epoch, oodEvidenceDigest, distinctInstances);

        if (!_oodEpochDemoted[policyId][epoch] && distinctInstances >= oodDemotionQuorum) {
            uint8 previousStage = _policyStage[policyId];
            if (previousStage < MAX_GRADUATED_STAGE) {
                uint8 newStage = previousStage + 1;
                _policyStage[policyId] = newStage;
                _oodEpochDemoted[policyId][epoch] = true;
                emit FleetOodDemotionTriggered(policyId, previousStage, newStage, distinctInstances, oodEvidenceDigest);
            }
        }
    }

    /// @notice Promove (recupera) o estágio gradual de uma política em exatamente 1 nível (sem pular estágios).
    /// @dev Restrito a `governance` (ou `admin` antes da inicialização de `governance`).
    function promotePolicyStage(bytes32 policyId, uint8 targetStage) external {
        if (governance != address(0)) {
            if (msg.sender != governance) revert Unauthorized();
        } else {
            if (msg.sender != admin) revert Unauthorized();
        }
        if (policyId == bytes32(0) || latestVersion[policyId] == 0) {
            revert PolicyVersionNotFound();
        }

        uint8 previousStage = _policyStage[policyId];
        if (previousStage == 0 || targetStage != previousStage - 1) {
            revert InvalidStageTransition();
        }

        _policyStage[policyId] = targetStage;
        emit PolicyStagePromoted(policyId, previousStage, targetStage, msg.sender);
    }

    /// @inheritdoc IFleetOodDemotionHook
    function getPolicyStage(bytes32 policyId) external view override returns (uint8) {
        return _policyStage[policyId];
    }

    /// @inheritdoc IFleetOodDemotionHook
    function getOodReportCount(bytes32 policyId, uint64 epoch) external view override returns (uint256) {
        return _oodEpochReportCount[policyId][epoch];
    }

    /// @inheritdoc IFleetOodDemotionHook
    function hasReportedOodInEpoch(bytes32 policyId, uint64 epoch, bytes32 instanceId)
        external
        view
        override
        returns (bool)
    {
        return _oodEpochInstanceReported[policyId][epoch][instanceId];
    }

    /// @notice Avalia se uma versão específica de política existe, não foi revogada, não atingiu HALT e não expirou.
    function isPolicyVersionActive(bytes32 policyId, uint256 version)
        external
        view
        returns (bool active, bytes32 reasonCode)
    {
        return _isPolicyVersionActive(policyId, version);
    }

    /// @notice Valida em modo fail-closed uma ação cross-chain vinculada à época monotônica de política.
    /// @dev Reverte com `StalePolicyEpoch(provided, current)` quando `expectedPolicyEpoch` diverge de `policyEpoch`.
    function verifyCrossChainPolicyAction(bytes32 policyId, uint256 version, uint64 expectedPolicyEpoch)
        external
        view
        returns (bool active, bytes32 reasonCode)
    {
        uint64 currentEpoch = policyEpoch;
        if (expectedPolicyEpoch != currentEpoch) {
            revert StalePolicyEpoch(expectedPolicyEpoch, currentEpoch);
        }
        return _isPolicyVersionActive(policyId, version);
    }

    /// @dev Incrementa atomicamente o contador monotônico `policyEpoch` e registra a transição da política.
    function _advancePolicyEpoch(bytes32 policyId) internal returns (uint64 newEpoch) {
        newEpoch = policyEpoch + 1;
        policyEpoch = newEpoch;
        policyEpochById[policyId] = newEpoch;
        emit PolicyEpochAdvanced(policyId, newEpoch, block.chainid);
    }

    /// @dev Avalia internamente a vigência de uma versão específica de política.
    function _isPolicyVersionActive(bytes32 policyId, uint256 version)
        internal
        view
        returns (bool active, bytes32 reasonCode)
    {
        if (policyId == bytes32(0) || version == 0 || version > latestVersion[policyId]) {
            return (false, ReasonCodes.REJECTED_UNKNOWN_POLICY);
        }
        if (_revoked[policyId][version] || _policyStage[policyId] >= MAX_GRADUATED_STAGE) {
            return (false, ReasonCodes.REJECTED_POLICY_REVOKED);
        }
        if (block.timestamp >= _policies[policyId][version].expiresAt) {
            return (false, ReasonCodes.REJECTED_POLICY_EXPIRED);
        }
        return (true, ReasonCodes.APPROVED);
    }

    /// @notice Retorna uma afirmação tipada registrada.
    function getClaim(bytes32 claimId) external view returns (TypedClaim memory) {
        if (_claims[claimId].recordedAt == 0) {
            revert ClaimNotFound();
        }
        return _claims[claimId];
    }

    /// @notice Retorna uma aresta tipada registrada.
    function getEdge(bytes32 edgeId) external view returns (TypedEdge memory) {
        return _edges[edgeId];
    }

    /// @notice Retorna o registro auditável de pin e revogação de um skill.
    function getSkillPin(bytes32 skillId) external view returns (SkillPinRecord memory) {
        return _skills[skillId];
    }

    /// @notice Valida em modo fail-closed se `(skillId, skillHash)` está pinado, ativo e íntegro.
    function verifySkill(bytes32 skillId, bytes32 skillHash) external view returns (bool allowed, bytes32 reasonCode) {
        if (skillId == bytes32(0) || skillHash == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_UNPINNED_SKILL);
        }

        SkillPinRecord storage record = _skills[skillId];
        if (record.pinnedAt == 0 || record.skillHash == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_UNPINNED_SKILL);
        }

        if (record.revoked) {
            return (false, ReasonCodes.REJECTED_REVOKED_SKILL);
        }

        if (record.emergencyRevokeEffectiveAt != 0 && block.timestamp >= record.emergencyRevokeEffectiveAt) {
            return (false, ReasonCodes.REJECTED_REVOKED_SKILL);
        }

        if (record.skillHash != skillHash) {
            return (false, ReasonCodes.REJECTED_SKILL_HASH_MISMATCH);
        }

        return (true, ReasonCodes.APPROVED);
    }
}
