// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IModelVersionPromotionTarget} from "./IModelVersionPromotionTarget.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title ModelRegistry
/// @notice Registro append-only e imutável (sem proxy) de `modelId` para endereço de contrato `IChatModel`,
///         consolidando o versionamento exato (`modelName` + `modelVersion`, rejeição de aliases, `pin`/`promote`),
///         vínculo imutável de `proofSchemeId` por modelo e ciclo de vida de esquemas sob governança.
/// @dev Preserva todos os mapeamentos históricos `modelId -> address` para que `replay(bytes,bytes32)`
///      permaneça verificável após rotações de `activeModelId` ou depreciação de esquemas de prova.
contract ModelRegistry is IModelVersionPromotionTarget {
    enum ProofSchemeStatus {
        UNREGISTERED,
        ACTIVE,
        DEPRECATED,
        REVOKED
    }

    struct ProofSchemePolicy {
        ProofSchemeStatus status;
        uint64 sunsetTimestamp;
        bool requiresTeeCoAttestation;
    }

    struct VersionRecord {
        string modelName;
        string modelVersion;
        bytes32 proofSchemeId;
        bool registered;
        bool pinned;
        bool promoted;
    }

    error Unauthorized();
    error InvalidModelId();
    error ZeroModelAddress();
    error ZeroGateAdapter();
    error GateAdapterAlreadySet();
    error GateAlreadySet();
    error StylusGateAlreadySet();
    error Uni7BridgeAlreadyBound();
    error ModelAlreadyRegistered(bytes32 modelId);
    error ModelNotRegistered(bytes32 modelId);
    error InvalidProofSchemeId();
    error InvalidProofScheme();
    error Bn254RequiresTeeCoAttestation();
    error ProofSchemeAlreadyRegistered(bytes32 schemeId);
    error ProofSchemeNotActive(bytes32 schemeId);
    error InvalidProofSchemeTransition(bytes32 schemeId, ProofSchemeStatus currentStatus);
    error EmptyModelName();
    error InvalidModelVersion(string version);
    error ModelVersionNotRegistered(string modelName, string modelVersion);
    error ModelVersionNotPinned(string modelName, string modelVersion);
    error ModelAddressMismatch(bytes32 modelId, address expected, address actual);

    event StylusGateBound(address indexed stylusGate);
    event MetacognitiveGateBound(address indexed gate);
    event Uni7BridgeReceiverBound(
        address indexed previousGate, address indexed bridgeReceiver
    );
    event ModelRegistered(bytes32 indexed modelId, address indexed model);
    event ModelProofSchemeBound(bytes32 indexed modelId, bytes32 indexed proofSchemeId);
    event ProofSchemeRegistered(bytes32 indexed schemeId, bool requiresDualFactor);
    event ProofSchemeStatusUpdated(
        bytes32 indexed schemeId,
        ProofSchemeStatus previousStatus,
        ProofSchemeStatus newStatus
    );
    event ActiveModelUpdated(
        bytes32 indexed previousModelId,
        bytes32 indexed newModelId,
        address indexed model
    );
    event GateAdapterBound(address indexed gateAdapter);
    event ProofSchemePolicyUpdated(
        bytes32 indexed proofSchemeId,
        ProofSchemeStatus status,
        uint64 sunsetTimestamp,
        bool requiresTeeCoAttestation
    );
    event ProofSchemeDeprecated(bytes32 indexed proofSchemeId);
    event ProofSchemeRevoked(bytes32 indexed proofSchemeId);
    event ModelVersionRegistered(
        bytes32 indexed modelId,
        string modelName,
        string modelVersion,
        address indexed modelAddress
    );
    event ModelVersionPinned(
        bytes32 indexed modelId,
        string modelName,
        string modelVersion,
        address indexed modelAddress
    );
    event ModelVersionUnpinned(string modelName, string previousPinnedVersion);
    event ModelVersionPromoted(
        bytes32 indexed modelId,
        string modelName,
        string modelVersion,
        address indexed modelAddress
    );

    bytes32 public constant PROOF_SCHEME_BN254_GROTH16_TEE_V1 =
        keccak256("PROOF_SCHEME_BN254_GROTH16_TEE_V1");

    address public immutable deployer;
    address public gateAdapter;
    bool public uni7BridgeBound;
    bool public requirePinBeforePromote;
    bytes32 public activeModelId;

    mapping(bytes32 => address) private _models;
    bytes32[] private _modelHistory;
    mapping(bytes32 => ProofSchemePolicy) private _proofSchemePolicies;
    mapping(bytes32 => bytes32) private _modelProofSchemes;

    // Estado consolidado de versionamento exato (antigo ModelVersionRegistry).
    mapping(bytes32 => VersionRecord) private _versionRecords;
    mapping(bytes32 => string) private _activeVersionByNameHash;
    mapping(bytes32 => string) private _pinnedVersionByNameHash;
    mapping(bytes32 => string[]) private _versionHistoryByNameHash;

    constructor() {
        deployer = msg.sender;
    }

    modifier onlyGovernance() {
        if (msg.sender != deployer) revert Unauthorized();
        _;
    }

    modifier onlyGateAdapter() {
        if (gateAdapter == address(0) || msg.sender != gateAdapter) revert Unauthorized();
        _;
    }

    /// @notice Resolve o endereço imutável do contrato IChatModel associado a modelId (inclusive históricos).
    function resolve(bytes32 modelId) external view returns (address model) {
        return _models[modelId];
    }

    /// @notice Retorna a política vigente de um esquema de prova.
    function getProofSchemePolicy(bytes32 proofSchemeId)
        external
        view
        returns (ProofSchemePolicy memory)
    {
        return _proofSchemePolicies[proofSchemeId];
    }

    /// @notice Retorna o `proofSchemeId` vinculado a `modelId` (ou `bytes32(0)` se não vinculado).
    function modelProofScheme(bytes32 modelId) external view returns (bytes32) {
        return _modelProofSchemes[modelId];
    }

    /// @notice Avalia em modo fail-closed se `proofSchemeId` está ativo, não expirado e se exige TEE.
    function evaluateProofScheme(bytes32 proofSchemeId)
        public
        view
        returns (bool active, bytes32 reasonCode, bool requiresTee)
    {
        ProofSchemePolicy memory policy = _proofSchemePolicies[proofSchemeId];
        if (policy.status == ProofSchemeStatus.UNREGISTERED) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME, true);
        }
        if (
            policy.status == ProofSchemeStatus.DEPRECATED
                || policy.status == ProofSchemeStatus.REVOKED
        ) {
            return (
                false,
                ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME,
                policy.requiresTeeCoAttestation
            );
        }
        if (policy.sunsetTimestamp != 0 && block.timestamp >= policy.sunsetTimestamp) {
            return (
                false,
                ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME,
                policy.requiresTeeCoAttestation
            );
        }
        return (true, ReasonCodes.APPROVED, policy.requiresTeeCoAttestation);
    }

    /// @notice Configura a política de um esquema de prova (status, `sunsetTimestamp`, `requiresTeeCoAttestation`).
    function setProofSchemePolicy(
        bytes32 proofSchemeId,
        ProofSchemeStatus status,
        uint64 sunsetTimestamp,
        bool requiresTeeCoAttestation
    ) external onlyGovernance {
        if (proofSchemeId == bytes32(0) || status == ProofSchemeStatus.UNREGISTERED) {
            revert InvalidProofScheme();
        }
        if (
            (
                proofSchemeId == ReasonCodes.PROOF_SCHEME_BN254_GROTH16
                    || proofSchemeId == PROOF_SCHEME_BN254_GROTH16_TEE_V1
            ) && !requiresTeeCoAttestation
        ) {
            revert Bn254RequiresTeeCoAttestation();
        }
        ProofSchemeStatus previous = _proofSchemePolicies[proofSchemeId].status;
        _proofSchemePolicies[proofSchemeId] = ProofSchemePolicy({
            status: status,
            sunsetTimestamp: sunsetTimestamp,
            requiresTeeCoAttestation: requiresTeeCoAttestation
        });
        emit ProofSchemePolicyUpdated(
            proofSchemeId, status, sunsetTimestamp, requiresTeeCoAttestation
        );
        emit ProofSchemeStatusUpdated(proofSchemeId, previous, status);
    }

    /// @notice Registra um novo esquema de prova em estado `ACTIVE` sob controle de governança.
    function registerProofScheme(bytes32 schemeId, bool requiresDualFactor) external onlyGovernance {
        if (schemeId == bytes32(0)) revert InvalidProofSchemeId();
        if (_proofSchemePolicies[schemeId].status != ProofSchemeStatus.UNREGISTERED) {
            revert ProofSchemeAlreadyRegistered(schemeId);
        }
        if (
            (
                schemeId == ReasonCodes.PROOF_SCHEME_BN254_GROTH16
                    || schemeId == PROOF_SCHEME_BN254_GROTH16_TEE_V1
            ) && !requiresDualFactor
        ) {
            revert Bn254RequiresTeeCoAttestation();
        }

        _proofSchemePolicies[schemeId] = ProofSchemePolicy({
            status: ProofSchemeStatus.ACTIVE,
            sunsetTimestamp: 0,
            requiresTeeCoAttestation: requiresDualFactor
        });

        emit ProofSchemeRegistered(schemeId, requiresDualFactor);
        emit ProofSchemePolicyUpdated(schemeId, ProofSchemeStatus.ACTIVE, 0, requiresDualFactor);
        emit ProofSchemeStatusUpdated(
            schemeId, ProofSchemeStatus.UNREGISTERED, ProofSchemeStatus.ACTIVE
        );
    }

    /// @notice Deprecia imediatamente um esquema de prova `ACTIVE`, preservando resoluções históricas.
    function deprecateProofScheme(bytes32 schemeId) external onlyGovernance {
        ProofSchemePolicy storage policy = _proofSchemePolicies[schemeId];
        ProofSchemeStatus current = policy.status;
        if (schemeId == bytes32(0) || current != ProofSchemeStatus.ACTIVE) {
            revert InvalidProofSchemeTransition(schemeId, current);
        }

        policy.status = ProofSchemeStatus.DEPRECATED;
        emit ProofSchemeDeprecated(schemeId);
        emit ProofSchemePolicyUpdated(
            schemeId, policy.status, policy.sunsetTimestamp, policy.requiresTeeCoAttestation
        );
        emit ProofSchemeStatusUpdated(schemeId, current, ProofSchemeStatus.DEPRECATED);
    }

    /// @notice Revoga definitivamente um esquema de prova (`ACTIVE` ou `DEPRECATED`).
    function revokeProofScheme(bytes32 schemeId) external onlyGovernance {
        ProofSchemePolicy storage policy = _proofSchemePolicies[schemeId];
        ProofSchemeStatus current = policy.status;
        if (
            schemeId == bytes32(0)
                || (current != ProofSchemeStatus.ACTIVE && current != ProofSchemeStatus.DEPRECATED)
        ) {
            revert InvalidProofSchemeTransition(schemeId, current);
        }

        policy.status = ProofSchemeStatus.REVOKED;
        emit ProofSchemeRevoked(schemeId);
        emit ProofSchemePolicyUpdated(
            schemeId, policy.status, policy.sunsetTimestamp, policy.requiresTeeCoAttestation
        );
        emit ProofSchemeStatusUpdated(schemeId, current, ProofSchemeStatus.REVOKED);
    }

    /// @notice Vincula um `modelId` já registrado a um `proofSchemeId` ativo.
    function bindModelProofScheme(bytes32 modelId, bytes32 proofSchemeId) external onlyGovernance {
        if (_models[modelId] == address(0)) revert ModelNotRegistered(modelId);
        if (proofSchemeId == bytes32(0)) revert InvalidProofScheme();
        (bool active,,) = evaluateProofScheme(proofSchemeId);
        if (!active) revert InvalidProofScheme();
        _modelProofSchemes[modelId] = proofSchemeId;
        if (_versionRecords[modelId].registered) {
            _versionRecords[modelId].proofSchemeId = proofSchemeId;
        }
        emit ModelProofSchemeBound(modelId, proofSchemeId);
    }

    /// @notice Retorna o modelId ativo e seu contrato IChatModel correspondente.
    function resolveActive() external view returns (bytes32 modelId, address model) {
        modelId = activeModelId;
        model = _models[modelId];
    }

    /// @notice Retorna o `proofSchemeId` imutável vinculado a `modelId` (ou `bytes32(0)` se legado).
    function proofSchemeOf(bytes32 modelId) external view returns (bytes32) {
        return _modelProofSchemes[modelId];
    }

    /// @notice Retorna o estado atual do ciclo de vida do esquema de prova.
    function proofSchemeStatus(bytes32 schemeId) external view returns (ProofSchemeStatus) {
        return _proofSchemePolicies[schemeId].status;
    }

    /// @notice Retorna true se `schemeId` estiver no estado `ACTIVE` e não expirado.
    function isProofSchemeActive(bytes32 schemeId) external view returns (bool) {
        (bool active,,) = evaluateProofScheme(schemeId);
        return active;
    }

    /// @notice Retorna true se `schemeId` exigir verificação simultânea duplo fator (ZK + TEE).
    function proofSchemeRequiresDualFactor(bytes32 schemeId) external view returns (bool) {
        return _proofSchemePolicies[schemeId].requiresTeeCoAttestation;
    }

    /// @notice Retorna a quantidade total de versões históricas registradas no modo append-only.
    function modelCount() external view returns (uint256) {
        return _modelHistory.length;
    }

    /// @notice Alias de compatibilidade para `modelCount()`.
    function versionCount() external view returns (uint256) {
        return _modelHistory.length;
    }

    /// @notice Retorna o modelId histórico registrado na posição informada.
    function modelIdAt(uint256 index) external view returns (bytes32) {
        return _modelHistory[index];
    }

    /// @notice Alias de compatibilidade para `modelIdAt(uint256)`.
    function versionAt(uint256 index) external view returns (bytes32) {
        return _modelHistory[index];
    }

    /// @notice Vincula permanentemente o MetacognitiveGate autorizado (operação única).
    function setGateAdapter(address adapter) external {
        if (msg.sender != deployer) revert Unauthorized();
        if (adapter == address(0)) revert ZeroGateAdapter();
        if (gateAdapter != address(0)) revert GateAdapterAlreadySet();

        gateAdapter = adapter;
        emit GateAdapterBound(adapter);
    }

    /// @notice Vincula permanentemente o MetacognitiveGate autorizado (operação única).
    function setMetacognitiveGate(address gate) external {
        if (msg.sender != deployer) revert Unauthorized();
        if (gate == address(0)) revert ZeroGateAdapter();
        if (gateAdapter != address(0)) revert GateAlreadySet();

        gateAdapter = gate;
        emit MetacognitiveGateBound(gate);
    }

    /// @notice Vincula permanentemente o StylusMetacognitiveGate autorizado (operação única).
    function setStylusGate(address gate) external {
        if (msg.sender != deployer) revert Unauthorized();
        if (gate == address(0)) revert ZeroGateAdapter();
        if (gateAdapter != address(0)) revert StylusGateAlreadySet();

        gateAdapter = gate;
        emit StylusGateBound(gate);
    }

    /// @notice Vincula permanentemente o receptor de ponte EVM `uni-7` (operação única).
    function bindUni7BridgeReceiver(address bridgeReceiver) external {
        if (msg.sender != deployer) revert Unauthorized();
        if (bridgeReceiver == address(0)) revert ZeroGateAdapter();
        if (uni7BridgeBound) revert Uni7BridgeAlreadyBound();

        address previousGate = gateAdapter;
        gateAdapter = bridgeReceiver;
        uni7BridgeBound = true;

        if (previousGate != address(0) && previousGate.code.length > 0) {
            (bool ok,) =
                previousGate.call(abi.encodeWithSignature("retire(address)", bridgeReceiver));
            ok;
        }

        emit Uni7BridgeReceiverBound(previousGate, bridgeReceiver);
    }

    /// @notice Registra um modelo inicial no bootstrap (Stage 0), antes da vinculação do gateAdapter.
    function setModel(bytes32 modelId, address model) external {
        if (msg.sender != deployer || gateAdapter != address(0)) revert Unauthorized();
        _registerAppendOnly(modelId, model, bytes32(0));
    }

    /// @notice Registra um modelo inicial no bootstrap vinculado imutavelmente a um `proofSchemeId` ativo.
    function setModelWithScheme(bytes32 modelId, address model, bytes32 proofSchemeId) external {
        if (msg.sender != deployer || gateAdapter != address(0)) revert Unauthorized();
        if (proofSchemeId == bytes32(0)) revert InvalidProofSchemeId();
        (bool active,,) = evaluateProofScheme(proofSchemeId);
        if (!active) revert ProofSchemeNotActive(proofSchemeId);
        _registerAppendOnly(modelId, model, proofSchemeId);
    }

    /// @notice Registra uma nova versão de modelo de forma append-only e avança activeModelId.
    function registerModel(bytes32 modelId, address model) external onlyGateAdapter {
        _registerAppendOnly(modelId, model, bytes32(0));
    }

    /// @notice Registra uma nova versão de modelo append-only vinculada imutavelmente a um `proofSchemeId` ativo.
    function registerModelWithScheme(bytes32 modelId, address model, bytes32 proofSchemeId)
        external
        onlyGateAdapter
    {
        if (proofSchemeId == bytes32(0)) revert InvalidProofSchemeId();
        (bool active,,) = evaluateProofScheme(proofSchemeId);
        if (!active) revert ProofSchemeNotActive(proofSchemeId);
        _registerAppendOnly(modelId, model, proofSchemeId);
    }

    /// @notice Alias de compatibilidade para `registerModel(bytes32,address)` usado pelo Stylus gate.
    function registerVersion(bytes32 modelId, address model) external onlyGateAdapter {
        if (_models[modelId] != address(0)) {
            bytes4 sel = ModelAlreadyRegistered.selector;
            assembly {
                mstore(0x00, sel)
                revert(0x00, 0x04)
            }
        }
        _registerAppendOnly(modelId, model, bytes32(0));
    }

    // =========================================================================
    // Versionamento exato consolidado (antigo ModelVersionRegistry.sol)
    // =========================================================================

    /// @inheritdoc IModelVersionPromotionTarget
    function computeModelId(string calldata modelName, string calldata modelVersion)
        public
        pure
        override
        returns (bytes32)
    {
        return keccak256(abi.encode(modelName, modelVersion));
    }

    /// @notice Retorna true se `version` for vazio ou um alias mutável proibido.
    function isAlias(string calldata version) public pure returns (bool) {
        bytes memory raw = bytes(version);
        if (raw.length == 0) {
            return true;
        }
        bytes32 h = keccak256(raw);
        return h == keccak256("latest") || h == keccak256("current") || h == keccak256("stable")
            || h == keccak256("prod") || h == keccak256("production") || h == keccak256("default")
            || h == keccak256("canary") || h == keccak256("staging") || h == keccak256("head")
            || h == keccak256("main");
    }

    /// @notice Exige (ou dispensa) que uma versão seja fixada via `pin` antes de `promote`.
    function setRequirePinBeforePromote(bool required) external onlyGovernance {
        requirePinBeforePromote = required;
    }

    /// @notice Registra uma versão exata imutável de modelo no bootstrap (antes da vinculação de gateAdapter).
    function registerModelVersion(
        string calldata modelName,
        string calldata modelVersion,
        address modelAddress
    ) external onlyGovernance returns (bytes32 modelId) {
        if (bytes(modelName).length == 0) revert EmptyModelName();
        if (isAlias(modelVersion)) revert InvalidModelVersion(modelVersion);
        if (modelAddress == address(0)) revert ZeroModelAddress();

        modelId = computeModelId(modelName, modelVersion);
        if (_models[modelId] == address(0)) {
            _registerAppendOnly(modelId, modelAddress, bytes32(0));
        } else if (_models[modelId] != modelAddress) {
            revert ModelAddressMismatch(modelId, modelAddress, _models[modelId]);
        }

        if (!_versionRecords[modelId].registered) {
            _versionRecords[modelId] = VersionRecord({
                modelName: modelName,
                modelVersion: modelVersion,
                proofSchemeId: _modelProofSchemes[modelId],
                registered: true,
                pinned: false,
                promoted: false
            });
            _versionHistoryByNameHash[keccak256(bytes(modelName))].push(modelVersion);
            emit ModelVersionRegistered(modelId, modelName, modelVersion, modelAddress);
        }
    }

    /// @notice Fixa (`pin`) uma versão exata já registrada para `modelName`.
    function pin(string calldata modelName, string calldata modelVersion)
        external
        onlyGovernance
        returns (bytes32 modelId)
    {
        if (bytes(modelName).length == 0) revert EmptyModelName();
        if (isAlias(modelVersion)) revert InvalidModelVersion(modelVersion);

        modelId = computeModelId(modelName, modelVersion);
        VersionRecord storage record = _versionRecords[modelId];
        address modelAddr = _models[modelId];
        if (!record.registered || modelAddr == address(0)) {
            revert ModelVersionNotRegistered(modelName, modelVersion);
        }

        bytes32 nameHash = keccak256(bytes(modelName));
        string memory previousPinned = _pinnedVersionByNameHash[nameHash];
        if (bytes(previousPinned).length > 0) {
            bytes32 prevId = keccak256(abi.encode(modelName, previousPinned));
            _versionRecords[prevId].pinned = false;
        }

        record.pinned = true;
        _pinnedVersionByNameHash[nameHash] = modelVersion;
        emit ModelVersionPinned(modelId, modelName, modelVersion, modelAddr);
    }

    /// @notice Remove o `pin` ativo de `modelName` sob governança explícita.
    function unpin(string calldata modelName) external onlyGovernance {
        if (bytes(modelName).length == 0) revert EmptyModelName();
        bytes32 nameHash = keccak256(bytes(modelName));
        string memory previousPinned = _pinnedVersionByNameHash[nameHash];
        if (bytes(previousPinned).length > 0) {
            bytes32 prevId = keccak256(abi.encode(modelName, previousPinned));
            _versionRecords[prevId].pinned = false;
            delete _pinnedVersionByNameHash[nameHash];
            emit ModelVersionUnpinned(modelName, previousPinned);
        }
    }

    /// @inheritdoc IModelVersionPromotionTarget
    function recordAndPromoteFromBridge(
        string calldata modelName,
        string calldata modelVersion,
        address modelAddress,
        bool pinVersion
    ) external override onlyGateAdapter returns (bytes32 modelId) {
        if (bytes(modelName).length == 0) revert EmptyModelName();
        if (isAlias(modelVersion)) revert InvalidModelVersion(modelVersion);
        if (modelAddress == address(0)) revert ZeroModelAddress();

        modelId = computeModelId(modelName, modelVersion);
        address resolvedAddr = _models[modelId];
        if (resolvedAddr != modelAddress) {
            revert ModelAddressMismatch(modelId, modelAddress, resolvedAddr);
        }

        bytes32 nameHash = keccak256(bytes(modelName));
        VersionRecord storage record = _versionRecords[modelId];
        if (!record.registered) {
            _versionRecords[modelId] = VersionRecord({
                modelName: modelName,
                modelVersion: modelVersion,
                proofSchemeId: _modelProofSchemes[modelId],
                registered: true,
                pinned: false,
                promoted: false
            });
            _versionHistoryByNameHash[nameHash].push(modelVersion);
            emit ModelVersionRegistered(modelId, modelName, modelVersion, modelAddress);
        }

        if (pinVersion) {
            string memory previousPinned = _pinnedVersionByNameHash[nameHash];
            if (bytes(previousPinned).length > 0) {
                bytes32 prevId = keccak256(abi.encode(modelName, previousPinned));
                _versionRecords[prevId].pinned = false;
            }
            record.pinned = true;
            _pinnedVersionByNameHash[nameHash] = modelVersion;
            emit ModelVersionPinned(modelId, modelName, modelVersion, modelAddress);
        }

        if (requirePinBeforePromote && !record.pinned) {
            revert ModelVersionNotPinned(modelName, modelVersion);
        }

        record.promoted = true;
        _activeVersionByNameHash[nameHash] = modelVersion;
        emit ModelVersionPromoted(modelId, modelName, modelVersion, modelAddress);
    }

    /// @inheritdoc IModelVersionPromotionTarget
    function promote(string calldata modelName, string calldata modelVersion)
        external
        override
        onlyGateAdapter
    {
        if (bytes(modelName).length == 0) revert EmptyModelName();
        if (isAlias(modelVersion)) revert InvalidModelVersion(modelVersion);

        bytes32 modelId = computeModelId(modelName, modelVersion);
        VersionRecord storage record = _versionRecords[modelId];
        address modelAddr = _models[modelId];
        if (!record.registered || modelAddr == address(0)) {
            revert ModelVersionNotRegistered(modelName, modelVersion);
        }
        if (requirePinBeforePromote && !record.pinned) {
            revert ModelVersionNotPinned(modelName, modelVersion);
        }

        record.promoted = true;
        _activeVersionByNameHash[keccak256(bytes(modelName))] = modelVersion;
        emit ModelVersionPromoted(modelId, modelName, modelVersion, modelAddr);
    }

    /// @notice Registra metadados de versão exata e promove atomicamente via `MetacognitiveGate`.
    function registerAndPromote(
        string calldata modelName,
        string calldata modelVersion,
        address modelAddress
    ) external onlyGateAdapter returns (bytes32 modelId) {
        if (bytes(modelName).length == 0) revert EmptyModelName();
        if (isAlias(modelVersion)) revert InvalidModelVersion(modelVersion);
        if (modelAddress == address(0)) revert ZeroModelAddress();

        modelId = computeModelId(modelName, modelVersion);
        address resolvedAddr = _models[modelId];
        if (resolvedAddr != modelAddress) {
            revert ModelVersionNotRegistered(modelName, modelVersion);
        }

        VersionRecord storage record = _versionRecords[modelId];
        if (!record.registered) {
            record.modelName = modelName;
            record.modelVersion = modelVersion;
            record.proofSchemeId = _modelProofSchemes[modelId];
            record.registered = true;
            _versionHistoryByNameHash[keccak256(bytes(modelName))].push(modelVersion);
            emit ModelVersionRegistered(modelId, modelName, modelVersion, modelAddress);
        }
        if (requirePinBeforePromote && !record.pinned) {
            revert ModelVersionNotPinned(modelName, modelVersion);
        }

        record.promoted = true;
        _activeVersionByNameHash[keccak256(bytes(modelName))] = modelVersion;
        emit ModelVersionPromoted(modelId, modelName, modelVersion, modelAddress);
    }

    function activeVersionOf(string calldata modelName) external view returns (string memory) {
        return _activeVersionByNameHash[keccak256(bytes(modelName))];
    }

    function pinnedVersionOf(string calldata modelName) external view returns (string memory) {
        return _pinnedVersionByNameHash[keccak256(bytes(modelName))];
    }

    function isPinned(string calldata modelName, string calldata modelVersion)
        external
        view
        returns (bool)
    {
        if (bytes(modelName).length == 0 || isAlias(modelVersion)) {
            return false;
        }
        return _versionRecords[computeModelId(modelName, modelVersion)].pinned;
    }

    function versionHistoryCount(string calldata modelName) external view returns (uint256) {
        return _versionHistoryByNameHash[keccak256(bytes(modelName))].length;
    }

    function versionHistoryAt(string calldata modelName, uint256 index)
        external
        view
        returns (string memory)
    {
        return _versionHistoryByNameHash[keccak256(bytes(modelName))][index];
    }

    /// @notice Resolve uma versão exata `(modelName, modelVersion)` sem aceitar aliases.
    function resolveVersion(string calldata modelName, string calldata modelVersion)
        external
        view
        returns (address modelAddress, string memory exactVersion, bool promoted)
    {
        if (bytes(modelName).length == 0 || isAlias(modelVersion)) {
            return (address(0), "", false);
        }
        string memory pinnedVersion = _pinnedVersionByNameHash[keccak256(bytes(modelName))];
        if (
            requirePinBeforePromote && bytes(pinnedVersion).length > 0
                && keccak256(bytes(pinnedVersion)) != keccak256(bytes(modelVersion))
        ) {
            return (address(0), "", false);
        }
        bytes32 modelId = computeModelId(modelName, modelVersion);
        VersionRecord storage record = _versionRecords[modelId];
        if (!record.registered) {
            return (address(0), "", false);
        }
        modelAddress = _models[modelId];
        if (modelAddress == address(0)) {
            return (address(0), "", false);
        }
        return (modelAddress, record.modelVersion, record.promoted);
    }

    function _registerAppendOnly(bytes32 modelId, address model, bytes32 proofSchemeId) private {
        if (modelId == bytes32(0)) revert InvalidModelId();
        if (model == address(0)) revert ZeroModelAddress();
        if (_models[modelId] != address(0)) revert ModelAlreadyRegistered(modelId);

        bytes32 previous = activeModelId;
        _models[modelId] = model;
        _modelProofSchemes[modelId] = proofSchemeId;
        _modelHistory.push(modelId);
        activeModelId = modelId;

        emit ModelRegistered(modelId, model);
        if (proofSchemeId != bytes32(0)) {
            emit ModelProofSchemeBound(modelId, proofSchemeId);
        }
        emit ActiveModelUpdated(previous, modelId, model);
    }
}
