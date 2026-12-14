// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IModelVersionPromotionTarget} from "@agievm/IModelVersionPromotionTarget.sol";
import {ModelRegistry} from "@agievm/ModelRegistry.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {IModelVersionRegistry} from "@agi-n1/AgiN1Types.sol";

/// @title ModelVersionRegistry
/// @notice Adaptador de versionamento exato (`model_name` + `model_version`) que reutiliza
///         o `ModelRegistry` canônico da AGIEVM sem duplicá-lo, registrando também o
///         `proofSchemeId` imutável de cada versão.
/// @dev Rejeita aliases mutáveis (como "latest", "prod", "stable", "default") e garante
///      resolução determinística exclusivamente por versão exata registrada.
contract ModelVersionRegistry is IModelVersionRegistry, IModelVersionPromotionTarget {
    error Unauthorized();
    error ZeroAddress();
    error BridgeReceiverAlreadySet();
    error EmptyModelName();
    error InvalidModelVersion(string version);
    error ModelVersionNotRegistered(string modelName, string modelVersion);
    error ModelVersionNotPinned(string modelName, string modelVersion);
    error InvalidProofScheme();
    error Bn254RequiresTeeCoAttestation();
    error MetacognitiveGateAlreadySet();

    enum ProofSchemeStatus {
        UNSET,
        ACTIVE,
        DEPRECATED,
        REVOKED
    }

    struct ProofSchemePolicy {
        ProofSchemeStatus status;
        uint64 sunsetTimestamp;
        bool requiresTeeCoAttestation;
    }

    event MetacognitiveGateBound(address indexed gate);
    event ModelVersionRegistered(
        bytes32 indexed modelId,
        string modelName,
        string modelVersion,
        address indexed modelAddress
    );
    event ModelVersionProofSchemeBound(bytes32 indexed modelId, bytes32 indexed proofSchemeId);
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
    event ProofSchemePolicyUpdated(
        bytes32 indexed proofSchemeId,
        ProofSchemeStatus status,
        uint64 sunsetTimestamp,
        bool requiresTeeCoAttestation
    );
    event ModelVersionProofSchemeBound(bytes32 indexed modelId, bytes32 indexed proofSchemeId);

    struct VersionRecord {
        string modelName;
        string modelVersion;
        bytes32 proofSchemeId;
        bool registered;
        bool pinned;
        bool promoted;
        bytes32 proofSchemeId;
    }

    address public immutable admin;
    ModelRegistry public immutable registry;
    address public metacognitiveGate;
    bool public requirePinBeforePromote;

    mapping(bytes32 => VersionRecord) private _records;
    mapping(bytes32 => string) private _activeVersionByNameHash;
    mapping(bytes32 => string) private _pinnedVersionByNameHash;
    mapping(bytes32 => string[]) private _versionHistoryByNameHash;
    mapping(bytes32 => ProofSchemePolicy) private _proofSchemePolicies;

    constructor(ModelRegistry registry_) {
        if (address(registry_) == address(0)) revert ZeroAddress();
        admin = msg.sender;
        registry = registry_;
    }

    modifier onlyAdmin() {
        if (msg.sender != admin) revert Unauthorized();
        _;
    }

    modifier onlyMetacognitiveGate() {
        if (metacognitiveGate == address(0) || msg.sender != metacognitiveGate) {
            revert Unauthorized();
        }
        _;
    }

    /// @notice Vincula permanentemente o `MetacognitiveGate` autorizado para promoções atômicas.
    function setMetacognitiveGate(address gate_) external onlyAdmin {
        if (gate_ == address(0)) revert ZeroAddress();
        if (metacognitiveGate != address(0)) revert MetacognitiveGateAlreadySet();
        metacognitiveGate = gate_;
        emit MetacognitiveGateBound(gate_);
    }

    /// @notice Configura a política de um esquema de prova no registro de versões N1.
    function setProofSchemePolicy(
        bytes32 proofSchemeId,
        ProofSchemeStatus status,
        uint64 sunsetTimestamp,
        bool requiresTeeCoAttestation
    ) external onlyAdmin {
        if (proofSchemeId == bytes32(0) || status == ProofSchemeStatus.UNSET) {
            revert InvalidProofScheme();
        }
        if (
            proofSchemeId == ReasonCodes.PROOF_SCHEME_BN254_GROTH16 && !requiresTeeCoAttestation
        ) {
            revert Bn254RequiresTeeCoAttestation();
        }
        _proofSchemePolicies[proofSchemeId] = ProofSchemePolicy({
            status: status,
            sunsetTimestamp: sunsetTimestamp,
            requiresTeeCoAttestation: requiresTeeCoAttestation
        });
        emit ProofSchemePolicyUpdated(
            proofSchemeId, status, sunsetTimestamp, requiresTeeCoAttestation
        );
    }

    /// @notice Deprecia imediatamente um esquema de prova no registro de versões N1.
    function deprecateProofScheme(bytes32 proofSchemeId) external onlyAdmin {
        ProofSchemePolicy storage policy = _proofSchemePolicies[proofSchemeId];
        if (proofSchemeId == bytes32(0) || policy.status == ProofSchemeStatus.UNSET) {
            revert InvalidProofScheme();
        }
        policy.status = ProofSchemeStatus.DEPRECATED;
        emit ProofSchemePolicyUpdated(
            proofSchemeId,
            policy.status,
            policy.sunsetTimestamp,
            policy.requiresTeeCoAttestation
        );
    }

    /// @notice Revoga emergencialmente um esquema de prova no registro de versões N1.
    function revokeProofScheme(bytes32 proofSchemeId) external onlyAdmin {
        ProofSchemePolicy storage policy = _proofSchemePolicies[proofSchemeId];
        if (proofSchemeId == bytes32(0) || policy.status == ProofSchemeStatus.UNSET) {
            revert InvalidProofScheme();
        }
        policy.status = ProofSchemeStatus.REVOKED;
        emit ProofSchemePolicyUpdated(
            proofSchemeId,
            policy.status,
            policy.sunsetTimestamp,
            policy.requiresTeeCoAttestation
        );
    }

    /// @notice Retorna a política vigente de um esquema de prova.
    function getProofSchemePolicy(bytes32 proofSchemeId)
        external
        view
        returns (ProofSchemePolicy memory)
    {
        return _proofSchemePolicies[proofSchemeId];
    }

    /// @notice Avalia em modo fail-closed se o esquema de prova está ativo e dentro da janela de sunset.
    function evaluateProofScheme(bytes32 proofSchemeId)
        public
        view
        returns (bool active, bytes32 reasonCode, bool requiresTee)
    {
        ProofSchemePolicy memory policy = _proofSchemePolicies[proofSchemeId];
        if (policy.status == ProofSchemeStatus.UNSET) {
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

    /// @notice Retorna o `proofSchemeId` vinculado a `(modelName, modelVersion)`.
    function proofSchemeOf(string calldata modelName, string calldata modelVersion)
        external
        view
        returns (bytes32)
    {
        if (bytes(modelName).length == 0 || isAlias(modelVersion)) {
            return bytes32(0);
        }
        return _records[computeModelId(modelName, modelVersion)].proofSchemeId;
    }

    /// @notice Vincula uma versão já registrada a um `proofSchemeId` ativo.
    function bindModelProofScheme(
        string calldata modelName,
        string calldata modelVersion,
        bytes32 proofSchemeId
    ) external onlyAdmin {
        if (bytes(modelName).length == 0) revert EmptyModelName();
        if (isAlias(modelVersion)) revert InvalidModelVersion(modelVersion);
        (bool active,,) = evaluateProofScheme(proofSchemeId);
        if (!active) revert InvalidProofScheme();

        bytes32 modelId = computeModelId(modelName, modelVersion);
        VersionRecord storage record = _records[modelId];
        if (!record.registered) {
            revert ModelVersionNotRegistered(modelName, modelVersion);
        }
        record.proofSchemeId = proofSchemeId;
        emit ModelVersionProofSchemeBound(modelId, proofSchemeId);
    }

    /// @notice Calcula o `modelId` canônico a partir de `modelName` e `modelVersion` exatos.
    function computeModelId(string calldata modelName, string calldata modelVersion)
        public
        pure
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

    /// @notice Registra uma versão exata imutável de modelo no `ModelRegistry` da AGIEVM.
    /// @dev Requer que este contrato tenha sido vinculado via `registry.setGateAdapter(address(this))`.
    function registerModel(
        string calldata modelName,
        string calldata modelVersion,
        address modelAddress
    ) external onlyAdmin returns (bytes32 modelId) {
        modelId = _registerModelInternal(modelName, modelVersion, modelAddress, bytes32(0));
    }

    /// @notice Registra uma versão exata imutável de modelo já vinculada a um `proofSchemeId` ativo.
    function registerModelWithScheme(
        string calldata modelName,
        string calldata modelVersion,
        address modelAddress,
        bytes32 proofSchemeId
    ) external onlyAdmin returns (bytes32 modelId) {
        (bool active,,) = evaluateProofScheme(proofSchemeId);
        if (!active) revert InvalidProofScheme();
        modelId = _registerModelInternal(modelName, modelVersion, modelAddress, proofSchemeId);
        emit ModelVersionProofSchemeBound(modelId, proofSchemeId);
    }

    function _registerModelInternal(
        string calldata modelName,
        string calldata modelVersion,
        address modelAddress,
        bytes32 proofSchemeId
    ) private returns (bytes32 modelId) {
        if (bytes(modelName).length == 0) revert EmptyModelName();
        if (isAlias(modelVersion)) revert InvalidModelVersion(modelVersion);
        if (modelAddress == address(0)) revert ZeroAddress();

        modelId = computeModelId(modelName, modelVersion);
        _records[modelId] = VersionRecord({
            modelName: modelName,
            modelVersion: modelVersion,
            proofSchemeId: bytes32(0),
            registered: true,
            pinned: false,
            promoted: false,
            proofSchemeId: proofSchemeId
        });
        _versionHistoryByNameHash[keccak256(bytes(modelName))].push(modelVersion);
        registry.registerModel(modelId, modelAddress);

        // ModelRegistry é imutável e sem callbacks externos; evento emitido após confirmação append-only.
        // forge-lint: disable-next-line(reentrancy-events)
        emit ModelVersionRegistered(modelId, modelName, modelVersion, modelAddress);
    }

    /// @notice Registra uma versão exata imutável vinculada a um `proofSchemeId` ativo no `ModelRegistry`.
    function registerModelWithScheme(
        string calldata modelName,
        string calldata modelVersion,
        address modelAddress,
        bytes32 proofSchemeId
    ) external onlyAdmin returns (bytes32 modelId) {
        if (bytes(modelName).length == 0) revert EmptyModelName();
        if (isAlias(modelVersion)) revert InvalidModelVersion(modelVersion);
        if (modelAddress == address(0)) revert ZeroAddress();
        if (proofSchemeId == bytes32(0)) revert InvalidProofSchemeId();

        modelId = computeModelId(modelName, modelVersion);
        _records[modelId] = VersionRecord({
            modelName: modelName,
            modelVersion: modelVersion,
            proofSchemeId: proofSchemeId,
            registered: true,
            pinned: false,
            promoted: false
        });
        _versionHistoryByNameHash[keccak256(bytes(modelName))].push(modelVersion);
        registry.registerModelWithScheme(modelId, modelAddress, proofSchemeId);

        // forge-lint: disable-next-line(reentrancy-events)
        emit ModelVersionRegistered(modelId, modelName, modelVersion, modelAddress);
        // forge-lint: disable-next-line(reentrancy-events)
        emit ModelVersionProofSchemeBound(modelId, proofSchemeId);
    }

    /// @notice Retorna o `proofSchemeId` imutável e o estado atual no `ModelRegistry` para `(modelName, modelVersion)`.
    function proofSchemeOf(string calldata modelName, string calldata modelVersion)
        external
        view
        returns (bytes32 proofSchemeId, ModelRegistry.ProofSchemeStatus status)
    {
        if (bytes(modelName).length == 0 || isAlias(modelVersion)) {
            return (bytes32(0), ModelRegistry.ProofSchemeStatus.UNREGISTERED);
        }
        bytes32 modelId = computeModelId(modelName, modelVersion);
        proofSchemeId = _records[modelId].proofSchemeId;
        if (proofSchemeId == bytes32(0)) {
            return (bytes32(0), ModelRegistry.ProofSchemeStatus.UNREGISTERED);
        }
        status = registry.proofSchemeStatus(proofSchemeId);
    }

    /// @notice Exige (ou dispensa) que uma versão seja fixada via `pin` antes de `promote`.
    function setRequirePinBeforePromote(bool required) external onlyAdmin {
        requirePinBeforePromote = required;
    }

    /// @notice Fixa (`pin`) uma versão exata já registrada para `modelName`, bloqueando drift para outras versões.
    function pin(string calldata modelName, string calldata modelVersion)
        external
        onlyAdmin
        returns (bytes32 modelId)
    {
        if (bytes(modelName).length == 0) revert EmptyModelName();
        if (isAlias(modelVersion)) revert InvalidModelVersion(modelVersion);

        modelId = computeModelId(modelName, modelVersion);
        VersionRecord storage record = _records[modelId];
        address modelAddr = registry.resolve(modelId);
        if (!record.registered || modelAddr == address(0)) {
            revert ModelVersionNotRegistered(modelName, modelVersion);
        }

        bytes32 nameHash = keccak256(bytes(modelName));
        string memory previousPinned = _pinnedVersionByNameHash[nameHash];
        if (bytes(previousPinned).length > 0) {
            bytes32 prevId = keccak256(abi.encode(modelName, previousPinned));
            _records[prevId].pinned = false;
        }

        record.pinned = true;
        _pinnedVersionByNameHash[nameHash] = modelVersion;

        emit ModelVersionPinned(modelId, modelName, modelVersion, modelAddr);
    }

    /// @notice Remove o `pin` ativo de `modelName` sob governança explícita do administrador.
    function unpin(string calldata modelName) external onlyAdmin {
        if (bytes(modelName).length == 0) revert EmptyModelName();
        bytes32 nameHash = keccak256(bytes(modelName));
        string memory previousPinned = _pinnedVersionByNameHash[nameHash];
        if (bytes(previousPinned).length > 0) {
            bytes32 prevId = keccak256(abi.encode(modelName, previousPinned));
            _records[prevId].pinned = false;
            delete _pinnedVersionByNameHash[nameHash];
            emit ModelVersionUnpinned(modelName, previousPinned);
        }
    }

    /// @notice Registra os metadados de versão exata (já anexada ao `ModelRegistry` pelo receptor de ponte)
    ///         e promove atomicamente a versão sob governança da ponte `uni-7`.
    function recordAndPromoteFromBridge(
        string calldata modelName,
        string calldata modelVersion,
        address modelAddress,
        bool pinVersion
    ) external override onlyBridgeReceiver returns (bytes32 modelId) {
        if (bytes(modelName).length == 0) revert EmptyModelName();
        if (isAlias(modelVersion)) revert InvalidModelVersion(modelVersion);
        if (modelAddress == address(0)) revert ZeroAddress();

        modelId = computeModelId(modelName, modelVersion);
        address resolvedAddr = registry.resolve(modelId);
        if (resolvedAddr != modelAddress) {
            revert ModelAddressMismatch(modelId, modelAddress, resolvedAddr);
        }

        bytes32 nameHash = keccak256(bytes(modelName));
        VersionRecord storage record = _records[modelId];
        if (!record.registered) {
            _records[modelId] = VersionRecord({
                modelName: modelName,
                modelVersion: modelVersion,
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
                _records[prevId].pinned = false;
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

    /// @notice Promove uma versão exata já registrada como versão ativa recomendada para `modelName`.
    /// @dev Restrito exclusivamente ao `MetacognitiveGate` após verificação de mandato dual-DAO.
    function promote(string calldata modelName, string calldata modelVersion)
        external
        onlyMetacognitiveGate
    {
        if (bytes(modelName).length == 0) revert EmptyModelName();
        if (isAlias(modelVersion)) revert InvalidModelVersion(modelVersion);

        bytes32 modelId = computeModelId(modelName, modelVersion);
        VersionRecord storage record = _records[modelId];
        address modelAddr = registry.resolve(modelId);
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

    /// @notice Registra os metadados de versão exata (espelhando o `ModelRegistry` já atualizado) e
    ///         promove atomicamente na mesma transação do `MetacognitiveGate`.
    function registerAndPromote(
        string calldata modelName,
        string calldata modelVersion,
        address modelAddress
    ) external onlyMetacognitiveGate returns (bytes32 modelId) {
        if (bytes(modelName).length == 0) revert EmptyModelName();
        if (isAlias(modelVersion)) revert InvalidModelVersion(modelVersion);
        if (modelAddress == address(0)) revert ZeroAddress();

        modelId = computeModelId(modelName, modelVersion);
        address resolvedAddr = registry.resolve(modelId);
        if (resolvedAddr != modelAddress) {
            revert ModelVersionNotRegistered(modelName, modelVersion);
        }

        VersionRecord storage record = _records[modelId];
        if (!record.registered) {
            record.modelName = modelName;
            record.modelVersion = modelVersion;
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

    /// @notice Retorna a última versão exata promovida para `modelName`.
    function activeVersionOf(string calldata modelName) external view returns (string memory) {
        return _activeVersionByNameHash[keccak256(bytes(modelName))];
    }

    /// @notice Retorna a versão exata atualmente fixada via `pin` para `modelName` (vazio se não fixada).
    function pinnedVersionOf(string calldata modelName) external view returns (string memory) {
        return _pinnedVersionByNameHash[keccak256(bytes(modelName))];
    }

    /// @notice Retorna true se `(modelName, modelVersion)` corresponder à versão atualmente fixada via `pin`.
    function isPinned(string calldata modelName, string calldata modelVersion)
        external
        view
        returns (bool)
    {
        if (bytes(modelName).length == 0 || isAlias(modelVersion)) {
            return false;
        }
        return _records[computeModelId(modelName, modelVersion)].pinned;
    }

    /// @notice Resolve o endereço e a versão exata atualmente fixada via `pin` para `modelName`.
    function resolvePinned(string calldata modelName)
        external
        view
        returns (address modelAddress, string memory exactVersion, bool promoted)
    {
        string memory pinnedVersion = _pinnedVersionByNameHash[keccak256(bytes(modelName))];
        if (bytes(pinnedVersion).length == 0) {
            return (address(0), "", false);
        }
        bytes32 modelId = keccak256(abi.encode(modelName, pinnedVersion));
        VersionRecord storage record = _records[modelId];
        if (!record.registered) {
            return (address(0), "", false);
        }
        modelAddress = registry.resolve(modelId);
        if (modelAddress == address(0)) {
            return (address(0), "", false);
        }
        return (modelAddress, record.modelVersion, record.promoted);
    }

    /// @notice Retorna a quantidade de versões históricas registradas (append-only) para `modelName`.
    function versionHistoryCount(string calldata modelName) external view returns (uint256) {
        return _versionHistoryByNameHash[keccak256(bytes(modelName))].length;
    }

    /// @notice Retorna a versão histórica na posição `index` do histórico append-only de `modelName`.
    function versionHistoryAt(string calldata modelName, uint256 index)
        external
        view
        returns (string memory)
    {
        return _versionHistoryByNameHash[keccak256(bytes(modelName))][index];
    }

    /// @notice Resolve metadados completos de governança (`pin`, `promote` e `modelId`).
    function resolveGovernance(string calldata modelName, string calldata modelVersion)
        external
        view
        returns (
            address modelAddress,
            string memory exactVersion,
            bool promoted,
            bool pinned,
            bytes32 modelId
        )
    {
        if (bytes(modelName).length == 0 || isAlias(modelVersion)) {
            return (address(0), "", false, false, bytes32(0));
        }

        modelId = computeModelId(modelName, modelVersion);
        VersionRecord storage record = _records[modelId];
        if (!record.registered) {
            return (address(0), "", false, false, bytes32(0));
        }

        modelAddress = registry.resolve(modelId);
        if (modelAddress == address(0)) {
            return (address(0), "", false, false, bytes32(0));
        }

        return (modelAddress, record.modelVersion, record.promoted, record.pinned, modelId);
    }

    /// @inheritdoc IModelVersionRegistry
    /// @dev Nunca resolve aliases; exige correspondência exata registrada no `ModelRegistry` da AGIEVM.
    ///      Quando existe uma versão fixada via `pin` para `modelName`, rejeita (fail-closed) qualquer
    ///      outra versão divergente até atualização explícita de governança.
    function resolve(string calldata modelName, string calldata modelVersion)
        external
        view
        override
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
        VersionRecord storage record = _records[modelId];
        if (!record.registered) {
            return (address(0), "", false);
        }

        modelAddress = registry.resolve(modelId);
        if (modelAddress == address(0)) {
            return (address(0), "", false);
        }

        return (modelAddress, record.modelVersion, record.promoted);
    }
}
