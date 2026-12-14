// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ReasonCodes} from "./ReasonCodes.sol";

/// @title ModelRegistry
/// @notice Registro append-only e imutável (sem proxy) de modelId para endereço de contrato IChatModel,
///         com vínculo imutável de `proofSchemeId` por modelo e ciclo de vida de esquemas sob governança.
/// @dev Preserva todos os mapeamentos históricos modelId -> address para que replay(bytes,bytes32)
///      permaneça verificável após rotações de activeModelId ou depreciação de esquemas de prova.
///      Após vincular o MetacognitiveGate via setGateAdapter(), somente o portão autorizado pode
///      registrar novas versões.
contract ModelRegistry {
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
    error InvalidProofScheme();
    error InvalidProofSchemeId();
    error Bn254RequiresTeeCoAttestation();
    error ProofSchemeAlreadyRegistered(bytes32 schemeId);
    error ProofSchemeNotActive(bytes32 schemeId);
    error InvalidProofSchemeTransition(bytes32 schemeId, ProofSchemeStatus currentStatus);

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

    bytes32 public constant PROOF_SCHEME_BN254_GROTH16_TEE_V1 =
        keccak256("PROOF_SCHEME_BN254_GROTH16_TEE_V1");

    address public immutable deployer;
    address public gateAdapter;
    bool public uni7BridgeBound;
    bytes32 public activeModelId;

    mapping(bytes32 => address) private _models;
    bytes32[] private _modelHistory;
    mapping(bytes32 => ProofSchemePolicy) private _proofSchemePolicies;
    mapping(bytes32 => bytes32) private _modelProofSchemes;
    mapping(bytes32 => ProofSchemeStatus) private _proofSchemeStatuses;
    mapping(bytes32 => bool) private _proofSchemeRequiresDualFactor;

    constructor() {
        deployer = msg.sender;
    }

    modifier onlyGovernance() {
        if (msg.sender != deployer) revert Unauthorized();
        _;
    }

    modifier onlyPolicyGovernance() {
        if (msg.sender != deployer && (gateAdapter == address(0) || msg.sender != gateAdapter)) {
            revert Unauthorized();
        }
        _;
    }

    /// @notice Resolve o endereço imutável do contrato IChatModel associado a modelId (inclusive históricos).
    /// @dev Sempre permanece resolúvel para auditoria `replay()` mesmo após depreciação/revogação de esquema.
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
    /// @return active Verdadeiro somente se status == ACTIVE e `sunsetTimestamp` não tiver sido atingido.
    /// @return reasonCode `APPROVED`, `REJECTED_UNSUPPORTED_PROOF_SCHEME` ou `REJECTED_DEPRECATED_PROOF_SCHEME`.
    /// @return requiresTee Verdadeiro se co-atestação TEE WAVS/SGX for obrigatória para o esquema.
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
    /// @dev Impõe imutavelmente `requiresTeeCoAttestation == true` para qualquer esquema BN254.
    function setProofSchemePolicy(
        bytes32 proofSchemeId,
        ProofSchemeStatus status,
        uint64 sunsetTimestamp,
        bool requiresTeeCoAttestation
    ) external onlyPolicyGovernance {
        if (proofSchemeId == bytes32(0) || status == ProofSchemeStatus.UNREGISTERED) {
            revert InvalidProofScheme();
        }
        if (
            proofSchemeId == ReasonCodes.PROOF_SCHEME_BN254_GROTH16 && !requiresTeeCoAttestation
        ) {
            revert Bn254RequiresTeeCoAttestation();
        }
        ProofSchemeStatus previous = _proofSchemePolicies[proofSchemeId].status;
        _proofSchemePolicies[proofSchemeId] = ProofSchemePolicy({
            status: status,
            sunsetTimestamp: sunsetTimestamp,
            requiresTeeCoAttestation: requiresTeeCoAttestation
        });
        _proofSchemeStatuses[proofSchemeId] = status;
        _proofSchemeRequiresDualFactor[proofSchemeId] = requiresTeeCoAttestation;
        emit ProofSchemePolicyUpdated(
            proofSchemeId, status, sunsetTimestamp, requiresTeeCoAttestation
        );
        emit ProofSchemeStatusUpdated(proofSchemeId, previous, status);
    }

    /// @notice Deprecia imediatamente um esquema de prova sem alterar os mapeamentos históricos `resolve(modelId)`.
    function deprecateProofScheme(bytes32 proofSchemeId) external onlyPolicyGovernance {
        ProofSchemePolicy storage policy = _proofSchemePolicies[proofSchemeId];
        ProofSchemeStatus current = policy.status != ProofSchemeStatus.UNREGISTERED
            ? policy.status
            : _proofSchemeStatuses[proofSchemeId];
        if (proofSchemeId == bytes32(0) || current == ProofSchemeStatus.UNREGISTERED) {
            revert InvalidProofScheme();
        }
        if (current != ProofSchemeStatus.ACTIVE) {
            revert InvalidProofSchemeTransition(proofSchemeId, current);
        }
        policy.status = ProofSchemeStatus.DEPRECATED;
        _proofSchemeStatuses[proofSchemeId] = ProofSchemeStatus.DEPRECATED;
        emit ProofSchemeDeprecated(proofSchemeId);
        emit ProofSchemePolicyUpdated(
            proofSchemeId,
            policy.status,
            policy.sunsetTimestamp,
            policy.requiresTeeCoAttestation
        );
        emit ProofSchemeStatusUpdated(proofSchemeId, current, ProofSchemeStatus.DEPRECATED);
    }

    /// @notice Revoga emergencialmente um esquema de prova antes da janela planejada de sunset.
    function revokeProofScheme(bytes32 proofSchemeId) external onlyPolicyGovernance {
        ProofSchemePolicy storage policy = _proofSchemePolicies[proofSchemeId];
        ProofSchemeStatus current = policy.status != ProofSchemeStatus.UNREGISTERED
            ? policy.status
            : _proofSchemeStatuses[proofSchemeId];
        if (proofSchemeId == bytes32(0) || current == ProofSchemeStatus.UNREGISTERED) {
            revert InvalidProofScheme();
        }
        if (current != ProofSchemeStatus.ACTIVE && current != ProofSchemeStatus.DEPRECATED) {
            revert InvalidProofSchemeTransition(proofSchemeId, current);
        }
        policy.status = ProofSchemeStatus.REVOKED;
        _proofSchemeStatuses[proofSchemeId] = ProofSchemeStatus.REVOKED;
        emit ProofSchemeRevoked(proofSchemeId);
        emit ProofSchemePolicyUpdated(
            proofSchemeId,
            policy.status,
            policy.sunsetTimestamp,
            policy.requiresTeeCoAttestation
        );
        emit ProofSchemeStatusUpdated(proofSchemeId, current, ProofSchemeStatus.REVOKED);
    }

    /// @notice Vincula um `modelId` já registrado a um `proofSchemeId` ativo.
    function bindModelProofScheme(bytes32 modelId, bytes32 proofSchemeId)
        external
        onlyPolicyGovernance
    {
        if (_models[modelId] == address(0)) revert ModelNotRegistered(modelId);
        if (proofSchemeId == bytes32(0)) revert InvalidProofScheme();
        (bool active,,) = evaluateProofScheme(proofSchemeId);
        if (!active) revert InvalidProofScheme();
        _modelProofSchemes[modelId] = proofSchemeId;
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
        return _proofSchemeStatuses[schemeId];
    }

    /// @notice Retorna true se `schemeId` estiver no estado `ACTIVE`.
    function isProofSchemeActive(bytes32 schemeId) external view returns (bool) {
        return _proofSchemeStatuses[schemeId] == ProofSchemeStatus.ACTIVE;
    }

    /// @notice Retorna true se `schemeId` exigir verificação simultânea duplo fator (ZK + TEE).
    function proofSchemeRequiresDualFactor(bytes32 schemeId) external view returns (bool) {
        return _proofSchemeRequiresDualFactor[schemeId];
    }

    /// @notice Registra um novo esquema de prova em estado `ACTIVE` sob controle de governança.
    function registerProofScheme(bytes32 schemeId, bool requiresDualFactor) external onlyGovernance {
        if (schemeId == bytes32(0)) revert InvalidProofSchemeId();
        if (_proofSchemeStatuses[schemeId] != ProofSchemeStatus.UNREGISTERED) {
            revert ProofSchemeAlreadyRegistered(schemeId);
        }

        _proofSchemeStatuses[schemeId] = ProofSchemeStatus.ACTIVE;
        _proofSchemeRequiresDualFactor[schemeId] = requiresDualFactor;
        _proofSchemePolicies[schemeId] = ProofSchemePolicy({
            status: ProofSchemeStatus.ACTIVE,
            sunsetTimestamp: 0,
            requiresTeeCoAttestation: requiresDualFactor
        });

        emit ProofSchemeRegistered(schemeId, requiresDualFactor);
        emit ProofSchemeStatusUpdated(
            schemeId, ProofSchemeStatus.UNREGISTERED, ProofSchemeStatus.ACTIVE
        );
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
    /// @dev Após a vinculação, setModel() é desabilitado e somente registerModel() pelo portão é aceito.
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
    /// @dev Caso exista um `MetacognitiveGate` legado previamente vinculado, aposenta-o atomicamente
    ///      para garantir que nunca existam dois portões ativos duplicando governança de modelos.
    function bindUni7BridgeReceiver(address bridgeReceiver) external {
        if (msg.sender != deployer) revert Unauthorized();
        if (bridgeReceiver == address(0)) revert ZeroGateAdapter();
        if (uni7BridgeBound) revert Uni7BridgeAlreadyBound();

        address previousGate = gateAdapter;
        gateAdapter = bridgeReceiver;
        uni7BridgeBound = true;

        if (previousGate != address(0) && previousGate.code.length > 0) {
            // Tenta aposentar o MetacognitiveGate legado caso implemente `retire(address)`.
            (bool ok,) =
                previousGate.call(abi.encodeWithSignature("retire(address)", bridgeReceiver));
            ok;
        }

        emit Uni7BridgeReceiverBound(previousGate, bridgeReceiver);
    }

    /// @notice Registra um modelo inicial no bootstrap (Stage 0), antes da vinculação do gateAdapter.
    /// @dev Nunca sobrescreve um modelId já existente; rejeita chamadas após setGateAdapter().
    function setModel(bytes32 modelId, address model) external {
        if (msg.sender != deployer || gateAdapter != address(0)) revert Unauthorized();
        _registerAppendOnly(modelId, model, bytes32(0));
    }

    /// @notice Registra um modelo inicial no bootstrap vinculado imutavelmente a um `proofSchemeId` ativo.
    function setModelWithScheme(bytes32 modelId, address model, bytes32 proofSchemeId) external {
        if (msg.sender != deployer || gateAdapter != address(0)) revert Unauthorized();
        if (proofSchemeId == bytes32(0)) revert InvalidProofSchemeId();
        if (_proofSchemeStatuses[proofSchemeId] != ProofSchemeStatus.ACTIVE) {
            revert ProofSchemeNotActive(proofSchemeId);
        }
        _registerAppendOnly(modelId, model, proofSchemeId);
    }

    /// @notice Registra uma nova versão de modelo de forma append-only e avança activeModelId.
    /// @dev Restrito exclusivamente ao MetacognitiveGate vinculado.
    function registerModel(bytes32 modelId, address model) external {
        if (gateAdapter == address(0) || msg.sender != gateAdapter) revert Unauthorized();
        _registerAppendOnly(modelId, model, bytes32(0));
    }

    /// @notice Registra uma nova versão de modelo append-only vinculada imutavelmente a um `proofSchemeId` ativo.
    function registerModelWithScheme(bytes32 modelId, address model, bytes32 proofSchemeId)
        external
    {
        if (gateAdapter == address(0) || msg.sender != gateAdapter) revert Unauthorized();
        if (proofSchemeId == bytes32(0)) revert InvalidProofSchemeId();
        if (_proofSchemeStatuses[proofSchemeId] != ProofSchemeStatus.ACTIVE) {
            revert ProofSchemeNotActive(proofSchemeId);
        }
        _registerAppendOnly(modelId, model, proofSchemeId);
    }

    /// @notice Alias de compatibilidade para `registerModel(bytes32,address)` usado pelo Stylus gate.
    function registerVersion(bytes32 modelId, address model) external {
        if (gateAdapter == address(0) || msg.sender != gateAdapter) revert Unauthorized();
        if (_models[modelId] != address(0)) {
            bytes4 sel = ModelAlreadyRegistered.selector;
            assembly {
                mstore(0x00, sel)
                revert(0x00, 0x04)
            }
        }
        _registerAppendOnly(modelId, model, bytes32(0));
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
