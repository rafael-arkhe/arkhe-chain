// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title ModelRegistry
/// @notice Registro append-only e imutável (sem proxy) de modelId para endereço de contrato IChatModel.
/// @dev Preserva todos os mapeamentos históricos modelId -> address para que replay(bytes,bytes32)
///      permaneça verificável após rotações de activeModelId. Após vincular o MetacognitiveGate
///      via setGateAdapter(), somente o portão autorizado pode registrar novas versões.
contract ModelRegistry {
    error Unauthorized();
    error InvalidModelId();
    error ZeroModelAddress();
    error ZeroGateAdapter();
    error GateAdapterAlreadySet();
    error GateAlreadySet();
    error StylusGateAlreadySet();
    error Uni7BridgeAlreadyBound();
    error ModelAlreadyRegistered(bytes32 modelId);

    event StylusGateBound(address indexed stylusGate);
    event MetacognitiveGateBound(address indexed gate);
    event Uni7BridgeReceiverBound(
        address indexed previousGate, address indexed bridgeReceiver
    );
    event ModelRegistered(bytes32 indexed modelId, address indexed model);
    event ActiveModelUpdated(
        bytes32 indexed previousModelId,
        bytes32 indexed newModelId,
        address indexed model
    );
    event GateAdapterBound(address indexed gateAdapter);

    address public immutable deployer;
    address public gateAdapter;
    bool public uni7BridgeBound;
    bytes32 public activeModelId;

    mapping(bytes32 => address) private _models;
    bytes32[] private _modelHistory;

    constructor() {
        deployer = msg.sender;
    }

    /// @notice Resolve o endereço imutável do contrato IChatModel associado a modelId (inclusive históricos).
    function resolve(bytes32 modelId) external view returns (address model) {
        return _models[modelId];
    }

    /// @notice Retorna o modelId ativo e seu contrato IChatModel correspondente.
    function resolveActive() external view returns (bytes32 modelId, address model) {
        modelId = activeModelId;
        model = _models[modelId];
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
        _registerAppendOnly(modelId, model);
    }

    /// @notice Registra uma nova versão de modelo de forma append-only e avança activeModelId.
    /// @dev Restrito exclusivamente ao MetacognitiveGate vinculado.
    function registerModel(bytes32 modelId, address model) external {
        if (gateAdapter == address(0) || msg.sender != gateAdapter) revert Unauthorized();
        _registerAppendOnly(modelId, model);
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
        _registerAppendOnly(modelId, model);
    }

    function _registerAppendOnly(bytes32 modelId, address model) private {
        if (modelId == bytes32(0)) revert InvalidModelId();
        if (model == address(0)) revert ZeroModelAddress();
        if (_models[modelId] != address(0)) revert ModelAlreadyRegistered(modelId);

        bytes32 previous = activeModelId;
        _models[modelId] = model;
        _modelHistory.push(modelId);
        activeModelId = modelId;

        emit ModelRegistered(modelId, model);
        emit ActiveModelUpdated(previous, modelId, model);
    }
}
