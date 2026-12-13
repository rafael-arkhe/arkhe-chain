// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title ModelRegistry
/// @notice Registro append-only e imutável (sem proxy) de modelId para endereço de contrato IChatModel.
/// @dev Separa o ponteiro `activeModelId` do mapeamento imutável `modelId -> address`.
///      Uma vez configurado `metacognitiveGate`, apenas o `MetacognitiveGate` pode anexar novas versões
///      e avançar `activeModelId`, preservando todos os `modelId` históricos para `IChatModel.replay()`.
contract ModelRegistry {
    error Unauthorized();
    error InvalidModelId();
    error ZeroModelAddress();
    error ModelAlreadyRegistered(bytes32 modelId);
    error GateAlreadySet();
    error ZeroGateAddress();

    event ModelRegistered(bytes32 indexed modelId, address indexed model);
    event MetacognitiveGateSet(address indexed gate);
    event ActiveModelUpdated(
        bytes32 indexed previousModelId, bytes32 indexed newModelId, address indexed model
    );

    address public immutable deployer;
    address public metacognitiveGate;
    bytes32 public activeModelId;

    mapping(bytes32 => address) private _models;
    bytes32[] private _modelIds;

    constructor() {
        deployer = msg.sender;
    }

    /// @notice Resolve o endereço imutável do contrato IChatModel associado a `modelId`.
    function resolve(bytes32 modelId) external view returns (address model) {
        return _models[modelId];
    }

    /// @notice Resolve o endereço do contrato IChatModel atualmente ativo (`activeModelId`).
    function resolveActive() external view returns (address model) {
        return _models[activeModelId];
    }

    /// @notice Retorna a quantidade total de versões de modelo registradas (append-only).
    function modelCount() external view returns (uint256) {
        return _modelIds.length;
    }

    /// @notice Retorna o `modelId` registrado na posição `index`.
    function modelIdAt(uint256 index) external view returns (bytes32) {
        return _modelIds[index];
    }

    /// @notice Vincula uma única vez o contrato `MetacognitiveGate` autorizado a registrar novas versões.
    function setMetacognitiveGate(address gate) external {
        if (msg.sender != deployer) revert Unauthorized();
        if (metacognitiveGate != address(0)) revert GateAlreadySet();
        if (gate == address(0)) revert ZeroGateAddress();

        metacognitiveGate = gate;
        emit MetacognitiveGateSet(gate);
    }

    /// @notice Anexa uma nova versão de modelo e avança `activeModelId`; restrito ao `MetacognitiveGate`.
    function registerModel(bytes32 modelId, address model) external {
        if (metacognitiveGate == address(0) || msg.sender != metacognitiveGate) {
            revert Unauthorized();
        }
        _appendModel(modelId, model);
    }

    /// @notice Registro inicial de compatibilidade Stage 0; bloqueado após `setMetacognitiveGate`.
    function setModel(bytes32 modelId, address model) external {
        if (msg.sender != deployer || metacognitiveGate != address(0)) {
            revert Unauthorized();
        }
        _appendModel(modelId, model);
    }

    function _appendModel(bytes32 modelId, address model) private {
        if (modelId == bytes32(0)) revert InvalidModelId();
        if (model == address(0)) revert ZeroModelAddress();
        if (_models[modelId] != address(0)) revert ModelAlreadyRegistered(modelId);

        _models[modelId] = model;
        _modelIds.push(modelId);

        bytes32 previousModelId = activeModelId;
        activeModelId = modelId;

        emit ModelRegistered(modelId, model);
        emit ActiveModelUpdated(previousModelId, modelId, model);
    }
}
