// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title ModelRegistry
/// @notice Registro imutável, não atualizável (sem proxy) e estritamente append-only de `modelId` para endereço `IChatModel`.
/// @dev Após a vinculação única do contrato Arbitrum Stylus (`setStylusGate`), novas versões só podem ser registradas
///      via `registerVersion(bytes32,address)` pelo endereço `stylusGate`. Todas as entradas históricas são preservadas
///      para garantir que `replay(bytes,bytes32)` de versões anteriores continue determinístico.
contract ModelRegistry {
    error Unauthorized();
    error InvalidModelId();
    error ZeroModelAddress();
    error ZeroGateAddress();
    error StylusGateAlreadySet();
    error ModelAlreadyRegistered();

    event StylusGateBound(address indexed stylusGate);
    event ModelRegistered(bytes32 indexed modelId, address indexed model);
    event ModelVersionRegistered(
        bytes32 indexed modelId, address indexed model, uint256 indexed versionIndex, bytes32 previousActiveModelId
    );

    address public immutable deployer;
    address public stylusGate;
    bytes32 public activeModelId;

    mapping(bytes32 => address) private _models;
    bytes32[] private _versionHistory;

    constructor() {
        deployer = msg.sender;
    }

    /// @notice Vincula de forma definitiva e única o contrato Stylus autorizado a registrar novas versões.
    function setStylusGate(address gate) external {
        if (msg.sender != deployer) revert Unauthorized();
        if (gate == address(0)) revert ZeroGateAddress();
        if (stylusGate != address(0)) revert StylusGateAlreadySet();

        stylusGate = gate;
        emit StylusGateBound(gate);
    }

    /// @notice Resolve o endereço imutável do contrato `IChatModel` associado a `modelId`.
    function resolve(bytes32 modelId) external view returns (address model) {
        return _models[modelId];
    }

    /// @notice Resolve o endereço do modelo atualmente ativo.
    function resolveActive() external view returns (address model) {
        return _models[activeModelId];
    }

    /// @notice Retorna o total de versões registradas de forma append-only.
    function versionCount() external view returns (uint256) {
        return _versionHistory.length;
    }

    /// @notice Retorna o `modelId` registrado no índice histórico informado.
    function versionAt(uint256 index) external view returns (bytes32) {
        return _versionHistory[index];
    }

    /// @notice Registra uma nova versão de modelo de forma append-only; restrito exclusivamente ao contrato Stylus.
    function registerVersion(bytes32 modelId, address model) external {
        if (stylusGate == address(0) || msg.sender != stylusGate) revert Unauthorized();
        _appendModel(modelId, model);
    }

    /// @notice Registro inicial de bootstrap pelo deployer antes da vinculação definitiva do `stylusGate`.
    /// @dev Mantém compatibilidade com o Stage 0; após `setStylusGate`, chamadas diretas do deployer são bloqueadas.
    function setModel(bytes32 modelId, address model) external {
        if (msg.sender != deployer || stylusGate != address(0)) revert Unauthorized();
        _appendModel(modelId, model);
    }

    function _appendModel(bytes32 modelId, address model) private {
        if (modelId == bytes32(0)) revert InvalidModelId();
        if (model == address(0)) revert ZeroModelAddress();
        if (_models[modelId] != address(0)) revert ModelAlreadyRegistered();

        bytes32 previousActive = activeModelId;
        uint256 versionIndex = _versionHistory.length;

        _models[modelId] = model;
        _versionHistory.push(modelId);
        activeModelId = modelId;

        emit ModelRegistered(modelId, model);
        emit ModelVersionRegistered(modelId, model, versionIndex, previousActive);
    }
}
