// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IModelRegistry} from "./IModelRegistry.sol";

/// @title ModelRegistry
/// @notice Registro imutável (sem proxy e sem ganchos de atualização) de modelId para endereço IChatModel no Stage 0.
/// @dev Cada entrada modelId -> address é gravada uma única vez (write-once) pelo deployer.
contract ModelRegistry is IModelRegistry {
    error Unauthorized();
    error InvalidModelId();
    error ZeroModelAddress();
    error ModelAlreadyRegistered();

    event ModelRegistered(bytes32 indexed modelId, address indexed model);

    address public immutable deployer;
    mapping(bytes32 => address) private _models;

    constructor() {
        deployer = msg.sender;
    }

    /// @inheritdoc IModelRegistry
    function resolve(bytes32 modelId) external view override returns (address model) {
        return _models[modelId];
    }

    /// @notice Registra um mapeamento imutável modelId -> contrato de modelo; restrito ao deployer.
    /// @dev Falha fechada com ModelAlreadyRegistered se o modelId já estiver registrado.
    function registerModel(bytes32 modelId, address model) external {
        if (msg.sender != deployer) revert Unauthorized();
        if (modelId == bytes32(0)) revert InvalidModelId();
        if (model == address(0)) revert ZeroModelAddress();
        if (_models[modelId] != address(0)) revert ModelAlreadyRegistered();

        _models[modelId] = model;
        emit ModelRegistered(modelId, model);
    }
}
