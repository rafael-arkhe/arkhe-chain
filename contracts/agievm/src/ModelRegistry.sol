// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title ModelRegistry
/// @notice Registro imutável (sem proxy) de modelId para endereço de contrato IChatModel no Stage 0.
/// @dev Controle de acesso restrito ao deployer no Stage 0.
contract ModelRegistry {
    error Unauthorized();
    error InvalidModelId();
    error ZeroModelAddress();

    event ModelRegistered(bytes32 indexed modelId, address indexed model);

    address public immutable deployer;
    mapping(bytes32 => address) private _models;

    constructor() {
        deployer = msg.sender;
    }

    /// @notice Resolve o endereço do contrato IChatModel associado a modelId.
    function resolve(bytes32 modelId) external view returns (address model) {
        return _models[modelId];
    }

    /// @notice Associa modelId a um contrato de modelo; restrito ao deployer no Stage 0.
    function setModel(bytes32 modelId, address model) external {
        if (msg.sender != deployer) revert Unauthorized();
        if (modelId == bytes32(0)) revert InvalidModelId();
        if (model == address(0)) revert ZeroModelAddress();

        _models[modelId] = model;
        emit ModelRegistered(modelId, model);
    }
}
