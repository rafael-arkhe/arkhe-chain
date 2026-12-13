// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title ModelRegistry
/// @notice Contrato base imutável (sem proxy e sem mutação pós-deploy) herdado pelo ActionGate.
/// @dev Fixa os mapeamentos modelId -> endereço de contrato IChatModel no construtor.
abstract contract ModelRegistry {
    error ModelListLengthMismatch();
    error InvalidModelId();
    error ZeroModelAddress();
    error DuplicateModelId(bytes32 modelId);

    event ModelRegistered(bytes32 indexed modelId, address indexed model);

    mapping(bytes32 => address) private _models;

    constructor(bytes32[] memory modelIds, address[] memory modelAddresses) {
        uint256 count = modelIds.length;
        if (count != modelAddresses.length) {
            revert ModelListLengthMismatch();
        }

        for (uint256 i = 0; i < count; ++i) {
            bytes32 modelId = modelIds[i];
            address modelAddr = modelAddresses[i];

            // Validação fail-closed intencional durante o construtor (lista limitada no deploy).
            // forge-lint: disable-next-line(require-revert-in-loop)
            if (modelId == bytes32(0)) revert InvalidModelId();
            // forge-lint: disable-next-line(require-revert-in-loop)
            if (modelAddr == address(0)) revert ZeroModelAddress();
            // forge-lint: disable-next-line(require-revert-in-loop)
            if (_models[modelId] != address(0)) revert DuplicateModelId(modelId);

            _models[modelId] = modelAddr;
            emit ModelRegistered(modelId, modelAddr);
        }
    }

    /// @notice Resolve o endereço imutável do contrato IChatModel associado a modelId.
    function resolve(bytes32 modelId) public view returns (address model) {
        return _models[modelId];
    }

    /// @notice Consulta interna do endereço imutável associado a modelId.
    function _resolveModel(bytes32 modelId) internal view returns (address model) {
        return _models[modelId];
    }
}
