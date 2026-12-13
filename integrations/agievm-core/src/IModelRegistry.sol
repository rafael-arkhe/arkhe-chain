// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title IModelRegistry
/// @notice Interface modular de resolução de modelId para endereço de contrato IChatModel.
interface IModelRegistry {
    function resolve(bytes32 modelId) external view returns (address model);
}
