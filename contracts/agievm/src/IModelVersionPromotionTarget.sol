// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title IModelVersionPromotionTarget
/// @notice Interface mínima implementada por `ModelVersionRegistry.sol` para registro e promoção
///         atômicos disparados exclusivamente pelo `Uni7BridgeReceiver`.
interface IModelVersionPromotionTarget {
    function computeModelId(string calldata modelName, string calldata modelVersion)
        external
        pure
        returns (bytes32);

    function recordAndPromoteFromBridge(
        string calldata modelName,
        string calldata modelVersion,
        address modelAddress,
        bool pinVersion
    ) external returns (bytes32 modelId);

    function promote(string calldata modelName, string calldata modelVersion) external;
}
