// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title IModelVersionPromotionTarget
/// @notice Interface mínima implementada por `ModelVersionRegistry.sol` para registro e promoção
///         atômicos disparados exclusivamente pelo `Uni7BridgeReceiver`.
interface IModelVersionPromotionTarget {
    error InvalidPreregCommitment();
    error ModelPreregCommitmentAlreadyBound(bytes32 modelId);

    event ModelAssuranceBundleHashBound(
        bytes32 indexed modelId, bytes32 indexed weightsHash, bytes32 indexed assuranceBundleHash
    );
    event ModelPreregCommitmentBound(bytes32 indexed modelId, bytes32 indexed preregHash);

    function computeModelId(string calldata modelName, string calldata modelVersion) external pure returns (bytes32);

    function modelPreregHash(bytes32 modelId) external view returns (bytes32);

    function modelAssuranceBundleHash(bytes32 modelId) external view returns (bytes32);

    function assuranceBundleHashFor(bytes32 modelId, bytes32 weightsHash) external view returns (bytes32);

    function registerModel(bytes32 modelId, address model, bytes32 preregHash) external;

    function registerModelVersion(
        string calldata modelName,
        string calldata modelVersion,
        address modelAddress,
        bytes32 preregHash
    ) external returns (bytes32 modelId);

    function recordAndPromoteFromBridge(
        string calldata modelName,
        string calldata modelVersion,
        address modelAddress,
        bool pinVersion
    ) external returns (bytes32 modelId);

    function promote(string calldata modelName, string calldata modelVersion) external;

    function promoteWithAssurance(
        string calldata modelName,
        string calldata modelVersion,
        bytes32 weightsHash,
        bytes32 assuranceBundleHash
    ) external;
}
