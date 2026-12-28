// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title IModelVersionPromotionTarget
/// @notice Interface mínima implementada por `ModelVersionRegistry.sol` para registro e promoção
///         atômicos disparados exclusivamente pelo `Uni7BridgeReceiver`.
interface IModelVersionPromotionTarget {
    /// @notice Limiar de agência permitido para um modelo registrado no `ModelRegistry`.
    /// @dev Modelos open-weight são travados exclusivamente em `ADVISORY_ONLY` (sem mediação TEE executável).
    enum AgencyThreshold {
        UNSPECIFIED,
        ADVISORY_ONLY,
        GATED_EXECUTION
    }

    /// @notice Especificação imutável de proveniência, integridade e interface permitida para bundles de modelo.
    struct OpenWeightBundleSpec {
        bytes32 provenanceHash;
        bytes32 integrityHash;
        AgencyThreshold allowedInterface;
        bool isOpenWeight;
        bool configured;
    }

    /// @notice Classe de expressividade teórica (`ARCH-G1`) e marcador negativo (`OUT_OF_CLASS`, `ARCH-G2`).
    enum ExpressivityClass {
        UNSPECIFIED,
        TC0,
        TC0_SSM_LINEAR,
        NC1,
        HYBRID_EXPLICIT_STATE,
        OUT_OF_CLASS
    }

    error InvalidPreregCommitment();
    error ModelPreregCommitmentAlreadyBound(bytes32 modelId);
    error InvalidRefutationHash();
    error ModelAlreadyRefuted(bytes32 modelId);
    error InvalidProvenanceHash();
    error InvalidIntegrityHash();
    error OpenWeightRequiresAdvisoryOnly();
    error OpenWeightBundleAlreadyBound(bytes32 modelId);
    error OpenWeightSpecAlreadyBound(bytes32 modelId);
    error OpenWeightBundleRequired(bytes32 modelId);
    error MissingProvenanceOrIntegrity(bytes32 modelId);
    error InvalidExpressivityClass();
    error InvalidArchExpressivityDigest();
    error ModelExpressivityAlreadyBound(bytes32 modelId);

    event ModelAssuranceBundleHashBound(
        bytes32 indexed modelId, bytes32 indexed weightsHash, bytes32 indexed assuranceBundleHash
    );
    event ModelPreregCommitmentBound(bytes32 indexed modelId, bytes32 indexed preregHash);
    event ModelRefuted(bytes32 indexed modelId, bytes32 indexed refutationHash);
    event OpenWeightBundleBound(
        bytes32 indexed modelId,
        bytes32 indexed provenanceHash,
        bytes32 indexed integrityHash,
        AgencyThreshold allowedInterface,
        bool isOpenWeight
    );
    event ModelExpressivityBound(
        bytes32 indexed modelId, ExpressivityClass indexed expressivityClass, bytes32 indexed archExpressivityDigest
    );
    event RequireExpressivityBeforePromoteUpdated(bool required);

    function computeModelId(string calldata modelName, string calldata modelVersion) external pure returns (bytes32);

    function isModelRefuted(bytes32 modelId) external view returns (bool);

    function modelRefutationHash(bytes32 modelId) external view returns (bytes32);

    function openWeightBundleSpec(bytes32 modelId) external view returns (OpenWeightBundleSpec memory);

    function isOpenWeightAdvisoryOnly(bytes32 modelId) external view returns (bool);

    function requiresProvenanceAndIntegrityOnActivate(bytes32 modelId) external view returns (bool);

    function modelPreregHash(bytes32 modelId) external view returns (bytes32);

    function modelAssuranceBundleHash(bytes32 modelId) external view returns (bytes32);

    function assuranceBundleHashFor(bytes32 modelId, bytes32 weightsHash) external view returns (bytes32);

    function modelExpressivityClass(bytes32 modelId) external view returns (ExpressivityClass);

    function modelArchExpressivityDigest(bytes32 modelId) external view returns (bytes32);

    function bindModelExpressivity(bytes32 modelId, ExpressivityClass expressivityClass, bytes32 archExpressivityDigest)
        external;

    function setRequireExpressivityBeforePromote(bool required) external;

    function refuteModel(bytes32 modelId, bytes32 refutationHash) external;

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
