// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IModelVersionPromotionTarget} from "./IModelVersionPromotionTarget.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title ModelRegistry
/// @notice Registro canônico append-only e imutável (sem proxy) de modelos e versões exatas
///         (`modelId` e `(modelName, modelVersion)`), consolidando `ModelVersionRegistry` e o
///         ciclo de vida de esquemas de prova sob governança única no hub AGIEVM.
/// @dev Preserva todos os mapeamentos históricos `modelId -> address` para que `replay(bytes,bytes32)`
///      permaneça verificável após rotações de `activeModelId` ou depreciação/revogação de esquemas.
///      Rejeita aliases mutáveis ("latest", "current", "stable", "prod", "production", "default",
///      "canary", "staging", "head", "main") na resolução por versão exata.
contract ModelRegistry is IModelVersionPromotionTarget {
    enum ProofSchemeStatus {
        UNREGISTERED,
        ACTIVE,
        DEPRECATED,
        REVOKED
    }

    /// @notice Interface operacional permitida para modelos registrados (fronteira AgencyThreshold).
    enum AllowedInterface {
        UNSPECIFIED,
        EPISTEMIC_ONLY,
        INFRASTRUCTURAL_WITH_TEE
    }

    /// @notice Especificação on-chain de governança para modelos open-weight.
    struct OpenWeightSpec {
        bool isOpenWeight;
        AllowedInterface allowedInterface;
        bytes32 weightsHash;
    }

    enum ExpressivityClass {
        UNSPECIFIED,
        TC0,
        TC0_SSM_LINEAR,
        NC1,
        HYBRID_EXPLICIT_STATE,
        OUT_OF_CLASS
    }

    struct ProofSchemePolicy {
        ProofSchemeStatus status;
        uint64 sunsetTimestamp;
        bool requiresTeeCoAttestation;
    }

    struct VersionRecord {
        string modelName;
        string modelVersion;
        bytes32 proofSchemeId;
        bool registered;
        bool pinned;
        bool promoted;
    }

    error Unauthorized();
    error ZeroAddress();
    error InvalidModelId();
    error ZeroModelAddress();
    error ZeroGateAdapter();
    error GateAdapterAlreadySet();
    error GateAlreadySet();
    error StylusGateAlreadySet();
    error Uni7BridgeAlreadyBound();
    error ModelAlreadyRegistered(bytes32 modelId);
    error ModelNotRegistered(bytes32 modelId);
    error ModelProofSchemeAlreadyBound(bytes32 modelId);
    error InvalidProofSchemeId();
    error InvalidProofScheme();
    error Bn254RequiresTeeCoAttestation();
    error ProofSchemeAlreadyRegistered(bytes32 schemeId);
    error ProofSchemeNotActive(bytes32 schemeId);
    error InvalidProofSchemeTransition(bytes32 schemeId, ProofSchemeStatus currentStatus);
    error EmptyModelName();
    error InvalidModelVersion(string version);
    error ModelVersionNotRegistered(string modelName, string modelVersion);
    error ModelVersionNotPinned(string modelName, string modelVersion);
    error ModelAddressMismatch(bytes32 modelId, address expected, address actual);
    error InvalidWeightsHash();
    error ModelWeightsHashAlreadyBound(bytes32 modelId);
    error ModelWeightsHashNotBound(bytes32 modelId);
    error ModelWeightsHashMismatch(bytes32 modelId, bytes32 expected, bytes32 actual);
    error InvalidAssuranceBundleHash();
    error ModelAssuranceBundleHashAlreadyBound(bytes32 modelId);
    error InvalidExpressivityClass();
    error ModelExpressivityAlreadyBound(bytes32 modelId);

    event StylusGateBound(address indexed stylusGate);
    event MetacognitiveGateBound(address indexed gate);
    event Uni7BridgeReceiverBound(address indexed previousGate, address indexed bridgeReceiver);
    event ModelRegistered(bytes32 indexed modelId, address indexed model);
    event ModelProofSchemeBound(bytes32 indexed modelId, bytes32 indexed proofSchemeId);
    event ProofSchemeRegistered(bytes32 indexed schemeId, bool requiresDualFactor);
    event ProofSchemeStatusUpdated(
        bytes32 indexed schemeId, ProofSchemeStatus previousStatus, ProofSchemeStatus newStatus
    );
    event ActiveModelUpdated(bytes32 indexed previousModelId, bytes32 indexed newModelId, address indexed model);
    event GateAdapterBound(address indexed gateAdapter);
    event ProofSchemePolicyUpdated(
        bytes32 indexed proofSchemeId, ProofSchemeStatus status, uint64 sunsetTimestamp, bool requiresTeeCoAttestation
    );
    event ProofSchemeDeprecated(bytes32 indexed proofSchemeId);
    event ProofSchemeRevoked(bytes32 indexed proofSchemeId);
    event ModelVersionRegistered(
        bytes32 indexed modelId, string modelName, string modelVersion, address indexed modelAddress
    );
    event ModelVersionPinned(
        bytes32 indexed modelId, string modelName, string modelVersion, address indexed modelAddress
    );
    event ModelVersionUnpinned(string modelName, string previousPinnedVersion);
    event ModelVersionPromoted(
        bytes32 indexed modelId, string modelName, string modelVersion, address indexed modelAddress
    );
    event ModelWeightsHashBound(bytes32 indexed modelId, bytes32 indexed weightsHash);
    event RequireAssuranceBundleBeforePromoteUpdated(bool required);
    event RequireProvenanceAndIntegrityOnActivateUpdated(bool required);
    event OpenWeightSpecBound(
        bytes32 indexed modelId, bool isOpenWeight, AllowedInterface allowedInterface, bytes32 weightsHash
    );
    event ModelExpressivityBound(
        bytes32 indexed modelId, ExpressivityClass indexed expressivityClass, bytes32 indexed archExpressivityDigest
    );
    event RequireExpressivityBeforePromoteUpdated(bool required);

    bytes32 public constant PROOF_SCHEME_BN254_GROTH16_TEE_V1 = keccak256("PROOF_SCHEME_BN254_GROTH16_TEE_V1");

    address public immutable deployer;
    address public gateAdapter;
    bool public uni7BridgeBound;
    bool public requirePinBeforePromote;
    bool public requireAssuranceBundleBeforePromote;
    bool public requireProvenanceAndIntegrityOnActivate;
    bool public requireExpressivityBeforePromote;
    bool public requireArchExpressivityDigestBeforePromote;
    bytes32 public activeModelId;

    mapping(bytes32 => address) private _models;
    bytes32[] private _modelHistory;
    mapping(bytes32 => ProofSchemePolicy) private _proofSchemePolicies;
    mapping(bytes32 => bytes32) private _modelProofSchemes;
    mapping(bytes32 => bool) private _proofSchemeRequiresDualFactor;

    // Estado consolidado de versionamento exato `(modelName, modelVersion)` (antigo ModelVersionRegistry).
    mapping(bytes32 => VersionRecord) private _versionRecords;
    mapping(bytes32 => string) private _activeVersionByNameHash;
    mapping(bytes32 => string) private _pinnedVersionByNameHash;
    mapping(bytes32 => string[]) private _versionHistoryByNameHash;
    mapping(bytes32 => bytes32) private _modelWeightsHashes;
    mapping(bytes32 => bytes32) private _modelPreregHashes;
    mapping(bytes32 => bytes32) private _modelRefutationHashes;
    mapping(bytes32 => bytes32) private _modelAssuranceBundleHashes;
    mapping(bytes32 => bytes32) private _assuranceBundleByModelAndWeights;
    mapping(bytes32 => OpenWeightBundleSpec) private _openWeightBundleSpecs;
    mapping(bytes32 => ExpressivityClass) private _modelExpressivityClass;
    mapping(bytes32 => bytes32) private _modelArchExpressivityDigests;

    constructor() {
        deployer = msg.sender;
    }

    modifier onlyGovernance() {
        if (msg.sender != deployer) revert Unauthorized();
        _;
    }

    modifier onlyGateAdapter() {
        if (gateAdapter == address(0) || msg.sender != gateAdapter) revert Unauthorized();
        _;
    }

    /// @notice Resolve o endereço imutável do contrato IChatModel associado a modelId (inclusive históricos).
    function resolve(bytes32 modelId) external view returns (address model) {
        return _models[modelId];
    }

    /// @notice Resolve versão exata `(modelName, modelVersion)` rejeitando aliases mutáveis.
    function resolveVersion(string calldata modelName, string calldata modelVersion)
        external
        view
        returns (address modelAddr, string memory resolvedVersion, bool pinned)
    {
        if (bytes(modelName).length == 0 || isAlias(modelVersion)) {
            return (address(0), "", false);
        }
        bytes32 modelId = computeModelId(modelName, modelVersion);
        VersionRecord storage record = _versionRecords[modelId];
        if (!record.registered) {
            return (address(0), "", false);
        }
        bytes32 nameHash = keccak256(bytes(modelName));
        string storage pinnedVer = _pinnedVersionByNameHash[nameHash];
        if (bytes(pinnedVer).length > 0 && keccak256(bytes(pinnedVer)) != keccak256(bytes(modelVersion))) {
            return (address(0), "", false);
        }
        return (_models[modelId], record.modelVersion, record.pinned);
    }

    /// @notice Calcula o `modelId` canônico a partir de `modelName` e `modelVersion` exatos.
    function computeModelId(string calldata modelName, string calldata modelVersion)
        public
        pure
        override
        returns (bytes32)
    {
        return keccak256(abi.encode(modelName, modelVersion));
    }

    /// @notice Retorna verdadeiro se `version` for vazio ou um alias mutável proibido.
    function isAlias(string calldata version) public pure returns (bool) {
        bytes memory b = bytes(version);
        if (b.length == 0) return true;
        bytes32 h = keccak256(_toLowerAscii(b));
        return h == keccak256("latest") || h == keccak256("current") || h == keccak256("stable")
            || h == keccak256("prod") || h == keccak256("production") || h == keccak256("default")
            || h == keccak256("canary") || h == keccak256("staging") || h == keccak256("head") || h == keccak256("main");
    }

    function _toLowerAscii(bytes memory input) private pure returns (bytes memory output) {
        output = new bytes(input.length);
        for (uint256 i = 0; i < input.length; i++) {
            bytes1 c = input[i];
            if (c >= 0x41 && c <= 0x5A) {
                output[i] = bytes1(uint8(c) + 32);
            } else {
                output[i] = c;
            }
        }
    }

    /// @notice Retorna a política vigente de um esquema de prova.
    function getProofSchemePolicy(bytes32 proofSchemeId) external view returns (ProofSchemePolicy memory) {
        return _proofSchemePolicies[proofSchemeId];
    }

    /// @notice Retorna o `proofSchemeId` vinculado a `modelId` (ou `bytes32(0)` se não vinculado).
    function modelProofScheme(bytes32 modelId) external view returns (bytes32) {
        return _modelProofSchemes[modelId];
    }

    /// @notice Retorna a especificação open-weight (`OpenWeightSpec`) derivada diretamente
    ///         da fonte única `_openWeightBundleSpecs` + `_modelWeightsHashes`.
    function openWeightSpec(bytes32 modelId) external view returns (OpenWeightSpec memory) {
        OpenWeightBundleSpec storage spec = _openWeightBundleSpecs[modelId];
        bytes32 weightsHash = spec.integrityHash != bytes32(0) ? spec.integrityHash : _modelWeightsHashes[modelId];
        if (!spec.configured) {
            return OpenWeightSpec({
                isOpenWeight: false, allowedInterface: AllowedInterface.UNSPECIFIED, weightsHash: weightsHash
            });
        }
        AllowedInterface iface = spec.allowedInterface == AgencyThreshold.ADVISORY_ONLY
            ? AllowedInterface.EPISTEMIC_ONLY
            : (spec.allowedInterface == AgencyThreshold.GATED_EXECUTION
                    ? AllowedInterface.INFRASTRUCTURAL_WITH_TEE
                    : AllowedInterface.UNSPECIFIED);
        return OpenWeightSpec({isOpenWeight: spec.isOpenWeight, allowedInterface: iface, weightsHash: weightsHash});
    }

    /// @notice Adaptador estrito e imutável sobre `_openWeightBundleSpecs` + `_modelWeightsHashes`.
    /// @dev Rejeita `weightsHash == bytes32(0)`, sobrescritas (`OpenWeightSpecAlreadyBound`) e
    ///      qualquer tentativa de elevar modelo `isOpenWeight == true` fora de `EPISTEMIC_ONLY`.
    function setOpenWeightSpec(
        bytes32 modelId,
        bool isOpenWeight,
        AllowedInterface allowedInterface,
        bytes32 weightsHash
    ) external onlyGovernance {
        if (_models[modelId] == address(0)) revert ModelNotRegistered(modelId);
        if (weightsHash == bytes32(0)) revert InvalidWeightsHash();
        if (_openWeightBundleSpecs[modelId].configured) revert OpenWeightSpecAlreadyBound(modelId);

        AgencyThreshold threshold;
        if (allowedInterface == AllowedInterface.EPISTEMIC_ONLY) {
            threshold = AgencyThreshold.ADVISORY_ONLY;
        } else if (allowedInterface == AllowedInterface.INFRASTRUCTURAL_WITH_TEE) {
            threshold = AgencyThreshold.GATED_EXECUTION;
        } else {
            revert OpenWeightRequiresAdvisoryOnly();
        }
        if (isOpenWeight && threshold != AgencyThreshold.ADVISORY_ONLY) {
            revert OpenWeightRequiresAdvisoryOnly();
        }

        bytes32 existingWeights = _modelWeightsHashes[modelId];
        if (existingWeights == bytes32(0)) {
            _modelWeightsHashes[modelId] = weightsHash;
            emit ModelWeightsHashBound(modelId, weightsHash);
        } else if (existingWeights != weightsHash) {
            revert ModelWeightsHashMismatch(modelId, existingWeights, weightsHash);
        }

        bytes32 derivedProvenanceHash = keccak256(abi.encode("ow-g1:legacy-spec", modelId, weightsHash));
        _openWeightBundleSpecs[modelId] = OpenWeightBundleSpec({
            provenanceHash: derivedProvenanceHash,
            integrityHash: weightsHash,
            allowedInterface: threshold,
            isOpenWeight: isOpenWeight,
            configured: true
        });
        emit OpenWeightBundleBound(modelId, derivedProvenanceHash, weightsHash, threshold, isOpenWeight);
        emit OpenWeightSpecBound(modelId, isOpenWeight, allowedInterface, weightsHash);
    }

    /// @notice Avalia em modo fail-closed se `proofSchemeId` está ativo, não expirado e se exige TEE.
    function evaluateProofScheme(bytes32 proofSchemeId)
        public
        view
        returns (bool active, bytes32 reasonCode, bool requiresTee)
    {
        ProofSchemePolicy memory policy = _proofSchemePolicies[proofSchemeId];
        if (policy.status == ProofSchemeStatus.UNREGISTERED) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME, true);
        }
        if (policy.status == ProofSchemeStatus.DEPRECATED || policy.status == ProofSchemeStatus.REVOKED) {
            return (false, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME, policy.requiresTeeCoAttestation);
        }
        if (policy.sunsetTimestamp != 0 && block.timestamp >= policy.sunsetTimestamp) {
            return (false, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME, policy.requiresTeeCoAttestation);
        }
        return (true, ReasonCodes.APPROVED, policy.requiresTeeCoAttestation);
    }

    /// @notice Configura a política de um esquema de prova (status, `sunsetTimestamp`, `requiresTeeCoAttestation`).
    function setProofSchemePolicy(
        bytes32 proofSchemeId,
        ProofSchemeStatus status,
        uint64 sunsetTimestamp,
        bool requiresTeeCoAttestation
    ) external onlyGovernance {
        if (proofSchemeId == bytes32(0) || status == ProofSchemeStatus.UNREGISTERED) {
            revert InvalidProofScheme();
        }
        if (
            (proofSchemeId == ReasonCodes.PROOF_SCHEME_BN254_GROTH16
                    || proofSchemeId == ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1) && !requiresTeeCoAttestation
        ) {
            revert Bn254RequiresTeeCoAttestation();
        }
        ProofSchemeStatus previous = _proofSchemePolicies[proofSchemeId].status;
        _proofSchemePolicies[proofSchemeId] = ProofSchemePolicy({
            status: status, sunsetTimestamp: sunsetTimestamp, requiresTeeCoAttestation: requiresTeeCoAttestation
        });
        _proofSchemeRequiresDualFactor[proofSchemeId] = requiresTeeCoAttestation;
        emit ProofSchemePolicyUpdated(proofSchemeId, status, sunsetTimestamp, requiresTeeCoAttestation);
        emit ProofSchemeStatusUpdated(proofSchemeId, previous, status);
    }

    /// @notice Registra um novo esquema de prova em estado `ACTIVE` sob controle de governança.
    function registerProofScheme(bytes32 schemeId, bool requiresDualFactor) external onlyGovernance {
        if (schemeId == bytes32(0)) revert InvalidProofSchemeId();
        if (_proofSchemePolicies[schemeId].status != ProofSchemeStatus.UNREGISTERED) {
            revert ProofSchemeAlreadyRegistered(schemeId);
        }
        if (
            (schemeId == ReasonCodes.PROOF_SCHEME_BN254_GROTH16
                    || schemeId == ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1) && !requiresDualFactor
        ) {
            revert Bn254RequiresTeeCoAttestation();
        }

        _proofSchemePolicies[schemeId] = ProofSchemePolicy({
            status: ProofSchemeStatus.ACTIVE, sunsetTimestamp: 0, requiresTeeCoAttestation: requiresDualFactor
        });
        _proofSchemeRequiresDualFactor[schemeId] = requiresDualFactor;

        emit ProofSchemeRegistered(schemeId, requiresDualFactor);
        emit ProofSchemePolicyUpdated(schemeId, ProofSchemeStatus.ACTIVE, 0, requiresDualFactor);
        emit ProofSchemeStatusUpdated(schemeId, ProofSchemeStatus.UNREGISTERED, ProofSchemeStatus.ACTIVE);
    }

    /// @notice Deprecia imediatamente um esquema de prova sem alterar os mapeamentos históricos `resolve(modelId)`.
    function deprecateProofScheme(bytes32 proofSchemeId) external onlyGovernance {
        ProofSchemePolicy storage policy = _proofSchemePolicies[proofSchemeId];
        ProofSchemeStatus current = policy.status;
        if (proofSchemeId == bytes32(0) || current != ProofSchemeStatus.ACTIVE) {
            revert InvalidProofSchemeTransition(proofSchemeId, current);
        }
        policy.status = ProofSchemeStatus.DEPRECATED;
        emit ProofSchemeDeprecated(proofSchemeId);
        emit ProofSchemePolicyUpdated(
            proofSchemeId, policy.status, policy.sunsetTimestamp, policy.requiresTeeCoAttestation
        );
        emit ProofSchemeStatusUpdated(proofSchemeId, current, ProofSchemeStatus.DEPRECATED);
    }

    /// @notice Revoga definitivamente um esquema de prova (`ACTIVE` ou `DEPRECATED`).
    function revokeProofScheme(bytes32 proofSchemeId) external onlyGovernance {
        ProofSchemePolicy storage policy = _proofSchemePolicies[proofSchemeId];
        ProofSchemeStatus current = policy.status;
        if (
            proofSchemeId == bytes32(0)
                || (current != ProofSchemeStatus.ACTIVE && current != ProofSchemeStatus.DEPRECATED)
        ) {
            revert InvalidProofSchemeTransition(proofSchemeId, current);
        }

        policy.status = ProofSchemeStatus.REVOKED;
        emit ProofSchemeRevoked(proofSchemeId);
        emit ProofSchemePolicyUpdated(
            proofSchemeId, policy.status, policy.sunsetTimestamp, policy.requiresTeeCoAttestation
        );
        emit ProofSchemeStatusUpdated(proofSchemeId, current, ProofSchemeStatus.REVOKED);
    }

    /// @notice Vincula um `modelId` já registrado a um `proofSchemeId` ativo.
    function bindModelProofScheme(bytes32 modelId, bytes32 proofSchemeId) external onlyGovernance {
        if (_models[modelId] == address(0)) revert ModelNotRegistered(modelId);
        if (_modelProofSchemes[modelId] != bytes32(0)) revert ModelProofSchemeAlreadyBound(modelId);
        if (proofSchemeId == bytes32(0)) revert InvalidProofScheme();
        (bool active,,) = evaluateProofScheme(proofSchemeId);
        if (!active) revert InvalidProofScheme();
        _modelProofSchemes[modelId] = proofSchemeId;
        if (_versionRecords[modelId].registered) {
            _versionRecords[modelId].proofSchemeId = proofSchemeId;
        }
        emit ModelProofSchemeBound(modelId, proofSchemeId);
    }

    /// @notice Vincula imutavelmente o hash canônico de pesos (`weightsHash`) a um `modelId` registrado.
    /// @dev Utilizado na Fase 0 do BitLLM para comparar o campo `weights` (*claim, not a proof*) contra o registro canônico.
    function bindModelWeightsHash(bytes32 modelId, bytes32 weightsHash) external onlyGovernance {
        if (_models[modelId] == address(0)) revert ModelNotRegistered(modelId);
        if (weightsHash == bytes32(0)) revert InvalidWeightsHash();
        if (_modelWeightsHashes[modelId] != bytes32(0)) revert ModelWeightsHashAlreadyBound(modelId);
        _modelWeightsHashes[modelId] = weightsHash;
        emit ModelWeightsHashBound(modelId, weightsHash);
    }

    /// @notice Vincula de forma append-only e imutável o `assuranceBundleHash` F6 ao par `(modelId, weightsHash)`.
    /// @dev Exige que o modelo esteja registrado e que `weightsHash` coincida com o hash canônico previamente vinculado.
    function bindModelAssuranceBundleHash(bytes32 modelId, bytes32 weightsHash, bytes32 assuranceBundleHash)
        external
        onlyGovernance
    {
        if (_models[modelId] == address(0)) revert ModelNotRegistered(modelId);
        if (weightsHash == bytes32(0)) revert InvalidWeightsHash();
        if (assuranceBundleHash == bytes32(0)) revert InvalidAssuranceBundleHash();
        bytes32 canonicalWeights = _modelWeightsHashes[modelId];
        if (canonicalWeights == bytes32(0)) revert ModelWeightsHashNotBound(modelId);
        if (canonicalWeights != weightsHash) {
            revert ModelWeightsHashMismatch(modelId, canonicalWeights, weightsHash);
        }
        if (_modelAssuranceBundleHashes[modelId] != bytes32(0)) {
            revert ModelAssuranceBundleHashAlreadyBound(modelId);
        }
        _bindModelAssuranceBundleHash(modelId, weightsHash, assuranceBundleHash);
    }

    /// @notice Vincula de forma append-only e imutável a classe de expressividade (`ARCH-G1`)
    ///         e o digest arquitetural (`ARCH-G1` + `ARCH-G2` / `OUT_OF_CLASS`) a um `modelId` registrado.
    function bindModelExpressivity(bytes32 modelId, ExpressivityClass expressivityClass, bytes32 archExpressivityDigest)
        external
        onlyGovernance
    {
        if (_models[modelId] == address(0)) revert ModelNotRegistered(modelId);
        _bindModelExpressivity(modelId, expressivityClass, archExpressivityDigest, false);
    }

    /// @notice Retorna o hash canônico de pesos (`weightsHash`) registrado para `modelId` (ou `bytes32(0)` se ausente).
    function modelWeightsHash(bytes32 modelId) external view returns (bytes32) {
        return _modelWeightsHashes[modelId];
    }

    /// @notice Retorna a classe de expressividade teórica (`ARCH-G1`) registrada para `modelId`.
    function modelExpressivityClass(bytes32 modelId) external view returns (ExpressivityClass) {
        return _modelExpressivityClass[modelId];
    }

    /// @inheritdoc IModelVersionPromotionTarget
    function isModelRefuted(bytes32 modelId) external view override returns (bool) {
        return _modelRefutationHashes[modelId] != bytes32(0);
    }

    /// @inheritdoc IModelVersionPromotionTarget
    function modelRefutationHash(bytes32 modelId) external view override returns (bytes32) {
        return _modelRefutationHashes[modelId];
    }

    /// @inheritdoc IModelVersionPromotionTarget
    function openWeightBundleSpec(bytes32 modelId) external view override returns (OpenWeightBundleSpec memory) {
        return _openWeightBundleSpecs[modelId];
    }

    /// @inheritdoc IModelVersionPromotionTarget
    function isOpenWeightAdvisoryOnly(bytes32 modelId) external view override returns (bool) {
        OpenWeightBundleSpec storage spec = _openWeightBundleSpecs[modelId];
        return spec.configured && (spec.isOpenWeight || spec.allowedInterface == AgencyThreshold.ADVISORY_ONLY);
    }

    /// @inheritdoc IModelVersionPromotionTarget
    function requiresProvenanceAndIntegrityOnActivate(bytes32 modelId) public view override returns (bool) {
        return requireProvenanceAndIntegrityOnActivate || _openWeightBundleSpecs[modelId].isOpenWeight
            || _modelWeightsHashes[modelId] != bytes32(0);
    }

    /// @notice Exige `provenanceHash` e `integrityHash` não nulos na ativação/promoção de qualquer modelo.
    function setRequireProvenanceAndIntegrityOnActivate(bool required) external onlyGovernance {
        requireProvenanceAndIntegrityOnActivate = required;
        emit RequireProvenanceAndIntegrityOnActivateUpdated(required);
    }

    /// @notice Registra de forma append-only um modelo *open-weight* com `provenanceHash`, `integrityHash`
    ///         e trava obrigatória `AgencyThreshold.ADVISORY_ONLY` (sem mediação TEE executável).
    /// @dev Não promove o modelo para `activeModelId`; qualquer tentativa de efeito no `ActionGate` é rejeitada.
    function registerOpenWeightModel(
        bytes32 modelId,
        address model,
        bytes32 provenanceHash,
        bytes32 integrityHash,
        AgencyThreshold allowedInterface
    ) external onlyGovernance {
        if (provenanceHash == bytes32(0)) revert InvalidProvenanceHash();
        if (integrityHash == bytes32(0)) revert InvalidIntegrityHash();
        if (allowedInterface != AgencyThreshold.ADVISORY_ONLY) revert OpenWeightRequiresAdvisoryOnly();

        _registerAppendOnly(modelId, model, bytes32(0), bytes32(0), false, false);
        _modelWeightsHashes[modelId] = integrityHash;
        emit ModelWeightsHashBound(modelId, integrityHash);

        _openWeightBundleSpecs[modelId] = OpenWeightBundleSpec({
            provenanceHash: provenanceHash,
            integrityHash: integrityHash,
            allowedInterface: AgencyThreshold.ADVISORY_ONLY,
            isOpenWeight: true,
            configured: true
        });
        emit OpenWeightBundleBound(modelId, provenanceHash, integrityHash, AgencyThreshold.ADVISORY_ONLY, true);
    }

    /// @notice Vincula imutavelmente `provenanceHash`, `integrityHash` e `allowedInterface` a um `modelId` registrado.
    /// @dev Modelos `isOpenWeight == true` só podem ser vinculados com `allowedInterface == AgencyThreshold.ADVISORY_ONLY`.
    function bindOpenWeightBundleSpec(
        bytes32 modelId,
        bytes32 provenanceHash,
        bytes32 integrityHash,
        AgencyThreshold allowedInterface,
        bool isOpenWeight
    ) external onlyGovernance {
        if (_models[modelId] == address(0)) revert ModelNotRegistered(modelId);
        if (provenanceHash == bytes32(0)) revert InvalidProvenanceHash();
        if (integrityHash == bytes32(0)) revert InvalidIntegrityHash();
        if (allowedInterface == AgencyThreshold.UNSPECIFIED) revert OpenWeightRequiresAdvisoryOnly();
        if (isOpenWeight && allowedInterface != AgencyThreshold.ADVISORY_ONLY) {
            revert OpenWeightRequiresAdvisoryOnly();
        }
        if (_openWeightBundleSpecs[modelId].configured) revert OpenWeightBundleAlreadyBound(modelId);

        bytes32 existingWeights = _modelWeightsHashes[modelId];
        if (existingWeights == bytes32(0)) {
            _modelWeightsHashes[modelId] = integrityHash;
            emit ModelWeightsHashBound(modelId, integrityHash);
        } else if (existingWeights != integrityHash) {
            revert ModelWeightsHashMismatch(modelId, existingWeights, integrityHash);
        }

        _openWeightBundleSpecs[modelId] = OpenWeightBundleSpec({
            provenanceHash: provenanceHash,
            integrityHash: integrityHash,
            allowedInterface: allowedInterface,
            isOpenWeight: isOpenWeight,
            configured: true
        });
        emit OpenWeightBundleBound(modelId, provenanceHash, integrityHash, allowedInterface, isOpenWeight);
    }

    /// @notice Marca de forma append-only e irreversível um `modelId` registrado como refutado,
    ///         vinculando o digest de evidência `refutationHash` e preservando `resolve(modelId)`
    ///         para verificação histórica via `IChatModel.replay()`.
    /// @inheritdoc IModelVersionPromotionTarget
    function refuteModel(bytes32 modelId, bytes32 refutationHash) external override {
        if (msg.sender != deployer && (gateAdapter == address(0) || msg.sender != gateAdapter)) {
            revert Unauthorized();
        }
        if (_models[modelId] == address(0)) revert ModelNotRegistered(modelId);
        if (refutationHash == bytes32(0)) revert InvalidRefutationHash();
        if (_modelRefutationHashes[modelId] != bytes32(0)) revert ModelAlreadyRefuted(modelId);

        _modelRefutationHashes[modelId] = refutationHash;
        emit ModelRefuted(modelId, refutationHash);
    }

    /// @inheritdoc IModelVersionPromotionTarget
    function modelPreregHash(bytes32 modelId) external view override returns (bytes32) {
        return _modelPreregHashes[modelId];
    }

    /// @inheritdoc IModelVersionPromotionTarget
    function modelAssuranceBundleHash(bytes32 modelId) external view override returns (bytes32) {
        return _modelAssuranceBundleHashes[modelId];
    }

    /// @inheritdoc IModelVersionPromotionTarget
    function assuranceBundleHashFor(bytes32 modelId, bytes32 weightsHash) external view override returns (bytes32) {
        return _assuranceBundleByModelAndWeights[keccak256(abi.encode(modelId, weightsHash))];
    }

    /// @inheritdoc IModelVersionPromotionTarget
    function modelArchExpressivityDigest(bytes32 modelId) external view override returns (bytes32) {
        return _modelArchExpressivityDigests[modelId];
    }

    /// @notice Vincula imutavelmente o compromisso de expressividade arquitetural (`archExpressivityDigest`)
    ///         a um `modelId` registrado (modo append-only, rejeitando `bytes32(0)` e sobrescritas).
    /// @dev Máquina de estados append-only para `(expressivityClass, archExpressivityDigest)`:
    ///      - `(UNSPECIFIED, 0) -> (UNSPECIFIED, D)` via `bindModelArchExpressivityDigest(modelId, D)`;
    ///      - `(UNSPECIFIED, D) -> (C, D)` (transição única para o mesmo digest `D`, com `C != UNSPECIFIED`)
    ///        via `bindModelExpressivity`, `promoteWithExpressivity` ou `registerModelVersionWithExpressivity`;
    ///      - Qualquer divergência de digest (`existingDigest != archExpressivityDigest`) ou tentativa de
    ///        alterar `existingClass != UNSPECIFIED` reverte fail-closed com `ModelExpressivityAlreadyBound(modelId)`.
    /// @inheritdoc IModelVersionPromotionTarget
    function bindModelArchExpressivityDigest(bytes32 modelId, bytes32 archExpressivityDigest)
        external
        override
        onlyGovernance
    {
        if (_models[modelId] == address(0)) revert ModelNotRegistered(modelId);
        if (archExpressivityDigest == bytes32(0)) revert InvalidArchExpressivityDigest();
        if (_modelArchExpressivityDigests[modelId] != bytes32(0)) {
            revert ModelArchExpressivityDigestAlreadyBound(modelId);
        }
        _modelArchExpressivityDigests[modelId] = archExpressivityDigest;
        emit ModelArchExpressivityDigestBound(modelId, archExpressivityDigest);
    }

    /// @notice Configura se a promoção exige `archExpressivityDigest` não-zero vinculado previamente ao `modelId`.
    /// @inheritdoc IModelVersionPromotionTarget
    function setRequireArchExpressivityDigestBeforePromote(bool required) external override onlyGovernance {
        requireArchExpressivityDigestBeforePromote = required;
        emit RequireArchExpressivityDigestBeforePromoteUpdated(required);
    }

    /// @notice Retorna o modelId ativo e seu contrato IChatModel correspondente.
    function resolveActive() external view returns (bytes32 modelId, address model) {
        modelId = activeModelId;
        model = _models[modelId];
    }

    /// @notice Retorna o `proofSchemeId` imutável vinculado a `modelId` (ou `bytes32(0)` se legado).
    function proofSchemeOf(bytes32 modelId) external view returns (bytes32) {
        return _modelProofSchemes[modelId];
    }

    /// @notice Retorna o estado atual do ciclo de vida do esquema de prova.
    function proofSchemeStatus(bytes32 schemeId) external view returns (ProofSchemeStatus) {
        return _proofSchemePolicies[schemeId].status;
    }

    /// @notice Retorna true se `schemeId` estiver no estado `ACTIVE` e não expirado.
    function isProofSchemeActive(bytes32 schemeId) external view returns (bool) {
        (bool active,,) = evaluateProofScheme(schemeId);
        return active;
    }

    /// @notice Retorna true se `schemeId` exigir verificação simultânea duplo fator (ZK + TEE).
    function proofSchemeRequiresDualFactor(bytes32 schemeId) external view returns (bool) {
        return _proofSchemeRequiresDualFactor[schemeId] || _proofSchemePolicies[schemeId].requiresTeeCoAttestation;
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

    /// @notice Retorna a versão ativa promovida para um `modelName`.
    function activeVersion(string calldata modelName) external view returns (string memory) {
        return _activeVersionByNameHash[keccak256(bytes(modelName))];
    }

    /// @notice Alias de compatibilidade para `activeVersion`.
    function activeVersionOf(string calldata modelName) external view returns (string memory) {
        return _activeVersionByNameHash[keccak256(bytes(modelName))];
    }

    /// @notice Retorna a versão pinada para um `modelName`.
    function pinnedVersion(string calldata modelName) external view returns (string memory) {
        return _pinnedVersionByNameHash[keccak256(bytes(modelName))];
    }

    /// @notice Alias de compatibilidade para `pinnedVersion`.
    function pinnedVersionOf(string calldata modelName) external view returns (string memory) {
        return _pinnedVersionByNameHash[keccak256(bytes(modelName))];
    }

    /// @notice Retorna verdadeiro se `(modelName, modelVersion)` estiver registrado e pinado.
    function isPinned(string calldata modelName, string calldata modelVersion) external view returns (bool) {
        if (bytes(modelName).length == 0 || isAlias(modelVersion)) {
            return false;
        }
        bytes32 modelId = computeModelId(modelName, modelVersion);
        return _versionRecords[modelId].registered && _versionRecords[modelId].pinned;
    }

    /// @notice Resolve a versão pinada vigente de `modelName` (ou endereço zero se não houver pin).
    function resolvePinned(string calldata modelName)
        external
        view
        returns (address modelAddr, string memory version, bytes32 modelId)
    {
        if (bytes(modelName).length == 0) {
            return (address(0), "", bytes32(0));
        }
        bytes32 nameHash = keccak256(bytes(modelName));
        version = _pinnedVersionByNameHash[nameHash];
        if (bytes(version).length == 0) {
            return (address(0), "", bytes32(0));
        }
        modelId = keccak256(abi.encode(modelName, version));
        modelAddr = _models[modelId];
    }

    /// @notice Retorna a quantidade de versões registradas no histórico para `modelName`.
    function versionHistoryCount(string calldata modelName) external view returns (uint256) {
        return _versionHistoryByNameHash[keccak256(bytes(modelName))].length;
    }

    /// @notice Retorna a versão registrada na posição `index` do histórico de `modelName`.
    function versionHistoryAt(string calldata modelName, uint256 index) external view returns (string memory) {
        return _versionHistoryByNameHash[keccak256(bytes(modelName))][index];
    }

    /// @notice Retorna o registro de versão exata para `(modelName, modelVersion)`.
    function getVersionRecord(string calldata modelName, string calldata modelVersion)
        external
        view
        returns (VersionRecord memory)
    {
        return _versionRecords[computeModelId(modelName, modelVersion)];
    }

    /// @notice Configura se a promoção exige pin prévio.
    function setRequirePinBeforePromote(bool required) external onlyGovernance {
        requirePinBeforePromote = required;
    }

    /// @notice Configura se a promoção exige `assuranceBundleHash` F6 vinculado previamente ao `modelId`.
    function setRequireAssuranceBundleBeforePromote(bool required) external onlyGovernance {
        requireAssuranceBundleBeforePromote = required;
        emit RequireAssuranceBundleBeforePromoteUpdated(required);
    }

    /// @notice Configura se a promoção exige `expressivityClass` (ARCH-G1) e `archExpressivityDigest` (ARCH-G1/G2) vinculados previamente.
    function setRequireExpressivityBeforePromote(bool required) external onlyGovernance {
        requireExpressivityBeforePromote = required;
        emit RequireExpressivityBeforePromoteUpdated(required);
    }

    /// @notice Vincula permanentemente o portão de governança autorizado (`MetacognitiveGate`).
    function setGateAdapter(address adapter) external onlyGovernance {
        if (adapter == address(0)) revert ZeroGateAdapter();
        if (gateAdapter != address(0)) revert GateAdapterAlreadySet();
        gateAdapter = adapter;
        emit GateAdapterBound(adapter);
    }

    /// @notice Vincula permanentemente o `MetacognitiveGate` autorizado (operação única).
    function setMetacognitiveGate(address gate) external onlyGovernance {
        if (gate == address(0)) revert ZeroGateAdapter();
        if (gateAdapter != address(0)) revert GateAlreadySet();
        gateAdapter = gate;
        emit MetacognitiveGateBound(gate);
    }

    /// @notice Vincula permanentemente o receptor de ponte EVM `uni-7` (operação única).
    function bindUni7BridgeReceiver(address bridgeReceiver) external onlyGovernance {
        if (bridgeReceiver == address(0)) revert ZeroGateAdapter();
        if (uni7BridgeBound) revert Uni7BridgeAlreadyBound();

        address previousGate = gateAdapter;
        gateAdapter = bridgeReceiver;
        uni7BridgeBound = true;

        if (previousGate != address(0) && previousGate.code.length > 0) {
            (bool ok,) = previousGate.call(abi.encodeWithSignature("retire(address)", bridgeReceiver));
            ok;
        }

        emit Uni7BridgeReceiverBound(previousGate, bridgeReceiver);
    }

    /// @notice Registra um modelo inicial no bootstrap (Stage 0), antes da vinculação do `gateAdapter`.
    function setModel(bytes32 modelId, address model) external {
        if (msg.sender != deployer || gateAdapter != address(0)) revert Unauthorized();
        _registerAppendOnly(modelId, model, bytes32(0), bytes32(0), false, true);
    }

    /// @notice Registra um modelo inicial no bootstrap vinculado imutavelmente a um `proofSchemeId` ativo.
    function setModelWithScheme(bytes32 modelId, address model, bytes32 proofSchemeId) external {
        if (msg.sender != deployer || gateAdapter != address(0)) revert Unauthorized();
        if (proofSchemeId == bytes32(0)) revert InvalidProofSchemeId();
        (bool active,,) = evaluateProofScheme(proofSchemeId);
        if (!active) revert ProofSchemeNotActive(proofSchemeId);
        _registerAppendOnly(modelId, model, proofSchemeId, bytes32(0), false, true);
    }

    /// @inheritdoc IModelVersionPromotionTarget
    function registerModel(bytes32 modelId, address model, bytes32 preregHash) external override onlyGateAdapter {
        _registerAppendOnly(modelId, model, bytes32(0), preregHash, true, true);
    }

    /// @notice Registra append-only um novo modelo vinculando classe de expressividade (`ARCH-G1`) e digest (`ARCH-G1/G2`).
    /// @dev Rejeita fail-closed `ExpressivityClass.UNSPECIFIED` ou `archExpressivityDigest == bytes32(0)` e preserva `resolve()` histórico.
    function registerModelWithExpressivity(
        bytes32 modelId,
        address model,
        bytes32 preregHash,
        ExpressivityClass expressivityClass,
        bytes32 archExpressivityDigest
    ) external onlyGateAdapter {
        if (expressivityClass == ExpressivityClass.UNSPECIFIED) {
            revert InvalidExpressivityClass();
        }
        if (archExpressivityDigest == bytes32(0)) revert InvalidArchExpressivityDigest();
        _registerAppendOnly(modelId, model, bytes32(0), preregHash, true, true);
        _bindModelExpressivity(modelId, expressivityClass, archExpressivityDigest, false);
    }

    /// @notice Registra uma nova versão de modelo append-only vinculada a um `proofSchemeId` ativo e `preregHash` imutável.
    function registerModelWithScheme(bytes32 modelId, address model, bytes32 proofSchemeId, bytes32 preregHash)
        external
        onlyGateAdapter
    {
        if (proofSchemeId == bytes32(0)) revert InvalidProofSchemeId();
        (bool active,,) = evaluateProofScheme(proofSchemeId);
        if (!active) revert ProofSchemeNotActive(proofSchemeId);
        _registerAppendOnly(modelId, model, proofSchemeId, preregHash, true, true);
    }

    /// @notice Alias de compatibilidade para `registerModel(bytes32,address,bytes32)`.
    function registerVersion(bytes32 modelId, address model, bytes32 preregHash) external onlyGateAdapter {
        _registerAppendOnly(modelId, model, bytes32(0), preregHash, true, true);
    }

    /// @notice Registra e promove atomicamente uma versão exata `(modelName, modelVersion)` sob autoridade do `gateAdapter`.
    function registerAndPromote(string calldata modelName, string calldata modelVersion, address modelAddress)
        external
        onlyGateAdapter
        returns (bytes32 modelId)
    {
        modelId = _recordAndPromoteVersion(modelName, modelVersion, modelAddress, requirePinBeforePromote);
    }

    /// @inheritdoc IModelVersionPromotionTarget
    function recordAndPromoteFromBridge(
        string calldata modelName,
        string calldata modelVersion,
        address modelAddress,
        bool pinVersion
    ) external override onlyGateAdapter returns (bytes32 modelId) {
        modelId = _recordAndPromoteVersion(modelName, modelVersion, modelAddress, pinVersion);
    }

    /// @inheritdoc IModelVersionPromotionTarget
    function promote(string calldata modelName, string calldata modelVersion) external override onlyGateAdapter {
        if (bytes(modelName).length == 0) revert EmptyModelName();
        if (isAlias(modelVersion)) revert InvalidModelVersion(modelVersion);

        bytes32 modelId = computeModelId(modelName, modelVersion);
        if (_modelRefutationHashes[modelId] != bytes32(0)) {
            revert ModelAlreadyRefuted(modelId);
        }
        VersionRecord storage record = _versionRecords[modelId];
        if (!record.registered) {
            revert ModelVersionNotRegistered(modelName, modelVersion);
        }
        if (requirePinBeforePromote && !record.pinned) {
            revert ModelVersionNotPinned(modelName, modelVersion);
        }
        if (requireAssuranceBundleBeforePromote && _modelAssuranceBundleHashes[modelId] == bytes32(0)) {
            revert InvalidAssuranceBundleHash();
        }
        if (requireArchExpressivityDigestBeforePromote && _modelArchExpressivityDigests[modelId] == bytes32(0)) {
            revert InvalidArchExpressivityDigest();
        }
        if (requireExpressivityBeforePromote) {
            _requireModelExpressivityBound(modelId);
        }
        _checkProvenanceAndIntegrityOnActivate(modelId);

        record.promoted = true;
        _activeVersionByNameHash[keccak256(bytes(modelName))] = modelVersion;
        bytes32 previous = activeModelId;
        activeModelId = modelId;
        emit ActiveModelUpdated(previous, modelId, _models[modelId]);
        emit ModelVersionPromoted(modelId, modelName, modelVersion, _models[modelId]);
    }

    /// @notice Promove uma versão exata já registrada vinculando fail-closed `expressivityClass` (ARCH-G1)
    ///         e `archExpressivityDigest` (ARCH-G1 + ARCH-G2 / `OUT_OF_CLASS`), preservando `resolve()` histórico.
    function promoteWithExpressivity(
        string calldata modelName,
        string calldata modelVersion,
        ExpressivityClass expressivityClass,
        bytes32 archExpressivityDigest
    ) external onlyGateAdapter {
        if (bytes(modelName).length == 0) revert EmptyModelName();
        if (isAlias(modelVersion)) revert InvalidModelVersion(modelVersion);
        if (expressivityClass == ExpressivityClass.UNSPECIFIED) revert InvalidExpressivityClass();
        if (archExpressivityDigest == bytes32(0)) revert InvalidArchExpressivityDigest();

        bytes32 modelId = computeModelId(modelName, modelVersion);
        if (_modelRefutationHashes[modelId] != bytes32(0)) {
            revert ModelAlreadyRefuted(modelId);
        }
        VersionRecord storage record = _versionRecords[modelId];
        if (!record.registered) {
            revert ModelVersionNotRegistered(modelName, modelVersion);
        }
        if (requirePinBeforePromote && !record.pinned) {
            revert ModelVersionNotPinned(modelName, modelVersion);
        }
        if (requireAssuranceBundleBeforePromote && _modelAssuranceBundleHashes[modelId] == bytes32(0)) {
            revert InvalidAssuranceBundleHash();
        }

        _bindModelExpressivity(modelId, expressivityClass, archExpressivityDigest, true);
        _checkProvenanceAndIntegrityOnActivate(modelId);

        record.promoted = true;
        _activeVersionByNameHash[keccak256(bytes(modelName))] = modelVersion;
        bytes32 previous = activeModelId;
        activeModelId = modelId;
        emit ActiveModelUpdated(previous, modelId, _models[modelId]);
        emit ModelVersionPromoted(modelId, modelName, modelVersion, _models[modelId]);
    }

    /// @inheritdoc IModelVersionPromotionTarget
    function promoteWithAssurance(
        string calldata modelName,
        string calldata modelVersion,
        bytes32 weightsHash,
        bytes32 assuranceBundleHash
    ) external override onlyGateAdapter {
        if (bytes(modelName).length == 0) revert EmptyModelName();
        if (isAlias(modelVersion)) revert InvalidModelVersion(modelVersion);
        if (weightsHash == bytes32(0)) revert InvalidWeightsHash();
        if (assuranceBundleHash == bytes32(0)) revert InvalidAssuranceBundleHash();

        bytes32 modelId = computeModelId(modelName, modelVersion);
        if (_modelRefutationHashes[modelId] != bytes32(0)) {
            revert ModelAlreadyRefuted(modelId);
        }
        VersionRecord storage record = _versionRecords[modelId];
        if (!record.registered) {
            revert ModelVersionNotRegistered(modelName, modelVersion);
        }
        if (requirePinBeforePromote && !record.pinned) {
            revert ModelVersionNotPinned(modelName, modelVersion);
        }
        if (requireArchExpressivityDigestBeforePromote && _modelArchExpressivityDigests[modelId] == bytes32(0)) {
            revert InvalidArchExpressivityDigest();
        }

        bytes32 canonicalWeights = _modelWeightsHashes[modelId];
        if (canonicalWeights == bytes32(0)) revert ModelWeightsHashNotBound(modelId);
        if (canonicalWeights != weightsHash) {
            revert ModelWeightsHashMismatch(modelId, canonicalWeights, weightsHash);
        }

        bytes32 existingAssurance = _modelAssuranceBundleHashes[modelId];
        if (existingAssurance == bytes32(0)) {
            _bindModelAssuranceBundleHash(modelId, weightsHash, assuranceBundleHash);
        } else if (existingAssurance != assuranceBundleHash) {
            revert ModelAssuranceBundleHashAlreadyBound(modelId);
        }
        if (requireExpressivityBeforePromote) {
            _requireModelExpressivityBound(modelId);
        }
        _checkProvenanceAndIntegrityOnActivate(modelId);

        record.promoted = true;
        _activeVersionByNameHash[keccak256(bytes(modelName))] = modelVersion;
        bytes32 previous = activeModelId;
        activeModelId = modelId;
        emit ActiveModelUpdated(previous, modelId, _models[modelId]);
        emit ModelVersionPromoted(modelId, modelName, modelVersion, _models[modelId]);
    }

    /// @inheritdoc IModelVersionPromotionTarget
    function registerModelVersion(
        string calldata modelName,
        string calldata modelVersion,
        address modelAddress,
        bytes32 preregHash
    ) external override returns (bytes32 modelId) {
        if (msg.sender != deployer || gateAdapter != address(0)) revert Unauthorized();
        if (bytes(modelName).length == 0) revert EmptyModelName();
        if (isAlias(modelVersion)) revert InvalidModelVersion(modelVersion);
        if (modelAddress == address(0)) revert ZeroModelAddress();
        if (preregHash == bytes32(0)) revert InvalidPreregCommitment();

        modelId = computeModelId(modelName, modelVersion);
        if (_models[modelId] == address(0)) {
            _registerAppendOnly(modelId, modelAddress, bytes32(0), preregHash, true, false);
        } else if (_models[modelId] != modelAddress) {
            revert ModelAddressMismatch(modelId, _models[modelId], modelAddress);
        } else {
            _bindModelPreregHash(modelId, preregHash);
        }

        bytes32 nameHash = keccak256(bytes(modelName));
        VersionRecord storage record = _versionRecords[modelId];
        if (!record.registered) {
            record.modelName = modelName;
            record.modelVersion = modelVersion;
            record.registered = true;
            _versionHistoryByNameHash[nameHash].push(modelVersion);
            emit ModelVersionRegistered(modelId, modelName, modelVersion, _models[modelId]);
        }
    }

    /// @notice Registra uma versão exata `(modelName, modelVersion)` no bootstrap vinculando fail-closed
    ///         `expressivityClass` (ARCH-G1) e `archExpressivityDigest` (ARCH-G1 + ARCH-G2 / `OUT_OF_CLASS`).
    function registerModelVersionWithExpressivity(
        string calldata modelName,
        string calldata modelVersion,
        address modelAddress,
        bytes32 preregHash,
        ExpressivityClass expressivityClass,
        bytes32 archExpressivityDigest
    ) external returns (bytes32 modelId) {
        if (msg.sender != deployer || gateAdapter != address(0)) {
            revert Unauthorized();
        }
        if (bytes(modelName).length == 0) revert EmptyModelName();
        if (isAlias(modelVersion)) revert InvalidModelVersion(modelVersion);
        if (modelAddress == address(0)) revert ZeroModelAddress();
        if (preregHash == bytes32(0)) revert InvalidPreregCommitment();
        if (expressivityClass == ExpressivityClass.UNSPECIFIED) revert InvalidExpressivityClass();
        if (archExpressivityDigest == bytes32(0)) revert InvalidArchExpressivityDigest();

        modelId = computeModelId(modelName, modelVersion);
        if (_models[modelId] == address(0)) {
            _registerAppendOnly(modelId, modelAddress, bytes32(0), preregHash, true, false);
        } else if (_models[modelId] != modelAddress) {
            revert ModelAddressMismatch(modelId, _models[modelId], modelAddress);
        } else {
            _bindModelPreregHash(modelId, preregHash);
        }
        _bindModelExpressivity(modelId, expressivityClass, archExpressivityDigest, true);

        bytes32 nameHash = keccak256(bytes(modelName));
        VersionRecord storage record = _versionRecords[modelId];
        if (!record.registered) {
            record.modelName = modelName;
            record.modelVersion = modelVersion;
            record.registered = true;
            _versionHistoryByNameHash[nameHash].push(modelVersion);
            emit ModelVersionRegistered(modelId, modelName, modelVersion, _models[modelId]);
        }
    }

    /// @notice Registra uma versão exata `(modelName, modelVersion)` no bootstrap vinculada imutavelmente a um `proofSchemeId` ativo e `preregHash`, sem promovê-la.
    function registerModelVersionWithScheme(
        string calldata modelName,
        string calldata modelVersion,
        address modelAddress,
        bytes32 proofSchemeId,
        bytes32 preregHash
    ) external returns (bytes32 modelId) {
        if (msg.sender != deployer || gateAdapter != address(0)) revert Unauthorized();
        if (bytes(modelName).length == 0) revert EmptyModelName();
        if (isAlias(modelVersion)) revert InvalidModelVersion(modelVersion);
        if (modelAddress == address(0)) revert ZeroModelAddress();
        if (preregHash == bytes32(0)) revert InvalidPreregCommitment();
        if (proofSchemeId == bytes32(0)) revert InvalidProofSchemeId();
        (bool active,,) = evaluateProofScheme(proofSchemeId);
        if (!active) revert ProofSchemeNotActive(proofSchemeId);

        modelId = computeModelId(modelName, modelVersion);
        if (_models[modelId] == address(0)) {
            _registerAppendOnly(modelId, modelAddress, proofSchemeId, preregHash, true, false);
        } else if (_models[modelId] != modelAddress) {
            revert ModelAddressMismatch(modelId, _models[modelId], modelAddress);
        } else {
            _bindModelPreregHash(modelId, preregHash);
            if (_modelProofSchemes[modelId] == bytes32(0)) {
                _modelProofSchemes[modelId] = proofSchemeId;
                emit ModelProofSchemeBound(modelId, proofSchemeId);
            } else if (_modelProofSchemes[modelId] != proofSchemeId) {
                revert ModelProofSchemeAlreadyBound(modelId);
            }
        }

        bytes32 nameHash = keccak256(bytes(modelName));
        VersionRecord storage record = _versionRecords[modelId];
        if (!record.registered) {
            record.modelName = modelName;
            record.modelVersion = modelVersion;
            record.proofSchemeId = proofSchemeId;
            record.registered = true;
            _versionHistoryByNameHash[nameHash].push(modelVersion);
            emit ModelVersionRegistered(modelId, modelName, modelVersion, _models[modelId]);
        } else if (record.proofSchemeId == bytes32(0)) {
            record.proofSchemeId = proofSchemeId;
        }
    }

    /// @notice Pina uma versão exata já registrada para um `modelName` sob governança.
    function pinModelVersion(string calldata modelName, string calldata modelVersion) public onlyGovernance {
        if (bytes(modelName).length == 0) revert EmptyModelName();
        if (isAlias(modelVersion)) revert InvalidModelVersion(modelVersion);

        bytes32 modelId = computeModelId(modelName, modelVersion);
        VersionRecord storage record = _versionRecords[modelId];
        if (!record.registered) {
            revert ModelVersionNotRegistered(modelName, modelVersion);
        }

        bytes32 nameHash = keccak256(bytes(modelName));
        string memory prev = _pinnedVersionByNameHash[nameHash];
        if (bytes(prev).length > 0) {
            bytes32 prevId = keccak256(abi.encode(modelName, prev));
            if (prevId != modelId) {
                _versionRecords[prevId].pinned = false;
            }
        }

        record.pinned = true;
        _pinnedVersionByNameHash[nameHash] = modelVersion;
        emit ModelVersionPinned(modelId, modelName, modelVersion, _models[modelId]);
    }

    /// @notice Alias de compatibilidade para `pinModelVersion`.
    function pin(string calldata modelName, string calldata modelVersion) external onlyGovernance returns (bytes32) {
        pinModelVersion(modelName, modelVersion);
        return computeModelId(modelName, modelVersion);
    }

    /// @notice Remove o pin vigente de um `modelName` sob governança.
    function unpinModelVersion(string calldata modelName) public onlyGovernance {
        if (bytes(modelName).length == 0) revert EmptyModelName();
        bytes32 nameHash = keccak256(bytes(modelName));
        string memory prev = _pinnedVersionByNameHash[nameHash];
        if (bytes(prev).length > 0) {
            bytes32 prevId = keccak256(abi.encode(modelName, prev));
            _versionRecords[prevId].pinned = false;
            delete _pinnedVersionByNameHash[nameHash];
        }
        emit ModelVersionUnpinned(modelName, prev);
    }

    /// @notice Alias de compatibilidade para `unpinModelVersion`.
    function unpin(string calldata modelName) external onlyGovernance {
        unpinModelVersion(modelName);
    }

    function _recordAndPromoteVersion(
        string calldata modelName,
        string calldata modelVersion,
        address modelAddress,
        bool pinVersion
    ) private returns (bytes32 modelId) {
        if (bytes(modelName).length == 0) revert EmptyModelName();
        if (isAlias(modelVersion)) revert InvalidModelVersion(modelVersion);
        if (modelAddress == address(0)) revert ZeroModelAddress();

        modelId = computeModelId(modelName, modelVersion);
        if (_modelRefutationHashes[modelId] != bytes32(0)) {
            revert ModelAlreadyRefuted(modelId);
        }
        if (_models[modelId] == address(0)) {
            _registerAppendOnly(modelId, modelAddress, bytes32(0), bytes32(0), false, false);
        } else if (_models[modelId] != modelAddress) {
            revert ModelAddressMismatch(modelId, _models[modelId], modelAddress);
        }

        bytes32 nameHash = keccak256(bytes(modelName));
        VersionRecord storage record = _versionRecords[modelId];
        if (!record.registered) {
            record.modelName = modelName;
            record.modelVersion = modelVersion;
            record.proofSchemeId = _modelProofSchemes[modelId];
            record.registered = true;
            _versionHistoryByNameHash[nameHash].push(modelVersion);
            emit ModelVersionRegistered(modelId, modelName, modelVersion, _models[modelId]);
        }

        if (pinVersion) {
            string memory previousPinned = _pinnedVersionByNameHash[nameHash];
            if (bytes(previousPinned).length > 0) {
                bytes32 prevId = keccak256(abi.encode(modelName, previousPinned));
                _versionRecords[prevId].pinned = false;
            }
            record.pinned = true;
            _pinnedVersionByNameHash[nameHash] = modelVersion;
            emit ModelVersionPinned(modelId, modelName, modelVersion, _models[modelId]);
        }

        if (requirePinBeforePromote && !record.pinned) {
            revert ModelVersionNotPinned(modelName, modelVersion);
        }
        if (requireAssuranceBundleBeforePromote && _modelAssuranceBundleHashes[modelId] == bytes32(0)) {
            revert InvalidAssuranceBundleHash();
        }
        if (requireArchExpressivityDigestBeforePromote && _modelArchExpressivityDigests[modelId] == bytes32(0)) {
            revert InvalidArchExpressivityDigest();
        }
        if (requireExpressivityBeforePromote) {
            _requireModelExpressivityBound(modelId);
        }
        _checkProvenanceAndIntegrityOnActivate(modelId);

        record.promoted = true;
        _activeVersionByNameHash[nameHash] = modelVersion;
        bytes32 previous = activeModelId;
        activeModelId = modelId;
        emit ActiveModelUpdated(previous, modelId, _models[modelId]);
        emit ModelVersionPromoted(modelId, modelName, modelVersion, _models[modelId]);
    }

    function _checkProvenanceAndIntegrityOnActivate(bytes32 modelId) private view {
        OpenWeightBundleSpec storage spec = _openWeightBundleSpecs[modelId];
        if (requiresProvenanceAndIntegrityOnActivate(modelId)) {
            if (!spec.configured || spec.provenanceHash == bytes32(0) || spec.integrityHash == bytes32(0)) {
                revert MissingProvenanceOrIntegrity(modelId);
            }
            if (spec.isOpenWeight && spec.allowedInterface != AgencyThreshold.ADVISORY_ONLY) {
                revert OpenWeightRequiresAdvisoryOnly();
            }
        }
    }

    function _bindModelAssuranceBundleHash(bytes32 modelId, bytes32 weightsHash, bytes32 assuranceBundleHash) private {
        _modelAssuranceBundleHashes[modelId] = assuranceBundleHash;
        _assuranceBundleByModelAndWeights[keccak256(abi.encode(modelId, weightsHash))] = assuranceBundleHash;
        emit ModelAssuranceBundleHashBound(modelId, weightsHash, assuranceBundleHash);
    }

    function _requireModelExpressivityBound(bytes32 modelId) private view {
        if (_modelExpressivityClass[modelId] == ExpressivityClass.UNSPECIFIED) {
            revert InvalidExpressivityClass();
        }
        if (_modelArchExpressivityDigests[modelId] == bytes32(0)) {
            revert InvalidArchExpressivityDigest();
        }
    }

    /// @dev Aplica a máquina de estados append-only para `(expressivityClass, archExpressivityDigest)`:
    ///      - `(UNSPECIFIED, 0) -> (C, D)` com `C != UNSPECIFIED` e `D != bytes32(0)`;
    ///      - `(UNSPECIFIED, D) -> (C, D)` (transição única preservando o mesmo digest `D` previamente vinculado
    ///        por `bindModelArchExpressivityDigest(modelId, D)`, sem sobrescrever `_modelArchExpressivityDigests[modelId]`);
    ///      - `(C, D)` é imutável: qualquer divergência de digest (`existingDigest != archExpressivityDigest`) ou
    ///        tentativa de alterar `existingClass != UNSPECIFIED` reverte fail-closed com
    ///        `ModelExpressivityAlreadyBound(modelId)` (exceto rechamada idêntica com `allowIdempotent == true`).
    function _bindModelExpressivity(
        bytes32 modelId,
        ExpressivityClass expressivityClass,
        bytes32 archExpressivityDigest,
        bool allowIdempotent
    ) private {
        if (expressivityClass == ExpressivityClass.UNSPECIFIED) {
            revert InvalidExpressivityClass();
        }
        if (archExpressivityDigest == bytes32(0)) revert InvalidArchExpressivityDigest();

        ExpressivityClass existingClass = _modelExpressivityClass[modelId];
        bytes32 existingDigest = _modelArchExpressivityDigests[modelId];
        if (existingClass == ExpressivityClass.UNSPECIFIED && existingDigest != bytes32(0)) {
            if (existingDigest != archExpressivityDigest) {
                revert ModelExpressivityAlreadyBound(modelId);
            }
            _modelExpressivityClass[modelId] = expressivityClass;
            emit ModelExpressivityBound(modelId, expressivityClass, archExpressivityDigest);
            return;
        }
        if (existingClass != ExpressivityClass.UNSPECIFIED || existingDigest != bytes32(0)) {
            if (allowIdempotent && existingClass == expressivityClass && existingDigest == archExpressivityDigest) {
                return;
            }
            revert ModelExpressivityAlreadyBound(modelId);
        }

        _modelExpressivityClass[modelId] = expressivityClass;
        _modelArchExpressivityDigests[modelId] = archExpressivityDigest;
        emit ModelExpressivityBound(modelId, expressivityClass, archExpressivityDigest);
    }

    function _bindModelPreregHash(bytes32 modelId, bytes32 preregHash) private {
        if (preregHash == bytes32(0)) revert InvalidPreregCommitment();
        bytes32 existing = _modelPreregHashes[modelId];
        if (existing != bytes32(0)) {
            if (existing != preregHash) {
                revert ModelPreregCommitmentAlreadyBound(modelId);
            }
            return;
        }
        _modelPreregHashes[modelId] = preregHash;
        emit ModelPreregCommitmentBound(modelId, preregHash);
    }

    function _registerAppendOnly(
        bytes32 modelId,
        address model,
        bytes32 proofSchemeId,
        bytes32 preregHash,
        bool requirePrereg,
        bool activate
    ) private {
        if (modelId == bytes32(0)) revert InvalidModelId();
        if (model == address(0)) revert ZeroModelAddress();
        if (requirePrereg && preregHash == bytes32(0)) revert InvalidPreregCommitment();
        if (_models[modelId] != address(0)) revert ModelAlreadyRegistered(modelId);

        _models[modelId] = model;
        _modelHistory.push(modelId);
        if (preregHash != bytes32(0)) {
            _bindModelPreregHash(modelId, preregHash);
        }
        if (proofSchemeId != bytes32(0)) {
            _modelProofSchemes[modelId] = proofSchemeId;
            emit ModelProofSchemeBound(modelId, proofSchemeId);
        }

        emit ModelRegistered(modelId, model);

        if (activate) {
            bytes32 previous = activeModelId;
            activeModelId = modelId;
            emit ActiveModelUpdated(previous, modelId, model);
        }
    }
}
