// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ITeeAttestationVerifier} from "./WavsSgxTeeVerifier.sol";

interface IGroth16Verifier {
    function verifyProof(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[2] calldata input
    ) external view returns (bool);
}

interface IBridgeProofSchemeVerifier {
    function verifyProofEnvelope(
        bytes32 proofSchemeId,
        bytes calldata proofEnvelope,
        bytes32[] calldata publicInputs
    ) external view returns (bool valid, bytes32 reasonCode);
}

interface IBridgeCoAttestationTeeVerifier {
    function verifyTeeAttestation(
        bytes32 proofSchemeId,
        bytes32 actionDigest,
        bytes32 proofDigest,
        bytes calldata teeAttestation
    ) external view returns (bool valid, bytes32 reasonCode);
}

/// @title ArkheValidityBridge
/// @notice Entrada de liquidação de estado com verificação obrigatória de duplo fator
///         (prova Groth16 BN254 + atestação TEE WAVS/SGX simultâneas) e ciclo de vida
///         de esquemas de prova sob governança.
/// @dev Nunca permite liquidação baseada exclusivamente em BN254 devido à margem ~68-bit
///      do logaritmo discreto; opera estritamente em modo fail-closed.
contract ArkheValidityBridge {
    /// @notice Ordem do subgrupo escalar F_r da curva BN254.
    uint256 public constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    bytes32 public constant PROOF_SCHEME_BN254_GROTH16_TEE_V1 =
        keccak256("PROOF_SCHEME_BN254_GROTH16_TEE_V1");
    bytes32 public constant PROOF_SCHEME_BN254_GROTH16 = keccak256("PROOF_SCHEME_BN254_GROTH16");
    bytes32 public constant PROOF_SCHEME_BLS12_381_GROTH16 =
        keccak256("PROOF_SCHEME_BLS12_381_GROTH16");
    bytes32 public constant PROOF_SCHEME_PQ_STARK_HASH = keccak256("PROOF_SCHEME_PQ_STARK_HASH");

    bytes32 public constant REJECTED_DEPRECATED_PROOF_SCHEME =
        keccak256("REJECTED_DEPRECATED_PROOF_SCHEME");
    bytes32 public constant REJECTED_MISSING_TEE_ATTESTATION =
        keccak256("REJECTED_MISSING_TEE_ATTESTATION");
    bytes32 public constant REJECTED_INVALID_TEE_ATTESTATION =
        keccak256("REJECTED_INVALID_TEE_ATTESTATION");
    bytes32 public constant REJECTED_UNSUPPORTED_PROOF_SCHEME =
        keccak256("REJECTED_UNSUPPORTED_PROOF_SCHEME");

    enum ProofSchemeStatus {
        UNREGISTERED,
        ACTIVE,
        DEPRECATED,
        REVOKED
    }

    struct ProofSchemePolicy {
        ProofSchemeStatus status;
        uint64 sunsetTimestamp;
        bool requiresTeeCoAttestation;
    }

    address public zkVerifier;
    address public proofSchemeRouter;
    address public teeVerifier;
    address public immutable governance;
    mapping(uint256 => bytes32) public settledBlocks;
    mapping(bytes32 => ProofSchemeStatus) public proofSchemeStatus;
    mapping(bytes32 => ProofSchemePolicy) private _schemePolicies;

    event BlockSettled(
        uint256 indexed blockNumber,
        bytes32 indexed stateRoot,
        bytes32 indexed proofSchemeId,
        bytes32 settlementDigest
    );
    event BlockSettledWithCoAttestation(
        uint256 indexed blockNumber,
        bytes32 indexed stateRoot,
        bytes32 indexed proofSchemeId,
        bytes32 proofDigest
    );
    event VerifierUpdated(address indexed oldVerifier, address indexed newVerifier);
    event ProofSchemeRouterUpdated(address indexed oldRouter, address indexed newRouter);
    event TeeVerifierUpdated(address indexed oldTeeVerifier, address indexed newTeeVerifier);
    event ProofSchemeRegistered(bytes32 indexed schemeId);
    event ProofSchemeDeprecated(bytes32 indexed schemeId);
    event ProofSchemeRevoked(bytes32 indexed schemeId);
    event ProofSchemePolicyUpdated(
        bytes32 indexed proofSchemeId,
        ProofSchemeStatus status,
        uint64 sunsetTimestamp,
        bool requiresTeeCoAttestation
    );

    error VerifierAbsent();
    error TeeVerifierAbsent();
    error MissingTeeAttestation();
    error InvalidValidityProof();
    error InvalidTeeAttestation();
    error DeprecatedProofScheme(bytes32 schemeId, bytes32 reasonCode);
    error InvalidProofScheme();
    error BlockAlreadySettled(uint256 blockNumber);
    error Unauthorized();
    error Bn254RequiresTeeCoAttestation();
    error SettlementRejected(bytes32 reasonCode);

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    constructor(address _governance) {
        if (_governance == address(0)) revert Unauthorized();
        governance = _governance;
        proofSchemeStatus[PROOF_SCHEME_BN254_GROTH16_TEE_V1] = ProofSchemeStatus.ACTIVE;
        emit ProofSchemeRegistered(PROOF_SCHEME_BN254_GROTH16_TEE_V1);
    }

    function setVerifier(address newVerifier) external onlyGovernance {
        emit VerifierUpdated(zkVerifier, newVerifier);
        zkVerifier = newVerifier;
    }

    function setProofSchemeRouter(address newRouter) external onlyGovernance {
        emit ProofSchemeRouterUpdated(proofSchemeRouter, newRouter);
        proofSchemeRouter = newRouter;
    }

    function setTeeVerifier(address newTeeVerifier) external onlyGovernance {
        emit TeeVerifierUpdated(teeVerifier, newTeeVerifier);
        teeVerifier = newTeeVerifier;
    }

    /// @notice Configura a política de um esquema de prova na ponte.
    /// @dev Impõe imutavelmente `requiresTeeCoAttestation == true` para BN254.
    function setProofSchemePolicy(
        bytes32 proofSchemeId,
        ProofSchemeStatus status,
        uint64 sunsetTimestamp,
        bool requiresTeeCoAttestation
    ) external onlyGovernance {
        if (proofSchemeId == bytes32(0) || status == ProofSchemeStatus.UNREGISTERED) {
            revert InvalidProofScheme();
        }
        if (proofSchemeId == PROOF_SCHEME_BN254_GROTH16 && !requiresTeeCoAttestation) {
            revert Bn254RequiresTeeCoAttestation();
        }
        proofSchemeStatus[proofSchemeId] = status;
        _schemePolicies[proofSchemeId] = ProofSchemePolicy({
            status: status,
            sunsetTimestamp: sunsetTimestamp,
            requiresTeeCoAttestation: requiresTeeCoAttestation
        });
        emit ProofSchemePolicyUpdated(
            proofSchemeId, status, sunsetTimestamp, requiresTeeCoAttestation
        );
    }

    function registerProofScheme(bytes32 schemeId) external onlyGovernance {
        if (schemeId == bytes32(0) || proofSchemeStatus[schemeId] != ProofSchemeStatus.UNREGISTERED) {
            revert InvalidProofScheme();
        }
        proofSchemeStatus[schemeId] = ProofSchemeStatus.ACTIVE;
        _schemePolicies[schemeId] = ProofSchemePolicy({
            status: ProofSchemeStatus.ACTIVE,
            sunsetTimestamp: 0,
            requiresTeeCoAttestation: true
        });
        emit ProofSchemeRegistered(schemeId);
    }

    function deprecateProofScheme(bytes32 schemeId) external onlyGovernance {
        if (proofSchemeStatus[schemeId] != ProofSchemeStatus.ACTIVE) {
            revert InvalidProofScheme();
        }
        proofSchemeStatus[schemeId] = ProofSchemeStatus.DEPRECATED;
        ProofSchemePolicy storage policy = _schemePolicies[schemeId];
        if (policy.status != ProofSchemeStatus.UNREGISTERED) {
            policy.status = ProofSchemeStatus.DEPRECATED;
            emit ProofSchemePolicyUpdated(
                schemeId, policy.status, policy.sunsetTimestamp, policy.requiresTeeCoAttestation
            );
        }
        emit ProofSchemeDeprecated(schemeId);
    }

    function revokeProofScheme(bytes32 schemeId) external onlyGovernance {
        ProofSchemeStatus current = proofSchemeStatus[schemeId];
        if (current != ProofSchemeStatus.ACTIVE && current != ProofSchemeStatus.DEPRECATED) {
            revert InvalidProofScheme();
        }
        proofSchemeStatus[schemeId] = ProofSchemeStatus.REVOKED;
        ProofSchemePolicy storage policy = _schemePolicies[schemeId];
        if (policy.status != ProofSchemeStatus.UNREGISTERED) {
            policy.status = ProofSchemeStatus.REVOKED;
            emit ProofSchemePolicyUpdated(
                schemeId, policy.status, policy.sunsetTimestamp, policy.requiresTeeCoAttestation
            );
        }
        emit ProofSchemeRevoked(schemeId);
    }

    function getProofSchemePolicy(bytes32 proofSchemeId)
        external
        view
        returns (ProofSchemePolicy memory)
    {
        return _schemePolicies[proofSchemeId];
    }

    function evaluateProofScheme(bytes32 proofSchemeId)
        public
        view
        returns (bool active, bytes32 reasonCode)
    {
        ProofSchemePolicy memory policy = _schemePolicies[proofSchemeId];
        if (policy.status == ProofSchemeStatus.UNREGISTERED) {
            return (false, REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        if (
            policy.status == ProofSchemeStatus.DEPRECATED
                || policy.status == ProofSchemeStatus.REVOKED
        ) {
            return (false, REJECTED_DEPRECATED_PROOF_SCHEME);
        }
        if (policy.sunsetTimestamp != 0 && block.timestamp >= policy.sunsetTimestamp) {
            return (false, REJECTED_DEPRECATED_PROOF_SCHEME);
        }
        return (true, bytes32(0));
    }

    /// @notice Calcula o digest de ação da liquidação de bloco para vínculo com `reportData` do TEE.
    function computeSettlementDigest(uint256 blockNumber, bytes32 stateRoot)
        public
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(block.chainid, address(this), blockNumber, stateRoot));
    }

    /// @notice Calcula o digest canônico separado por domínio para liquidação de bloco.
    function computeSettlementDigest(
        uint256 blockNumber,
        bytes32 stateRoot,
        bytes32 proofSchemeId
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("ARKHE_VALIDITY_BRIDGE_SETTLEMENT_V1"),
                block.chainid,
                address(this),
                proofSchemeId,
                blockNumber,
                stateRoot
            )
        );
    }

    /// @notice Liquida um bloco exigindo simultaneamente prova ZK/PQ válida via roteador multi-esquema
    ///         e co-atestação TEE WAVS/SGX vinculada por domínio.
    function settleBlockWithCoAttestedProof(
        uint256 blockNumber,
        bytes32 stateRoot,
        bytes32 proofSchemeId,
        bytes calldata proofEnvelope,
        bytes32[] calldata publicInputs,
        bytes calldata teeAttestation
    ) external {
        if (proofSchemeRouter == address(0)) revert VerifierAbsent();
        if (blockNumber == 0 || stateRoot == bytes32(0)) revert InvalidValidityProof();
        if (settledBlocks[blockNumber] != bytes32(0)) revert BlockAlreadySettled(blockNumber);

        (bool schemeActive, bytes32 schemeReason) = evaluateProofScheme(proofSchemeId);
        if (!schemeActive) {
            revert SettlementRejected(schemeReason);
        }

        if (teeAttestation.length == 0) {
            revert SettlementRejected(REJECTED_MISSING_TEE_ATTESTATION);
        }
        if (teeVerifier == address(0)) {
            revert SettlementRejected(REJECTED_INVALID_TEE_ATTESTATION);
        }

        if (publicInputs.length < 2 || uint256(publicInputs[1]) != blockNumber) {
            revert InvalidValidityProof();
        }

        (bool proofOk, bytes32 proofReason) = IBridgeProofSchemeVerifier(proofSchemeRouter)
            .verifyProofEnvelope(proofSchemeId, proofEnvelope, publicInputs);
        if (!proofOk) {
            if (proofReason == REJECTED_UNSUPPORTED_PROOF_SCHEME) {
                revert SettlementRejected(REJECTED_UNSUPPORTED_PROOF_SCHEME);
            }
            revert InvalidValidityProof();
        }

        bytes32 actionDigest = computeSettlementDigest(blockNumber, stateRoot);
        bytes32 proofDigest = keccak256(proofEnvelope);
        (bool teeOk, bytes32 teeReason) = IBridgeCoAttestationTeeVerifier(teeVerifier)
            .verifyTeeAttestation(proofSchemeId, actionDigest, proofDigest, teeAttestation);
        if (!teeOk) {
            revert SettlementRejected(
                teeReason == bytes32(0) ? REJECTED_INVALID_TEE_ATTESTATION : teeReason
            );
        }

        settledBlocks[blockNumber] = stateRoot;
        emit BlockSettled(blockNumber, stateRoot, proofSchemeId, actionDigest);
        emit BlockSettledWithCoAttestation(blockNumber, stateRoot, proofSchemeId, proofDigest);
    }

    /// @notice Liquida um bloco exigindo prova Groth16 BN254 válida E atestação TEE WAVS/SGX
    ///         simultâneas sobre o mesmo digest de liquidação, sob um esquema de prova `ACTIVE`.
    function settleBlockWithProof(
        uint256 blockNumber,
        bytes32 stateRoot,
        bytes32 proofSchemeId,
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[2] calldata input,
        bytes calldata teeAttestation
    ) external {
        if (proofSchemeStatus[proofSchemeId] != ProofSchemeStatus.ACTIVE) {
            revert DeprecatedProofScheme(proofSchemeId, REJECTED_DEPRECATED_PROOF_SCHEME);
        }
        if (zkVerifier == address(0)) revert VerifierAbsent();
        if (teeVerifier == address(0)) revert TeeVerifierAbsent();
        if (teeAttestation.length == 0) revert MissingTeeAttestation();
        if (blockNumber == 0 || stateRoot == bytes32(0)) revert InvalidValidityProof();
        if (settledBlocks[blockNumber] != bytes32(0)) revert BlockAlreadySettled(blockNumber);

        uint256 expectedRootField = uint256(stateRoot) % SNARK_SCALAR_FIELD;
        if (input[0] != expectedRootField || input[1] != blockNumber) {
            revert InvalidValidityProof();
        }

        // 1. Verificação da prova Groth16 BN254.
        if (!IGroth16Verifier(zkVerifier).verifyProof(a, b, c, input)) {
            revert InvalidValidityProof();
        }

        // 2. Verificação simultânea da atestação TEE WAVS/SGX vinculada ao digest exato da liquidação.
        bytes32 settlementDigest = computeSettlementDigest(blockNumber, stateRoot, proofSchemeId);
        if (!ITeeAttestationVerifier(teeVerifier).verifyAttestation(settlementDigest, teeAttestation))
        {
            revert InvalidTeeAttestation();
        }

        settledBlocks[blockNumber] = stateRoot;
        emit BlockSettled(blockNumber, stateRoot, proofSchemeId, settlementDigest);
    }
}
