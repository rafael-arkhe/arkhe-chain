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
    bytes32 public constant REJECTED_DEPRECATED_PROOF_SCHEME =
        keccak256("REJECTED_DEPRECATED_PROOF_SCHEME");

    enum ProofSchemeStatus {
        UNREGISTERED,
        ACTIVE,
        DEPRECATED,
        REVOKED
    }

    address public zkVerifier;
    address public teeVerifier;
    address public immutable governance;
    mapping(uint256 => bytes32) public settledBlocks;
    mapping(bytes32 => ProofSchemeStatus) public proofSchemeStatus;

    event BlockSettled(
        uint256 indexed blockNumber,
        bytes32 indexed stateRoot,
        bytes32 indexed proofSchemeId,
        bytes32 settlementDigest
    );
    event VerifierUpdated(address indexed oldVerifier, address indexed newVerifier);
    event TeeVerifierUpdated(address indexed oldTeeVerifier, address indexed newTeeVerifier);
    event ProofSchemeRegistered(bytes32 indexed schemeId);
    event ProofSchemeDeprecated(bytes32 indexed schemeId);
    event ProofSchemeRevoked(bytes32 indexed schemeId);

    error VerifierAbsent();
    error TeeVerifierAbsent();
    error MissingTeeAttestation();
    error InvalidValidityProof();
    error InvalidTeeAttestation();
    error DeprecatedProofScheme(bytes32 schemeId, bytes32 reasonCode);
    error InvalidProofScheme();
    error BlockAlreadySettled(uint256 blockNumber);
    error Unauthorized();
    error InvalidProofScheme();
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

    function setTeeVerifier(address newTeeVerifier) external onlyGovernance {
        emit TeeVerifierUpdated(teeVerifier, newTeeVerifier);
        teeVerifier = newTeeVerifier;
    }

    function registerProofScheme(bytes32 schemeId) external onlyGovernance {
        if (schemeId == bytes32(0) || proofSchemeStatus[schemeId] != ProofSchemeStatus.UNREGISTERED) {
            revert InvalidProofScheme();
        }
        proofSchemeStatus[schemeId] = ProofSchemeStatus.ACTIVE;
        emit ProofSchemeRegistered(schemeId);
    }

    function deprecateProofScheme(bytes32 schemeId) external onlyGovernance {
        if (proofSchemeStatus[schemeId] != ProofSchemeStatus.ACTIVE) {
            revert InvalidProofScheme();
        }
        proofSchemeStatus[schemeId] = ProofSchemeStatus.DEPRECATED;
        emit ProofSchemeDeprecated(schemeId);
    }

    function revokeProofScheme(bytes32 schemeId) external onlyGovernance {
        ProofSchemeStatus current = proofSchemeStatus[schemeId];
        if (current != ProofSchemeStatus.ACTIVE && current != ProofSchemeStatus.DEPRECATED) {
            revert InvalidProofScheme();
        }
        proofSchemeStatus[schemeId] = ProofSchemeStatus.REVOKED;
        emit ProofSchemeRevoked(schemeId);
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
