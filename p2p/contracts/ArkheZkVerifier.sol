// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IZkVerifier} from "./IZkVerifier.sol";

/**
 * @title ArkheZkVerifier
 * @notice Shared BN254 Groth16 SNARK verifier compatible with SP1 / RISC Zero guest programs,
 *         with governance-controlled versioned program verification keys (vkeys).
 *
 * @dev Public inputs layout (2 BN254 scalar field elements, matching SP1 Groth16 wrapper):
 *      - input[0]: uint256(programVKey) (must be < SNARK_SCALAR_FIELD)
 *      - input[1]: uint256(sha256(publicValues)) & ((1 << 253) - 1)
 *
 *      Pairing check via EVM BN254 precompiles (0x06 ecAdd, 0x07 ecMul, 0x08 ecPairing):
 *        e(-A, B) * e(alpha, beta) * e(IC[0] + input[0]*IC[1] + input[1]*IC[2], gamma) * e(C, delta) == 1
 */
contract ArkheZkVerifier is IZkVerifier {
    /// @dev BN254 base field prime p.
    uint256 public constant PRIME_Q =
        21888242871839275222246405745257275088696311157297823662689037894645226208583;

    /// @dev BN254 scalar field order r.
    uint256 public constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    /// @dev Mask to truncate SHA-256 public values digest to 253 bits (< SNARK_SCALAR_FIELD).
    uint256 private constant PUBLIC_VALUES_MASK = (uint256(1) << 253) - 1;

    struct VerifyingKey {
        uint256[2] alpha1;
        uint256[2][2] beta2;
        uint256[2][2] gamma2;
        uint256[2][2] delta2;
        uint256[2] ic0;
        uint256[2] ic1;
        uint256[2] ic2;
    }

    address public governance;

    // Immutable Groth16 verifying key components for the zkVM wrapper circuit (SP1 convention).
    uint256 private immutable _alpha1X;
    uint256 private immutable _alpha1Y;
    uint256 private immutable _beta2X1;
    uint256 private immutable _beta2X2;
    uint256 private immutable _beta2Y1;
    uint256 private immutable _beta2Y2;
    uint256 private immutable _gamma2X1;
    uint256 private immutable _gamma2X2;
    uint256 private immutable _gamma2Y1;
    uint256 private immutable _gamma2Y2;
    uint256 private immutable _delta2X1;
    uint256 private immutable _delta2X2;
    uint256 private immutable _delta2Y1;
    uint256 private immutable _delta2Y2;
    uint256 private immutable _ic0X;
    uint256 private immutable _ic0Y;
    uint256 private immutable _ic1X;
    uint256 private immutable _ic1Y;
    uint256 private immutable _ic2X;
    uint256 private immutable _ic2Y;

    mapping(bytes32 => bytes32) public override activeVKeys;
    mapping(bytes32 => uint256) public override vkeyVersions;
    mapping(bytes32 => mapping(uint256 => bytes32)) public versionedVKeys;

    error UnauthorizedGovernance();
    error ZeroAddress();
    error InvalidProgramVKey();
    error InvalidVerifyingKey();

    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    event ProgramVKeyRotated(
        bytes32 indexed programId,
        uint256 indexed version,
        bytes32 previousVKey,
        bytes32 newVKey
    );

    modifier onlyGovernance() {
        if (msg.sender != governance) revert UnauthorizedGovernance();
        _;
    }

    constructor(address initialGovernance, VerifyingKey memory vk) {
        if (initialGovernance == address(0)) revert ZeroAddress();
        if (
            vk.alpha1[0] >= PRIME_Q ||
            vk.alpha1[1] >= PRIME_Q ||
            vk.ic0[0] >= PRIME_Q ||
            vk.ic0[1] >= PRIME_Q ||
            vk.ic1[0] >= PRIME_Q ||
            vk.ic1[1] >= PRIME_Q ||
            vk.ic2[0] >= PRIME_Q ||
            vk.ic2[1] >= PRIME_Q
        ) {
            revert InvalidVerifyingKey();
        }

        governance = initialGovernance;
        _alpha1X = vk.alpha1[0];
        _alpha1Y = vk.alpha1[1];
        _beta2X1 = vk.beta2[0][0];
        _beta2X2 = vk.beta2[0][1];
        _beta2Y1 = vk.beta2[1][0];
        _beta2Y2 = vk.beta2[1][1];
        _gamma2X1 = vk.gamma2[0][0];
        _gamma2X2 = vk.gamma2[0][1];
        _gamma2Y1 = vk.gamma2[1][0];
        _gamma2Y2 = vk.gamma2[1][1];
        _delta2X1 = vk.delta2[0][0];
        _delta2X2 = vk.delta2[0][1];
        _delta2Y1 = vk.delta2[1][0];
        _delta2Y2 = vk.delta2[1][1];
        _ic0X = vk.ic0[0];
        _ic0Y = vk.ic0[1];
        _ic1X = vk.ic1[0];
        _ic1Y = vk.ic1[1];
        _ic2X = vk.ic2[0];
        _ic2Y = vk.ic2[1];
        emit GovernanceUpdated(address(0), initialGovernance);
    }

    function setGovernance(address newGovernance) external onlyGovernance {
        if (newGovernance == address(0)) revert ZeroAddress();
        address previous = governance;
        governance = newGovernance;
        emit GovernanceUpdated(previous, newGovernance);
    }

    function rotateProgramVKey(bytes32 programId, bytes32 newVKey) external override onlyGovernance {
        if (programId == bytes32(0)) revert InvalidProgramVKey();
        if (newVKey == bytes32(0) || uint256(newVKey) >= SNARK_SCALAR_FIELD) {
            revert InvalidProgramVKey();
        }

        bytes32 previous = activeVKeys[programId];
        uint256 nextVersion = vkeyVersions[programId] + 1;
        activeVKeys[programId] = newVKey;
        vkeyVersions[programId] = nextVersion;
        versionedVKeys[programId][nextVersion] = newVKey;

        emit ProgramVKeyRotated(programId, nextVersion, previous, newVKey);
    }

    /**
     * @notice Computes the 253-bit BN254 scalar digest of ABI-encoded public values (SP1 convention).
     */
    function hashPublicValues(bytes calldata publicValues) public pure returns (uint256) {
        return uint256(sha256(publicValues)) & PUBLIC_VALUES_MASK;
    }

    /**
     * @notice Verifies a BN254 Groth16 SNARK proof over `(programVKey, hashPublicValues(publicValues))`.
     * @dev `proofBytes` must be 256 bytes encoding `(A.x, A.y, B.x1, B.x2, B.y1, B.y2, C.x, C.y)`.
     */
    function verifyProof(
        bytes32 programVKey,
        bytes calldata publicValues,
        bytes calldata proofBytes
    ) external view override returns (bool) {
        if (proofBytes.length != 256) {
            return false;
        }
        uint256 vkeyScalar = uint256(programVKey);
        if (vkeyScalar == 0 || vkeyScalar >= SNARK_SCALAR_FIELD) {
            return false;
        }

        uint256[8] memory proof;
        assembly {
            calldatacopy(proof, proofBytes.offset, 256)
        }

        // Validate all proof coordinates are strictly within BN254 base field Fq.
        for (uint256 i = 0; i < 8; i++) {
            if (proof[i] >= PRIME_Q) {
                return false;
            }
        }
        // Reject identity/zero points for A and C.
        if ((proof[0] == 0 && proof[1] == 0) || (proof[6] == 0 && proof[7] == 0)) {
            return false;
        }

        uint256 publicDigest = hashPublicValues(publicValues);

        // Compute vk_x = IC[0] + vkeyScalar * IC[1] + publicDigest * IC[2]
        (bool ok1, uint256[2] memory mul1) = _ecMul([_ic1X, _ic1Y], vkeyScalar);
        if (!ok1) return false;

        (bool ok2, uint256[2] memory vkX) = _ecAdd([_ic0X, _ic0Y], mul1);
        if (!ok2) return false;

        (bool ok3, uint256[2] memory mul2) = _ecMul([_ic2X, _ic2Y], publicDigest);
        if (!ok3) return false;

        (bool ok4, uint256[2] memory vkXFinal) = _ecAdd(vkX, mul2);
        if (!ok4) return false;

        // Negate A on BN254 G1: -(x, y) = (x, (PRIME_Q - y) % PRIME_Q)
        uint256 negAy = proof[1] == 0 ? 0 : PRIME_Q - proof[1];

        // Prepare 4-pair input (24 uint256 words = 768 bytes) for precompile 0x08 (ecPairing):
        // (-A, B), (alpha1, beta2), (vkXFinal, gamma2), (C, delta2)
        uint256[24] memory input;
        // Pair 1: (-A, B)
        input[0] = proof[0];
        input[1] = negAy;
        input[2] = proof[2];
        input[3] = proof[3];
        input[4] = proof[4];
        input[5] = proof[5];

        // Pair 2: (alpha1, beta2)
        input[6] = _alpha1X;
        input[7] = _alpha1Y;
        input[8] = _beta2X1;
        input[9] = _beta2X2;
        input[10] = _beta2Y1;
        input[11] = _beta2Y2;

        // Pair 3: (vkXFinal, gamma2)
        input[12] = vkXFinal[0];
        input[13] = vkXFinal[1];
        input[14] = _gamma2X1;
        input[15] = _gamma2X2;
        input[16] = _gamma2Y1;
        input[17] = _gamma2Y2;

        // Pair 4: (C, delta2)
        input[18] = proof[6];
        input[19] = proof[7];
        input[20] = _delta2X1;
        input[21] = _delta2X2;
        input[22] = _delta2Y1;
        input[23] = _delta2Y2;

        uint256[1] memory out;
        bool success;
        assembly {
            success := staticcall(gas(), 0x08, input, 768, out, 32)
        }
        return success && out[0] == 1;
    }

    function _ecAdd(uint256[2] memory p1, uint256[2] memory p2)
        internal
        view
        returns (bool success, uint256[2] memory result)
    {
        uint256[4] memory input;
        input[0] = p1[0];
        input[1] = p1[1];
        input[2] = p2[0];
        input[3] = p2[1];
        assembly {
            success := staticcall(gas(), 0x06, input, 128, result, 64)
        }
    }

    function _ecMul(uint256[2] memory p, uint256 s)
        internal
        view
        returns (bool success, uint256[2] memory result)
    {
        uint256[3] memory input;
        input[0] = p[0];
        input[1] = p[1];
        input[2] = s;
        assembly {
            success := staticcall(gas(), 0x07, input, 96, result, 64)
        }
    }
}
