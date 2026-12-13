// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ArkheZkVerifier} from "../ArkheZkVerifier.sol";

interface Vm {
    function prank(address msgSender) external;
    function startPrank(address msgSender) external;
    function stopPrank() external;
    function deal(address who, uint256 newBalance) external;
    function warp(uint256 newTimestamp) external;
    function expectRevert(bytes4 revertSelector) external;
    function expectRevert() external;
}

/**
 * @title ZkTestHelper
 * @notice Generates mathematically valid BN254 Groth16 verifying keys and proofs against
 *         EVM BN254 precompiles (0x06, 0x07, 0x08) for deterministic Foundry verification
 *         and real gas measurement.
 */
abstract contract ZkTestHelper {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    // Standard BN254 G1 generator: (1, 2)
    uint256 internal constant G1_X = 1;
    uint256 internal constant G1_Y = 2;

    // Standard BN254 G2 generator in EVM ecPairing ordering: (x_imag, x_real, y_imag, y_real)
    uint256 internal constant G2_X1 =
        11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 internal constant G2_X2 =
        10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 internal constant G2_Y1 =
        4082367875863433681332203403145435568316851327593401208105741076214120093531;
    uint256 internal constant G2_Y2 =
        8495653923123431417604973247489272438418190587263600148770280649306958101930;

    uint256 internal constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    uint256 internal constant PUBLIC_VALUES_MASK = (uint256(1) << 253) - 1;

    function _testVerifyingKey() internal pure returns (ArkheZkVerifier.VerifyingKey memory vk) {
        uint256[2] memory g1 = [G1_X, G1_Y];
        uint256[2][2] memory g2 = [[G2_X1, G2_X2], [G2_Y1, G2_Y2]];

        vk.alpha1 = g1;
        vk.beta2 = g2;
        vk.gamma2 = g2;
        vk.delta2 = g2;
        vk.ic0 = g1;
        vk.ic1 = g1;
        vk.ic2 = g1;
    }

    /**
     * @notice Derives a valid BN254 scalar vkey from an arbitrary label.
     */
    function _vkey(string memory label) internal pure returns (bytes32) {
        return bytes32(uint256(keccak256(bytes(label))) & PUBLIC_VALUES_MASK);
    }

    /**
     * @notice Produces a mathematically valid 256-byte BN254 Groth16 proof for `_testVerifyingKey()`
     *         over `(programVKey, publicValues)` such that EVM precompile 0x08 returns 1.
     */
    function _makeGroth16Proof(bytes32 programVKey, bytes memory publicValues)
        internal
        view
        returns (bytes memory)
    {
        uint256 publicDigest = uint256(sha256(publicValues)) & PUBLIC_VALUES_MASK;
        uint256 vkeyScalar = uint256(programVKey);

        // With alpha = G1, IC0 = IC1 = IC2 = G1, C = G1, B = beta = gamma = delta = G2:
        // A = (1 + 1 + vkeyScalar + publicDigest + 1) * G1 = (3 + vkeyScalar + publicDigest) * G1
        uint256 scalarA = addmod(3, addmod(vkeyScalar, publicDigest, SNARK_SCALAR_FIELD), SNARK_SCALAR_FIELD);
        uint256[2] memory pointA = _g1Mul(scalarA);

        return abi.encode(
            pointA[0],
            pointA[1],
            G2_X1,
            G2_X2,
            G2_Y1,
            G2_Y2,
            G1_X,
            G1_Y
        );
    }

    function _g1Mul(uint256 s) internal view returns (uint256[2] memory result) {
        uint256[3] memory input = [G1_X, G1_Y, s];
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x07, input, 96, result, 64)
        }
        require(ok, "ecMul failed");
    }
}
