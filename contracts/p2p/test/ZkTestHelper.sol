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
    function load(address target, bytes32 slot) external view returns (bytes32);
    function store(address target, bytes32 slot, bytes32 value) external;
    function addr(uint256 privateKey) external pure returns (address keyAddr);
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
}

/**
 * @title ZkTestHelper
 * @notice Generates mathematically valid BN254 Groth16 verifying keys and canonical RISC Zero
 *         260-byte seals against EVM BN254 precompiles (0x06, 0x07, 0x08) for deterministic
 *         Foundry verification and real gas measurement.
 */
abstract contract ZkTestHelper {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    // Standard BN254 G1 generator: (1, 2)
    uint256 internal constant G1_X = 1;
    uint256 internal constant G1_Y = 2;

    // Standard BN254 G2 generator in EVM ecPairing ordering: (x_imag, x_real, y_imag, y_real)
    uint256 internal constant G2_X1 = 11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 internal constant G2_X2 = 10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 internal constant G2_Y1 = 4082367875863433681332203403145435568316851327593401208105741076214120093531;
    uint256 internal constant G2_Y2 = 8495653923123431417604973247489272438418190587263600148770280649306958101930;

    uint256 internal constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    bytes32 internal constant TEST_CONTROL_ROOT = 0xe6feef13db7aed4a731c7b0852de1f5c89b137726073f625d05333184d3a551d;
    bytes32 internal constant TEST_BN254_CONTROL_ID =
        0xde81d091ba14062acb5023b3b36deee95624e3fd47475cb7ff64aed5f9eac20a;
    bytes4 internal constant TEST_SELECTOR = 0xe71e6620;

    bytes32 private constant TAG_SYSTEM_STATE = sha256("risc0.SystemState");
    bytes32 private constant TAG_OUTPUT = sha256("risc0.Output");
    bytes32 private constant TAG_RECEIPT_CLAIM = sha256("risc0.ReceiptClaim");

    function _testVerifyingKey() internal pure returns (ArkheZkVerifier.VerifyingKey memory vk) {
        uint256[2] memory g1 = [G1_X, G1_Y];
        uint256[2][2] memory g2 = [[G2_X1, G2_X2], [G2_Y1, G2_Y2]];

        vk.controlRoot = TEST_CONTROL_ROOT;
        vk.bn254ControlId = TEST_BN254_CONTROL_ID;
        vk.selector = TEST_SELECTOR;
        vk.alpha1 = g1;
        vk.beta2 = g2;
        vk.gamma2 = g2;
        vk.delta2 = g2;
        vk.ic0 = g1;
        vk.ic1 = g1;
        vk.ic2 = g1;
        vk.ic3 = g1;
        vk.ic4 = g1;
        vk.ic5 = g1;
    }

    /**
     * @notice Derives a deterministic 32-byte RISC Zero image ID from a label.
     */
    function _vkey(string memory label) internal pure returns (bytes32) {
        return sha256(bytes(label));
    }

    function _reverseBytes32(bytes32 input) internal pure returns (bytes32 out) {
        uint256 v = uint256(input);
        uint256 r = 0;
        for (uint256 i = 0; i < 32; i++) {
            r = (r << 8) | (v & 0xff);
            v >>= 8;
        }
        out = bytes32(r);
    }

    function _splitDigest(bytes32 digest) internal pure returns (uint256 low128, uint256 high128) {
        uint256 reversed = uint256(_reverseBytes32(digest));
        low128 = uint256(uint128(reversed));
        high128 = reversed >> 128;
    }

    function _computeClaimDigest(bytes32 imageId, bytes32 journalDigest) internal pure returns (bytes32) {
        bytes32 sysZero = sha256(abi.encodePacked(TAG_SYSTEM_STATE, bytes32(0), bytes4(0), bytes2(0x0100)));
        bytes32 outputDigest = sha256(abi.encodePacked(TAG_OUTPUT, journalDigest, bytes32(0), bytes2(0x0200)));
        return sha256(
            abi.encodePacked(
                TAG_RECEIPT_CLAIM, bytes32(0), imageId, sysZero, outputDigest, bytes4(0), bytes4(0), bytes2(0x0400)
            )
        );
    }

    /**
     * @notice Produces a mathematically valid canonical 260-byte RISC Zero Groth16 seal
     *         (`selector || A || B || C`) for `_testVerifyingKey()` over `(programVKey, publicValues)`
     *         such that EVM precompile 0x08 returns 1.
     */
    function _makeGroth16Proof(bytes32 programVKey, bytes memory publicValues) internal view returns (bytes memory) {
        (uint256 a0, uint256 a1) = _splitDigest(TEST_CONTROL_ROOT);
        bytes32 claimDigest = _computeClaimDigest(programVKey, sha256(publicValues));
        (uint256 c0, uint256 c1) = _splitDigest(claimDigest);
        uint256 idScalar = uint256(_reverseBytes32(TEST_BN254_CONTROL_ID));

        // With alpha = IC0..IC5 = C = G1 and B = beta = gamma = delta = G2:
        // A = (1 + 1 + a0 + a1 + c0 + c1 + idScalar + 1) * G1
        uint256 scalarA = addmod(3, a0, SNARK_SCALAR_FIELD);
        scalarA = addmod(scalarA, a1, SNARK_SCALAR_FIELD);
        scalarA = addmod(scalarA, c0, SNARK_SCALAR_FIELD);
        scalarA = addmod(scalarA, c1, SNARK_SCALAR_FIELD);
        scalarA = addmod(scalarA, idScalar, SNARK_SCALAR_FIELD);

        uint256[2] memory pointA = _g1Mul(scalarA);

        return abi.encodePacked(TEST_SELECTOR, abi.encode(pointA[0], pointA[1], G2_X1, G2_X2, G2_Y1, G2_Y2, G1_X, G1_Y));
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
