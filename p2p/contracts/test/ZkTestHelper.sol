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
 * @notice Provides production RISC Zero v3.0/v3.1 Groth16 verifying keys, golden real
 *         RISC Zero BN254 Groth16 receipts, and algebraic test proofs for Foundry testing.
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

    // Golden real RISC Zero v3.1.0 BN254 Groth16 proof verified against the production v3.1 verifying key.
    bytes internal constant GOLDEN_RISC0_SEAL =
        hex"e71e662021a0c81a5cc1c5cddabc3eefe6a3841315ad1a1cd74da3f34db1db91d01240a70b220d069e774da52f06c0d0ca166b219f0e1b0548a08270fa88f5e71a55bb2911fba8d9c52968295894f9b6e1804afcda16b66956ad973a290cb8d6736813502b336b4ec0382ab1a7508781f3e1a8d7ea73d4491382cae39ec9f14aff07f53623bc5d3d6a718a686588bd6027b1713110031c85fa34117a4fed94d98a41fe8e0bcf572d3389eedcc34ec00bd1aa571b0bcaa80af13b30bf3cb26741e56deabb23d1abf7efdfba3f55523687ce10ef220c8d6d879f2e9161684f044e6e3597a2087d050b687d2242476dde08f789d726635f51ccd6fc216091297f0b7b416a6a";
    bytes internal constant GOLDEN_RISC0_JOURNAL =
        hex"6a75737420612073696d706c652072656365697074";
    bytes32 internal constant GOLDEN_RISC0_IMAGE_ID =
        0xc92414d80cdeb43ba0f4ff4882447c21f18b547d41ffa506a84da164e8e31f7d;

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
        vk.ic3 = g1;
        vk.ic4 = g1;
        vk.ic5 = g1;
        vk.controlRoot = keccak256("arkhe-test-control-root");
        vk.bn254ControlId = bytes32(uint256(1));
    }

    function _vkey(string memory label) internal pure returns (bytes32) {
        return keccak256(bytes(label));
    }

    ArkheZkVerifier private _cachedTestVerifier;

    /**
     * @notice Produces a mathematically valid 260-byte RISC Zero seal (`selector || 256B proof`)
     *         for `_testVerifyingKey()` over `(programVKey, publicValues)`.
     */
    function _makeGroth16Proof(bytes32 programVKey, bytes memory publicValues)
        internal
        returns (bytes memory)
    {
        if (address(_cachedTestVerifier) == address(0)) {
            _cachedTestVerifier = new ArkheZkVerifier(address(this), _testVerifyingKey());
        }
        return _makeGroth16Proof(_cachedTestVerifier, programVKey, publicValues);
    }

    /**
     * @notice Produces a mathematically valid 260-byte RISC Zero seal (`selector || 256B proof`)
     *         for the given test verifier over `(programVKey, publicValues)`.
     */
    function _makeGroth16Proof(
        ArkheZkVerifier verifier,
        bytes32 programVKey,
        bytes memory publicValues
    ) internal view returns (bytes memory) {
        bytes32 claimDigest = verifier.computeClaimDigest(programVKey, publicValues);
        (bytes16 c0, bytes16 c1) = verifier.splitDigest(claimDigest);

        uint256 sumInputs = addmod(
            uint256(uint128(verifier.CONTROL_ROOT_0())),
            uint256(uint128(verifier.CONTROL_ROOT_1())),
            SNARK_SCALAR_FIELD
        );
        sumInputs = addmod(sumInputs, uint256(uint128(c0)), SNARK_SCALAR_FIELD);
        sumInputs = addmod(sumInputs, uint256(uint128(c1)), SNARK_SCALAR_FIELD);
        sumInputs = addmod(sumInputs, uint256(verifier.BN254_CONTROL_ID()), SNARK_SCALAR_FIELD);

        // With alpha = IC0..IC5 = C = G1 and B = beta = gamma = delta = G2:
        // A = (1 + 1 + sumInputs + 1) * G1 = (3 + sumInputs) * G1
        uint256 scalarA = addmod(3, sumInputs, SNARK_SCALAR_FIELD);
        uint256[2] memory pointA = _g1Mul(scalarA);

        return abi.encodePacked(
            verifier.SELECTOR(),
            abi.encode(pointA[0], pointA[1], G2_X1, G2_X2, G2_Y1, G2_Y2, G1_X, G1_Y)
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
