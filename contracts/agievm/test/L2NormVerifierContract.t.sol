// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {IL2NormVerifier} from "../src/MetacognitiveGate.sol";
import {SolidityL2NormVerifier} from "../src/SolidityL2NormVerifier.sol";
import {MockL2NormVerifier} from "./MockL2NormVerifier.sol";

/// @title L2NormVerifierContractTest
/// @notice Teste contratual parametrizado que executa vetores `int64` big-endian e compromissos `keccak256`
///         idênticos contra `MockL2NormVerifier` e `SolidityL2NormVerifier` (Commit 1 da regra de 4 commits).
contract L2NormVerifierContractTest is Test {
    SolidityL2NormVerifier private prodVerifier;
    MockL2NormVerifier private mockVerifier;

    function setUp() public {
        prodVerifier = new SolidityL2NormVerifier();
        mockVerifier = new MockL2NormVerifier();
    }

    function _packInt64(int64[] memory values) internal pure returns (bytes memory packed) {
        packed = new bytes(values.length * 8);
        for (uint256 i = 0; i < values.length; i++) {
            bytes8 word = bytes8(uint64(values[i]));
            uint256 offset = i * 8;
            for (uint256 j = 0; j < 8; j++) {
                packed[offset + j] = word[j];
            }
        }
    }

    function _assertContractVectors(IL2NormVerifier verifier) internal view {
        // 1. Vetor 3-4-5 em ponto fixo (escala 1e6): sqrt(3e6^2 + 4e6^2) = 5_000_000.
        {
            int64[] memory beforeArr = new int64[](2);
            beforeArr[0] = 0;
            beforeArr[1] = 0;
            int64[] memory afterArr = new int64[](2);
            afterArr[0] = 3_000_000;
            afterArr[1] = 4_000_000;

            bytes memory wb = _packInt64(beforeArr);
            bytes memory wa = _packInt64(afterArr);
            (bool ok, uint256 delta) = verifier.verifyL2Delta(keccak256(wb), keccak256(wa), wb, wa);
            assertTrue(ok);
            assertEq(delta, 5_000_000);
        }

        // 2. Valores negativos e transição cruzando zero: |-1_500_000 - 1_500_000| = 3_000_000, |2_000_000 - (-2_000_000)| = 4_000_000.
        {
            int64[] memory beforeArr = new int64[](2);
            beforeArr[0] = 1_500_000;
            beforeArr[1] = -2_000_000;
            int64[] memory afterArr = new int64[](2);
            afterArr[0] = -1_500_000;
            afterArr[1] = 2_000_000;

            bytes memory wb = _packInt64(beforeArr);
            bytes memory wa = _packInt64(afterArr);
            (bool ok, uint256 delta) = verifier.verifyL2Delta(keccak256(wb), keccak256(wa), wb, wa);
            assertTrue(ok);
            assertEq(delta, 5_000_000);
        }

        // 3. Delta zero válido.
        {
            bytes memory wb = abi.encodePacked(bytes8(uint64(int64(-42_000))));
            (bool ok, uint256 delta) = verifier.verifyL2Delta(keccak256(wb), keccak256(wb), wb, wb);
            assertTrue(ok);
            assertEq(delta, 0);
        }

        // 4. Extremos int64 (type(int64).min -> type(int64).max) sem overflow.
        {
            bytes memory wb = abi.encodePacked(bytes8(uint64(type(int64).min)));
            bytes memory wa = abi.encodePacked(bytes8(uint64(type(int64).max)));
            (bool ok, uint256 delta) = verifier.verifyL2Delta(keccak256(wb), keccak256(wa), wb, wa);
            assertTrue(ok);
            assertEq(delta, uint256(type(uint64).max));
        }

        // 5. Falha fechada: buffers vazios.
        {
            bytes memory empty = hex"";
            (bool ok, uint256 delta) = verifier.verifyL2Delta(keccak256(empty), keccak256(empty), empty, empty);
            assertFalse(ok);
            assertEq(delta, 0);
        }

        // 6. Falha fechada: desalinhado (não múltiplo de 8 bytes).
        {
            bytes memory bad = hex"0102030405";
            (bool ok, uint256 delta) = verifier.verifyL2Delta(keccak256(bad), keccak256(bad), bad, bad);
            assertFalse(ok);
            assertEq(delta, 0);
        }

        // 7. Falha fechada: comprimentos diferentes.
        {
            bytes memory wb = abi.encodePacked(bytes8(uint64(int64(1))));
            bytes memory wa = abi.encodePacked(bytes8(uint64(int64(1))), bytes8(uint64(int64(2))));
            (bool ok, uint256 delta) = verifier.verifyL2Delta(keccak256(wb), keccak256(wa), wb, wa);
            assertFalse(ok);
            assertEq(delta, 0);
        }

        // 8. Falha fechada: compromisso keccak256 adulterado (before ou after).
        {
            bytes memory wb = abi.encodePacked(bytes8(uint64(int64(0))));
            bytes memory wa = abi.encodePacked(bytes8(uint64(int64(1_000_000))));
            (bool okBefore, uint256 deltaBefore) =
                verifier.verifyL2Delta(keccak256("wrong-before"), keccak256(wa), wb, wa);
            assertFalse(okBefore);
            assertEq(deltaBefore, 0);

            (bool okAfter, uint256 deltaAfter) = verifier.verifyL2Delta(keccak256(wb), keccak256("wrong-after"), wb, wa);
            assertFalse(okAfter);
            assertEq(deltaAfter, 0);
        }

        // 9. Falha fechada: vetor excede MAX_VECTOR_ELEMENTS (4096).
        {
            bytes memory oversized = new bytes((4096 + 1) * 8);
            bytes32 h = keccak256(oversized);
            (bool ok, uint256 delta) = verifier.verifyL2Delta(h, h, oversized, oversized);
            assertFalse(ok);
            assertEq(delta, 0);
        }
    }

    function test_contract_vectors_on_mock_l2_norm_verifier() public view {
        _assertContractVectors(mockVerifier);
    }

    function test_contract_vectors_on_solidity_l2_norm_verifier() public view {
        _assertContractVectors(prodVerifier);
    }

    function test_pack_helpers_match_big_endian_i64_layout() public view {
        bytes memory scalar = prodVerifier.packScalar(-1);
        assertEq(scalar, hex"ffffffffffffffff");

        int64[] memory vec = new int64[](2);
        vec[0] = 1_000_000;
        vec[1] = -1_000_000;
        bytes memory packed = prodVerifier.packVector(vec);
        assertEq(packed.length, 16);
        assertEq(packed, mockVerifier.packVector(vec));
    }
}
