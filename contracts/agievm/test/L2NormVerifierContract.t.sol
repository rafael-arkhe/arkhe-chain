// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {IL2NormVerifier} from "../src/MetacognitiveGate.sol";
import {MockL2NormVerifier} from "./MockL2NormVerifier.sol";

/// @title L2NormVerifierContractTest
/// @notice Teste de contrato parametrizado executando os mesmos vetores `i64` empacotados e
///         compromissos `CompactHash32` validados em `stylus-metacognitive-gate::verify_l2_delta`.
contract L2NormVerifierContractTest is Test {
    struct GoldenVector {
        bytes beforeRaw;
        bytes afterRaw;
        bytes32 hashBefore;
        bytes32 hashAfter;
        bool expectedValid;
        uint256 expectedDelta;
    }

    MockL2NormVerifier private verifier;

    function setUp() public {
        verifier = new MockL2NormVerifier();
    }

    function _runContractSuite(IL2NormVerifier target) internal view {
        GoldenVector[] memory vectors = new GoldenVector[](8);

        // 1. Triângulo 3-4-5 escalado por 1e6 -> delta = 5_000_000
        vectors[0] = GoldenVector({
            beforeRaw: hex"00000000000000000000000000000000",
            afterRaw: hex"00000000002dc6c000000000003d0900",
            hashBefore: 0x9f4e4ede4cc04cf7b4a44220ffc737c553ff0338c8de75b8ea54a3f5df372b3e,
            hashAfter: 0xd41906594a830aa21b1b830821fb1bd061bc0aa2b66601b2e6e504d29010f1aa,
            expectedValid: true,
            expectedDelta: 5_000_000
        });

        // 2. Pesos negativos e positivos ([-1.5, 2.0, -0.5] -> [1.5, -2.0, -0.5]) -> delta = 5_000_000
        vectors[1] = GoldenVector({
            beforeRaw: hex"ffffffffffe91ca000000000001e8480fffffffffff85ee0",
            afterRaw: hex"000000000016e360ffffffffffe17b80fffffffffff85ee0",
            hashBefore: 0x3d4cada5b6449720e8e49e9b25bec9c2217d1c0df69774bfb10cd52d5b201ddc,
            hashAfter: 0xa1a04acd0c8cc3cdf9367fcaef9571e48ba4d2a8ffb29ade11cb02cd75f4a694,
            expectedValid: true,
            expectedDelta: 5_000_000
        });

        // 3. Delta zero
        vectors[2] = GoldenVector({
            beforeRaw: hex"000000000012d687ffffffffff8b344f",
            afterRaw: hex"000000000012d687ffffffffff8b344f",
            hashBefore: 0xa2f9556cd3aedcbe5038f18e750454c123480ea0a76c220a35af4781ee9129e8,
            hashAfter: 0xa2f9556cd3aedcbe5038f18e750454c123480ea0a76c220a35af4781ee9129e8,
            expectedValid: true,
            expectedDelta: 0
        });

        // 4. Escalar único (0 -> 2.5)
        vectors[3] = GoldenVector({
            beforeRaw: hex"0000000000000000",
            afterRaw: hex"00000000002625a0",
            hashBefore: 0x87614d2f0bc9ec873c6c2db186d1e13ad6f3136cfe8c67bfca4bdf186ffaba23,
            hashAfter: 0xd7fbf118d07a5061ac646c09ebd483b51b567716eb6b1217eff0aa18a6a14298,
            expectedValid: true,
            expectedDelta: 2_500_000
        });

        // 5. Compromisso CompactHash32 adulterado -> falha fechado (false, 0)
        vectors[4] = GoldenVector({
            beforeRaw: hex"00000000000000000000000000000000",
            afterRaw: hex"00000000002dc6c000000000003d0900",
            hashBefore: 0x9f4e4ede4cc04cf7b4a44220ffc737c553ff0338c8de75b8ea54a3f5df372b3e,
            hashAfter: 0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef,
            expectedValid: false,
            expectedDelta: 0
        });

        // 6. Comprimento ímpar / desalinhado a 8 bytes -> falha fechado (false, 0)
        vectors[5] = GoldenVector({
            beforeRaw: hex"00000000000000",
            afterRaw: hex"00000000000001",
            hashBefore: keccak256("odd-before"),
            hashAfter: keccak256("odd-after"),
            expectedValid: false,
            expectedDelta: 0
        });

        // 7. Comprimentos divergentes -> falha fechado (false, 0)
        vectors[6] = GoldenVector({
            beforeRaw: hex"0000000000000000",
            afterRaw: hex"00000000002dc6c000000000003d0900",
            hashBefore: 0x87614d2f0bc9ec873c6c2db186d1e13ad6f3136cfe8c67bfca4bdf186ffaba23,
            hashAfter: 0xd41906594a830aa21b1b830821fb1bd061bc0aa2b66601b2e6e504d29010f1aa,
            expectedValid: false,
            expectedDelta: 0
        });

        // 8. Overflow de u128 com extremos i64::MIN -> i64::MAX -> falha fechado (false, 0)
        vectors[7] = GoldenVector({
            beforeRaw: hex"80000000000000008000000000000000",
            afterRaw: hex"7fffffffffffffff7fffffffffffffff",
            hashBefore: 0x35597528a08e9bcc8d3af00d4142204183888e1455226fceff3e83adf5cd9658,
            hashAfter: 0x38333cb81b172480c71baff28ac5cc0dfb2650d840562e2ec86d1a526a8612d2,
            expectedValid: false,
            expectedDelta: 0
        });

        for (uint256 i = 0; i < vectors.length; i++) {
            (bool ok, uint256 delta) = target.verifyL2Delta(
                vectors[i].hashBefore, vectors[i].hashAfter, vectors[i].beforeRaw, vectors[i].afterRaw
            );
            assertEq(ok, vectors[i].expectedValid, "valid mismatch");
            assertEq(delta, vectors[i].expectedDelta, "delta mismatch");
        }

        // Buffers vazios devem sempre falhar fechado (false, 0).
        (bool emptyOk, uint256 emptyDelta) = target.verifyL2Delta(
            0x87614d2f0bc9ec873c6c2db186d1e13ad6f3136cfe8c67bfca4bdf186ffaba23,
            0xd7fbf118d07a5061ac646c09ebd483b51b567716eb6b1217eff0aa18a6a14298,
            hex"",
            hex""
        );
        assertFalse(emptyOk);
        assertEq(emptyDelta, 0);
    }

    function test_parameterized_golden_vectors_match_stylus_compact_hash32() public view {
        _runContractSuite(verifier);
    }
}
