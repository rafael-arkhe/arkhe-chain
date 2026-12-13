// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {P256Verifier} from "../src/P256Verifier.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";

interface Vm {
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function expectCall(address callee, bytes calldata data, uint64 count) external;
}

/// @notice Mock do precompilado RIP-7212 (0x0100) para testar o caminho rápido em 0x0100.
contract MockRip7212Precompile {
    bytes32 private constant EXPECTED_HASH =
        0x14161320aa4448c038cf5292e7f920e933cffbe5f4edee30d28ffe6819f2e0f3;
    uint256 private constant EXPECTED_R =
        0xf2b9c773933948fb09f3f430e2a118fc7d4057ea3eacc327829eceaad50041fc;
    uint256 private constant EXPECTED_S =
        0x2288dab5a455947e5563c7793911a249ce75d382cbc307a91b6b2097f31c4065;
    uint256 private constant EXPECTED_X =
        0x16e980a9cae3a3554940f05c65064defe13c7b26a885105d01cd787fef428ded;
    uint256 private constant EXPECTED_Y =
        0x7c5ff6dedde39b0ce85a134a97f44df043043462e2e13def22eec6643a330db1;

    fallback() external {
        if (msg.data.length != 160) {
            assembly {
                return(0, 0)
            }
        }
        (bytes32 h, uint256 r, uint256 s, uint256 x, uint256 y) =
            abi.decode(msg.data, (bytes32, uint256, uint256, uint256, uint256));
        if (
            h == EXPECTED_HASH && r == EXPECTED_R && s == EXPECTED_S && x == EXPECTED_X
                && y == EXPECTED_Y
        ) {
            assembly {
                mstore(0x00, 1)
                return(0x00, 0x20)
            }
        }
        assembly {
            return(0, 0)
        }
    }
}

contract P256VerifierTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant P256_N =
        0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;

    // Vetores reais NIST P-256 (secp256r1) normalizados em low-s.
    uint256 private constant PUB_X =
        0x16e980a9cae3a3554940f05c65064defe13c7b26a885105d01cd787fef428ded;
    uint256 private constant PUB_Y =
        0x7c5ff6dedde39b0ce85a134a97f44df043043462e2e13def22eec6643a330db1;

    bytes32 private constant HASH_1 =
        0x14161320aa4448c038cf5292e7f920e933cffbe5f4edee30d28ffe6819f2e0f3;
    uint256 private constant R_1 =
        0xf2b9c773933948fb09f3f430e2a118fc7d4057ea3eacc327829eceaad50041fc;
    uint256 private constant S_1 =
        0x2288dab5a455947e5563c7793911a249ce75d382cbc307a91b6b2097f31c4065;

    bytes32 private constant HASH_2 =
        0xbccda57915b8561232558846d6e5f797de0a30f1976449e1d55b831d77d9287a;
    uint256 private constant R_2 =
        0x1f548960801aca99b21dabdb35b5ff868b09592d6479ebcc2eb164ec9a849d9b;
    uint256 private constant S_2 =
        0x7c350b35e45e7b412a386e3b9b5eec3b22a6e82261b1eda595747a9274b930ee;

    P256Verifier private verifier;

    function setUp() public {
        verifier = new P256Verifier();
        // Garante que 0x0100 inicia vazio (sem precompilado) para os testes de fallback.
        vm.etch(address(0x0100), "");
    }

    function test_p256_valid_vectors_pass_via_pure_solidity_fallback() public view {
        bytes memory pubkey = abi.encodePacked(bytes32(PUB_X), bytes32(PUB_Y));

        (bool valid1, bytes32 reason1) = verifier.verify(
            HASH_1,
            abi.encodePacked(bytes32(R_1), bytes32(S_1)),
            pubkey,
            ReasonCodes.SCHEME_P256_SECP256R1
        );
        assert(valid1);
        assert(reason1 == ReasonCodes.APPROVED);

        (bool valid2, bytes32 reason2) = verifier.verify(
            HASH_2,
            abi.encodePacked(bytes32(R_2), bytes32(S_2)),
            pubkey,
            ReasonCodes.SCHEME_P256_SECP256R1
        );
        assert(valid2);
        assert(reason2 == ReasonCodes.APPROVED);
    }

    function test_p256_valid_vector_passes_via_rip7212_mock_precompile() public {
        MockRip7212Precompile mockPrecompile = new MockRip7212Precompile();
        vm.etch(address(0x0100), address(mockPrecompile).code);

        bytes memory expectedPrecompileInput = abi.encode(HASH_1, R_1, S_1, PUB_X, PUB_Y);
        vm.expectCall(address(0x0100), expectedPrecompileInput, 1);

        (bool valid, bytes32 reason) = verifier.verify(
            HASH_1,
            abi.encodePacked(bytes32(R_1), bytes32(S_1)),
            abi.encodePacked(bytes32(PUB_X), bytes32(PUB_Y)),
            ReasonCodes.SCHEME_P256_SECP256R1
        );
        assert(valid);
        assert(reason == ReasonCodes.APPROVED);
    }

    function test_p256_rejects_high_s_in_both_fallback_and_precompile() public {
        uint256 highS = P256_N - S_1;
        bytes memory highSSig = abi.encodePacked(bytes32(R_1), bytes32(highS));
        bytes memory pubkey = abi.encodePacked(bytes32(PUB_X), bytes32(PUB_Y));

        // 1. Caminho de fallback (0x0100 ausente)
        (bool validFallback, bytes32 reasonFallback) =
            verifier.verify(HASH_1, highSSig, pubkey, ReasonCodes.SCHEME_P256_SECP256R1);
        assert(!validFallback);
        assert(reasonFallback == ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // 2. Com mock RIP-7212 instalado, high-s deve ser rejeitado ANTES de chamar 0x0100
        MockRip7212Precompile mockPrecompile = new MockRip7212Precompile();
        vm.etch(address(0x0100), address(mockPrecompile).code);
        vm.expectCall(address(0x0100), "", 0);

        (bool validPrecompile, bytes32 reasonPrecompile) =
            verifier.verify(HASH_1, highSSig, pubkey, ReasonCodes.SCHEME_P256_SECP256R1);
        assert(!validPrecompile);
        assert(reasonPrecompile == ReasonCodes.REJECTED_INVALID_SIGNATURE);
    }

    function test_p256_rejects_wrong_hash_off_curve_point_and_bad_lengths() public view {
        bytes memory sig = abi.encodePacked(bytes32(R_1), bytes32(S_1));
        bytes memory pubkey = abi.encodePacked(bytes32(PUB_X), bytes32(PUB_Y));

        // Hash alterado
        (bool vHash, bytes32 rHash) =
            verifier.verify(HASH_2, sig, pubkey, ReasonCodes.SCHEME_P256_SECP256R1);
        assert(!vHash && rHash == ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // Ponto fora da curva secp256r1
        bytes memory badPubkey = abi.encodePacked(bytes32(PUB_X), bytes32(PUB_Y + 1));
        (bool vCurve, bytes32 rCurve) =
            verifier.verify(HASH_1, sig, badPubkey, ReasonCodes.SCHEME_P256_SECP256R1);
        assert(!vCurve && rCurve == ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // Tamanho inválido de assinatura
        (bool vLen, bytes32 rLen) =
            verifier.verify(HASH_1, hex"deadbeef", pubkey, ReasonCodes.SCHEME_P256_SECP256R1);
        assert(!vLen && rLen == ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // Esquema incorreto
        (bool vScheme, bytes32 rScheme) =
            verifier.verify(HASH_1, sig, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1);
        assert(!vScheme && rScheme == ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
    }
}
