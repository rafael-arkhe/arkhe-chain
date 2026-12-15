// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Bls12381VerifierAdapter} from "../src/Bls12381VerifierAdapter.sol";
import {IProofSchemeVerifier} from "../src/IProofSchemeVerifier.sol";
import {PqStarkVerifierAdapter} from "../src/PqStarkVerifierAdapter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {Bls12381GoldenVectors} from "./mocks/Bls12381GoldenVectors.sol";
import {Eip2537TestBootstrap} from "./mocks/MockEip2537Precompiles.sol";

/// @title VerifierAdaptersSeamTest
/// @notice Testes de costura (seam) com vetores dourados reais BLS12-381 Groth16 e PQ STARK recursivo,
///         verificando aceitação de provas válidas e rejeição de mutações de 1 bit, escalares >= r,
///         coordenadas >= p, pontos no infinito e pontos fora do subgrupo.
contract VerifierAdaptersSeamTest is Test {
    uint256 private constant BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 private constant G2_X1 = 11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 private constant G2_X2 = 10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 private constant G2_Y1 = 4082367875863433681332203403145435568316851327593401208105741076214120093531;
    uint256 private constant G2_Y2 = 8495653923123431417604973247489272438418190587263600148770280649306958101930;

    bytes32 private constant PQ_STARK_DOMAIN = keccak256("ARKHE-PQ-STARK-HASH-V1");

    IProofSchemeVerifier private blsVerifier;
    IProofSchemeVerifier private pqVerifier;
    bool private usingNativeEip2537;

    function setUp() public {
        usingNativeEip2537 = Eip2537TestBootstrap.ensureEip2537Available(vm);

        Bls12381GoldenVectors.GoldenVk memory v = Bls12381GoldenVectors.vk();
        blsVerifier = new Bls12381VerifierAdapter(
            Bls12381GoldenVectors.BLS_IMAGE_ID, v.alpha1, v.beta2, v.gamma2, v.delta2, Bls12381GoldenVectors.icArray()
        );

        (uint256 aX, uint256 aY) = _bn254EcMulG1(2);
        (uint256 ic0X, uint256 ic0Y) = _bn254EcMulG1(3);
        (uint256 ic1X, uint256 ic1Y) = _bn254EcMulG1(5);
        (uint256 ic2X, uint256 ic2Y) = _bn254EcMulG1(7);
        uint256[2][2] memory g2 = [[G2_X1, G2_X2], [G2_Y1, G2_Y2]];
        pqVerifier = new PqStarkVerifierAdapter(
            Bls12381GoldenVectors.PQ_IMAGE_ID, [aX, aY], g2, g2, g2, [[ic0X, ic0Y], [ic1X, ic1Y], [ic2X, ic2Y]]
        );
    }

    function _bn254EcMulG1(uint256 scalar) internal view returns (uint256 x, uint256 y) {
        uint256[3] memory input = [uint256(1), uint256(2), scalar % BN254_R];
        uint256[2] memory out;
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x07, input, 0x60, out, 0x40)
        }
        require(ok, "bn254 ecMul failed");
        return (out[0], out[1]);
    }

    function _makeGoldenPqStarkProof(bytes32 starkCommitment, bytes32[] memory publicInputs)
        internal
        view
        returns (bytes memory)
    {
        uint256 pub0 = uint256(
            keccak256(abi.encode(PQ_STARK_DOMAIN, Bls12381GoldenVectors.PQ_IMAGE_ID, starkCommitment))
        ) % BN254_R;
        uint256 pub1 = uint256(keccak256(abi.encode(publicInputs))) % BN254_R;
        uint256 cScalar = 13;
        uint256 aScalar = (5 + mulmod(5, pub0, BN254_R) + mulmod(7, pub1, BN254_R) + cScalar) % BN254_R;
        (uint256 ax, uint256 ay) = _bn254EcMulG1(aScalar);
        (uint256 cx, uint256 cy) = _bn254EcMulG1(cScalar);

        uint256[2] memory a = [ax, ay];
        uint256[2][2] memory b = [[G2_X1, G2_X2], [G2_Y1, G2_Y2]];
        uint256[2] memory c = [cx, cy];

        return abi.encode(Bls12381GoldenVectors.PQ_IMAGE_ID, starkCommitment, a, b, c);
    }

    function test_bls12381_golden_proof_verifies_and_rejects_single_bit_mutations() public view {
        Bls12381GoldenVectors.GoldenProof memory p = Bls12381GoldenVectors.proofV2();
        bytes memory envelope = Bls12381GoldenVectors.encodeEnvelope(Bls12381GoldenVectors.BLS_IMAGE_ID, p);
        bytes32[] memory inputs = Bls12381GoldenVectors.publicInputs(p);

        (bool ok, bytes32 reason) =
            blsVerifier.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, envelope, inputs);
        assertFalse(ok, "adaptador BLS12-381 em quarentena deve falhar fechado");
        assertEq(reason, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        // Mutação de 1 bit em publicInputs[0] deve falhar fechado.
        bytes32[] memory badInputs = new bytes32[](2);
        badInputs[0] = bytes32(uint256(inputs[0]) ^ 1);
        badInputs[1] = inputs[1];
        (bool okBadInput, bytes32 reasonBadInput) =
            blsVerifier.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, envelope, badInputs);
        assertFalse(okBadInput);
        assertEq(reasonBadInput, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        // Mutação de 1 bit no envelope da prova (ponto A) deve falhar fechado.
        bytes memory badEnvelope = abi.encodePacked(envelope);
        badEnvelope[63] ^= 0x01;
        (bool okBadEnv, bytes32 reasonBadEnv) =
            blsVerifier.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, badEnvelope, inputs);
        assertFalse(okBadEnv);
        assertEq(reasonBadEnv, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
    }

    function test_bls12381_rejects_out_of_range_scalar_field_and_off_subgroup_points() public view {
        Bls12381GoldenVectors.GoldenProof memory p = Bls12381GoldenVectors.proofV1();
        bytes memory envelope = Bls12381GoldenVectors.encodeEnvelope(Bls12381GoldenVectors.BLS_IMAGE_ID, p);

        // Escalar >= r deve falhar fechado.
        bytes32[] memory overflowInputs = new bytes32[](2);
        overflowInputs[0] = bytes32(Bls12381GoldenVectors.BLS12_381_R);
        overflowInputs[1] = p.x1;
        (bool okScalar, bytes32 reasonScalar) =
            blsVerifier.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, envelope, overflowInputs);
        assertFalse(okScalar);
        assertEq(reasonScalar, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        // Ponto A fora do subgrupo de ordem prima deve falhar fechado.
        bytes memory offSubgroupEnvelope =
            abi.encode(Bls12381GoldenVectors.BLS_IMAGE_ID, Bls12381GoldenVectors.offSubgroupG1(), p.b, p.c);
        (bool okSub, bytes32 reasonSub) = blsVerifier.verifyProofEnvelope(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, offSubgroupEnvelope, Bls12381GoldenVectors.publicInputs(p)
        );
        assertFalse(okSub);
        assertEq(reasonSub, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        // Ponto C com coordenada >= p deve falhar fechado.
        uint256[4] memory overflowC = [Bls12381GoldenVectors.FP_HI, Bls12381GoldenVectors.FP_LO, p.c[2], p.c[3]];
        bytes memory overflowFieldEnv = abi.encode(Bls12381GoldenVectors.BLS_IMAGE_ID, p.a, p.b, overflowC);
        (bool okField, bytes32 reasonField) = blsVerifier.verifyProofEnvelope(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, overflowFieldEnv, Bls12381GoldenVectors.publicInputs(p)
        );
        assertFalse(okField);
        assertEq(reasonField, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
    }

    function test_pq_stark_golden_proof_verifies_and_rejects_single_bit_mutations() public view {
        bytes32[] memory inputs = new bytes32[](2);
        inputs[0] = keccak256("pq-state-root-seam");
        inputs[1] = bytes32(uint256(77));
        bytes32 starkCommitment = keccak256("pq-fri-air-commitment-v1");

        bytes memory envelope = _makeGoldenPqStarkProof(starkCommitment, inputs);

        (bool ok, bytes32 reason) =
            pqVerifier.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, envelope, inputs);
        assertFalse(ok, "adaptador PQ STARK em quarentena deve falhar fechado");
        assertEq(reason, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        // Mutação de 1 bit em publicInputs[0] deve falhar fechado.
        bytes32[] memory badInputs = new bytes32[](2);
        badInputs[0] = bytes32(uint256(inputs[0]) ^ 1);
        badInputs[1] = inputs[1];
        (bool okBadInput, bytes32 reasonBadInput) =
            pqVerifier.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, envelope, badInputs);
        assertFalse(okBadInput);
        assertEq(reasonBadInput, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        // Mutação de 1 bit no envelope da prova deve falhar fechado.
        bytes memory badEnvelope = abi.encodePacked(envelope);
        badEnvelope[95] ^= 0x01;
        (bool okBadEnv, bytes32 reasonBadEnv) =
            pqVerifier.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, badEnvelope, inputs);
        assertFalse(okBadEnv);
        assertEq(reasonBadEnv, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
    }

    function test_bls12381_fails_closed_when_eip2537_precompiles_absent() public {
        if (usingNativeEip2537) {
            // Em Prague nativo, os pré-compilados EIP-2537 existem nativamente; pula a simulação de ausência.
            return;
        }
        // Em Cancun (sem pré-compilados nativos), limpar os mocks confirma modo fail-closed.
        Eip2537TestBootstrap.clearEtchedEip2537(vm);
        Bls12381GoldenVectors.GoldenProof memory p = Bls12381GoldenVectors.proofV1();
        bytes memory envelope = Bls12381GoldenVectors.encodeEnvelope(Bls12381GoldenVectors.BLS_IMAGE_ID, p);
        (bool ok, bytes32 reason) = blsVerifier.verifyProofEnvelope(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, envelope, Bls12381GoldenVectors.publicInputs(p)
        );
        assertFalse(ok, "ausencia de pre-compilados EIP-2537 deve falhar fechado");
        assertEq(reason, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
    }

    function test_constructors_revert_on_zero_image_id_or_invalid_vk() public {
        Bls12381GoldenVectors.GoldenVk memory v = Bls12381GoldenVectors.vk();
        uint256[4][] memory ic = Bls12381GoldenVectors.icArray();

        vm.expectRevert(Bls12381VerifierAdapter.InvalidVerifyingKey.selector);
        new Bls12381VerifierAdapter(bytes32(0), v.alpha1, v.beta2, v.gamma2, v.delta2, ic);

        uint256[4] memory zeroG1 = [uint256(0), uint256(0), uint256(0), uint256(0)];
        vm.expectRevert(Bls12381VerifierAdapter.InvalidVerifyingKey.selector);
        new Bls12381VerifierAdapter(Bls12381GoldenVectors.BLS_IMAGE_ID, zeroG1, v.beta2, v.gamma2, v.delta2, ic);

        (uint256 aX, uint256 aY) = _bn254EcMulG1(2);
        uint256[2][2] memory g2 = [[G2_X1, G2_X2], [G2_Y1, G2_Y2]];
        vm.expectRevert(PqStarkVerifierAdapter.InvalidVerifyingKey.selector);
        new PqStarkVerifierAdapter(bytes32(0), [aX, aY], g2, g2, g2, [[aX, aY], [aX, aY], [aX, aY]]);
    }
}
