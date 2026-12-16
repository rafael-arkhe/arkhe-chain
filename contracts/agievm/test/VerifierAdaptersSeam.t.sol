// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {Bls12381VerifierAdapter} from "../src/Bls12381VerifierAdapter.sol";
import {IProofSchemeVerifier} from "../src/IProofSchemeVerifier.sol";
import {PqStarkVerifierAdapter} from "../src/PqStarkVerifierAdapter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {Bls12381GoldenVectors} from "./mocks/Bls12381GoldenVectors.sol";
import {Eip2537TestBootstrap} from "./mocks/MockEip2537Precompiles.sol";

/// @title VerifierAdaptersSeamTest
/// @notice Testes de costura (seam) com vetores dourados reais BLS12-381 Groth16 e PQ STARK FRI,
///         verificando aceitação de provas válidas e rejeição de mutações de 1 bit, escalares >= r,
///         coordenadas >= p, pontos no infinito e pontos fora do subgrupo.
contract VerifierAdaptersSeamTest is Test {
    using stdJson for string;

    bytes32 private constant PQ_IMAGE_ID = 0x1111111111111111111111111111111111111111111111111111111111111111;

    Bls12381VerifierAdapter private blsVerifier;
    PqStarkVerifierAdapter private pqVerifier;
    bool private usingNativeEip2537;
    string private vectorsJson;

    function setUp() public {
        usingNativeEip2537 = Eip2537TestBootstrap.ensureEip2537Available(vm);
        vectorsJson = vm.readFile("../../circuits/schemes/test_vectors.json");

        Bls12381GoldenVectors.GoldenVk memory v = Bls12381GoldenVectors.vk();
        uint256[4][] memory icRaw = Bls12381GoldenVectors.icArray();
        bytes[] memory icBytes = new bytes[](icRaw.length);
        for (uint256 i = 0; i < icRaw.length; i++) {
            icBytes[i] = abi.encodePacked(icRaw[i]);
        }
        blsVerifier = new Bls12381VerifierAdapter(
            Bls12381GoldenVectors.BLS_IMAGE_ID,
            abi.encodePacked(v.alpha1),
            abi.encodePacked(v.beta2),
            abi.encodePacked(v.gamma2),
            abi.encodePacked(v.delta2),
            icBytes
        );

        pqVerifier = new PqStarkVerifierAdapter(address(this), PQ_IMAGE_ID, 16, 8, 4, 4);
    }

    function _encodeBlsEnvelope(bytes32 imageId, Bls12381GoldenVectors.GoldenProof memory p)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encode(imageId, abi.encodePacked(p.a), abi.encodePacked(p.b), abi.encodePacked(p.c));
    }

    function _loadRealPqStarkProof() internal view returns (bytes memory envelope, bytes32[] memory inputs) {
        string memory base = ".vectors[2].evm_stark_proof";
        PqStarkVerifierAdapter.StarkProof memory proof;
        proof.imageId = vectorsJson.readBytes32(string.concat(base, ".image_id"));
        proof.finalState = vectorsJson.readUint(string.concat(base, ".final_state"));
        proof.traceRoot = vectorsJson.readBytes32(string.concat(base, ".trace_root"));
        proof.compRoot = vectorsJson.readBytes32(string.concat(base, ".comp_root"));
        proof.oodTraceZ = vectorsJson.readUint(string.concat(base, ".ood_trace_z"));
        proof.oodTraceGz = vectorsJson.readUint(string.concat(base, ".ood_trace_gz"));
        proof.oodCompZ = vectorsJson.readUint(string.concat(base, ".ood_comp_z"));
        proof.friRoots = vectorsJson.readBytes32Array(string.concat(base, ".fri_roots"));
        proof.finalPoly = vectorsJson.readUintArray(string.concat(base, ".final_poly"));

        proof.queries = new PqStarkVerifierAdapter.QueryOpening[](4);
        for (uint256 q = 0; q < 4; q++) {
            string memory qBase = string.concat(base, ".queries[", vm.toString(q), "]");
            proof.queries[q].traceVal = vectorsJson.readUint(string.concat(qBase, ".trace_val"));
            proof.queries[q].traceBranch = vectorsJson.readBytes32Array(string.concat(qBase, ".trace_branch"));
            proof.queries[q].compVal = vectorsJson.readUint(string.concat(qBase, ".comp_val"));
            proof.queries[q].compBranch = vectorsJson.readBytes32Array(string.concat(qBase, ".comp_branch"));
            proof.queries[q].friSiblingVals = vectorsJson.readUintArray(string.concat(qBase, ".fri_sibling_vals"));
            proof.queries[q].friBranches = new bytes32[][](4);
            for (uint256 l = 0; l < 4; l++) {
                proof.queries[q].friBranches[l] =
                    vectorsJson.readBytes32Array(string.concat(qBase, ".fri_branches[", vm.toString(l), "]"));
            }
        }

        inputs = new bytes32[](2);
        inputs[0] = vm.parseBytes32(string.concat("0x", vectorsJson.readString(".vectors[2].public_inputs_hex[0]")));
        inputs[1] = vm.parseBytes32(string.concat("0x", vectorsJson.readString(".vectors[2].public_inputs_hex[1]")));
        envelope = abi.encode(proof);
    }

    function test_bls12381_golden_proof_verifies_and_rejects_single_bit_mutations() public view {
        Bls12381GoldenVectors.GoldenProof memory p = Bls12381GoldenVectors.proofV2();
        bytes memory envelope = _encodeBlsEnvelope(Bls12381GoldenVectors.BLS_IMAGE_ID, p);
        bytes32[] memory inputs = Bls12381GoldenVectors.publicInputs(p);

        (bool ok, bytes32 reason) =
            blsVerifier.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, envelope, inputs);
        assertTrue(ok, "prova dourada BLS12-381 valida deve passar");
        assertEq(reason, ReasonCodes.APPROVED);

        // Mutação de 1 bit em publicInputs[0] deve falhar fechado.
        bytes32[] memory badInputs = new bytes32[](2);
        badInputs[0] = bytes32(uint256(inputs[0]) ^ 1);
        badInputs[1] = inputs[1];
        (bool okBadInput, bytes32 reasonBadInput) =
            blsVerifier.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, envelope, badInputs);
        assertFalse(okBadInput);
        assertEq(reasonBadInput, ReasonCodes.REJECTED_INVALID_PROOF);

        // Mutação de 1 bit no envelope da prova (ponto A) deve falhar fechado.
        bytes memory badA = abi.encodePacked(p.a);
        badA[127] ^= 0x01;
        bytes memory badEnvelope =
            abi.encode(Bls12381GoldenVectors.BLS_IMAGE_ID, badA, abi.encodePacked(p.b), abi.encodePacked(p.c));
        (bool okBadEnv, bytes32 reasonBadEnv) =
            blsVerifier.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, badEnvelope, inputs);
        assertFalse(okBadEnv);
        assertEq(reasonBadEnv, ReasonCodes.REJECTED_INVALID_PROOF);
    }

    function test_bls12381_rejects_out_of_range_scalar_field_and_off_subgroup_points() public view {
        Bls12381GoldenVectors.GoldenProof memory p = Bls12381GoldenVectors.proofV1();
        bytes memory envelope = _encodeBlsEnvelope(Bls12381GoldenVectors.BLS_IMAGE_ID, p);

        // Escalar >= r deve falhar fechado.
        bytes32[] memory overflowInputs = new bytes32[](2);
        overflowInputs[0] = bytes32(Bls12381GoldenVectors.BLS12_381_R);
        overflowInputs[1] = p.x1;
        (bool okScalar, bytes32 reasonScalar) =
            blsVerifier.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, envelope, overflowInputs);
        assertFalse(okScalar);
        assertEq(reasonScalar, ReasonCodes.REJECTED_INVALID_PROOF);

        // Ponto A fora do subgrupo de ordem prima deve falhar fechado.
        bytes memory offSubgroupEnvelope = abi.encode(
            Bls12381GoldenVectors.BLS_IMAGE_ID,
            abi.encodePacked(Bls12381GoldenVectors.offSubgroupG1()),
            abi.encodePacked(p.b),
            abi.encodePacked(p.c)
        );
        (bool okSub, bytes32 reasonSub) = blsVerifier.verifyProofEnvelope(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, offSubgroupEnvelope, Bls12381GoldenVectors.publicInputs(p)
        );
        assertFalse(okSub);
        assertEq(reasonSub, ReasonCodes.REJECTED_INVALID_PROOF);

        // Ponto C com coordenada >= p deve falhar fechado.
        uint256[4] memory overflowC = [Bls12381GoldenVectors.FP_HI, Bls12381GoldenVectors.FP_LO, p.c[2], p.c[3]];
        bytes memory overflowFieldEnv = abi.encode(
            Bls12381GoldenVectors.BLS_IMAGE_ID,
            abi.encodePacked(p.a),
            abi.encodePacked(p.b),
            abi.encodePacked(overflowC)
        );
        (bool okField, bytes32 reasonField) = blsVerifier.verifyProofEnvelope(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, overflowFieldEnv, Bls12381GoldenVectors.publicInputs(p)
        );
        assertFalse(okField);
        assertEq(reasonField, ReasonCodes.REJECTED_INVALID_PROOF);
    }

    function test_pq_stark_golden_proof_verifies_and_rejects_single_bit_mutations() public view {
        (bytes memory envelope, bytes32[] memory inputs) = _loadRealPqStarkProof();

        (bool ok, bytes32 reason) =
            pqVerifier.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, envelope, inputs);
        assertTrue(ok, "prova dourada PQ STARK FRI valida deve passar");
        assertEq(reason, ReasonCodes.APPROVED);

        // Mutação de 1 bit em publicInputs[0] deve falhar fechado.
        bytes32[] memory badInputs = new bytes32[](2);
        badInputs[0] = bytes32(uint256(inputs[0]) ^ 1);
        badInputs[1] = inputs[1];
        (bool okBadInput, bytes32 reasonBadInput) =
            pqVerifier.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, envelope, badInputs);
        assertFalse(okBadInput);
        assertEq(reasonBadInput, ReasonCodes.REJECTED_INVALID_PROOF);

        // Mutação de 1 bit no envelope da prova deve falhar fechado.
        bytes memory badEnvelope = abi.encodePacked(envelope);
        badEnvelope[95] ^= 0x01;
        (bool okBadEnv, bytes32 reasonBadEnv) =
            pqVerifier.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, badEnvelope, inputs);
        assertFalse(okBadEnv);
        assertEq(reasonBadEnv, ReasonCodes.REJECTED_INVALID_PROOF);
    }

    function test_bls12381_fails_closed_when_eip2537_precompiles_absent() public {
        if (usingNativeEip2537) {
            // Em Prague nativo, os pré-compilados EIP-2537 existem nativamente; pula a simulação de ausência.
            return;
        }
        // Em Cancun (sem pré-compilados nativos), limpar os mocks confirma modo fail-closed.
        Eip2537TestBootstrap.clearEtchedEip2537(vm);
        Bls12381GoldenVectors.GoldenProof memory p = Bls12381GoldenVectors.proofV1();
        bytes memory envelope = _encodeBlsEnvelope(Bls12381GoldenVectors.BLS_IMAGE_ID, p);
        (bool ok, bytes32 reason) = blsVerifier.verifyProofEnvelope(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, envelope, Bls12381GoldenVectors.publicInputs(p)
        );
        assertFalse(ok, "ausencia de pre-compilados EIP-2537 deve falhar fechado");
        assertEq(reason, ReasonCodes.REJECTED_INVALID_PROOF);
    }

    function test_constructors_revert_on_zero_image_id_or_invalid_vk() public {
        Bls12381GoldenVectors.GoldenVk memory v = Bls12381GoldenVectors.vk();
        uint256[4][] memory icRaw = Bls12381GoldenVectors.icArray();
        bytes[] memory icBytes = new bytes[](icRaw.length);
        for (uint256 i = 0; i < icRaw.length; i++) {
            icBytes[i] = abi.encodePacked(icRaw[i]);
        }

        vm.expectRevert(Bls12381VerifierAdapter.InvalidVerifyingKey.selector);
        new Bls12381VerifierAdapter(
            bytes32(0),
            abi.encodePacked(v.alpha1),
            abi.encodePacked(v.beta2),
            abi.encodePacked(v.gamma2),
            abi.encodePacked(v.delta2),
            icBytes
        );

        bytes memory zeroG1 = new bytes(128);
        vm.expectRevert(Bls12381VerifierAdapter.InvalidVerifyingKey.selector);
        new Bls12381VerifierAdapter(
            Bls12381GoldenVectors.BLS_IMAGE_ID,
            zeroG1,
            abi.encodePacked(v.beta2),
            abi.encodePacked(v.gamma2),
            abi.encodePacked(v.delta2),
            icBytes
        );

        vm.expectRevert(PqStarkVerifierAdapter.InvalidStarkParameters.selector);
        new PqStarkVerifierAdapter(address(this), bytes32(0), 16, 8, 4, 4);
    }
}
