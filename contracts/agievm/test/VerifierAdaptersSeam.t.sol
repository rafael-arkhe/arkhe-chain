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

    function test_pq_stark_seam_rejects_excess_final_poly_degree() public view {
        // 1. Vetor honesto regenerado deve passar.
        (bytes memory validEnvelope, bytes32[] memory inputs) = _loadRealPqStarkProof();
        (bool okValid, bytes32 reasonValid) =
            pqVerifier.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, validEnvelope, inputs);
        assertTrue(okValid, "vetor honesto PQ-STARK deve passar");
        assertEq(reasonValid, ReasonCodes.APPROVED);

        // 2. Prova com finalPoly.length == maxFinalPolyLen + 1 cujas consultas abrem honestamente deve falhar fechado.
        uint256 maxLen = pqVerifier.maxFinalPolyLength(pqVerifier.minFriLayers());
        assertEq(maxLen, 2, "maxFinalPolyLength esperado para N=16 e L=4 e 2");

        PqStarkVerifierAdapter.StarkProof memory excessProof =
            _buildExcessDegreePqStarkProof(pqVerifier, inputs, maxLen + 1);
        assertEq(excessProof.finalPoly.length, maxLen + 1);

        (bool okExcess, bytes32 reasonExcess) =
            pqVerifier.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, abi.encode(excessProof), inputs);
        assertFalse(okExcess, "finalPoly com comprimento maxFinalPolyLen + 1 deve falhar fechado");
        assertEq(reasonExcess, ReasonCodes.REJECTED_INVALID_PROOF);
    }

    function _seamSub(uint256 a, uint256 b, uint256 p) internal pure returns (uint256) {
        return a >= b ? a - b : p - (b - a);
    }

    function _seamModExp(uint256 base, uint256 exp, uint256 p) internal pure returns (uint256 res) {
        res = 1;
        uint256 b = base % p;
        uint256 e = exp;
        while (e > 0) {
            if ((e & 1) == 1) res = mulmod(res, b, p);
            b = mulmod(b, b, p);
            e >>= 1;
        }
    }

    function _seamModInv(uint256 a, uint256 p) internal view returns (uint256) {
        uint256[6] memory input;
        input[0] = 32;
        input[1] = 32;
        input[2] = 32;
        input[3] = a;
        input[4] = p - 2;
        input[5] = p;
        uint256[1] memory out;
        bool ok;
        assembly ("memory-safe") {
            ok := staticcall(gas(), 0x05, input, 0xc0, out, 0x20)
        }
        require(ok, "modexp failed");
        return out[0];
    }

    function _seamLog2(uint256 x) internal pure returns (uint256 r) {
        while (x > 1) {
            x >>= 1;
            unchecked {
                ++r;
            }
        }
    }

    function _seamEvalPoly(uint256[] memory coeffs, uint256 x, uint256 p) internal pure returns (uint256 acc) {
        uint256 i = coeffs.length;
        while (i > 0) {
            unchecked {
                --i;
            }
            acc = addmod(mulmod(acc, x, p), coeffs[i], p);
        }
    }

    function _seamBuildMerkle(bytes32[] memory leaves) internal pure returns (bytes32[][] memory levels) {
        uint256 depth = _seamLog2(leaves.length);
        levels = new bytes32[][](depth + 1);
        levels[0] = leaves;
        for (uint256 d = 0; d < depth; d++) {
            uint256 nextLen = levels[d].length >> 1;
            bytes32[] memory nextLevel = new bytes32[](nextLen);
            for (uint256 i = 0; i < nextLen; i++) {
                nextLevel[i] = keccak256(abi.encodePacked(levels[d][2 * i], levels[d][2 * i + 1]));
            }
            levels[d + 1] = nextLevel;
        }
    }

    function _seamOpenMerkle(bytes32[][] memory levels, uint256 index) internal pure returns (bytes32[] memory branch) {
        uint256 depth = levels.length - 1;
        branch = new bytes32[](depth);
        uint256 idx = index;
        for (uint256 d = 0; d < depth; d++) {
            branch[d] = levels[d][idx ^ 1];
            idx >>= 1;
        }
    }

    function _seamInterpolateSubgroup(uint256[] memory evals, uint256 gen, uint256 p)
        internal
        view
        returns (uint256[] memory coeffs)
    {
        uint256 m = evals.length;
        coeffs = new uint256[](m);
        uint256 invM = _seamModInv(m, p);
        uint256 invGen = _seamModInv(gen, p);
        for (uint256 k = 0; k < m; k++) {
            uint256 step = _seamModExp(invGen, k, p);
            uint256 curPow = 1;
            uint256 acc = 0;
            for (uint256 j = 0; j < m; j++) {
                acc = addmod(acc, mulmod(evals[j], curPow, p), p);
                curPow = mulmod(curPow, step, p);
            }
            coeffs[k] = mulmod(acc, invM, p);
        }
    }

    /// @dev Constrói uma prova honesta cujas aberturas Merkle/DEEP/FRI são válidas, mas cujo
    ///      `finalPoly` possui comprimento `targetFinalPolyLen` (ex.: `maxFinalPolyLen + 1`).
    function _buildExcessDegreePqStarkProof(
        PqStarkVerifierAdapter adapter,
        bytes32[] memory publicInputs,
        uint256 targetFinalPolyLen
    ) internal view returns (PqStarkVerifierAdapter.StarkProof memory proof) {
        uint256 p = adapter.STARK_P();
        uint256 inv2 = (p + 1) / 2;
        uint32 traceLen = adapter.traceLength();
        uint32 blowup = adapter.blowupFactor();
        uint256 numLayers = adapter.minFriLayers();
        uint256 numQueries = adapter.minQueries();
        uint256 domainSize = uint256(traceLen) * uint256(blowup);

        uint256 x0 = uint256(publicInputs[0]) % p;
        uint256 cStep = uint256(publicInputs[1]) % p;
        uint256 kImg = uint256(PQ_IMAGE_ID) % p;

        // 1. Executa traço AIR honesto e interpola polinômio de traço T(x).
        uint256[] memory traceEvals = new uint256[](traceLen);
        traceEvals[0] = x0;
        for (uint256 i = 0; i < uint256(traceLen) - 1; i++) {
            uint256 s = traceEvals[i];
            uint256 s3 = mulmod(mulmod(s, s, p), s, p);
            traceEvals[i + 1] = addmod(addmod(s3, mulmod(cStep, s, p), p), kImg, p);
        }
        uint256 finalState = traceEvals[traceLen - 1];
        uint256[] memory tracePoly = _seamInterpolateSubgroup(traceEvals, adapter.traceGenerator(), p);

        // 2. Avalia T(x) no domínio LDE e constrói Merkle tree do traço.
        uint256[] memory curDom = new uint256[](domainSize);
        uint256[] memory traceLde = new uint256[](domainSize);
        bytes32[] memory traceLeaves = new bytes32[](domainSize);
        {
            uint256 eta = adapter.domainGenerator();
            uint256 x = 3;
            for (uint256 i = 0; i < domainSize; i++) {
                curDom[i] = x;
                traceLde[i] = _seamEvalPoly(tracePoly, x, p);
                traceLeaves[i] = keccak256(abi.encodePacked(traceLde[i]));
                x = mulmod(x, eta, p);
            }
        }
        bytes32[][] memory traceTree = _seamBuildMerkle(traceLeaves);
        bytes32 traceRoot = traceTree[traceTree.length - 1][0];

        bytes32 transcript = keccak256(
            abi.encode(adapter.PQ_STARK_DOMAIN(), PQ_IMAGE_ID, x0, cStep, finalState, traceLen, blowup, traceRoot)
        );
        uint256 alpha0 = uint256(keccak256(abi.encode(transcript, uint256(0)))) % p;
        uint256 alpha1 = uint256(keccak256(abi.encode(transcript, uint256(1)))) % p;
        uint256 alpha2 = uint256(keccak256(abi.encode(transcript, uint256(2)))) % p;

        // 3. Avalia polinômio de composição H(x) no domínio LDE e constrói Merkle tree.
        uint256[] memory compLde = new uint256[](domainSize);
        bytes32[] memory compLeaves = new bytes32[](domainSize);
        uint256 omega = adapter.traceGenerator();
        uint256 lastStep = adapter.lastStepPoint();
        for (uint256 i = 0; i < domainSize; i++) {
            uint256 x = curDom[i];
            uint256 txVal = traceLde[i];
            uint256 twxVal = _seamEvalPoly(tracePoly, mulmod(omega, x, p), p);
            uint256 b0 = mulmod(_seamSub(txVal, x0, p), _seamModInv(_seamSub(x, 1, p), p), p);
            uint256 xMinusLast = _seamSub(x, lastStep, p);
            uint256 b1 = mulmod(_seamSub(txVal, finalState, p), _seamModInv(xMinusLast, p), p);
            uint256 tx3 = mulmod(mulmod(txVal, txVal, p), txVal, p);
            uint256 trans = _seamSub(twxVal, addmod(addmod(tx3, mulmod(cStep, txVal, p), p), kImg, p), p);
            uint256 qTrans =
                mulmod(mulmod(trans, xMinusLast, p), _seamModInv(_seamSub(_seamModExp(x, traceLen, p), 1, p), p), p);
            compLde[i] = addmod(addmod(mulmod(alpha0, b0, p), mulmod(alpha1, b1, p), p), mulmod(alpha2, qTrans, p), p);
            compLeaves[i] = keccak256(abi.encodePacked(compLde[i]));
        }
        bytes32[][] memory compTree = _seamBuildMerkle(compLeaves);
        bytes32 compRoot = compTree[compTree.length - 1][0];

        // 4. Ponto OOD z e avaliações honestas.
        transcript = keccak256(abi.encode(transcript, compRoot));
        uint256 z = uint256(keccak256(abi.encode(transcript, bytes32("OOD_Z")))) % p;
        uint256 wz = mulmod(omega, z, p);
        uint256 oodTraceZ = _seamEvalPoly(tracePoly, z, p);
        uint256 oodTraceGz = _seamEvalPoly(tracePoly, wz, p);
        uint256 oodCompZ;
        {
            uint256 b0 = mulmod(_seamSub(oodTraceZ, x0, p), _seamModInv(_seamSub(z, 1, p), p), p);
            uint256 zMinusLast = _seamSub(z, lastStep, p);
            uint256 b1 = mulmod(_seamSub(oodTraceZ, finalState, p), _seamModInv(zMinusLast, p), p);
            uint256 tz3 = mulmod(mulmod(oodTraceZ, oodTraceZ, p), oodTraceZ, p);
            uint256 trans = _seamSub(oodTraceGz, addmod(addmod(tz3, mulmod(cStep, oodTraceZ, p), p), kImg, p), p);
            uint256 qTrans =
                mulmod(mulmod(trans, zMinusLast, p), _seamModInv(_seamSub(_seamModExp(z, traceLen, p), 1, p), p), p);
            oodCompZ = addmod(addmod(mulmod(alpha0, b0, p), mulmod(alpha1, b1, p), p), mulmod(alpha2, qTrans, p), p);
        }

        // 5. Polinômio DEEP e dobramento FRI honestos.
        transcript = keccak256(abi.encode(transcript, oodTraceZ, oodTraceGz, oodCompZ));
        uint256[] memory curVals = new uint256[](domainSize);
        {
            uint256 g0 = uint256(keccak256(abi.encode(transcript, uint256(10)))) % p;
            uint256 g1 = uint256(keccak256(abi.encode(transcript, uint256(11)))) % p;
            uint256 g2 = uint256(keccak256(abi.encode(transcript, uint256(12)))) % p;
            for (uint256 i = 0; i < domainSize; i++) {
                uint256 invXZ = _seamModInv(_seamSub(curDom[i], z, p), p);
                uint256 invXWz = _seamModInv(_seamSub(curDom[i], wz, p), p);
                uint256 d0 = mulmod(_seamSub(traceLde[i], oodTraceZ, p), invXZ, p);
                uint256 d1 = mulmod(_seamSub(traceLde[i], oodTraceGz, p), invXWz, p);
                uint256 d2 = mulmod(_seamSub(compLde[i], oodCompZ, p), invXZ, p);
                curVals[i] = addmod(addmod(mulmod(g0, d0, p), mulmod(g1, d1, p), p), mulmod(g2, d2, p), p);
            }
        }

        bytes32[] memory friRoots = new bytes32[](numLayers);
        uint256[][] memory layerEvals = new uint256[][](numLayers);
        bytes32[][][] memory layerTrees = new bytes32[][][](numLayers);
        for (uint256 l = 0; l < numLayers; l++) {
            uint256 half = curVals.length >> 1;
            bytes32[] memory pairLeaves = new bytes32[](half);
            for (uint256 i = 0; i < half; i++) {
                pairLeaves[i] = keccak256(abi.encodePacked(curVals[i], curVals[i + half]));
            }
            bytes32[][] memory tree = _seamBuildMerkle(pairLeaves);
            bytes32 root = tree[tree.length - 1][0];
            friRoots[l] = root;
            layerEvals[l] = curVals;
            layerTrees[l] = tree;

            transcript = keccak256(abi.encode(transcript, root));
            uint256 beta = uint256(keccak256(abi.encode(transcript, bytes32("FRI_BETA"), l))) % p;

            uint256[] memory nextVals = new uint256[](half);
            uint256[] memory nextDom = new uint256[](half);
            for (uint256 i = 0; i < half; i++) {
                uint256 evenPart = mulmod(addmod(curVals[i], curVals[i + half], p), inv2, p);
                uint256 oddPart =
                    mulmod(mulmod(_seamSub(curVals[i], curVals[i + half], p), inv2, p), _seamModInv(curDom[i], p), p);
                nextVals[i] = addmod(evenPart, mulmod(beta, oddPart, p), p);
                nextDom[i] = mulmod(curDom[i], curDom[i], p);
            }
            curVals = nextVals;
            curDom = nextDom;
        }

        // 6. Interpola o polinômio final honesto e preenche até targetFinalPolyLen (maxFinalPolyLen + 1).
        uint256 invOffset = _seamModInv(curDom[0], p);
        uint256 etaFinal = mulmod(curDom[1], invOffset, p);
        uint256[] memory shifted = _seamInterpolateSubgroup(curVals, etaFinal, p);
        uint256[] memory finalPoly = new uint256[](targetFinalPolyLen);
        uint256 invOffPow = 1;
        for (uint256 k = 0; k < targetFinalPolyLen; k++) {
            finalPoly[k] = mulmod(shifted[k], invOffPow, p);
            invOffPow = mulmod(invOffPow, invOffset, p);
        }
        transcript = keccak256(abi.encode(transcript, keccak256(abi.encodePacked(finalPoly))));

        // 7. Abre consultas válidas para o novo transcript com finalPoly de tamanho excessivo.
        PqStarkVerifierAdapter.QueryOpening[] memory queries = new PqStarkVerifierAdapter.QueryOpening[](numQueries);
        for (uint256 q = 0; q < numQueries; q++) {
            uint256 idx = uint256(keccak256(abi.encode(transcript, bytes32("QUERY"), q))) % domainSize;
            queries[q].traceVal = traceLde[idx];
            queries[q].traceBranch = _seamOpenMerkle(traceTree, idx);
            queries[q].compVal = compLde[idx];
            queries[q].compBranch = _seamOpenMerkle(compTree, idx);
            queries[q].friSiblingVals = new uint256[](numLayers);
            queries[q].friBranches = new bytes32[][](numLayers);
            uint256 curIdx = idx;
            uint256 curSize = domainSize;
            for (uint256 l = 0; l < numLayers; l++) {
                uint256 half = curSize >> 1;
                uint256 pairIdx = curIdx % half;
                uint256 sibIdx = curIdx < half ? curIdx + half : curIdx - half;
                queries[q].friSiblingVals[l] = layerEvals[l][sibIdx];
                queries[q].friBranches[l] = _seamOpenMerkle(layerTrees[l], pairIdx);
                curIdx = pairIdx;
                curSize = half;
            }
        }

        proof = PqStarkVerifierAdapter.StarkProof({
            imageId: PQ_IMAGE_ID,
            finalState: finalState,
            traceRoot: traceRoot,
            compRoot: compRoot,
            oodTraceZ: oodTraceZ,
            oodTraceGz: oodTraceGz,
            oodCompZ: oodCompZ,
            friRoots: friRoots,
            finalPoly: finalPoly,
            queries: queries
        });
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
