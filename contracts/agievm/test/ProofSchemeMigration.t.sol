// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {Bls12381VerifierAdapter} from "../src/Bls12381VerifierAdapter.sol";
import {Bn254Groth16Adapter} from "../src/Bn254Groth16Adapter.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {PqStarkVerifierAdapter} from "../src/PqStarkVerifierAdapter.sol";
import {ProofSchemeRouter} from "../src/ProofSchemeRouter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlaneStub} from "./mocks/SafetyPlaneStub.sol";
import {WavsSgxTeeVerifier} from "../src/WavsSgxTeeVerifier.sol";
import {Groth16Verifier} from "@root-contracts/Groth16Verifier.sol";
import {
    ArkheValidityBridge,
    IProofSchemeVerifier,
    ITeeAttestationVerifier
} from "@root-contracts/ArkheValidityBridge.sol";

contract ProofSchemeMigrationTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant TEE_ATTESTOR_PK = 0x7EE1;

    // Constantes da curva BN254 usadas para construir provas Groth16 matematicamente válidas.
    uint256 private constant BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 private constant G2_X1 = 11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 private constant G2_X2 = 10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 private constant G2_Y1 = 4082367875863433681332203403145435568316851327593401208105741076214120093531;
    uint256 private constant G2_Y2 = 8495653923123431417604973247489272438418190587263600148770280649306958101930;

    // Constantes da curva BLS12-381 (EIP-2537) usadas para construir VK e provas Groth16 reais.
    uint256 private constant BLS12_381_R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 private constant BLS_G1_X_HI = 0x0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0f;
    uint256 private constant BLS_G1_X_LO = 0xc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb;
    uint256 private constant BLS_G1_Y_HI = 0x0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4;
    uint256 private constant BLS_G1_Y_LO = 0xfcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1;

    uint256 private constant BLS_G2_X_C0_HI = 0x00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051;
    uint256 private constant BLS_G2_X_C0_LO = 0xc6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8;
    uint256 private constant BLS_G2_X_C1_HI = 0x0000000000000000000000000000000013e02b6052719f607dacd3a088274f65;
    uint256 private constant BLS_G2_X_C1_LO = 0x596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e;
    uint256 private constant BLS_G2_Y_C0_HI = 0x000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351a;
    uint256 private constant BLS_G2_Y_C0_LO = 0xadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801;
    uint256 private constant BLS_G2_Y_C1_HI = 0x000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99;
    uint256 private constant BLS_G2_Y_C1_LO = 0xcb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be;

    bytes32 private constant GATE_VERSION = keccak256("agievm-phase3-v1");
    bytes32 private constant POLICY_ID = keccak256("policy-phase3-co-attestation");
    bytes32 private constant MODEL_BN254 = keccak256("model-bn254-v1");
    bytes32 private constant MODEL_BLS12 = keccak256("model-bls12-381-v2");
    bytes32 private constant MODEL_PQ = keccak256("model-pq-stark-v3");
    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-high-value-001");
    bytes private constant PROMPT = bytes("executar liquidacao de alto valor");
    bytes32 private constant ENCLAVE_MEASUREMENT = keccak256("arkhe-wavs-sgx-enclave-v1");
    bytes32 private constant BLS_IMAGE_ID = keccak256("arkhe-bls12-381-image-v1");
    bytes32 private constant PQ_IMAGE_ID = keccak256("arkhe-pq-stark-image-v1");

    SafetyPlaneStub private safetyPlane;
    ECDSAVerifier private sigVerifier;
    ModelRegistry private registry;
    MockChatModel private modelBn254;
    MockChatModel private modelBls12;
    MockChatModel private modelPq;
    ActionGate private gate;

    Groth16Verifier private groth16;
    Bn254Groth16Adapter private bn254Adapter;
    Bls12381VerifierAdapter private blsAdapter;
    PqStarkVerifierAdapter private pqAdapter;
    ProofSchemeRouter private router;
    WavsSgxTeeVerifier private teeVerifier;
    ArkheValidityBridge private bridge;

    address private signer;
    address private teeAttestor;
    uint64 private initialSunset;

    function setUp() public {
        vm.warp(1_800_000_000);
        initialSunset = uint64(block.timestamp + 30 days);

        signer = vm.addr(SIGNER_PK);
        teeAttestor = vm.addr(TEE_ATTESTOR_PK);

        safetyPlane = new SafetyPlaneStub();
        sigVerifier = new ECDSAVerifier();
        registry = new ModelRegistry();

        modelBn254 = new MockChatModel("model-bn254", bytes("ok-bn254"), keccak256("s1"));
        modelBls12 = new MockChatModel("model-bls12", bytes("ok-bls12"), keccak256("s2"));
        modelPq = new MockChatModel("model-pq", bytes("ok-pq"), keccak256("s3"));

        registry.setModel(MODEL_BN254, address(modelBn254));
        registry.setModel(MODEL_BLS12, address(modelBls12));
        registry.setModel(MODEL_PQ, address(modelPq));

        gate = new ActionGate(safetyPlane, sigVerifier, registry, GATE_VERSION, POLICY_ID);

        groth16 = new Groth16Verifier(address(this));
        (uint256 aX, uint256 aY) = _ecMulG1(2);
        (uint256 ic0X, uint256 ic0Y) = _ecMulG1(3);
        (uint256 ic1X, uint256 ic1Y) = _ecMulG1(5);
        (uint256 ic2X, uint256 ic2Y) = _ecMulG1(7);
        uint256[2][2] memory g2 = [[G2_X1, G2_X2], [G2_Y1, G2_Y2]];
        groth16.setVerifyingKey([aX, aY], g2, g2, g2, [[ic0X, ic0Y], [ic1X, ic1Y], [ic2X, ic2Y]]);
        bn254Adapter = new Bn254Groth16Adapter(address(groth16));
        blsAdapter = new Bls12381VerifierAdapter(address(this), BLS_IMAGE_ID);
        _configureBls12381VerifyingKey();
        pqAdapter = new PqStarkVerifierAdapter(PQ_IMAGE_ID, 2);

        router = new ProofSchemeRouter(address(this));
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, address(bn254Adapter));

        teeVerifier = new WavsSgxTeeVerifier(address(this), 3600);
        teeVerifier.setPinnedMeasurement(ENCLAVE_MEASUREMENT, true);
        teeVerifier.setAuthorizedAttestor(teeAttestor, true);

        gate.setProofSchemeRouter(router);
        gate.setTeeAttestationVerifier(teeVerifier);

        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ModelRegistry.ProofSchemeStatus.ACTIVE, initialSunset, true
        );
        registry.bindModelProofScheme(MODEL_BN254, ReasonCodes.PROOF_SCHEME_BN254_GROTH16);

        bridge = new ArkheValidityBridge(address(this));
        bridge.setProofSchemeRouter(IProofSchemeVerifier(address(router)));
        bridge.setTeeVerifier(address(teeVerifier));
        bridge.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ArkheValidityBridge.ProofSchemeStatus.ACTIVE, initialSunset, true
        );
    }

    // -------------------------------------------------------------------------
    // Auxiliares criptográficos determinísticos
    // -------------------------------------------------------------------------

    function _ecMulG1(uint256 scalar) internal view returns (uint256 x, uint256 y) {
        uint256[3] memory input = [uint256(1), uint256(2), scalar % BN254_R];
        uint256[2] memory out;
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x07, input, 0x60, out, 0x40)
        }
        require(ok, "ecMul failed");
        return (out[0], out[1]);
    }

    /// @dev Constrói uma prova Groth16 BN254 matematicamente válida que satisfaz o pareamento real 0x08.
    function _makeValidBn254Proof(uint256 x0, uint256 x1)
        internal
        view
        returns (bytes memory proofEnvelope, bytes32[] memory publicInputs)
    {
        uint256 cScalar = 13;
        // alpha=2, IC0=3, IC1=5, IC2=7 => A = (2 + 3 + 5*x0 + 7*x1 + cScalar) * G1, B = G2, C = cScalar * G1
        uint256 aScalar = (5 + mulmod(5, x0, BN254_R) + mulmod(7, x1, BN254_R) + cScalar) % BN254_R;
        (uint256 ax, uint256 ay) = _ecMulG1(aScalar);
        (uint256 cx, uint256 cy) = _ecMulG1(cScalar);

        uint256[2] memory a = [ax, ay];
        uint256[2][2] memory b = [[G2_X1, G2_X2], [G2_Y1, G2_Y2]];
        uint256[2] memory c = [cx, cy];

        proofEnvelope = abi.encode(a, b, c);
        publicInputs = new bytes32[](2);
        publicInputs[0] = bytes32(x0);
        publicInputs[1] = bytes32(x1);
    }

    function _blsG1Mul(uint256 scalar) internal view returns (uint256[4] memory out) {
        bytes memory input = new bytes(160);
        uint256 s = scalar % BLS12_381_R;
        assembly {
            let dst := add(input, 0x20)
            mstore(dst, BLS_G1_X_HI)
            mstore(add(dst, 0x20), BLS_G1_X_LO)
            mstore(add(dst, 0x40), BLS_G1_Y_HI)
            mstore(add(dst, 0x60), BLS_G1_Y_LO)
            mstore(add(dst, 0x80), s)
        }
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x0c, add(input, 0x20), 160, out, 128)
        }
        require(ok, "bls g1 msm failed");
    }

    function _blsG2Mul(uint256 scalar) internal view returns (uint256[8] memory out) {
        bytes memory input = new bytes(288);
        uint256 s = scalar % BLS12_381_R;
        assembly {
            let dst := add(input, 0x20)
            mstore(dst, BLS_G2_X_C0_HI)
            mstore(add(dst, 0x20), BLS_G2_X_C0_LO)
            mstore(add(dst, 0x40), BLS_G2_X_C1_HI)
            mstore(add(dst, 0x60), BLS_G2_X_C1_LO)
            mstore(add(dst, 0x80), BLS_G2_Y_C0_HI)
            mstore(add(dst, 0xa0), BLS_G2_Y_C0_LO)
            mstore(add(dst, 0xc0), BLS_G2_Y_C1_HI)
            mstore(add(dst, 0xe0), BLS_G2_Y_C1_LO)
            mstore(add(dst, 0x100), s)
        }
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x0e, add(input, 0x20), 288, out, 256)
        }
        require(ok, "bls g2 msm failed");
    }

    /// @dev Fixa uma VK BLS12-381 real no adaptador usando os pré-compilados nativos Pectra EIP-2537.
    ///      alpha = 7*G1, beta = 11*G2, gamma = 13*G2, delta = 1*G2, IC = [19*G1, 23*G1, 29*G1].
    function _configureBls12381VerifyingKey() internal {
        uint256[4] memory alpha1 = _blsG1Mul(7);
        uint256[8] memory beta2 = _blsG2Mul(11);
        uint256[8] memory gamma2 = _blsG2Mul(13);
        uint256[8] memory delta2 = _blsG2Mul(1);
        uint256[4][] memory ic = new uint256[4][](3);
        ic[0] = _blsG1Mul(19);
        ic[1] = _blsG1Mul(23);
        ic[2] = _blsG1Mul(29);
        blsAdapter.setVerifyingKey(alpha1, beta2, gamma2, delta2, ic);
    }

    /// @dev Constrói uma prova Groth16 BLS12-381 matematicamente válida para a VK fixada
    ///      satisfazendo `e(-A, B) * e(alpha1, beta2) * e(vk_x, gamma2) * e(C, delta2) == 1`.
    function _makeValidBls12381Proof(bytes32[] memory publicInputs) internal view returns (bytes memory) {
        require(publicInputs.length == 2, "expected 2 public inputs");
        uint256 x0 = uint256(publicInputs[0]);
        uint256 x1 = uint256(publicInputs[1]);
        require(x0 < BLS12_381_R && x1 < BLS12_381_R, "input out of Fr");

        // vk_x_scalar = (19 + 23*x0 + 29*x1) mod r
        uint256 vkXScalar =
            addmod(19, addmod(mulmod(23, x0, BLS12_381_R), mulmod(29, x1, BLS12_381_R), BLS12_381_R), BLS12_381_R);
        // Escolhe bScalar = 41, cScalar = 37 e resolve aScalar = (7*11 + vkXScalar*13 + 37*1) * inv(41) mod r,
        // ou de modo equivalente escolhe bScalar = 1 e aScalar = (7*11 + vkXScalar*13 + 37) mod r.
        uint256 bScalar = 1;
        uint256 cScalar = 37;
        uint256 aScalar = addmod(addmod(77, mulmod(vkXScalar, 13, BLS12_381_R), BLS12_381_R), cScalar, BLS12_381_R);

        uint256[4] memory a = _blsG1Mul(aScalar);
        uint256[8] memory b = _blsG2Mul(bScalar);
        uint256[4] memory c = _blsG1Mul(cScalar);
        return abi.encode(BLS_IMAGE_ID, a, b, c);
    }

    function _makeValidPqStarkProof(bytes32[] memory publicInputs) internal pure returns (bytes memory) {
        bytes32 traceRoot = keccak256("pq-trace-root-v1");
        bytes32 leaf = keccak256("pq-fri-leaf-0");
        bytes32[] memory branch = new bytes32[](2);
        branch[0] = keccak256("pq-fri-sibling-0");
        branch[1] = keccak256("pq-fri-sibling-1");

        bytes32 node = leaf;
        for (uint256 i = 0; i < branch.length; i++) {
            node = node <= branch[i]
                ? keccak256(abi.encodePacked(node, branch[i]))
                : keccak256(abi.encodePacked(branch[i], node));
        }
        bytes32 friRoot = node;
        bytes32 querySeal = keccak256(
            abi.encode(
                keccak256("ARKHE-PQ-STARK-HASH-V1"),
                PQ_IMAGE_ID,
                traceRoot,
                friRoot,
                keccak256(abi.encode(publicInputs))
            )
        );
        return abi.encode(PQ_IMAGE_ID, traceRoot, friRoot, leaf, branch, querySeal);
    }

    function _makeTeeAttestation(bytes32 proofSchemeId, bytes32 actionDigest, bytes32 proofDigest, uint64 issuedAt)
        internal
        view
        returns (bytes memory)
    {
        bytes32 reportData = teeVerifier.computeReportDataDigest(proofSchemeId, actionDigest, proofDigest);
        bytes32 digest = teeVerifier.computeAttestationDigest(ENCLAVE_MEASUREMENT, reportData, issuedAt);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(TEE_ATTESTOR_PK, digest);
        bytes memory sig = abi.encodePacked(r, s, v);
        return abi.encode(ENCLAVE_MEASUREMENT, reportData, issuedAt, sig);
    }

    function _signAction(bytes32 modelId, uint256 nonce) internal view returns (bytes memory sig, bytes32 messageHash) {
        messageHash = gate.computeMessageHash(PROPOSAL_HASH, modelId, nonce, PROMPT);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, messageHash);
        sig = abi.encodePacked(r, s, v);
    }

    // -------------------------------------------------------------------------
    // Fase 1: Roteador plugável + Verificador BN254 Groth16 (~187k gas)
    // -------------------------------------------------------------------------

    function test_phase1_bn254_router_verifies_real_pairing_and_rejects_tampering() public view {
        (bytes memory proofEnvelope, bytes32[] memory publicInputs) = _makeValidBn254Proof(42, 100);

        uint256 gasBefore = gasleft();
        (bool ok, bytes32 reason) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, proofEnvelope, publicInputs);
        uint256 gasUsed = gasBefore - gasleft();

        assertTrue(ok, "prova BN254 valida deve passar no pre-compilado 0x08");
        assertEq(reason, ReasonCodes.APPROVED);
        // Garante envelope compativel com Juno v30/v31 (~187k-220k gas incluindo roteador).
        assertLt(gasUsed, 230_000, "verificacao BN254 excedeu envelope de gas");

        // Adulteracao de 1 bit no envelope deve falhar fechado.
        bytes memory tampered = abi.encodePacked(proofEnvelope);
        tampered[31] ^= 0x01;
        (bool okTampered, bytes32 reasonTampered) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, tampered, publicInputs);
        assertFalse(okTampered);
        assertEq(reasonTampered, ReasonCodes.REJECTED_INVALID_PROOF);

        // Esquema desconhecido deve falhar fechado com REJECTED_UNSUPPORTED_PROOF_SCHEME.
        (bool okUnknown, bytes32 reasonUnknown) =
            router.verifyProofEnvelope(keccak256("UNKNOWN_SCHEME"), proofEnvelope, publicInputs);
        assertFalse(okUnknown);
        assertEq(reasonUnknown, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
    }

    // -------------------------------------------------------------------------
    // Fase 2: Co-atestacao obrigatoria ZK + WAVS/SGX TEE em ActionGate e Bridge
    // -------------------------------------------------------------------------

    function test_phase2_action_gate_and_bridge_require_both_zk_and_tee() public {
        (bytes memory sig, bytes32 messageHash) = _signAction(MODEL_BN254, 1);
        (bytes memory proofEnvelope, bytes32[] memory publicInputs) = _makeValidBn254Proof(77, 1);
        bytes memory validTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, messageHash, keccak256(proofEnvelope), uint64(block.timestamp)
        );

        // 1. Apenas ZK (sem TEE) falha fechado com REJECTED_MISSING_TEE_ATTESTATION.
        ActionGate.GateResult memory noTeeRes = gate.executeHighValueAction(
            ActionGate.HighValueActionRequest({
                proposalHash: PROPOSAL_HASH,
                modelId: MODEL_BN254,
                nonce: 1,
                prompt: PROMPT,
                signature: sig,
                pubkey: abi.encodePacked(signer),
                signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
                proofSchemeId: ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
                proofEnvelope: proofEnvelope,
                proofPublicInputs: publicInputs,
                teeAttestation: ""
            })
        );
        assertFalse(noTeeRes.approved);
        assertEq(noTeeRes.reasonCode, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION);

        // 2. Apenas TEE (com prova ZK adulterada) falha fechado com REJECTED_INVALID_PROOF.
        bytes memory badProof = abi.encodePacked(proofEnvelope);
        badProof[31] ^= 0x01;
        ActionGate.GateResult memory badZkRes = gate.executeHighValueAction(
            ActionGate.HighValueActionRequest({
                proposalHash: PROPOSAL_HASH,
                modelId: MODEL_BN254,
                nonce: 1,
                prompt: PROMPT,
                signature: sig,
                pubkey: abi.encodePacked(signer),
                signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
                proofSchemeId: ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
                proofEnvelope: badProof,
                proofPublicInputs: publicInputs,
                teeAttestation: validTee
            })
        );
        assertFalse(badZkRes.approved);
        assertEq(badZkRes.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);

        // 3. Ambos os fatores validos aprovam execucao no ActionGate.
        ActionGate.GateResult memory okRes = gate.executeHighValueAction(
            ActionGate.HighValueActionRequest({
                proposalHash: PROPOSAL_HASH,
                modelId: MODEL_BN254,
                nonce: 1,
                prompt: PROMPT,
                signature: sig,
                pubkey: abi.encodePacked(signer),
                signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
                proofSchemeId: ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
                proofEnvelope: proofEnvelope,
                proofPublicInputs: publicInputs,
                teeAttestation: validTee
            })
        );
        assertTrue(okRes.approved);
        assertEq(okRes.reasonCode, ReasonCodes.APPROVED);

        // 4. ArkheValidityBridge: sem TEE reverte com REJECTED_MISSING_TEE_ATTESTATION; com ambos liquida.
        bytes32 stateRoot = bytes32(uint256(77));
        vm.expectRevert(
            abi.encodeWithSelector(
                ArkheValidityBridge.SettlementRejected.selector, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION
            )
        );
        bridge.settleBlockWithCoAttestedProof(
            1, stateRoot, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, proofEnvelope, publicInputs, ""
        );

        bytes32 bridgeDigest = bridge.computeSettlementDigest(1, stateRoot);
        bytes memory bridgeTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, bridgeDigest, keccak256(proofEnvelope), uint64(block.timestamp)
        );
        bridge.settleBlockWithCoAttestedProof(
            1, stateRoot, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, proofEnvelope, publicInputs, bridgeTee
        );
        assertEq(bridge.settledBlocks(1), stateRoot);
    }

    // -------------------------------------------------------------------------
    // Fase 3: Sunset automatico, depreciacao emergencial e imutabilidade BN254
    // -------------------------------------------------------------------------

    function test_phase3_bn254_requires_tee_immutably_and_enforces_sunset_and_revocation() public {
        // BN254 nao pode desativar requiresTeeCoAttestation.
        vm.expectRevert(ModelRegistry.Bn254RequiresTeeCoAttestation.selector);
        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ModelRegistry.ProofSchemeStatus.ACTIVE, initialSunset, false
        );

        vm.expectRevert(ArkheValidityBridge.Bn254RequiresTeeCoAttestation.selector);
        bridge.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ArkheValidityBridge.ProofSchemeStatus.ACTIVE, initialSunset, false
        );

        // Avanca o relogio para o sunsetTimestamp => falha fechado com REJECTED_DEPRECATED_PROOF_SCHEME.
        vm.warp(initialSunset);
        (bytes memory sig, bytes32 messageHash) = _signAction(MODEL_BN254, 1);
        (bytes memory proofEnvelope, bytes32[] memory publicInputs) = _makeValidBn254Proof(88, 1);
        bytes memory validTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, messageHash, keccak256(proofEnvelope), uint64(block.timestamp)
        );

        ActionGate.GateResult memory expiredRes = gate.executeHighValueAction(
            ActionGate.HighValueActionRequest({
                proposalHash: PROPOSAL_HASH,
                modelId: MODEL_BN254,
                nonce: 1,
                prompt: PROMPT,
                signature: sig,
                pubkey: abi.encodePacked(signer),
                signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
                proofSchemeId: ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
                proofEnvelope: proofEnvelope,
                proofPublicInputs: publicInputs,
                teeAttestation: validTee
            })
        );
        assertFalse(expiredRes.approved);
        assertEq(expiredRes.reasonCode, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);

        // Mesmo executeAction padrao em modelo vinculado a esquema expirado falha com REJECTED_DEPRECATED_PROOF_SCHEME.
        ActionGate.GateResult memory standardExpired = gate.executeAction(
            PROPOSAL_HASH, MODEL_BN254, 1, PROMPT, sig, abi.encodePacked(signer), ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(standardExpired.approved);
        assertEq(standardExpired.reasonCode, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);

        // ArkheValidityBridge tambem rejeita com REJECTED_DEPRECATED_PROOF_SCHEME apos sunset.
        bytes32 stateRoot = bytes32(uint256(88));
        bytes32 bridgeDigest = bridge.computeSettlementDigest(2, stateRoot);
        bytes memory bridgeTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, bridgeDigest, keccak256(proofEnvelope), uint64(block.timestamp)
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                ArkheValidityBridge.SettlementRejected.selector, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME
            )
        );
        bridge.settleBlockWithCoAttestedProof(
            2, stateRoot, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, proofEnvelope, publicInputs, bridgeTee
        );

        // Mapeamento historico ModelRegistry.resolve(modelId) permanece intacto para replay de auditoria.
        assertEq(registry.resolve(MODEL_BN254), address(modelBn254));
    }

    // -------------------------------------------------------------------------
    // Fase 4: Cutover escalonado para BLS12-381 e PQ STARK + depreciacao BN254
    // -------------------------------------------------------------------------

    function test_phase4_staged_bls12_381_and_pq_stark_cutover_drill() public {
        // 1. Registra os adaptadores de produção (BLS12-381 nativo EIP-2537 com VK fixada e PQ STARK fail-closed).
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(blsAdapter));
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));

        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.bindModelProofScheme(MODEL_BLS12, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16);
        registry.bindModelProofScheme(MODEL_PQ, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);

        bridge.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ArkheValidityBridge.ProofSchemeStatus.ACTIVE, 0, true
        );

        // 2. Depreciacao emergencial de BN254 antes da janela de sunset.
        registry.deprecateProofScheme(ReasonCodes.PROOF_SCHEME_BN254_GROTH16);
        bridge.deprecateProofScheme(ReasonCodes.PROOF_SCHEME_BN254_GROTH16);

        // 3. Modelo migrado para BLS12-381 executa com sucesso + co-atestacao TEE usando pre-compilados nativos EIP-2537.
        (bytes memory sigBls, bytes32 msgBls) = _signAction(MODEL_BLS12, 1);
        bytes32[] memory blsInputs = new bytes32[](2);
        blsInputs[0] = bytes32(uint256(keccak256("state-bls-1")) % BLS12_381_R);
        blsInputs[1] = bytes32(uint256(10));
        bytes memory blsEnvelope = _makeValidBls12381Proof(blsInputs);
        bytes memory blsTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, msgBls, keccak256(blsEnvelope), uint64(block.timestamp)
        );

        // 3a. Adulteracao de publicInputs deve falhar fechado na verificacao EIP-2537.
        bytes32[] memory tamperedBlsInputs = new bytes32[](2);
        tamperedBlsInputs[0] = blsInputs[0];
        tamperedBlsInputs[1] = bytes32(uint256(11));
        (bool okTamperedInputs, bytes32 reasonTamperedInputs) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, blsEnvelope, tamperedBlsInputs);
        assertFalse(okTamperedInputs, "adulteracao de publicInputs BLS12-381 deve ser rejeitada");
        assertEq(reasonTamperedInputs, ReasonCodes.REJECTED_INVALID_PROOF);

        // 3b. Prova forjada / nao vinculada a VK fixada deve falhar fechado na verificacao EIP-2537.
        bytes memory forgedBlsEnvelope = abi.encode(BLS_IMAGE_ID, _blsG1Mul(1), _blsG2Mul(1), _blsG1Mul(1));
        (bool okForgedBls, bytes32 reasonForgedBls) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, forgedBlsEnvelope, blsInputs);
        assertFalse(okForgedBls, "prova BLS12-381 forjada deve ser rejeitada");
        assertEq(reasonForgedBls, ReasonCodes.REJECTED_INVALID_PROOF);

        ActionGate.GateResult memory blsRes = gate.executeHighValueAction(
            ActionGate.HighValueActionRequest({
                proposalHash: PROPOSAL_HASH,
                modelId: MODEL_BLS12,
                nonce: 1,
                prompt: PROMPT,
                signature: sigBls,
                pubkey: abi.encodePacked(signer),
                signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
                proofSchemeId: ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
                proofEnvelope: blsEnvelope,
                proofPublicInputs: blsInputs,
                teeAttestation: blsTee
            })
        );
        assertTrue(blsRes.approved);
        assertEq(blsRes.reasonCode, ReasonCodes.APPROVED);

        // 4. Modelo PQ STARK falha fechado com REJECTED_UNSUPPORTED_PROOF_SCHEME para qualquer payload selado por hash.
        (bytes memory sigPq, bytes32 msgPq) = _signAction(MODEL_PQ, 2);
        bytes32[] memory pqInputs = new bytes32[](2);
        pqInputs[0] = keccak256("state-pq-2");
        pqInputs[1] = bytes32(uint256(11));
        bytes memory pqEnvelope = _makeValidPqStarkProof(pqInputs);
        bytes memory pqTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgPq, keccak256(pqEnvelope), uint64(block.timestamp)
        );

        (bool okPqDirect, bytes32 reasonPqDirect) =
            pqAdapter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, pqEnvelope, pqInputs);
        assertFalse(okPqDirect, "PqStarkVerifierAdapter deve falhar fechado");
        assertEq(reasonPqDirect, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        ActionGate.GateResult memory pqRes = gate.executeHighValueAction(
            ActionGate.HighValueActionRequest({
                proposalHash: PROPOSAL_HASH,
                modelId: MODEL_PQ,
                nonce: 2,
                prompt: PROMPT,
                signature: sigPq,
                pubkey: abi.encodePacked(signer),
                signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
                proofSchemeId: ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH,
                proofEnvelope: pqEnvelope,
                proofPublicInputs: pqInputs,
                teeAttestation: pqTee
            })
        );
        assertFalse(pqRes.approved);
        assertEq(pqRes.reasonCode, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        // 5. Submissao BN254 apos cutover falha fechado com REJECTED_DEPRECATED_PROOF_SCHEME.
        (bytes memory sigBn, bytes32 msgBn) = _signAction(MODEL_BN254, 3);
        (bytes memory bnEnvelope, bytes32[] memory bnInputs) = _makeValidBn254Proof(99, 3);
        bytes memory bnTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, msgBn, keccak256(bnEnvelope), uint64(block.timestamp)
        );
        ActionGate.GateResult memory bnRes = gate.executeHighValueAction(
            ActionGate.HighValueActionRequest({
                proposalHash: PROPOSAL_HASH,
                modelId: MODEL_BN254,
                nonce: 3,
                prompt: PROMPT,
                signature: sigBn,
                pubkey: abi.encodePacked(signer),
                signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
                proofSchemeId: ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
                proofEnvelope: bnEnvelope,
                proofPublicInputs: bnInputs,
                teeAttestation: bnTee
            })
        );
        assertFalse(bnRes.approved);
        assertEq(bnRes.reasonCode, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);

        // 6. Bridge liquida bloco com BLS12-381 + TEE enquanto BN254 permanece bloqueado.
        bytes32 blsStateRoot = blsInputs[0];
        bytes32 bridgeDigest = bridge.computeSettlementDigest(10, blsStateRoot);
        bytes memory bridgeBlsTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, bridgeDigest, keccak256(blsEnvelope), uint64(block.timestamp)
        );
        bridge.settleBlockWithCoAttestedProof(
            10, blsStateRoot, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, blsEnvelope, blsInputs, bridgeBlsTee
        );
        assertEq(bridge.settledBlocks(10), blsStateRoot);
    }

    /// @notice Verifica paridade byte-a-byte de `ARKHE-TEE-COATTEST-V2` (SHA-256) entre
    ///         EVM (`WavsSgxTeeVerifier`), `arkhe-tee` e CosmWasm `proof-scheme-router`.
    function test_tee_co_attestation_v2_golden_vector_parity() public view {
        bytes32 actionDigest = 0x1111111111111111111111111111111111111111111111111111111111111111;
        bytes32 proofDigest = 0x2222222222222222222222222222222222222222222222222222222222222222;
        bytes32 expectedDigest = 0x976a4f5b8f736171ce6fb33dbdf7863f66cc022dd589784b988029d074aa2049;

        bytes32 gotById =
            teeVerifier.computeReportDataDigest(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, actionDigest, proofDigest);
        bytes32 gotByTag =
            teeVerifier.computeReportDataDigestByTag("PROOF_SCHEME_BN254_GROTH16", actionDigest, proofDigest);
        assertEq(gotById, expectedDigest);
        assertEq(gotByTag, expectedDigest);

        bytes memory reportData =
            teeVerifier.computeReportData(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, actionDigest, proofDigest);
        assertEq(reportData.length, 64);
        assertEq(reportData, abi.encodePacked(expectedDigest, bytes32(0)));
    }

    /// @notice Teste de costura (seam) sobre os consumidores reais `ProofSchemeRouter` e `ActionGate`.
    function test_seam_router_and_action_gate_enforce_fail_closed_dispatch() public {
        bytes32[] memory inputs = new bytes32[](2);
        inputs[0] = bytes32(uint256(10));
        inputs[1] = bytes32(uint256(20));

        // Esquema ainda não registrado no roteador falha fechado com REJECTED_UNSUPPORTED_PROOF_SCHEME.
        (bool okUnreg, bytes32 reasonUnreg) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, hex"01", inputs);
        assertFalse(okUnreg);
        assertEq(reasonUnreg, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        // Registra adaptadores e valida despacho via roteador com envelope vazio falhando fechado.
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(blsAdapter));
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));

        (bool okEmptyBls, bytes32 reasonEmptyBls) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, "", inputs);
        assertFalse(okEmptyBls);
        assertEq(reasonEmptyBls, ReasonCodes.REJECTED_INVALID_PROOF);

        (bool okEmptyPq, bytes32 reasonEmptyPq) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, "", inputs);
        assertFalse(okEmptyPq);
        assertEq(reasonEmptyPq, ReasonCodes.REJECTED_INVALID_PROOF);
    }

    // -------------------------------------------------------------------------
    // Fail-closed: envelopes forjados BLS12-381 e PQ STARK rejeitados nos consumidores
    // -------------------------------------------------------------------------

    /// @notice Garante que envelopes forjados para BLS12-381 (`REJECTED_INVALID_PROOF`) e PQ STARK
    ///         (`REJECTED_UNSUPPORTED_PROOF_SCHEME`) falham fechados em `ActionGate` e `ArkheValidityBridge`.
    function test_forged_bls12_381_and_pq_stark_envelopes_fail_closed_in_consumers() public {
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(blsAdapter));
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));

        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.bindModelProofScheme(MODEL_BLS12, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16);
        registry.bindModelProofScheme(MODEL_PQ, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);

        bridge.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ArkheValidityBridge.ProofSchemeStatus.ACTIVE, 0, true
        );
        bridge.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ArkheValidityBridge.ProofSchemeStatus.ACTIVE, 0, true
        );

        // 1. Envelope BLS12-381 forjado (não satisfaz pareamento EIP-2537 com VK fixada) deve ser rejeitado em ActionGate.
        (bytes memory sigBls, bytes32 msgBls) = _signAction(MODEL_BLS12, 101);
        bytes32[] memory blsInputs = new bytes32[](2);
        blsInputs[0] = bytes32(uint256(keccak256("forged-bls-state-root")) % BLS12_381_R);
        blsInputs[1] = bytes32(uint256(101));
        bytes memory forgedBlsEnvelope = abi.encode(BLS_IMAGE_ID, _blsG1Mul(1), _blsG2Mul(1), _blsG1Mul(1));
        bytes memory blsTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, msgBls, keccak256(forgedBlsEnvelope), uint64(block.timestamp)
        );

        ActionGate.GateResult memory blsRes = gate.executeHighValueAction(
            ActionGate.HighValueActionRequest({
                proposalHash: PROPOSAL_HASH,
                modelId: MODEL_BLS12,
                nonce: 101,
                prompt: PROMPT,
                signature: sigBls,
                pubkey: abi.encodePacked(signer),
                signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
                proofSchemeId: ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
                proofEnvelope: forgedBlsEnvelope,
                proofPublicInputs: blsInputs,
                teeAttestation: blsTee
            })
        );
        assertFalse(blsRes.approved, "envelope BLS12-381 forjado nao pode ser aprovado");
        assertEq(blsRes.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);

        // 2. Envelope PQ STARK forjado deve ser rejeitado em ActionGate.executeHighValueAction.
        (bytes memory sigPq, bytes32 msgPq) = _signAction(MODEL_PQ, 102);
        bytes32[] memory pqInputs = new bytes32[](2);
        pqInputs[0] = keccak256("forged-pq-state-root");
        pqInputs[1] = bytes32(uint256(102));
        bytes memory forgedPqEnvelope = _makeValidPqStarkProof(pqInputs);
        bytes memory pqTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgPq, keccak256(forgedPqEnvelope), uint64(block.timestamp)
        );

        ActionGate.GateResult memory pqRes = gate.executeHighValueAction(
            ActionGate.HighValueActionRequest({
                proposalHash: PROPOSAL_HASH,
                modelId: MODEL_PQ,
                nonce: 102,
                prompt: PROMPT,
                signature: sigPq,
                pubkey: abi.encodePacked(signer),
                signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
                proofSchemeId: ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH,
                proofEnvelope: forgedPqEnvelope,
                proofPublicInputs: pqInputs,
                teeAttestation: pqTee
            })
        );
        assertFalse(pqRes.approved, "envelope PQ STARK forjado nao pode ser aprovado");
        assertEq(pqRes.reasonCode, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        // 3. ArkheValidityBridge deve rejeitar envelope BLS12-381 forjado e nao liquidar o bloco.
        bytes32 blsBridgeDigest = bridge.computeSettlementDigest(101, blsInputs[0]);
        bytes memory bridgeBlsTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            blsBridgeDigest,
            keccak256(forgedBlsEnvelope),
            uint64(block.timestamp)
        );
        vm.expectRevert(
            abi.encodeWithSelector(ArkheValidityBridge.SettlementRejected.selector, ReasonCodes.REJECTED_INVALID_PROOF)
        );
        bridge.settleBlockWithCoAttestedProof(
            101, blsInputs[0], ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, forgedBlsEnvelope, blsInputs, bridgeBlsTee
        );
        assertEq(bridge.settledBlocks(101), bytes32(0));

        // 4. ArkheValidityBridge deve rejeitar envelope PQ STARK forjado e nao liquidar o bloco.
        bytes32 pqBridgeDigest = bridge.computeSettlementDigest(102, pqInputs[0]);
        bytes memory bridgePqTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, pqBridgeDigest, keccak256(forgedPqEnvelope), uint64(block.timestamp)
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                ArkheValidityBridge.SettlementRejected.selector, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME
            )
        );
        bridge.settleBlockWithCoAttestedProof(
            102, pqInputs[0], ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, forgedPqEnvelope, pqInputs, bridgePqTee
        );
        assertEq(bridge.settledBlocks(102), bytes32(0));
    }

    /// @notice Garante no ponto de costura (seam) que `Bls12381VerifierAdapter` rejeita envelopes
    ///         forjados/vazios e esquemas incorretos, e que `PqStarkVerifierAdapter` retorna
    ///         incondicionalmente `(false, REJECTED_UNSUPPORTED_PROOF_SCHEME)`.
    function test_gated_adapters_return_unsupported_scheme_unconditionally() public view {
        bytes32[] memory inputs = new bytes32[](2);
        inputs[0] = bytes32(uint256(keccak256("seam-state-root")) % BLS12_381_R);
        inputs[1] = bytes32(uint256(7));
        bytes32[] memory emptyInputs = new bytes32[](0);

        bytes memory forgedBls = abi.encode(BLS_IMAGE_ID, _blsG1Mul(1), _blsG2Mul(1), _blsG1Mul(1));
        bytes memory forgedPq = _makeValidPqStarkProof(inputs);

        // Bls12381VerifierAdapter: envelope forjado, envelope vazio e esquema incorreto falham fechados.
        (bool okBlsValid, bytes32 reasonBlsValid) =
            blsAdapter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, forgedBls, inputs);
        assertFalse(okBlsValid, "Bls12381VerifierAdapter deve falhar fechado para envelope forjado");
        assertEq(reasonBlsValid, ReasonCodes.REJECTED_INVALID_PROOF);

        (bool okBlsEmpty, bytes32 reasonBlsEmpty) =
            blsAdapter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, "", emptyInputs);
        assertFalse(okBlsEmpty);
        assertEq(reasonBlsEmpty, ReasonCodes.REJECTED_INVALID_PROOF);

        (bool okBlsOther, bytes32 reasonBlsOther) =
            blsAdapter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, forgedBls, inputs);
        assertFalse(okBlsOther);
        assertEq(reasonBlsOther, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        // PqStarkVerifierAdapter: envelope forjado bem-formado, envelope vazio e esquema arbitrário.
        (bool okPqValid, bytes32 reasonPqValid) =
            pqAdapter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, forgedPq, inputs);
        assertFalse(okPqValid, "PqStarkVerifierAdapter deve falhar fechado para envelope forjado");
        assertEq(reasonPqValid, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        (bool okPqEmpty, bytes32 reasonPqEmpty) =
            pqAdapter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, "", emptyInputs);
        assertFalse(okPqEmpty);
        assertEq(reasonPqEmpty, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        (bool okPqOther, bytes32 reasonPqOther) =
            pqAdapter.verifyProofEnvelope(keccak256("ANY_SCHEME"), forgedPq, inputs);
        assertFalse(okPqOther);
        assertEq(reasonPqOther, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
    }

    /// @notice Garante que `ArkheValidityBridge.settleBlockWithCoAttestedProof` exige co-atestação TEE
    ///         mesmo para esquemas não-BN254 configurados com `requiresTeeCoAttestation = false`.
    function test_validity_bridge_enforces_mandatory_tee_for_non_bn254_schemes() public {
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(blsAdapter));
        bridge.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ArkheValidityBridge.ProofSchemeStatus.ACTIVE, 0, false
        );

        bytes32[] memory blsInputs = new bytes32[](2);
        blsInputs[0] = bytes32(uint256(keccak256("non-bn254-mandatory-tee-root")) % BLS12_381_R);
        blsInputs[1] = bytes32(uint256(201));
        bytes memory blsEnvelope = _makeValidBls12381Proof(blsInputs);

        vm.expectRevert(
            abi.encodeWithSelector(
                ArkheValidityBridge.SettlementRejected.selector, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION
            )
        );
        bridge.settleBlockWithCoAttestedProof(
            201, blsInputs[0], ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, blsEnvelope, blsInputs, ""
        );
        assertEq(bridge.settledBlocks(201), bytes32(0));
    }
}
