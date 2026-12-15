// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {Bls12381VerifierAdapter} from "../src/Bls12381VerifierAdapter.sol";
import {Bn254Groth16Adapter} from "../src/Bn254Groth16Adapter.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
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
import {Bls12381GoldenVectors} from "./mocks/Bls12381GoldenVectors.sol";
import {Eip2537TestBootstrap} from "./mocks/MockEip2537Precompiles.sol";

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
        Eip2537TestBootstrap.ensureEip2537Available(vm);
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
        Bls12381GoldenVectors.GoldenVk memory blsVk = Bls12381GoldenVectors.vk();
        blsAdapter = new Bls12381VerifierAdapter(
            BLS_IMAGE_ID, blsVk.alpha1, blsVk.beta2, blsVk.gamma2, blsVk.delta2, Bls12381GoldenVectors.icArray()
        );
        pqAdapter =
            new PqStarkVerifierAdapter(PQ_IMAGE_ID, [aX, aY], g2, g2, g2, [[ic0X, ic0Y], [ic1X, ic1Y], [ic2X, ic2Y]]);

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

    function _makeValidBls12381Proof()
        internal
        pure
        returns (bytes memory proofEnvelope, bytes32[] memory publicInputs)
    {
        Bls12381GoldenVectors.GoldenProof memory p = Bls12381GoldenVectors.proofV1();
        proofEnvelope = Bls12381GoldenVectors.encodeEnvelope(BLS_IMAGE_ID, p);
        publicInputs = Bls12381GoldenVectors.publicInputs(p);
    }

    function _makeValidPqStarkProof(bytes32[] memory publicInputs) internal view returns (bytes memory) {
        bytes32 starkCommitment = keccak256("pq-fri-air-commitment-cutover-v1");
        uint256 pub0 =
            uint256(keccak256(abi.encode(keccak256("ARKHE-PQ-STARK-HASH-V1"), PQ_IMAGE_ID, starkCommitment))) % BN254_R;
        uint256 pub1 = uint256(keccak256(abi.encode(publicInputs))) % BN254_R;
        uint256 cScalar = 13;
        uint256 aScalar = (5 + mulmod(5, pub0, BN254_R) + mulmod(7, pub1, BN254_R) + cScalar) % BN254_R;
        (uint256 ax, uint256 ay) = _ecMulG1(aScalar);
        (uint256 cx, uint256 cy) = _ecMulG1(cScalar);

        uint256[2] memory a = [ax, ay];
        uint256[2][2] memory b = [[G2_X1, G2_X2], [G2_Y1, G2_Y2]];
        uint256[2] memory c = [cx, cy];

        return abi.encode(PQ_IMAGE_ID, starkCommitment, a, b, c);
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
        // 1. Registrar adaptadores BLS12-381 e PQ STARK no roteador e ativar políticas de migração.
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
        (bytes memory blsEnvelope, bytes32[] memory blsInputs) = _makeValidBls12381Proof();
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
        Bls12381GoldenVectors.GoldenVk memory blsVk = Bls12381GoldenVectors.vk();
        bytes memory forgedBlsEnvelope = abi.encode(BLS_IMAGE_ID, blsVk.alpha1, blsVk.beta2, blsVk.ic0);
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

        // 4. Modelo PQ STARK tambem executa com sucesso + co-atestacao TEE.
        (bytes memory sigPq, bytes32 msgPq) = _signAction(MODEL_PQ, 2);
        bytes32[] memory pqInputs = new bytes32[](2);
        pqInputs[0] = keccak256("state-pq-2");
        pqInputs[1] = bytes32(uint256(11));
        bytes memory pqEnvelope = _makeValidPqStarkProof(pqInputs);
        bytes memory pqTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgPq, keccak256(pqEnvelope), uint64(block.timestamp)
        );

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
        assertTrue(pqRes.approved);
        assertEq(pqRes.reasonCode, ReasonCodes.APPROVED);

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

    /// @notice Regressão cruzada: executeHighValueAction(HighValueActionRequest) impõe _verifyAttestedTrust.
    function test_execute_high_value_request_enforces_trust_decay() public {
        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        gate.setTrustDecayConfig(1e17, 600_000, true);
        gate.setAgentTrustAttestation(signerKey, 1_000_000, uint64(block.timestamp));

        vm.warp(block.timestamp + 6 days);
        (bytes memory sig, bytes32 messageHash) = _signAction(MODEL_BN254, 1);
        (bytes memory proofEnvelope, bytes32[] memory publicInputs) = _makeValidBn254Proof(77, 1);
        bytes memory validTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, messageHash, keccak256(proofEnvelope), uint64(block.timestamp)
        );

        vm.expectCall(address(modelBn254), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory res = gate.executeHighValueAction(
            ActionGate.HighValueActionRequest({
                proposalHash: PROPOSAL_HASH,
                modelId: MODEL_BN254,
                nonce: 1,
                prompt: PROMPT,
                signature: sig,
                pubkey: pubkey,
                signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
                proofSchemeId: ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
                proofEnvelope: proofEnvelope,
                proofPublicInputs: publicInputs,
                teeAttestation: validTee
            })
        );
        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
        assertEq(gate.lastNonce(signerKey), 0);
    }

    /// @notice Regressão cruzada: sobrecarga de 9 argumentos respeita sunset do esquema de prova.
    function test_nine_arg_overload_enforces_proof_scheme_sunset() public {
        AegisPolicyRegistry skillRegistry = new AegisPolicyRegistry();
        address skillGov = address(0x607E);
        skillRegistry.setGovernance(skillGov);
        bytes32 skillId = keccak256("skill.migration.v1");
        bytes32 skillHash = sha256("skill-migration-manifest-v1");
        vm.prank(skillGov);
        skillRegistry.pinSkill(skillId, skillHash);
        gate.setPolicyRegistry(skillRegistry);

        vm.warp(initialSunset);

        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        uint64 attestedAt = uint64(block.timestamp);
        gate.setTrustDecayConfig(1e17, 600_000, true);
        gate.setAgentTrustAttestation(signerKey, 1_000_000, attestedAt);

        bytes32 skillDigest = gate.computeMessageHash(PROPOSAL_HASH, MODEL_BN254, 1, PROMPT, skillId, skillHash);
        (uint8 vs, bytes32 rs, bytes32 ss) = vm.sign(SIGNER_PK, skillDigest);

        vm.expectCall(address(modelBn254), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        ActionGate.GateResult memory skillRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_BN254,
            1,
            PROMPT,
            skillId,
            skillHash,
            abi.encodePacked(rs, ss, vs),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(skillRes.approved);
        assertEq(skillRes.reasonCode, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);
        assertEq(gate.lastNonce(signerKey), 0);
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
    // Testes negativos de segurança (rejeição obrigatória de envelopes forjados)
    // -------------------------------------------------------------------------

    /// @notice Verifica que payloads EIP-2537 forjados (384 bytes zero e par cancelante de 768 bytes)
    ///         são rejeitados com `REJECTED_INVALID_PROOF` em `ActionGate` e `ArkheValidityBridge`.
    function test_negative_forged_bls12381_zero_and_cancelling_pairing_payloads_rejected() public {
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(blsAdapter));
        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.bindModelProofScheme(MODEL_BLS12, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16);
        bridge.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ArkheValidityBridge.ProofSchemeStatus.ACTIVE, 0, true
        );

        bytes32 stateRoot = bytes32(uint256(0xBEEF));
        bytes32[] memory blsInputs = new bytes32[](2);
        blsInputs[0] = stateRoot;
        blsInputs[1] = bytes32(uint256(42));
        bytes32 inputsHash = keccak256(abi.encode(blsInputs));

        // 1. Envelope forjado com 384 bytes zero (identidade e(0, 0) == 1 em EIP-2537).
        bytes memory zeroPairingPayload = new bytes(384);
        bytes memory forgedZeroEnvelope = abi.encode(BLS_IMAGE_ID, inputsHash, zeroPairingPayload);

        // 2. Envelope forjado com par cancelante (768 bytes): e(G1, G2) * e(-G1, G2) == 1.
        //    Também inclui marcador legacy (firstWord == 1, último byte == 0x01) para garantir falha
        //    se o adaptador voltar a aceitar `pairingPayload` arbitrário do chamador.
        bytes memory cancellingPayload = new bytes(768);
        cancellingPayload[31] = 0x01;
        cancellingPayload[767] = 0x01;
        bytes memory forgedCancellingEnvelope = abi.encode(BLS_IMAGE_ID, inputsHash, cancellingPayload);

        (bytes memory sig1, bytes32 msg1) = _signAction(MODEL_BLS12, 100);
        bytes memory teeZero = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, msg1, keccak256(forgedZeroEnvelope), uint64(block.timestamp)
        );
        ActionGate.GateResult memory gateZero = gate.executeHighValueAction(
            ActionGate.HighValueActionRequest({
                proposalHash: PROPOSAL_HASH,
                modelId: MODEL_BLS12,
                nonce: 100,
                prompt: PROMPT,
                signature: sig1,
                pubkey: abi.encodePacked(signer),
                signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
                proofSchemeId: ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
                proofEnvelope: forgedZeroEnvelope,
                proofPublicInputs: blsInputs,
                teeAttestation: teeZero
            })
        );
        assertFalse(gateZero.approved, "envelope BLS12-381 all-zero deve ser rejeitado no ActionGate");
        assertEq(gateZero.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);

        (bytes memory sig2, bytes32 msg2) = _signAction(MODEL_BLS12, 101);
        bytes memory teeCancel = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            msg2,
            keccak256(forgedCancellingEnvelope),
            uint64(block.timestamp)
        );
        ActionGate.GateResult memory gateCancel = gate.executeHighValueAction(
            ActionGate.HighValueActionRequest({
                proposalHash: PROPOSAL_HASH,
                modelId: MODEL_BLS12,
                nonce: 101,
                prompt: PROMPT,
                signature: sig2,
                pubkey: abi.encodePacked(signer),
                signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
                proofSchemeId: ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
                proofEnvelope: forgedCancellingEnvelope,
                proofPublicInputs: blsInputs,
                teeAttestation: teeCancel
            })
        );
        assertFalse(gateCancel.approved, "envelope BLS12-381 com par cancelante deve ser rejeitado no ActionGate");
        assertEq(gateCancel.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);

        // 3. Mesmo ataque via ArkheValidityBridge.settleBlockWithCoAttestedProof deve reverter.
        bytes32 bridgeDigest = bridge.computeSettlementDigest(42, stateRoot);
        bytes memory bridgeTeeZero = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            bridgeDigest,
            keccak256(forgedZeroEnvelope),
            uint64(block.timestamp)
        );
        vm.expectRevert(
            abi.encodeWithSelector(ArkheValidityBridge.SettlementRejected.selector, ReasonCodes.REJECTED_INVALID_PROOF)
        );
        bridge.settleBlockWithCoAttestedProof(
            42, stateRoot, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, forgedZeroEnvelope, blsInputs, bridgeTeeZero
        );

        bytes memory bridgeTeeCancel = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            bridgeDigest,
            keccak256(forgedCancellingEnvelope),
            uint64(block.timestamp)
        );
        vm.expectRevert(
            abi.encodeWithSelector(ArkheValidityBridge.SettlementRejected.selector, ReasonCodes.REJECTED_INVALID_PROOF)
        );
        bridge.settleBlockWithCoAttestedProof(
            42,
            stateRoot,
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            forgedCancellingEnvelope,
            blsInputs,
            bridgeTeeCancel
        );
    }

    /// @notice Verifica que um envelope PQ STARK forjado pelo chamador (ramo Merkle Keccak-256 + querySeal)
    ///         é rejeitado com `REJECTED_INVALID_PROOF` em `ActionGate.executeHighValueAction`.
    function test_negative_forged_pq_stark_merkle_branch_rejected() public {
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));
        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.bindModelProofScheme(MODEL_PQ, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);

        bytes32[] memory forgedInputs = new bytes32[](2);
        forgedInputs[0] = keccak256("forged-state-root");
        forgedInputs[1] = bytes32(uint256(999));

        bytes32 forgedTraceRoot = keccak256("attacker-trace-root");
        bytes32 forgedLeaf = keccak256("attacker-leaf");
        bytes32[] memory forgedBranch = new bytes32[](2);
        forgedBranch[0] = keccak256("attacker-sibling-0");
        forgedBranch[1] = keccak256("attacker-sibling-1");
        bytes32 computed = forgedLeaf;
        for (uint256 i = 0; i < forgedBranch.length; i++) {
            computed = computed <= forgedBranch[i]
                ? keccak256(abi.encodePacked(computed, forgedBranch[i]))
                : keccak256(abi.encodePacked(forgedBranch[i], computed));
        }
        bytes32 forgedSeal = keccak256(
            abi.encode(
                keccak256("ARKHE-PQ-STARK-HASH-V1"),
                PQ_IMAGE_ID,
                forgedTraceRoot,
                computed,
                keccak256(abi.encode(forgedInputs))
            )
        );
        bytes memory forgedPqEnvelope =
            abi.encode(PQ_IMAGE_ID, forgedTraceRoot, computed, forgedLeaf, forgedBranch, forgedSeal);

        (bytes memory sigPq, bytes32 msgPq) = _signAction(MODEL_PQ, 200);
        bytes memory pqTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgPq, keccak256(forgedPqEnvelope), uint64(block.timestamp)
        );

        ActionGate.GateResult memory res = gate.executeHighValueAction(
            ActionGate.HighValueActionRequest({
                proposalHash: PROPOSAL_HASH,
                modelId: MODEL_PQ,
                nonce: 200,
                prompt: PROMPT,
                signature: sigPq,
                pubkey: abi.encodePacked(signer),
                signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
                proofSchemeId: ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH,
                proofEnvelope: forgedPqEnvelope,
                proofPublicInputs: forgedInputs,
                teeAttestation: pqTee
            })
        );
        assertFalse(res.approved, "ramo Merkle Keccak-256 forjado pelo chamador deve ser rejeitado");
        assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);
    }

    /// @notice Verifica que `ArkheValidityBridge.settleBlockWithCoAttestedProof` rejeita provas válidas
    ///         cujas `publicInputs` não vinculam `stateRoot` e `blockNumber` solicitados.
    function test_negative_bridge_rejects_mismatched_public_inputs() public {
        (bytes memory validBnProof, bytes32[] memory mismatchedInputs) = _makeValidBn254Proof(77, 1);

        bytes32 requestedStateRoot = bytes32(uint256(999));
        uint256 requestedBlockNumber = 55;
        bytes32 bridgeDigest = bridge.computeSettlementDigest(requestedBlockNumber, requestedStateRoot);
        bytes memory bridgeTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, bridgeDigest, keccak256(validBnProof), uint64(block.timestamp)
        );

        vm.expectRevert(
            abi.encodeWithSelector(ArkheValidityBridge.SettlementRejected.selector, ReasonCodes.REJECTED_INVALID_PROOF)
        );
        bridge.settleBlockWithCoAttestedProof(
            requestedBlockNumber,
            requestedStateRoot,
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            validBnProof,
            mismatchedInputs,
            bridgeTee
        );
    }

    /// @notice Garante que `ArkheValidityBridge.settleBlockWithCoAttestedProof` exige co-atestação TEE
    ///         mesmo para esquemas não-BN254 configurados com `requiresTeeCoAttestation = false`.
    function test_validity_bridge_enforces_mandatory_tee_for_non_bn254_schemes() public {
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(blsAdapter));
        bridge.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ArkheValidityBridge.ProofSchemeStatus.ACTIVE, 0, false
        );

        (bytes memory blsEnvelope, bytes32[] memory blsInputs) = _makeValidBls12381Proof();
        uint256 blockNumber = uint256(blsInputs[1]);

        vm.expectRevert(
            abi.encodeWithSelector(
                ArkheValidityBridge.SettlementRejected.selector, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION
            )
        );
        bridge.settleBlockWithCoAttestedProof(
            blockNumber, blsInputs[0], ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, blsEnvelope, blsInputs, ""
        );
        assertEq(bridge.settledBlocks(blockNumber), bytes32(0));
    }
}
