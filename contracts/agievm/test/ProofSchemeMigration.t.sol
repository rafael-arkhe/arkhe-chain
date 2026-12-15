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
import {PqStarkTestProver} from "./helpers/PqStarkTestProver.sol";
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

    // Ordem escalar Fr da curva BLS12-381 para provas Groth16 reais na EVM Prague (EIP-2537).
    uint256 private constant BLS12_381_R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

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
        pqAdapter = new PqStarkVerifierAdapter(PQ_IMAGE_ID, 3);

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

    function _blsG1Generator() internal pure returns (bytes memory) {
        return abi.encodePacked(
            bytes16(0),
            hex"17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb",
            bytes16(0),
            hex"08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1"
        );
    }

    function _blsG2Generator() internal pure returns (bytes memory) {
        return abi.encodePacked(
            bytes16(0),
            hex"024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8",
            bytes16(0),
            hex"13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e",
            bytes16(0),
            hex"0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801",
            bytes16(0),
            hex"0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be"
        );
    }

    function _blsMulG1(uint256 scalar) internal view returns (bytes memory out) {
        bytes memory input = abi.encodePacked(_blsG1Generator(), bytes32(scalar % BLS12_381_R));
        out = new bytes(128);
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x0c, add(input, 0x20), mload(input), add(out, 0x20), 128)
        }
        require(ok, "EIP-2537 G1MSM failed");
    }

    function _blsMulG2(uint256 scalar) internal view returns (bytes memory out) {
        bytes memory input = abi.encodePacked(_blsG2Generator(), bytes32(scalar % BLS12_381_R));
        out = new bytes(256);
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x0e, add(input, 0x20), mload(input), add(out, 0x20), 256)
        }
        require(ok, "EIP-2537 G2MSM failed");
    }

    function _blsInvFr(uint256 a) internal pure returns (uint256 result) {
        result = 1;
        uint256 b = a % BLS12_381_R;
        uint256 e = BLS12_381_R - 2;
        while (e > 0) {
            if ((e & 1) == 1) result = mulmod(result, b, BLS12_381_R);
            b = mulmod(b, b, BLS12_381_R);
            e >>= 1;
        }
    }

    function _configureBls12381VerifyingKey() internal {
        bytes[] memory ic = new bytes[](3);
        ic[0] = _blsMulG1(31);
        ic[1] = _blsMulG1(37);
        ic[2] = _blsMulG1(41);
        blsAdapter.setVerifyingKey(_blsMulG1(17), _blsMulG2(19), _blsMulG2(23), _blsMulG2(29), ic);
    }

    /// @dev Constrói uma prova Groth16 BLS12-381 matematicamente válida que satisfaz os
    ///      pré-compilados nativos EIP-2537 (`0x0b`, `0x0c`, `0x0f`) da EVM Prague/Pectra.
    function _makeValidBls12381Proof(bytes32[] memory publicInputs) internal view returns (bytes memory) {
        uint256 x0 = uint256(publicInputs[0]) % BLS12_381_R;
        uint256 x1 = uint256(publicInputs[1]) % BLS12_381_R;
        uint256 bScalar = 53;
        uint256 cScalar = 71;

        uint256 vkXScalar =
            addmod(31, addmod(mulmod(37, x0, BLS12_381_R), mulmod(41, x1, BLS12_381_R), BLS12_381_R), BLS12_381_R);
        uint256 rhsScalar = addmod(
            mulmod(17, 19, BLS12_381_R),
            addmod(mulmod(vkXScalar, 23, BLS12_381_R), mulmod(cScalar, 29, BLS12_381_R), BLS12_381_R),
            BLS12_381_R
        );
        uint256 aScalar = mulmod(rhsScalar, _blsInvFr(bScalar), BLS12_381_R);

        bytes memory a = _blsMulG1(aScalar);
        bytes memory b = _blsMulG2(bScalar);
        bytes memory c = _blsMulG1(cScalar);
        return abi.encode(BLS_IMAGE_ID, a, b, c);
    }

    /// @dev Constrói uma prova STARK + FRI real sobre o corpo Goldilocks com restrições AIR grau 2,
    ///      consistência OOD, quociente DEEP e 3 rodadas de dobra FRI com 4 consultas Merkle.
    function _makeValidPqStarkProof(bytes32[] memory publicInputs) internal pure returns (bytes memory) {
        return PqStarkTestProver.prove(PQ_IMAGE_ID, publicInputs, 3, 2, 4);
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
        // 1. Governanca registra verificadores nativos BLS12-381 (EIP-2537) e PQ-STARK/FRI no roteador.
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

        // 3. Modelo migrado para BLS12-381 executa com sucesso + co-atestacao TEE.
        (bytes memory sigBls, bytes32 msgBls) = _signAction(MODEL_BLS12, 1);
        bytes32[] memory blsInputs = new bytes32[](2);
        blsInputs[0] = bytes32(uint256(keccak256("state-bls-1")) % BLS12_381_R);
        blsInputs[1] = bytes32(uint256(10));
        bytes memory blsEnvelope = _makeValidBls12381Proof(blsInputs);
        bytes memory blsTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, msgBls, keccak256(blsEnvelope), uint64(block.timestamp)
        );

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

    /// @notice Teste de costura (seam test) no consumidor real `ProofSchemeRouter` e `ActionGate`
    ///         garantindo rejeição fail-closed diante de envelopes ou entradas públicas adulteradas.
    function test_consumer_seam_rejects_tampered_bls12_and_pq_proofs() public {
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(blsAdapter));
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));

        bytes32[] memory inputs = new bytes32[](2);
        inputs[0] = bytes32(uint256(101));
        inputs[1] = bytes32(uint256(202));

        bytes memory blsEnv = _makeValidBls12381Proof(inputs);
        bytes memory pqEnv = _makeValidPqStarkProof(inputs);

        bytes32[] memory wrongInputs = new bytes32[](2);
        wrongInputs[0] = bytes32(uint256(101));
        wrongInputs[1] = bytes32(uint256(203));

        (bool blsOkWrong, bytes32 blsReasonWrong) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, blsEnv, wrongInputs);
        assertFalse(blsOkWrong, "BLS12-381 deve rejeitar entradas publicas divergentes");
        assertEq(blsReasonWrong, ReasonCodes.REJECTED_INVALID_PROOF);

        (bool pqOkWrong, bytes32 pqReasonWrong) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, pqEnv, wrongInputs);
        assertFalse(pqOkWrong, "PQ-STARK deve rejeitar entradas publicas divergentes");
        assertEq(pqReasonWrong, ReasonCodes.REJECTED_INVALID_PROOF);

        // Adulteracao de 1 bit na raiz da camada FRI 0 deve falhar fechado.
        bytes memory tamperedFri = abi.encodePacked(pqEnv);
        tamperedFri[164] ^= 0x01;
        (bool pqOkFri, bytes32 pqReasonFri) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, tamperedFri, inputs);
        assertFalse(pqOkFri, "PQ-STARK deve rejeitar camada FRI adulterada");
        assertEq(pqReasonFri, ReasonCodes.REJECTED_INVALID_PROOF);

        // Adulteracao de 1 bit na avaliacao OOD deve falhar fechado.
        bytes memory tamperedOod = abi.encodePacked(pqEnv);
        tamperedOod[120] ^= 0x01;
        (bool pqOkOod, bytes32 pqReasonOod) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, tamperedOod, inputs);
        assertFalse(pqOkOod, "PQ-STARK deve rejeitar avaliacao OOD adulterada");
        assertEq(pqReasonOod, ReasonCodes.REJECTED_INVALID_PROOF);

        // Entrada publica >= BLS12_381_R deve falhar fechado.
        bytes32[] memory overflowInputs = new bytes32[](2);
        overflowInputs[0] = bytes32(BLS12_381_R);
        overflowInputs[1] = bytes32(uint256(202));
        (bool blsOkOverflow, bytes32 blsReasonOverflow) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, blsEnv, overflowInputs);
        assertFalse(blsOkOverflow, "BLS12-381 deve rejeitar entrada publica >= Fr");
        assertEq(blsReasonOverflow, ReasonCodes.REJECTED_INVALID_PROOF);

        // Valida orcamento de gas de verificacao nativa BLS12-381 e PQ-STARK/FRI.
        uint256 gasBeforeBls = gasleft();
        (bool blsOk, bytes32 blsReason) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, blsEnv, inputs);
        uint256 blsGas = gasBeforeBls - gasleft();
        assertTrue(blsOk);
        assertEq(blsReason, ReasonCodes.APPROVED);
        assertLt(blsGas, 400_000, "verificacao BLS12-381 EIP-2537 excedeu envelope de gas");

        uint256 gasBeforePq = gasleft();
        (bool pqOk, bytes32 pqReason) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, pqEnv, inputs);
        uint256 pqGas = gasBeforePq - gasleft();
        assertTrue(pqOk);
        assertEq(pqReason, ReasonCodes.APPROVED);
        assertLt(pqGas, 1_500_000, "verificacao PQ-STARK/FRI excedeu envelope de gas");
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
