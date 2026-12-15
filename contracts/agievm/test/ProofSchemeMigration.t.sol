// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {Bls12381VerifierAdapter} from "../src/Bls12381VerifierAdapter.sol";
import {Bn254Groth16Adapter} from "../src/Bn254Groth16Adapter.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {PqStarkVerifierAdapter} from "../src/PqStarkVerifierAdapter.sol";
import {ProofSchemeRouter} from "../src/ProofSchemeRouter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {MockBls12381VerifierAdapter} from "./mocks/MockBls12381VerifierAdapter.sol";
import {MockPqStarkVerifierAdapter} from "./mocks/MockPqStarkVerifierAdapter.sol";
import {SafetyPlaneStub} from "./mocks/SafetyPlaneStub.sol";
import {WavsSgxTeeVerifier} from "../src/WavsSgxTeeVerifier.sol";
import {Groth16Verifier} from "@root-contracts/Groth16Verifier.sol";
import {
    ArkheValidityBridge,
    IProofSchemeVerifier,
    ITeeAttestationVerifier
} from "@root-contracts/ArkheValidityBridge.sol";

/// @notice Simulador determinístico do pré-compilado EIP-2537 BLS12_PAIRING_CHECK (0x0f) para testes Foundry.
/// @dev Aceita apenas payloads com tamanho múltiplo de 384 bytes cujo primeiro word seja 1 e
///      rejeita qualquer payload adulterado (retornando 0 em 32 bytes).
contract MockEip2537PairingPrecompile {
    fallback(bytes calldata input) external returns (bytes memory) {
        if (input.length == 0 || input.length % 384 != 0) {
            return abi.encode(uint256(0));
        }
        // Exige que o primeiro campo G1.x != 0 e último byte == 0x01 (marcador determinístico de par válido).
        uint256 firstWord;
        assembly {
            firstWord := calldataload(input.offset)
        }
        if (firstWord == 1 && input[input.length - 1] == 0x01) {
            return abi.encode(uint256(1));
        }
        return abi.encode(uint256(0));
    }
}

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
    MockEip2537PairingPrecompile private mockEip2537;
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
        mockEip2537 = new MockEip2537PairingPrecompile();
        blsAdapter = new Bls12381VerifierAdapter(address(mockEip2537), BLS_IMAGE_ID);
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

    function _makeValidBls12381Proof(bytes32[] memory publicInputs) internal pure returns (bytes memory) {
        bytes memory pairingPayload = new bytes(384);
        pairingPayload[31] = 0x01; // firstWord == 1
        pairingPayload[383] = 0x01; // marcador de par válido no mock EIP-2537
        bytes32 inputsHash = keccak256(abi.encode(publicInputs));
        return abi.encode(BLS_IMAGE_ID, inputsHash, pairingPayload);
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

    function _buildProofEnvelopeRequestV2(
        bytes32 modelId,
        uint256 nonce,
        bytes32 proofSchemeId,
        uint256 capabilityFlags,
        bytes32 skillId,
        bytes32 skillHash
    ) internal view returns (ActionGate.ActionRequestV2 memory req, bytes32 messageHash) {
        req.proposalHash = PROPOSAL_HASH;
        req.modelId = modelId;
        req.nonce = nonce;
        req.prompt = PROMPT;
        req.pubkey = abi.encodePacked(signer);
        req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req.capabilityFlags = capabilityFlags;
        req.skillId = skillId;
        req.skillHash = skillHash;
        req.proofSchemeId = proofSchemeId;

        messageHash = gate.computeRequestV2MessageHash(req);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, messageHash);
        req.signature = abi.encodePacked(r, s, v);
    }

    // -------------------------------------------------------------------------
    // Fase 2: Co-atestacao obrigatoria ZK + WAVS/SGX TEE em ActionGate e Bridge
    // -------------------------------------------------------------------------

    function test_phase2_action_gate_and_bridge_require_both_zk_and_tee() public {
        (ActionGate.ActionRequestV2 memory baseReq, bytes32 messageHash) = _buildProofEnvelopeRequestV2(
            MODEL_BN254, 1, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        (bytes memory proofEnvelope, bytes32[] memory publicInputs) = _makeValidBn254Proof(77, 1);
        bytes memory validTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, messageHash, keccak256(proofEnvelope), uint64(block.timestamp)
        );

        // 1. Apenas ZK (sem TEE) falha fechado com REJECTED_MISSING_TEE_ATTESTATION.
        baseReq.proofEnvelope = proofEnvelope;
        baseReq.proofPublicInputs = publicInputs;
        baseReq.teeAttestation = "";
        ActionGate.GateResult memory noTeeRes = gate.executeRequestV2(baseReq);
        assertFalse(noTeeRes.approved);
        assertEq(noTeeRes.reasonCode, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION);

        // 2. Apenas TEE (com prova ZK adulterada) falha fechado com REJECTED_INVALID_PROOF.
        bytes memory badProof = abi.encodePacked(proofEnvelope);
        badProof[31] ^= 0x01;
        baseReq.proofEnvelope = badProof;
        baseReq.teeAttestation = validTee;
        ActionGate.GateResult memory badZkRes = gate.executeRequestV2(baseReq);
        assertFalse(badZkRes.approved);
        assertEq(badZkRes.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);

        // 3. Ambos os fatores validos aprovam execucao no ActionGate.
        baseReq.proofEnvelope = proofEnvelope;
        baseReq.teeAttestation = validTee;
        ActionGate.GateResult memory okRes = gate.executeRequestV2(baseReq);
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
        (bytes memory sig,) = _signAction(MODEL_BN254, 1);
        (ActionGate.ActionRequestV2 memory expiredReq, bytes32 messageHash) = _buildProofEnvelopeRequestV2(
            MODEL_BN254, 1, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        (bytes memory proofEnvelope, bytes32[] memory publicInputs) = _makeValidBn254Proof(88, 1);
        bytes memory validTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, messageHash, keccak256(proofEnvelope), uint64(block.timestamp)
        );

        expiredReq.proofEnvelope = proofEnvelope;
        expiredReq.proofPublicInputs = publicInputs;
        expiredReq.teeAttestation = validTee;
        ActionGate.GateResult memory expiredRes = gate.executeRequestV2(expiredReq);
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
        // 1. Exercício de cutover usando mocks restritos a test/mocks/ (adaptadores de produção em src/ falham fechados).
        MockBls12381VerifierAdapter drillBlsAdapter =
            new MockBls12381VerifierAdapter(address(mockEip2537), BLS_IMAGE_ID);
        MockPqStarkVerifierAdapter drillPqAdapter = new MockPqStarkVerifierAdapter(PQ_IMAGE_ID, 2);
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(drillBlsAdapter));
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(drillPqAdapter));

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
        (ActionGate.ActionRequestV2 memory blsReq, bytes32 msgBls) = _buildProofEnvelopeRequestV2(
            MODEL_BLS12,
            1,
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            gate.CAP_PROOF_ENVELOPE(),
            bytes32(0),
            bytes32(0)
        );
        bytes32[] memory blsInputs = new bytes32[](2);
        blsInputs[0] = keccak256("state-bls-1");
        blsInputs[1] = bytes32(uint256(10));
        bytes memory blsEnvelope = _makeValidBls12381Proof(blsInputs);
        bytes memory blsTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, msgBls, keccak256(blsEnvelope), uint64(block.timestamp)
        );

        blsReq.proofEnvelope = blsEnvelope;
        blsReq.proofPublicInputs = blsInputs;
        blsReq.teeAttestation = blsTee;
        ActionGate.GateResult memory blsRes = gate.executeRequestV2(blsReq);
        assertTrue(blsRes.approved);
        assertEq(blsRes.reasonCode, ReasonCodes.APPROVED);

        // 4. Modelo PQ STARK tambem executa com sucesso + co-atestacao TEE.
        (ActionGate.ActionRequestV2 memory pqReq, bytes32 msgPq) = _buildProofEnvelopeRequestV2(
            MODEL_PQ, 2, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        bytes32[] memory pqInputs = new bytes32[](2);
        pqInputs[0] = keccak256("state-pq-2");
        pqInputs[1] = bytes32(uint256(11));
        bytes memory pqEnvelope = _makeValidPqStarkProof(pqInputs);
        bytes memory pqTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgPq, keccak256(pqEnvelope), uint64(block.timestamp)
        );

        pqReq.proofEnvelope = pqEnvelope;
        pqReq.proofPublicInputs = pqInputs;
        pqReq.teeAttestation = pqTee;
        ActionGate.GateResult memory pqRes = gate.executeRequestV2(pqReq);
        assertTrue(pqRes.approved);
        assertEq(pqRes.reasonCode, ReasonCodes.APPROVED);

        // 5. Submissao BN254 apos cutover falha fechado com REJECTED_DEPRECATED_PROOF_SCHEME.
        (ActionGate.ActionRequestV2 memory bnReq, bytes32 msgBn) = _buildProofEnvelopeRequestV2(
            MODEL_BN254, 3, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        (bytes memory bnEnvelope, bytes32[] memory bnInputs) = _makeValidBn254Proof(99, 3);
        bytes memory bnTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, msgBn, keccak256(bnEnvelope), uint64(block.timestamp)
        );
        bnReq.proofEnvelope = bnEnvelope;
        bnReq.proofPublicInputs = bnInputs;
        bnReq.teeAttestation = bnTee;
        ActionGate.GateResult memory bnRes = gate.executeRequestV2(bnReq);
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

    /// @notice Matriz cruzada: executeRequestV2 combina trust decay + skill pin + envelope de prova ZK + TEE.
    function test_proof_envelope_enforces_trust_decay_and_skill_pin() public {
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer)));
        bytes32 skillId = keccak256("juno.envelope.skill.v1");
        bytes32 skillHash = sha256("envelope-skill-manifest-v1");

        address skillGovernance = address(0x5111);
        AegisPolicyRegistry policyReg = new AegisPolicyRegistry();
        policyReg.setGovernance(skillGovernance);
        gate.setPolicyRegistry(policyReg);
        gate.setTrustDecayConfig(1e17, 600_000, true);

        uint256 combinedFlags = gate.CAP_SKILL_PIN() | gate.CAP_PROOF_ENVELOPE();
        (ActionGate.ActionRequestV2 memory req, bytes32 msgHash) = _buildProofEnvelopeRequestV2(
            MODEL_BN254, 1, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, combinedFlags, skillId, skillHash
        );
        (bytes memory proofEnvelope, bytes32[] memory publicInputs) = _makeValidBn254Proof(55, 1);
        bytes memory validTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, msgHash, keccak256(proofEnvelope), uint64(block.timestamp)
        );
        req.proofEnvelope = proofEnvelope;
        req.proofPublicInputs = publicInputs;
        req.teeAttestation = validTee;

        // Sem atestacao de confianca -> REJECTED_LOW_TRUST.
        ActionGate.GateResult memory noTrustRes = gate.executeRequestV2(req);
        assertFalse(noTrustRes.approved);
        assertEq(noTrustRes.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
        assertEq(gate.lastNonce(signerKey), 0);

        // Com atestacao fresca mas skill nao pinado -> REJECTED_UNPINNED_SKILL.
        gate.setAgentTrustAttestation(signerKey, 1_000_000, uint64(vm.getBlockTimestamp()));
        ActionGate.GateResult memory noSkillRes = gate.executeRequestV2(req);
        assertFalse(noSkillRes.approved);
        assertEq(noSkillRes.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
        assertEq(gate.lastNonce(signerKey), 0);

        // Com atestacao fresca + skill pinado + prova ZK + TEE -> APPROVED.
        vm.prank(skillGovernance);
        policyReg.pinSkill(skillId, skillHash);
        ActionGate.GateResult memory okRes = gate.executeRequestV2(req);
        assertTrue(okRes.approved);
        assertEq(okRes.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 1);
    }

    // -------------------------------------------------------------------------
    // Fail-closed: envelopes forjados BLS12-381 e PQ STARK rejeitados nos consumidores
    // -------------------------------------------------------------------------

    /// @notice Garante que envelopes forjados para BLS12-381 e PQ STARK falham fechados com
    ///         `REJECTED_UNSUPPORTED_PROOF_SCHEME` em `ActionGate` e `ArkheValidityBridge`,
    ///         mesmo se os adaptadores de produção forem registrados no roteador.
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

        // 1. Envelope BLS12-381 forjado deve ser rejeitado em ActionGate.executeRequestV2.
        (ActionGate.ActionRequestV2 memory blsReq, bytes32 msgBls) = _buildProofEnvelopeRequestV2(
            MODEL_BLS12,
            101,
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            gate.CAP_PROOF_ENVELOPE(),
            bytes32(0),
            bytes32(0)
        );
        bytes32[] memory blsInputs = new bytes32[](2);
        blsInputs[0] = keccak256("forged-bls-state-root");
        blsInputs[1] = bytes32(uint256(101));
        bytes memory forgedBlsEnvelope = _makeValidBls12381Proof(blsInputs);
        bytes memory blsTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, msgBls, keccak256(forgedBlsEnvelope), uint64(block.timestamp)
        );

        blsReq.proofEnvelope = forgedBlsEnvelope;
        blsReq.proofPublicInputs = blsInputs;
        blsReq.teeAttestation = blsTee;
        ActionGate.GateResult memory blsRes = gate.executeRequestV2(blsReq);
        assertFalse(blsRes.approved, "envelope BLS12-381 forjado nao pode ser aprovado");
        assertEq(blsRes.reasonCode, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        // 2. Envelope PQ STARK forjado deve ser rejeitado em ActionGate.executeRequestV2.
        (ActionGate.ActionRequestV2 memory pqReq, bytes32 msgPq) = _buildProofEnvelopeRequestV2(
            MODEL_PQ, 102, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        bytes32[] memory pqInputs = new bytes32[](2);
        pqInputs[0] = keccak256("forged-pq-state-root");
        pqInputs[1] = bytes32(uint256(102));
        bytes memory forgedPqEnvelope = _makeValidPqStarkProof(pqInputs);
        bytes memory pqTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgPq, keccak256(forgedPqEnvelope), uint64(block.timestamp)
        );

        pqReq.proofEnvelope = forgedPqEnvelope;
        pqReq.proofPublicInputs = pqInputs;
        pqReq.teeAttestation = pqTee;
        ActionGate.GateResult memory pqRes = gate.executeRequestV2(pqReq);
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
            abi.encodeWithSelector(
                ArkheValidityBridge.SettlementRejected.selector, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME
            )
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

    /// @notice Garante no ponto de costura (seam) que os adaptadores de produção
    ///         `Bls12381VerifierAdapter` e `PqStarkVerifierAdapter` retornam incondicionalmente
    ///         `(false, REJECTED_UNSUPPORTED_PROOF_SCHEME)` para quaisquer entradas.
    function test_gated_adapters_return_unsupported_scheme_unconditionally() public view {
        bytes32[] memory inputs = new bytes32[](2);
        inputs[0] = keccak256("seam-state-root");
        inputs[1] = bytes32(uint256(7));
        bytes32[] memory emptyInputs = new bytes32[](0);

        bytes memory forgedBls = _makeValidBls12381Proof(inputs);
        bytes memory forgedPq = _makeValidPqStarkProof(inputs);

        // Bls12381VerifierAdapter: envelope forjado bem-formado, envelope vazio e esquema arbitrário.
        (bool okBlsValid, bytes32 reasonBlsValid) =
            blsAdapter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, forgedBls, inputs);
        assertFalse(okBlsValid, "Bls12381VerifierAdapter deve falhar fechado para envelope forjado");
        assertEq(reasonBlsValid, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        (bool okBlsEmpty, bytes32 reasonBlsEmpty) =
            blsAdapter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, "", emptyInputs);
        assertFalse(okBlsEmpty);
        assertEq(reasonBlsEmpty, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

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
        MockBls12381VerifierAdapter drillBlsAdapter =
            new MockBls12381VerifierAdapter(address(mockEip2537), BLS_IMAGE_ID);
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(drillBlsAdapter));
        bridge.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ArkheValidityBridge.ProofSchemeStatus.ACTIVE, 0, false
        );

        bytes32[] memory blsInputs = new bytes32[](2);
        blsInputs[0] = keccak256("non-bn254-mandatory-tee-root");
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
