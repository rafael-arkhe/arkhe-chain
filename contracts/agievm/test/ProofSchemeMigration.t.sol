// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {Bls12381VerifierAdapter} from "../src/Bls12381VerifierAdapter.sol";
import {Bn254Groth16Adapter} from "../src/Bn254Groth16Adapter.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {PqStarkVerifierAdapter} from "../src/PqStarkVerifierAdapter.sol";
import {ProofSchemeRouter} from "../src/ProofSchemeRouter.sol";
import {QuarantineForgeableVerifiers} from "../script/QuarantineForgeableVerifiers.s.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlaneStub, SeamS7Stub} from "./mocks/SafetyPlaneStub.sol";
import {WavsSgxTeeVerifier} from "../src/WavsSgxTeeVerifier.sol";
import {MockDcapQuoteVerifier} from "./mocks/MockDcapQuoteVerifier.sol";
import {Groth16Verifier} from "@root-contracts/Groth16Verifier.sol";
import {
    ArkheValidityBridge,
    IProofSchemeVerifier,
    ITeeAttestationVerifier
} from "@root-contracts/ArkheValidityBridge.sol";

/// @title ProofSchemeMigrationTest
/// @notice Suíte end-to-end Foundry com chaves de verificação derivadas de cerimônia e provas reais
///         geradas por provadores (`circuits/schemes/test_vectors.json` e `bls12_381_groth16.json`):
///         - BN254 Groth16 (pré-compilados 0x06, 0x07, 0x08)
///         - BLS12-381 Groth16 (pré-compilados nativos EIP-2537 0x0b, 0x0c, 0x0f na EVM Prague/Pectra)
///         - PQ STARK FRI sobre corpo primo Stark251 (AIR + OOD + DEEP + FRI + Merkle)
///         - Co-atestação TEE WAVS/SGX obrigatória, política de sunset e testes adversariais de forja.
contract ProofSchemeMigrationTest is Test {
    using stdJson for string;

    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant TEE_ATTESTOR_PK = 0x7EE1;

    bytes32 private constant GATE_VERSION = keccak256("agievm-phase3-v1");
    bytes32 private constant POLICY_ID = keccak256("policy-phase3-co-attestation");
    bytes32 private constant MODEL_BN254 = keccak256("model-bn254-v1");
    bytes32 private constant MODEL_BLS12 = keccak256("model-bls12-381-v2");
    bytes32 private constant MODEL_PQ = keccak256("model-pq-stark-v3");
    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-high-value-001");
    bytes private constant PROMPT = bytes("executar liquidacao de alto valor");
    bytes32 private constant ENCLAVE_MEASUREMENT = keccak256("arkhe-wavs-sgx-enclave-v1");
    bytes32 private constant ENCLAVE_SIGNER = keccak256("arkhe-wavs-sgx-signer-v1");
    bytes32 private constant TCB_UP_TO_DATE = keccak256("UpToDate");
    bytes private constant SAMPLE_DCAP_QUOTE = hex"03000200000000000102030405060708";

    bytes32 private constant BLS_IMAGE_ID = 0x4a2c8e1f9b3d5a7c0e2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b2c4d6e8f0a2b4c6d;
    bytes32 private constant PQ_IMAGE_ID = 0x1111111111111111111111111111111111111111111111111111111111111111;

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

    string private vectorsJson;
    string private blsSchemeJson;

    function setUp() public {
        vm.warp(1_800_000_000);
        initialSunset = uint64(block.timestamp + 30 days);

        signer = vm.addr(SIGNER_PK);
        teeAttestor = vm.addr(TEE_ATTESTOR_PK);

        vectorsJson = vm.readFile("../../circuits/schemes/test_vectors.json");
        blsSchemeJson = vm.readFile("../../circuits/schemes/bls12_381_groth16.json");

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
        gate.setSeamS7(new SeamS7Stub());

        // 1. BN254 Groth16 com chave de verificação real derivada de cerimônia.
        groth16 = new Groth16Verifier(address(this));
        _configureBn254VkFromVectors();
        bn254Adapter = new Bn254Groth16Adapter(address(groth16));

        // 2. BLS12-381 Groth16 imutável (SSTORE2) apontando para pré-compilados nativos EIP-2537 (0x0b, 0x0c, 0x0f).
        blsAdapter = _deployBls12381AdapterFromScheme();

        // 3. PQ STARK FRI sobre corpo primo Stark251 (N=16, B=16, L=4, Q=32 -> 96 bits).
        pqAdapter = new PqStarkVerifierAdapter(address(this), PQ_IMAGE_ID, 16, 16, 4, 32);

        router = new ProofSchemeRouter(address(this));
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, address(bn254Adapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, initialSunset, true
        );

        teeVerifier = new WavsSgxTeeVerifier(address(this), 3600);
        MockDcapQuoteVerifier mockDcap = new MockDcapQuoteVerifier(true, TCB_UP_TO_DATE);
        teeVerifier.setDcapQuoteVerifier(address(mockDcap), true);
        teeVerifier.setPinnedMeasurement(ENCLAVE_MEASUREMENT, ENCLAVE_SIGNER, true);
        teeVerifier.setAuthorizedAttestor(teeAttestor, true);

        gate.setProofSchemeRouter(router);
        gate.setTeeAttestationVerifier(teeVerifier);

        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ModelRegistry.ProofSchemeStatus.ACTIVE, initialSunset, true
        );
        registry.bindModelProofScheme(MODEL_BN254, ReasonCodes.PROOF_SCHEME_BN254_GROTH16);

        bridge = new ArkheValidityBridge(address(this));
        bridge.setVerifier(address(groth16));
        bridge.setProofSchemeRouter(IProofSchemeVerifier(address(router)));
        bridge.setTeeVerifier(address(teeVerifier));
        bridge.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ArkheValidityBridge.ProofSchemeStatus.ACTIVE, initialSunset, true
        );
    }

    // -------------------------------------------------------------------------
    // Carregamento determinístico de VKs e provas reais de circuits/schemes/
    // -------------------------------------------------------------------------

    function _configureBn254VkFromVectors() internal {
        uint256[2] memory alpha1 = [
            vectorsJson.readUint(".vectors[0].verifying_key_evm_eip197.alpha1[0]"),
            vectorsJson.readUint(".vectors[0].verifying_key_evm_eip197.alpha1[1]")
        ];
        uint256[2][2] memory beta2 = [
            [
                vectorsJson.readUint(".vectors[0].verifying_key_evm_eip197.beta2[0][0]"),
                vectorsJson.readUint(".vectors[0].verifying_key_evm_eip197.beta2[0][1]")
            ],
            [
                vectorsJson.readUint(".vectors[0].verifying_key_evm_eip197.beta2[1][0]"),
                vectorsJson.readUint(".vectors[0].verifying_key_evm_eip197.beta2[1][1]")
            ]
        ];
        uint256[2][2] memory gamma2 = [
            [
                vectorsJson.readUint(".vectors[0].verifying_key_evm_eip197.gamma2[0][0]"),
                vectorsJson.readUint(".vectors[0].verifying_key_evm_eip197.gamma2[0][1]")
            ],
            [
                vectorsJson.readUint(".vectors[0].verifying_key_evm_eip197.gamma2[1][0]"),
                vectorsJson.readUint(".vectors[0].verifying_key_evm_eip197.gamma2[1][1]")
            ]
        ];
        uint256[2][2] memory delta2 = [
            [
                vectorsJson.readUint(".vectors[0].verifying_key_evm_eip197.delta2[0][0]"),
                vectorsJson.readUint(".vectors[0].verifying_key_evm_eip197.delta2[0][1]")
            ],
            [
                vectorsJson.readUint(".vectors[0].verifying_key_evm_eip197.delta2[1][0]"),
                vectorsJson.readUint(".vectors[0].verifying_key_evm_eip197.delta2[1][1]")
            ]
        ];
        uint256[2][3] memory ic = [
            [
                vectorsJson.readUint(".vectors[0].verifying_key_evm_eip197.ic[0][0]"),
                vectorsJson.readUint(".vectors[0].verifying_key_evm_eip197.ic[0][1]")
            ],
            [
                vectorsJson.readUint(".vectors[0].verifying_key_evm_eip197.ic[1][0]"),
                vectorsJson.readUint(".vectors[0].verifying_key_evm_eip197.ic[1][1]")
            ],
            [
                vectorsJson.readUint(".vectors[0].verifying_key_evm_eip197.ic[2][0]"),
                vectorsJson.readUint(".vectors[0].verifying_key_evm_eip197.ic[2][1]")
            ]
        ];
        groth16.setVerifyingKey(alpha1, beta2, gamma2, delta2, ic);
    }

    function _deployBls12381AdapterFromScheme() internal returns (Bls12381VerifierAdapter) {
        bytes memory alpha1 = blsSchemeJson.readBytes(".verifying_key.evm_eip2537.alpha1");
        bytes memory beta2 = blsSchemeJson.readBytes(".verifying_key.evm_eip2537.beta2");
        bytes memory gamma2 = blsSchemeJson.readBytes(".verifying_key.evm_eip2537.gamma2");
        bytes memory delta2 = blsSchemeJson.readBytes(".verifying_key.evm_eip2537.delta2");
        bytes[] memory ic = new bytes[](3);
        ic[0] = blsSchemeJson.readBytes(".verifying_key.evm_eip2537.ic[0]");
        ic[1] = blsSchemeJson.readBytes(".verifying_key.evm_eip2537.ic[1]");
        ic[2] = blsSchemeJson.readBytes(".verifying_key.evm_eip2537.ic[2]");
        return new Bls12381VerifierAdapter(BLS_IMAGE_ID, alpha1, beta2, gamma2, delta2, ic);
    }

    function _loadRealBn254Proof() internal view returns (bytes memory proofEnvelope, bytes32[] memory publicInputs) {
        uint256[2] memory a = [
            vectorsJson.readUint(".vectors[0].proof_evm_eip197.a[0]"),
            vectorsJson.readUint(".vectors[0].proof_evm_eip197.a[1]")
        ];
        uint256[2][2] memory b = [
            [
                vectorsJson.readUint(".vectors[0].proof_evm_eip197.b[0][0]"),
                vectorsJson.readUint(".vectors[0].proof_evm_eip197.b[0][1]")
            ],
            [
                vectorsJson.readUint(".vectors[0].proof_evm_eip197.b[1][0]"),
                vectorsJson.readUint(".vectors[0].proof_evm_eip197.b[1][1]")
            ]
        ];
        uint256[2] memory c = [
            vectorsJson.readUint(".vectors[0].proof_evm_eip197.c[0]"),
            vectorsJson.readUint(".vectors[0].proof_evm_eip197.c[1]")
        ];
        proofEnvelope = abi.encode(a, b, c);

        publicInputs = new bytes32[](2);
        publicInputs[0] =
            bytes32(vm.parseBytes32(string.concat("0x", vectorsJson.readString(".vectors[0].public_inputs_hex[0]"))));
        publicInputs[1] =
            bytes32(vm.parseBytes32(string.concat("0x", vectorsJson.readString(".vectors[0].public_inputs_hex[1]"))));
    }

    function _loadRealBls12381Proof()
        internal
        view
        returns (bytes memory proofEnvelope, bytes32[] memory publicInputs)
    {
        bytes memory proofA = vectorsJson.readBytes(".vectors[1].proof_evm_eip2537.a");
        bytes memory proofB = vectorsJson.readBytes(".vectors[1].proof_evm_eip2537.b");
        bytes memory proofC = vectorsJson.readBytes(".vectors[1].proof_evm_eip2537.c");
        proofEnvelope = abi.encode(BLS_IMAGE_ID, proofA, proofB, proofC);

        publicInputs = new bytes32[](2);
        publicInputs[0] =
            vm.parseBytes32(string.concat("0x", vectorsJson.readString(".vectors[1].public_inputs_hex[0]")));
        publicInputs[1] =
            vm.parseBytes32(string.concat("0x", vectorsJson.readString(".vectors[1].public_inputs_hex[1]")));
    }

    struct JsonQueryOpening {
        bytes32[] comp_branch;
        uint256 comp_val;
        bytes32[][] fri_branches;
        uint256[] fri_sibling_vals;
        bytes32[] trace_branch;
        uint256 trace_val;
    }

    struct JsonEvmStarkProof {
        bytes32 comp_root;
        uint256[] final_poly;
        uint256 final_state;
        bytes32[] fri_roots;
        bytes32 image_id;
        uint256 ood_comp_z;
        uint256 ood_trace_gz;
        uint256 ood_trace_z;
        JsonQueryOpening[] queries;
        bytes32 trace_root;
    }

    function _loadRealPqStarkProofStruct()
        internal
        view
        returns (PqStarkVerifierAdapter.StarkProof memory proof, bytes32[] memory publicInputs)
    {
        JsonEvmStarkProof memory raw =
            abi.decode(vectorsJson.parseRaw(".vectors[2].evm_stark_proof"), (JsonEvmStarkProof));
        proof.imageId = raw.image_id;
        proof.finalState = raw.final_state;
        proof.traceRoot = raw.trace_root;
        proof.compRoot = raw.comp_root;
        proof.oodTraceZ = raw.ood_trace_z;
        proof.oodTraceGz = raw.ood_trace_gz;
        proof.oodCompZ = raw.ood_comp_z;
        proof.friRoots = raw.fri_roots;
        proof.finalPoly = raw.final_poly;

        uint256 numQueries = raw.queries.length;
        proof.queries = new PqStarkVerifierAdapter.QueryOpening[](numQueries);
        for (uint256 q = 0; q < numQueries; q++) {
            proof.queries[q] = PqStarkVerifierAdapter.QueryOpening({
                traceVal: raw.queries[q].trace_val,
                traceBranch: raw.queries[q].trace_branch,
                compVal: raw.queries[q].comp_val,
                compBranch: raw.queries[q].comp_branch,
                friSiblingVals: raw.queries[q].fri_sibling_vals,
                friBranches: raw.queries[q].fri_branches
            });
        }

        publicInputs = new bytes32[](2);
        publicInputs[0] =
            vm.parseBytes32(string.concat("0x", vectorsJson.readString(".vectors[2].public_inputs_hex[0]")));
        publicInputs[1] =
            vm.parseBytes32(string.concat("0x", vectorsJson.readString(".vectors[2].public_inputs_hex[1]")));
    }

    function _makeTeeAttestation(bytes32 proofSchemeId, bytes32 actionDigest, bytes32 proofDigest, uint64 issuedAt)
        internal
        view
        returns (bytes memory)
    {
        bytes32 reportData = teeVerifier.computeReportDataDigest(proofSchemeId, actionDigest, proofDigest);
        bytes32 digest = teeVerifier.computeCoAttestationDigestV2(
            ENCLAVE_MEASUREMENT, ENCLAVE_SIGNER, reportData, issuedAt, TCB_UP_TO_DATE
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(TEE_ATTESTOR_PK, digest);
        bytes memory sig = abi.encodePacked(r, s, v);
        return
            abi.encode(
                ENCLAVE_MEASUREMENT, ENCLAVE_SIGNER, reportData, issuedAt, TCB_UP_TO_DATE, sig, SAMPLE_DCAP_QUOTE
            );
    }

    function _signAction(bytes32 modelId, uint256 nonce) internal view returns (bytes memory sig, bytes32 messageHash) {
        messageHash = gate.computeMessageHash(PROPOSAL_HASH, modelId, nonce, PROMPT);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, messageHash);
        sig = abi.encodePacked(r, s, v);
    }

    // -------------------------------------------------------------------------
    // Fase 1: BN254 Groth16 real + testes adversariais + envelope de gas
    // -------------------------------------------------------------------------

    function test_phase1_bn254_real_prover_and_adversarial_rejection() public view {
        (bytes memory proofEnvelope, bytes32[] memory publicInputs) = _loadRealBn254Proof();

        uint256 gasBefore = gasleft();
        (bool ok, bytes32 reason) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, proofEnvelope, publicInputs);
        uint256 gasUsed = gasBefore - gasleft();

        assertTrue(ok, "prova BN254 real deve passar no pre-compilado 0x08");
        assertEq(reason, ReasonCodes.APPROVED);
        assertLt(gasUsed, 280_000, "verificacao BN254 excedeu envelope de gas");

        // Adulteracao de 1 bit no envelope deve falhar fechado.
        bytes memory tampered = abi.encodePacked(proofEnvelope);
        tampered[31] ^= 0x01;
        (bool okTampered, bytes32 reasonTampered) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, tampered, publicInputs);
        assertFalse(okTampered);
        assertEq(reasonTampered, ReasonCodes.REJECTED_INVALID_PROOF);

        // Mutacao de entrada publica deve falhar fechado.
        bytes32[] memory mutatedInputs = new bytes32[](2);
        mutatedInputs[0] = bytes32(uint256(publicInputs[0]) + 1);
        mutatedInputs[1] = publicInputs[1];
        (bool okMut, bytes32 reasonMut) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, proofEnvelope, mutatedInputs);
        assertFalse(okMut);
        assertEq(reasonMut, ReasonCodes.REJECTED_INVALID_PROOF);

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
    // Fase 1B: BLS12-381 Groth16 real (EIP-2537 0x0b/0x0c/0x0f) + adversariais
    // -------------------------------------------------------------------------

    function test_bls12_381_real_eip2537_and_adversarial_rejection() public {
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(blsAdapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );
        (bytes memory proofEnvelope, bytes32[] memory publicInputs) = _loadRealBls12381Proof();

        uint256 gasBefore = gasleft();
        (bool ok, bytes32 reason) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, proofEnvelope, publicInputs);
        uint256 gasUsed = gasBefore - gasleft();

        assertTrue(ok, "prova BLS12-381 real deve passar nos pre-compilados nativos EIP-2537");
        assertEq(reason, ReasonCodes.APPROVED);
        assertLt(gasUsed, 420_000, "verificacao BLS12-381 excedeu envelope de 420k gas");

        // 1. Entrada publica mutada deve falhar fechado.
        bytes32[] memory badInputs = new bytes32[](2);
        badInputs[0] = bytes32(uint256(publicInputs[0]) + 1);
        badInputs[1] = publicInputs[1];
        (bool okBadInp, bytes32 rBadInp) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, proofEnvelope, badInputs);
        assertFalse(okBadInp);
        assertEq(rBadInp, ReasonCodes.REJECTED_INVALID_PROOF);

        // 2. Escalar nao-canonico (>= BLS12_381_R) deve falhar fechado.
        bytes32[] memory nonCanon = new bytes32[](2);
        nonCanon[0] = bytes32(blsAdapter.BLS12_381_R());
        nonCanon[1] = publicInputs[1];
        (bool okNonCanon, bytes32 rNonCanon) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, proofEnvelope, nonCanon);
        assertFalse(okNonCanon);
        assertEq(rNonCanon, ReasonCodes.REJECTED_INVALID_PROOF);

        // 3. Ponto de curva adulterado na prova deve falhar fechado.
        (bytes32 imgId, bytes memory a, bytes memory b, bytes memory c) =
            abi.decode(proofEnvelope, (bytes32, bytes, bytes, bytes));
        bytes memory tamperedA = abi.encodePacked(a);
        tamperedA[63] ^= 0x01;
        (bool okTampered, bytes32 rTampered) = router.verifyProofEnvelope(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, abi.encode(imgId, tamperedA, b, c), publicInputs
        );
        assertFalse(okTampered);
        assertEq(rTampered, ReasonCodes.REJECTED_INVALID_PROOF);

        // 4. imageId divergente deve falhar fechado.
        (bool okWrongImg, bytes32 rWrongImg) = router.verifyProofEnvelope(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, abi.encode(keccak256("wrong-image"), a, b, c), publicInputs
        );
        assertFalse(okWrongImg);
        assertEq(rWrongImg, ReasonCodes.REJECTED_INVALID_PROOF);

        // 5. Implantação de adaptador com VK zerada/inválida deve reverter em modo fail-closed.
        bytes[] memory emptyIc = new bytes[](0);
        vm.expectRevert(Bls12381VerifierAdapter.InvalidVerifyingKey.selector);
        new Bls12381VerifierAdapter(
            BLS_IMAGE_ID, new bytes(128), new bytes(256), new bytes(256), new bytes(256), emptyIc
        );
    }

    // -------------------------------------------------------------------------
    // Fase 1C: PQ STARK FRI real (Stark251, 96 bits / 32 consultas) + envelope 2.2M gas
    // -------------------------------------------------------------------------

    function test_pq_stark_real_fri_and_adversarial_rejection() public {
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );
        (PqStarkVerifierAdapter.StarkProof memory proof, bytes32[] memory publicInputs) = _loadRealPqStarkProofStruct();
        bytes memory validEnvelope = abi.encode(proof);

        uint256 gasBefore = gasleft();
        (bool ok, bytes32 reason) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, validEnvelope, publicInputs);
        uint256 gasUsed = gasBefore - gasleft();

        assertTrue(ok, "prova PQ STARK FRI real deve passar");
        assertEq(reason, ReasonCodes.APPROVED);
        assertLt(gasUsed, 2_200_000, "verificacao PQ STARK excedeu envelope de 2.2M gas");

        // 1. Entrada publica mutada deve falhar fechado.
        bytes32[] memory badInputs = new bytes32[](2);
        badInputs[0] = bytes32(uint256(publicInputs[0]) ^ 1);
        badInputs[1] = publicInputs[1];
        (bool okBadInp, bytes32 rBadInp) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, validEnvelope, badInputs);
        assertFalse(okBadInp);
        assertEq(rBadInp, ReasonCodes.REJECTED_INVALID_PROOF);

        // 2. Avaliacao OOD adulterada deve falhar fechado.
        (PqStarkVerifierAdapter.StarkProof memory badOod,) = _loadRealPqStarkProofStruct();
        badOod.oodCompZ = (badOod.oodCompZ + 1) % pqAdapter.STARK_P();
        (bool okOod, bytes32 rOod) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, abi.encode(badOod), publicInputs);
        assertFalse(okOod);
        assertEq(rOod, ReasonCodes.REJECTED_INVALID_PROOF);

        // 3. Abertura Merkle do trace adulterada deve falhar fechado.
        (PqStarkVerifierAdapter.StarkProof memory badTrace,) = _loadRealPqStarkProofStruct();
        badTrace.queries[0].traceBranch[0] ^= bytes32(uint256(1));
        (bool okTrace, bytes32 rTrace) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, abi.encode(badTrace), publicInputs);
        assertFalse(okTrace);
        assertEq(rTrace, ReasonCodes.REJECTED_INVALID_PROOF);

        // 4. Valor irmao FRI adulterado deve falhar fechado.
        (PqStarkVerifierAdapter.StarkProof memory badFri,) = _loadRealPqStarkProofStruct();
        badFri.queries[0].friSiblingVals[0] = (badFri.queries[0].friSiblingVals[0] + 1) % pqAdapter.STARK_P();
        (bool okFri, bytes32 rFri) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, abi.encode(badFri), publicInputs);
        assertFalse(okFri);
        assertEq(rFri, ReasonCodes.REJECTED_INVALID_PROOF);

        // 5. Polinomio remanescente final adulterado deve falhar fechado.
        (PqStarkVerifierAdapter.StarkProof memory badFinal,) = _loadRealPqStarkProofStruct();
        badFinal.finalPoly[0] = (badFinal.finalPoly[0] + 1) % pqAdapter.STARK_P();
        (bool okFinal, bytes32 rFinal) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, abi.encode(badFinal), publicInputs);
        assertFalse(okFinal);
        assertEq(rFinal, ReasonCodes.REJECTED_INVALID_PROOF);

        // 6. imageId divergente deve falhar fechado.
        (PqStarkVerifierAdapter.StarkProof memory badImg,) = _loadRealPqStarkProofStruct();
        badImg.imageId = keccak256("wrong-pq-image");
        (bool okImg, bytes32 rImg) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, abi.encode(badImg), publicInputs);
        assertFalse(okImg);
        assertEq(rImg, ReasonCodes.REJECTED_INVALID_PROOF);
    }

    function test_pq_stark_rejects_full_domain_forged_final_poly_via_router() public {
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.bindModelProofScheme(MODEL_PQ, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);

        bytes32[] memory publicInputs = new bytes32[](2);
        publicInputs[0] = bytes32(uint256(0x01010101));
        publicInputs[1] = bytes32(uint256(0x02020202));

        PqStarkVerifierAdapter.StarkProof memory forgedProof = _forgeFullDomainPqStarkProof(pqAdapter, publicInputs);
        uint256 finalDomainSize =
            (uint256(pqAdapter.traceLength()) * uint256(pqAdapter.blowupFactor())) >> uint256(pqAdapter.minFriLayers());
        assertEq(forgedProof.finalPoly.length, finalDomainSize, "prova forjada deve preencher todo o dominio final");

        bytes memory forgedEnvelope = abi.encode(forgedProof);

        (bool okRouter, bytes32 reasonRouter) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, forgedEnvelope, publicInputs);
        assertFalse(okRouter, "prova forjada com finalPoly de grau maximo deve ser rejeitada no roteador");
        assertEq(reasonRouter, ReasonCodes.REJECTED_INVALID_PROOF);

        (ActionGate.ActionRequestV2 memory pqReq, bytes32 msgPq) = _buildProofEnvelopeRequestV2(
            MODEL_PQ, 301, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        bytes memory pqTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgPq, keccak256(forgedEnvelope), uint64(block.timestamp)
        );
        pqReq.proofEnvelope = forgedEnvelope;
        pqReq.proofPublicInputs = publicInputs;
        pqReq.teeAttestation = pqTee;

        ActionGate.GateResult memory gateRes = gate.executeRequestV2(pqReq);
        assertFalse(gateRes.approved, "prova forjada com finalPoly de grau maximo deve ser rejeitada no ActionGate");
        assertEq(gateRes.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);
    }

    function test_pq_stark_constructor_rejects_below_96_bit_soundness() public {
        // Parametros legados fracos (B=8, Q=4 -> 8 bits efetivos) devem reverter.
        vm.expectRevert(PqStarkVerifierAdapter.InvalidStarkParameters.selector);
        new PqStarkVerifierAdapter(address(this), PQ_IMAGE_ID, 16, 8, 4, 4);

        // blowupFactor = 8 mesmo com 48 consultas deve reverter pois exige blowupFactor >= 16.
        vm.expectRevert(PqStarkVerifierAdapter.InvalidStarkParameters.selector);
        new PqStarkVerifierAdapter(address(this), PQ_IMAGE_ID, 16, 8, 4, 48);

        // blowupFactor = 16, minQueries = 31 -> 31 * 3 = 93 < 96 bits deve reverter.
        vm.expectRevert(PqStarkVerifierAdapter.InvalidStarkParameters.selector);
        new PqStarkVerifierAdapter(address(this), PQ_IMAGE_ID, 16, 16, 4, 31);

        // blowupFactor = 32, minQueries = 23 -> 23 * 4 = 92 < 96 bits deve reverter.
        vm.expectRevert(PqStarkVerifierAdapter.InvalidStarkParameters.selector);
        new PqStarkVerifierAdapter(address(this), PQ_IMAGE_ID, 16, 32, 4, 23);

        // Combinacoes >= 96 bits devem implantar com sucesso.
        PqStarkVerifierAdapter ok16 = new PqStarkVerifierAdapter(address(this), PQ_IMAGE_ID, 16, 16, 4, 32);
        assertEq(ok16.MIN_SECURITY_BITS(), 96);
        assertEq(ok16.maxFinalPolyLength(4), 2);
        assertEq(ok16.maxFinalPolyLength(5), 1);

        PqStarkVerifierAdapter ok32 = new PqStarkVerifierAdapter(address(this), PQ_IMAGE_ID, 16, 32, 4, 24);
        assertEq(ok32.blowupFactor(), 32);
        assertEq(ok32.minQueries(), 24);
    }

    // -------------------------------------------------------------------------
    // Helpers de forja FRI de grau maximo para testes adversariais PQ-STARK
    // -------------------------------------------------------------------------

    function _starkSub(uint256 a, uint256 b, uint256 p) internal pure returns (uint256) {
        return a >= b ? a - b : p - (b - a);
    }

    function _starkModExp(uint256 base, uint256 exp, uint256 p) internal pure returns (uint256 res) {
        res = 1;
        uint256 b = base % p;
        uint256 e = exp;
        while (e > 0) {
            if ((e & 1) == 1) res = mulmod(res, b, p);
            b = mulmod(b, b, p);
            e >>= 1;
        }
    }

    function _starkModInv(uint256 a, uint256 p) internal view returns (uint256) {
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

    function _starkLog2(uint256 x) internal pure returns (uint256 r) {
        while (x > 1) {
            x >>= 1;
            unchecked {
                ++r;
            }
        }
    }

    function _buildMerkleTree(bytes32[] memory leaves) internal pure returns (bytes32[][] memory levels) {
        uint256 depth = _starkLog2(leaves.length);
        levels = new bytes32[][](depth + 1);
        levels[0] = leaves;
        for (uint256 d = 0; d < depth; d++) {
            uint256 prevLen = levels[d].length;
            uint256 nextLen = prevLen >> 1;
            bytes32[] memory nextLevel = new bytes32[](nextLen);
            for (uint256 i = 0; i < nextLen; i++) {
                nextLevel[i] = keccak256(abi.encodePacked(levels[d][2 * i], levels[d][2 * i + 1]));
            }
            levels[d + 1] = nextLevel;
        }
    }

    function _openMerkleBranch(bytes32[][] memory levels, uint256 index)
        internal
        pure
        returns (bytes32[] memory branch)
    {
        uint256 depth = levels.length - 1;
        branch = new bytes32[](depth);
        uint256 idx = index;
        for (uint256 d = 0; d < depth; d++) {
            branch[d] = levels[d][idx ^ 1];
            idx >>= 1;
        }
    }

    function _interpolateCosetPoly(uint256[] memory evals, uint256 offset, uint256 eta, uint256 p)
        internal
        view
        returns (uint256[] memory coeffs)
    {
        uint256 m = evals.length;
        coeffs = new uint256[](m);
        uint256 invM = _starkModInv(m, p);
        uint256 invEta = _starkModInv(eta, p);
        uint256 invOffset = _starkModInv(offset, p);

        uint256 invOffPow = 1;
        for (uint256 k = 0; k < m; k++) {
            uint256 step = _starkModExp(invEta, k, p);
            uint256 curPow = 1;
            uint256 acc = 0;
            for (uint256 j = 0; j < m; j++) {
                acc = addmod(acc, mulmod(evals[j], curPow, p), p);
                curPow = mulmod(curPow, step, p);
            }
            coeffs[k] = mulmod(mulmod(acc, invM, p), invOffPow, p);
            invOffPow = mulmod(invOffPow, invOffset, p);
        }
    }

    /// @dev Constrói uma prova PQ-STARK forjada sobre traço nulo arbitrário interpolando `finalPoly`
    ///      com `finalDomainSize` coeficientes para passar em todas as aberturas Merkle/DEEP/FRI caso
    ///      o adaptador não imponha o limite estrito `maxFinalPolyLength`.
    function _forgeFullDomainPqStarkProof(PqStarkVerifierAdapter adapter, bytes32[] memory publicInputs)
        internal
        view
        returns (PqStarkVerifierAdapter.StarkProof memory proof)
    {
        uint256 p = adapter.STARK_P();
        uint256 inv2 = (p + 1) / 2;
        uint32 traceLen = adapter.traceLength();
        uint32 blowup = adapter.blowupFactor();
        uint256 numLayers = adapter.minFriLayers();
        uint256 numQueries = adapter.minQueries();
        uint256 domainSize = uint256(traceLen) * uint256(blowup);
        uint256 domainDepth = _starkLog2(domainSize);

        uint256 x0 = uint256(publicInputs[0]) % p;
        uint256 cStep = uint256(publicInputs[1]) % p;
        uint256 kImg = uint256(PQ_IMAGE_ID) % p;

        // Calcula finalState esperado pela AIR para satisfazer a checagem de fronteira.
        uint256 finalState = x0;
        for (uint256 i = 0; i < uint256(traceLen) - 1; i++) {
            uint256 s2 = mulmod(finalState, finalState, p);
            uint256 s3 = mulmod(s2, finalState, p);
            finalState = addmod(addmod(s3, mulmod(cStep, finalState, p), p), kImg, p);
        }

        // Árvore Merkle uniforme para traço e composição falsos (todos os valores = 0).
        bytes32[] memory zeroBranch = new bytes32[](domainDepth);
        bytes32 curNode = keccak256(abi.encodePacked(uint256(0)));
        for (uint256 d = 0; d < domainDepth; d++) {
            zeroBranch[d] = curNode;
            curNode = keccak256(abi.encodePacked(curNode, curNode));
        }
        bytes32 zeroRoot = curNode;

        bytes32 transcript = keccak256(
            abi.encode(adapter.PQ_STARK_DOMAIN(), PQ_IMAGE_ID, x0, cStep, finalState, traceLen, blowup, zeroRoot)
        );
        uint256 alpha0 = uint256(keccak256(abi.encode(transcript, uint256(0)))) % p;
        uint256 alpha1 = uint256(keccak256(abi.encode(transcript, uint256(1)))) % p;
        uint256 alpha2 = uint256(keccak256(abi.encode(transcript, uint256(2)))) % p;

        transcript = keccak256(abi.encode(transcript, zeroRoot));
        uint256 z = uint256(keccak256(abi.encode(transcript, bytes32("OOD_Z")))) % p;
        uint256 wz = mulmod(adapter.traceGenerator(), z, p);

        // Escolhe avaliações OOD arbitrárias que satisfazem a identidade algébrica OOD AIR.
        uint256 oodTraceZ = 1;
        uint256 oodTraceGz = 1;
        uint256 oodCompZ;
        {
            uint256 zMinusLast = _starkSub(z, adapter.lastStepPoint(), p);
            uint256 b0 = mulmod(_starkSub(oodTraceZ, x0, p), _starkModInv(_starkSub(z, 1, p), p), p);
            uint256 b1 = mulmod(_starkSub(oodTraceZ, finalState, p), _starkModInv(zMinusLast, p), p);
            uint256 expectedNext = addmod(addmod(1, cStep, p), kImg, p);
            uint256 trans = _starkSub(oodTraceGz, expectedNext, p);
            uint256 zPowN = _starkModExp(z, traceLen, p);
            uint256 qTrans = mulmod(mulmod(trans, zMinusLast, p), _starkModInv(_starkSub(zPowN, 1, p), p), p);
            oodCompZ = addmod(addmod(mulmod(alpha0, b0, p), mulmod(alpha1, b1, p), p), mulmod(alpha2, qTrans, p), p);
        }

        transcript = keccak256(abi.encode(transcript, oodTraceZ, oodTraceGz, oodCompZ));
        uint256 g0 = uint256(keccak256(abi.encode(transcript, uint256(10)))) % p;
        uint256 g1 = uint256(keccak256(abi.encode(transcript, uint256(11)))) % p;
        uint256 g2 = uint256(keccak256(abi.encode(transcript, uint256(12)))) % p;

        // Avalia o polinômio DEEP falso (não é baixo grau) em todo o domínio LDE.
        uint256[] memory curVals = new uint256[](domainSize);
        uint256[] memory curDom = new uint256[](domainSize);
        {
            uint256 eta = adapter.domainGenerator();
            uint256 x = 3;
            for (uint256 i = 0; i < domainSize; i++) {
                curDom[i] = x;
                uint256 invXZ = _starkModInv(_starkSub(x, z, p), p);
                uint256 invXWz = _starkModInv(_starkSub(x, wz, p), p);
                uint256 d0 = mulmod(_starkSub(0, oodTraceZ, p), invXZ, p);
                uint256 d1 = mulmod(_starkSub(0, oodTraceGz, p), invXWz, p);
                uint256 d2 = mulmod(_starkSub(0, oodCompZ, p), invXZ, p);
                curVals[i] = addmod(addmod(mulmod(g0, d0, p), mulmod(g1, d1, p), p), mulmod(g2, d2, p), p);
                x = mulmod(x, eta, p);
            }
        }

        // Dobra as camadas FRI e constrói árvores Merkle reais.
        bytes32[] memory friRoots = new bytes32[](numLayers);
        uint256[][] memory layerEvals = new uint256[][](numLayers);
        bytes32[][][] memory layerTrees = new bytes32[][][](numLayers);

        for (uint256 l = 0; l < numLayers; l++) {
            uint256 half = curVals.length >> 1;
            bytes32[] memory pairLeaves = new bytes32[](half);
            for (uint256 i = 0; i < half; i++) {
                pairLeaves[i] = keccak256(abi.encodePacked(curVals[i], curVals[i + half]));
            }
            bytes32[][] memory tree = _buildMerkleTree(pairLeaves);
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
                    mulmod(mulmod(_starkSub(curVals[i], curVals[i + half], p), inv2, p), _starkModInv(curDom[i], p), p);
                nextVals[i] = addmod(evenPart, mulmod(beta, oddPart, p), p);
                nextDom[i] = mulmod(curDom[i], curDom[i], p);
            }
            curVals = nextVals;
            curDom = nextDom;
        }

        // Interpola finalPoly com tamanho exatamente igual a finalDomainSize (grau maximo).
        uint256 etaFinal = mulmod(curDom[1], _starkModInv(curDom[0], p), p);
        uint256[] memory finalPoly = _interpolateCosetPoly(curVals, curDom[0], etaFinal, p);
        transcript = keccak256(abi.encode(transcript, keccak256(abi.encodePacked(finalPoly))));

        // Abre todas as consultas exigidas contra as árvores Merkle reais.
        PqStarkVerifierAdapter.QueryOpening[] memory queries = new PqStarkVerifierAdapter.QueryOpening[](numQueries);
        for (uint256 q = 0; q < numQueries; q++) {
            uint256 curIdx = uint256(keccak256(abi.encode(transcript, bytes32("QUERY"), q))) % domainSize;
            uint256 curSize = domainSize;
            queries[q].traceVal = 0;
            queries[q].traceBranch = zeroBranch;
            queries[q].compVal = 0;
            queries[q].compBranch = zeroBranch;
            queries[q].friSiblingVals = new uint256[](numLayers);
            queries[q].friBranches = new bytes32[][](numLayers);
            for (uint256 l = 0; l < numLayers; l++) {
                uint256 half = curSize >> 1;
                uint256 pairIdx = curIdx % half;
                uint256 sibIdx = curIdx < half ? curIdx + half : curIdx - half;
                queries[q].friSiblingVals[l] = layerEvals[l][sibIdx];
                queries[q].friBranches[l] = _openMerkleBranch(layerTrees[l], pairIdx);
                curIdx = pairIdx;
                curSize = half;
            }
        }

        proof = PqStarkVerifierAdapter.StarkProof({
            imageId: PQ_IMAGE_ID,
            finalState: finalState,
            traceRoot: zeroRoot,
            compRoot: zeroRoot,
            oodTraceZ: oodTraceZ,
            oodTraceGz: oodTraceGz,
            oodCompZ: oodCompZ,
            friRoots: friRoots,
            finalPoly: finalPoly,
            queries: queries
        });
    }

    // -------------------------------------------------------------------------
    // Fase 2: Co-atestacao obrigatoria ZK + WAVS/SGX TEE em ActionGate
    // -------------------------------------------------------------------------

    function test_phase2_action_gate_and_bridge_require_both_zk_and_tee() public {
        (ActionGate.ActionRequestV2 memory baseReq, bytes32 messageHash) = _buildProofEnvelopeRequestV2(
            MODEL_BN254, 1, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        (bytes memory proofEnvelope, bytes32[] memory publicInputs) = _loadRealBn254Proof();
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
    }

    // -------------------------------------------------------------------------
    // Fase 3: Sunset automatico, depreciacao emergencial e imutabilidade BN254
    // -------------------------------------------------------------------------

    function test_phase3_bn254_requires_tee_immutably_and_enforces_sunset() public {
        vm.expectRevert(ModelRegistry.Bn254RequiresTeeCoAttestation.selector);
        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ModelRegistry.ProofSchemeStatus.ACTIVE, initialSunset, false
        );

        gate.setDualFactorVerifiers(address(groth16), address(teeVerifier));
        bytes32 unboundModel = keccak256("model-unbound-sunset-drill");
        registry.setModel(unboundModel, address(modelBn254));
        bridge.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ArkheValidityBridge.ProofSchemeStatus.ACTIVE, 0, true
        );

        vm.warp(initialSunset);
        (ActionGate.ActionRequestV2 memory expiredReq, bytes32 messageHash) = _buildProofEnvelopeRequestV2(
            MODEL_BN254, 1, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        (bytes memory proofEnvelope, bytes32[] memory publicInputs) = _loadRealBn254Proof();
        bytes memory validTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, messageHash, keccak256(proofEnvelope), uint64(block.timestamp)
        );

        expiredReq.proofEnvelope = proofEnvelope;
        expiredReq.proofPublicInputs = publicInputs;
        expiredReq.teeAttestation = validTee;
        ActionGate.GateResult memory expiredRes = gate.executeRequestV2(expiredReq);
        assertFalse(expiredRes.approved);
        assertEq(expiredRes.reasonCode, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);
        assertEq(registry.resolve(MODEL_BN254), address(modelBn254));

        // Caminho legado CAP_DUAL_FACTOR_BN254_TEE em ActionGate também deve respeitar sunsetTimestamp.
        (ActionGate.ActionRequestV2 memory expiredDfReq,) = _buildProofEnvelopeRequestV2(
            unboundModel,
            1,
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            gate.CAP_DUAL_FACTOR_BN254_TEE(),
            bytes32(0),
            bytes32(0)
        );
        expiredDfReq.dualFactor.teeAttestation = validTee;
        ActionGate.GateResult memory expiredDfRes = gate.executeRequestV2(expiredDfReq);
        assertFalse(expiredDfRes.approved);
        assertEq(expiredDfRes.reasonCode, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);

        // Caminho legado settleBlockWithProof em ArkheValidityBridge deve reverter após sunsetTimestamp.
        uint256[2] memory dummyA;
        uint256[2][2] memory dummyB;
        uint256[2] memory dummyC;
        uint256[2] memory dummyInputs;
        vm.expectRevert(
            abi.encodeWithSelector(
                ArkheValidityBridge.DeprecatedProofScheme.selector,
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
                bridge.REJECTED_DEPRECATED_PROOF_SCHEME()
            )
        );
        bridge.settleBlockWithProof(
            99,
            keccak256("sunset-state-root"),
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            dummyA,
            dummyB,
            dummyC,
            dummyInputs,
            validTee
        );

        // Esquema ativo não-BN254 não pode liquidar via settleBlockWithProof.
        vm.expectRevert(
            abi.encodeWithSelector(
                ArkheValidityBridge.SettlementRejected.selector, bridge.REJECTED_UNSUPPORTED_PROOF_SCHEME()
            )
        );
        bridge.settleBlockWithProof(
            99,
            keccak256("sunset-state-root"),
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            dummyA,
            dummyB,
            dummyC,
            dummyInputs,
            validTee
        );
    }

    // -------------------------------------------------------------------------
    // Fase 4: Cutover escalonado para BLS12-381 e PQ STARK + depreciacao BN254
    // -------------------------------------------------------------------------

    function test_phase4_staged_bls12_381_and_pq_stark_cutover_drill() public {
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(blsAdapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );

        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.bindModelProofScheme(MODEL_BLS12, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16);
        registry.bindModelProofScheme(MODEL_PQ, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);

        registry.deprecateProofScheme(ReasonCodes.PROOF_SCHEME_BN254_GROTH16);

        // 1. Modelo migrado para BLS12-381 executa com prova real + co-atestacao TEE.
        (ActionGate.ActionRequestV2 memory blsReq, bytes32 msgBls) = _buildProofEnvelopeRequestV2(
            MODEL_BLS12,
            1,
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            gate.CAP_PROOF_ENVELOPE(),
            bytes32(0),
            bytes32(0)
        );
        (bytes memory blsEnvelope, bytes32[] memory blsInputs) = _loadRealBls12381Proof();
        bytes memory blsTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, msgBls, keccak256(blsEnvelope), uint64(block.timestamp)
        );
        blsReq.proofEnvelope = blsEnvelope;
        blsReq.proofPublicInputs = blsInputs;
        blsReq.teeAttestation = blsTee;

        ActionGate.GateResult memory blsRes = gate.executeRequestV2(blsReq);
        assertTrue(blsRes.approved);
        assertEq(blsRes.reasonCode, ReasonCodes.APPROVED);

        // 2. Modelo PQ STARK executa com prova FRI real + co-atestacao TEE.
        (ActionGate.ActionRequestV2 memory pqReq, bytes32 msgPq) = _buildProofEnvelopeRequestV2(
            MODEL_PQ, 2, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        (PqStarkVerifierAdapter.StarkProof memory pqProof, bytes32[] memory pqInputs) = _loadRealPqStarkProofStruct();
        bytes memory pqEnvelope = abi.encode(pqProof);
        bytes memory pqTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgPq, keccak256(pqEnvelope), uint64(block.timestamp)
        );
        pqReq.proofEnvelope = pqEnvelope;
        pqReq.proofPublicInputs = pqInputs;
        pqReq.teeAttestation = pqTee;

        ActionGate.GateResult memory pqRes = gate.executeRequestV2(pqReq);
        assertTrue(pqRes.approved);
        assertEq(pqRes.reasonCode, ReasonCodes.APPROVED);

        // 3. Submissao BN254 apos cutover falha fechado com REJECTED_DEPRECATED_PROOF_SCHEME.
        (ActionGate.ActionRequestV2 memory bnReq, bytes32 msgBn) = _buildProofEnvelopeRequestV2(
            MODEL_BN254, 3, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        (bytes memory bnEnvelope, bytes32[] memory bnInputs) = _loadRealBn254Proof();
        bytes memory bnTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, msgBn, keccak256(bnEnvelope), uint64(block.timestamp)
        );
        bnReq.proofEnvelope = bnEnvelope;
        bnReq.proofPublicInputs = bnInputs;
        bnReq.teeAttestation = bnTee;
        ActionGate.GateResult memory bnRes = gate.executeRequestV2(bnReq);
        assertFalse(bnRes.approved);
        assertEq(bnRes.reasonCode, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);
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

        // Registra adaptadores e políticas ativas para validar despacho via roteador com envelope vazio falhando fechado.
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(blsAdapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );

        (bool okEmptyBls, bytes32 reasonEmptyBls) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, "", inputs);
        assertFalse(okEmptyBls);
        assertEq(reasonEmptyBls, ReasonCodes.REJECTED_INVALID_PROOF);

        (bool okEmptyPq, bytes32 reasonEmptyPq) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, "", inputs);
        assertFalse(okEmptyPq);
        assertEq(reasonEmptyPq, ReasonCodes.REJECTED_INVALID_PROOF);
    }

    /// @notice Verifica que payloads EIP-2537 forjados (384 bytes zero e par cancelante de 768 bytes)
    ///         são rejeitados com `REJECTED_INVALID_PROOF` em `ActionGate` e `ArkheValidityBridge`.
    function test_negative_forged_bls12381_zero_and_cancelling_pairing_payloads_rejected() public {
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(blsAdapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );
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

        bytes memory zeroPairingPayload = new bytes(384);
        bytes memory forgedZeroEnvelope = abi.encode(BLS_IMAGE_ID, inputsHash, zeroPairingPayload);

        bytes memory cancellingPayload = new bytes(768);
        cancellingPayload[31] = 0x01;
        cancellingPayload[767] = 0x01;
        bytes memory forgedCancellingEnvelope = abi.encode(BLS_IMAGE_ID, inputsHash, cancellingPayload);

        (ActionGate.ActionRequestV2 memory reqZero, bytes32 msg1) = _buildProofEnvelopeRequestV2(
            MODEL_BLS12,
            100,
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            gate.CAP_PROOF_ENVELOPE(),
            bytes32(0),
            bytes32(0)
        );
        bytes memory teeZero = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, msg1, keccak256(forgedZeroEnvelope), uint64(block.timestamp)
        );
        reqZero.proofEnvelope = forgedZeroEnvelope;
        reqZero.proofPublicInputs = blsInputs;
        reqZero.teeAttestation = teeZero;
        ActionGate.GateResult memory gateZero = gate.executeRequestV2(reqZero);
        assertFalse(gateZero.approved, "envelope BLS12-381 all-zero deve ser rejeitado no ActionGate");
        assertEq(gateZero.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);

        (ActionGate.ActionRequestV2 memory reqCancel, bytes32 msg2) = _buildProofEnvelopeRequestV2(
            MODEL_BLS12,
            101,
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            gate.CAP_PROOF_ENVELOPE(),
            bytes32(0),
            bytes32(0)
        );
        bytes memory teeCancel = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            msg2,
            keccak256(forgedCancellingEnvelope),
            uint64(block.timestamp)
        );
        reqCancel.proofEnvelope = forgedCancellingEnvelope;
        reqCancel.proofPublicInputs = blsInputs;
        reqCancel.teeAttestation = teeCancel;
        ActionGate.GateResult memory gateCancel = gate.executeRequestV2(reqCancel);
        assertFalse(gateCancel.approved, "envelope BLS12-381 com par cancelante deve ser rejeitado no ActionGate");
        assertEq(gateCancel.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);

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
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );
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

        (ActionGate.ActionRequestV2 memory pqReq, bytes32 msgPq) = _buildProofEnvelopeRequestV2(
            MODEL_PQ, 200, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        bytes memory pqTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgPq, keccak256(forgedPqEnvelope), uint64(block.timestamp)
        );
        pqReq.proofEnvelope = forgedPqEnvelope;
        pqReq.proofPublicInputs = forgedInputs;
        pqReq.teeAttestation = pqTee;

        ActionGate.GateResult memory res = gate.executeRequestV2(pqReq);
        assertFalse(res.approved, "ramo Merkle Keccak-256 forjado pelo chamador deve ser rejeitado");
        assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);
    }

    /// @notice Verifica que `ArkheValidityBridge.settleBlockWithCoAttestedProof` rejeita provas válidas
    ///         cujas `publicInputs` não vinculam `stateRoot` e `blockNumber` solicitados.
    function test_negative_bridge_rejects_mismatched_public_inputs() public {
        (bytes memory validBnProof, bytes32[] memory mismatchedInputs) = _loadRealBn254Proof();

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
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, false
        );
        bridge.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ArkheValidityBridge.ProofSchemeStatus.ACTIVE, 0, false
        );

        (bytes memory blsEnvelope, bytes32[] memory blsInputs) = _loadRealBls12381Proof();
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

    /// @notice Confirma que `quarantinePqStark` congela `PROOF_SCHEME_PQ_STARK_HASH` em modo fail-closed
    ///         no `ProofSchemeRouter` e no `ActionGate` sem interromper BN254 nem BLS12-381.
    function test_pq_stark_frozen_fails_closed_in_action_gate_and_router() public {
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(blsAdapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );

        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.bindModelProofScheme(MODEL_BLS12, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16);
        registry.bindModelProofScheme(MODEL_PQ, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);

        // Executa o script de quarentena seletiva sob a governança do registro e do roteador.
        QuarantineForgeableVerifiers quarantineScript = new QuarantineForgeableVerifiers();
        (bool quarantineOk,) = address(quarantineScript)
            .delegatecall(abi.encodeCall(QuarantineForgeableVerifiers.quarantinePqStark, (registry, router)));
        assertTrue(quarantineOk, "quarantinePqStark deve executar com sucesso sob governanca");

        // 1. ProofSchemeRouter remove apenas PQ-STARK e falha fechado com REJECTED_UNSUPPORTED_PROOF_SCHEME.
        assertEq(router.resolveSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH), address(0));
        assertEq(router.resolveSchemeVerifier(ReasonCodes.PROOF_SCHEME_BN254_GROTH16), address(bn254Adapter));
        assertEq(router.resolveSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16), address(blsAdapter));

        bytes memory pqEnvelope =
            hex"111111111111111111111111111111111111111111111111111111111111111100000000000000000000000000000001";
        bytes32[] memory pqInputs = new bytes32[](2);
        pqInputs[0] = bytes32(uint256(1));
        pqInputs[1] = bytes32(uint256(2));
        (bool routerPqOk, bytes32 routerPqReason) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, pqEnvelope, pqInputs);
        assertFalse(routerPqOk, "ProofSchemeRouter deve rejeitar PQ-STARK em quarentena");
        assertEq(routerPqReason, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        // 2. ModelRegistry revoga apenas PQ-STARK e preserva BN254 e BLS12-381 ativos.
        assertEq(
            uint8(registry.getProofSchemePolicy(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH).status),
            uint8(ModelRegistry.ProofSchemeStatus.REVOKED)
        );
        assertEq(
            uint8(registry.getProofSchemePolicy(ReasonCodes.PROOF_SCHEME_BN254_GROTH16).status),
            uint8(ModelRegistry.ProofSchemeStatus.ACTIVE)
        );
        assertEq(
            uint8(registry.getProofSchemePolicy(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16).status),
            uint8(ModelRegistry.ProofSchemeStatus.ACTIVE)
        );

        // 3. ActionGate rejeita PQ-STARK revogado no ModelRegistry (fail-closed).
        (ActionGate.ActionRequestV2 memory pqReq, bytes32 msgPq) = _buildProofEnvelopeRequestV2(
            MODEL_PQ, 301, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        pqReq.proofEnvelope = pqEnvelope;
        pqReq.proofPublicInputs = pqInputs;
        pqReq.teeAttestation = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgPq, keccak256(pqEnvelope), uint64(block.timestamp)
        );
        ActionGate.GateResult memory pqRevokedRes = gate.executeRequestV2(pqReq);
        assertFalse(pqRevokedRes.approved, "ActionGate deve bloquear PQ-STARK apos quarentena");
        assertEq(pqRevokedRes.reasonCode, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);

        // 4. Defesa em profundidade: mesmo que ModelRegistry reative PQ-STARK sem verificador no roteador,
        //    ActionGate ainda falha fechado com REJECTED_UNSUPPORTED_PROOF_SCHEME via ProofSchemeRouter.
        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        (ActionGate.ActionRequestV2 memory pqReqUnrouted, bytes32 msgPqUnrouted) = _buildProofEnvelopeRequestV2(
            MODEL_PQ, 302, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        pqReqUnrouted.proofEnvelope = pqEnvelope;
        pqReqUnrouted.proofPublicInputs = pqInputs;
        pqReqUnrouted.teeAttestation = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgPqUnrouted, keccak256(pqEnvelope), uint64(block.timestamp)
        );
        ActionGate.GateResult memory pqUnroutedRes = gate.executeRequestV2(pqReqUnrouted);
        assertFalse(pqUnroutedRes.approved, "ActionGate deve falhar fechado quando PQ-STARK foi removido do roteador");
        assertEq(pqUnroutedRes.reasonCode, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        // 5. BN254 Groth16 continua operando normalmente no ActionGate.
        (ActionGate.ActionRequestV2 memory bnReq, bytes32 msgBn) = _buildProofEnvelopeRequestV2(
            MODEL_BN254, 303, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        (bytes memory bnEnvelope, bytes32[] memory bnInputs) = _loadRealBn254Proof();
        bnReq.proofEnvelope = bnEnvelope;
        bnReq.proofPublicInputs = bnInputs;
        bnReq.teeAttestation = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, msgBn, keccak256(bnEnvelope), uint64(block.timestamp)
        );
        ActionGate.GateResult memory bnRes = gate.executeRequestV2(bnReq);
        assertTrue(bnRes.approved, "BN254 Groth16 deve continuar aprovado durante quarentena de PQ-STARK");
        assertEq(bnRes.reasonCode, ReasonCodes.APPROVED);

        // 6. BLS12-381 Groth16 continua operando normalmente no ActionGate.
        (ActionGate.ActionRequestV2 memory blsReq, bytes32 msgBls) = _buildProofEnvelopeRequestV2(
            MODEL_BLS12,
            304,
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            gate.CAP_PROOF_ENVELOPE(),
            bytes32(0),
            bytes32(0)
        );
        (bytes memory blsEnvelope, bytes32[] memory blsInputs) = _loadRealBls12381Proof();
        blsReq.proofEnvelope = blsEnvelope;
        blsReq.proofPublicInputs = blsInputs;
        blsReq.teeAttestation = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, msgBls, keccak256(blsEnvelope), uint64(block.timestamp)
        );
        ActionGate.GateResult memory blsRes = gate.executeRequestV2(blsReq);
        assertTrue(blsRes.approved, "BLS12-381 Groth16 deve continuar aprovado durante quarentena de PQ-STARK");
        assertEq(blsRes.reasonCode, ReasonCodes.APPROVED);
    }

    /// @notice Garante que `ProofSchemeRouter.verifyProofEnvelope` falha fechado com
    ///         `REJECTED_UNSUPPORTED_PROOF_SCHEME` para esquema com verificador registrado sem `setSchemePolicy`.
    function test_router_rejects_unregistered_policy_even_with_verifier_registered() public {
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(blsAdapter));
        assertEq(router.resolveSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16), address(blsAdapter));
        assertEq(
            uint256(router.getSchemePolicy(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16).status),
            uint256(ProofSchemeRouter.ProofSchemeStatus.UNREGISTERED)
        );

        (bytes memory proofEnvelope, bytes32[] memory publicInputs) = _loadRealBls12381Proof();
        (bool okWithoutPolicy, bytes32 reasonWithoutPolicy) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, proofEnvelope, publicInputs);
        assertFalse(okWithoutPolicy, "esquema UNREGISTERED com verificador registrado deve falhar fechado");
        assertEq(reasonWithoutPolicy, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        // Após ativação explícita pela governança via setSchemePolicy, a mesma prova é aceita.
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );
        (bool okWithPolicy, bytes32 reasonWithPolicy) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, proofEnvelope, publicInputs);
        assertTrue(okWithPolicy);
        assertEq(reasonWithPolicy, ReasonCodes.APPROVED);
    }
}
