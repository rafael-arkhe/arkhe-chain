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

    uint256 private constant BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 private constant INV_17_BN254 = 0x111457ec4f7aed3be6b2eb6d971e97a8688aca73eeb9eb7e906dde3436969697;
    uint256 private constant BLS12_381_R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 private constant INV_17_BLS12 = 0x1b46fa31af7059b6a2a432d4b6f8e788c868db4bffff9d2cf0f0f0f0b4b4b4b5;

    bytes private constant BLS12_G1_GEN = hex"0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"
        hex"0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1";
    bytes private constant BLS12_G2_GEN = hex"00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"
        hex"0000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e"
        hex"000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801"
        hex"000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be";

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
    // Provers determinísticos on-chain vinculados a (actionDigest, modelId)
    // -------------------------------------------------------------------------

    function _deployBoundBn254Adapter() internal returns (Bn254Groth16Adapter) {
        Groth16Verifier boundGroth16 = new Groth16Verifier(address(this));
        uint256[2] memory alpha1 = [
            uint256(0x17072b2ed3bb8d759a5325f477629386cb6fc6ecb801bd76983a6b86abffe078),
            uint256(0x168ada6cd130dd52017bb54bfa19377aadfe3bf05d18f41b77809f7f60d4af9e)
        ];
        uint256[2][2] memory beta2 = [
            [
                uint256(0x228b515a17f28b89920873207477f8c7fc05582debaf3184febf1cfdedc5ce88),
                uint256(0x12bb1156a9f6b360fcb2614e15d8a3ff07f2c699dc69ca830b20d2df91fe9cd3)
            ],
            [
                uint256(0x2b15dc62a5c9e36597914ddbbfde48806a8eabe45c8d3cccf9578ad08e058f92),
                uint256(0x02a4fd764f52470e2fcfff325fb9692f55d6b8b077eefeaa04e07152b4d1fa94)
            ]
        ];
        uint256[2][2] memory gamma2 = [
            [
                uint256(0x009edaf0698a8c56f51139588acc094cee3c37d427bb6d2eab830aae529097d1),
                uint256(0x23ad66f3a7cca9dc75049635faebd124316244b91de5fb2764cd151572a905f7)
            ],
            [
                uint256(0x2700e8a29b7bb45f3022a18a07bdc66d0254559e17cce64e3b4ad21578fcf410),
                uint256(0x1ad4f87d3b4375a39988ac099b042b1e7c0c715678e4c2bea8905f607cf950f8)
            ]
        ];
        uint256[2][2] memory delta2 = [
            [
                uint256(0x227071bba5ff3b47ed8b504bb5b215bc701d7a3259b933bff1a4164eae499c2c),
                uint256(0x0c51a367b61d3119677b29739ddccbb78002b5558d8f49ff16e299c1b41f8098)
            ],
            [
                uint256(0x08bb188b2a6187bb1e87834c85a6a917763d65b98febf2c45ea339dd77fac415),
                uint256(0x18fd2fd13be8494c39e8a91325d1ef3ba7d1a205d10788e38bc9e09d9be87769)
            ]
        ];
        uint256[2][3] memory ic = [
            [
                uint256(0x15514de6a136158ef7b2bc22bed59866743bc401edd63ae857d44f4c71edc28d),
                uint256(0x095e28f5ba5d73440c0e504b624afabfedb9387320817b62e9168b6868d8952e)
            ],
            [
                uint256(0x1e28260f0ee971dec1e84cf81ff2776ad314d2cfb9ef81d4c970620c29b811f1),
                uint256(0x28fc8a72d4ff12654c3c39dab54eaef9638d28de738959779fcd3e7ac918b396)
            ],
            [
                uint256(0x1605ffc1ea2e1aef15d774d3207176420c5cc454b19b55558562b0c7ddf00a7d),
                uint256(0x0cf605873faa8028df38ec2d0800d5ddc67f1776338d675491fe87f6bb7354b3)
            ]
        ];
        boundGroth16.setVerifyingKey(alpha1, beta2, gamma2, delta2, ic);
        return new Bn254Groth16Adapter(address(boundGroth16));
    }

    function _makeBoundBn254Proof(bytes32 actionDigest, bytes32 modelId)
        internal
        view
        returns (bytes memory proofEnvelope, bytes32[] memory publicInputs)
    {
        uint256 in0 = uint256(actionDigest) % BN254_R;
        uint256 in1 = uint256(modelId) % BN254_R;
        uint256[2] memory a = [
            uint256(0x24f253a56d4badbe5f105ae102f14cf23ecb3a3892640ed1edb49c9d9e45d063),
            uint256(0x1392ab50e020ade3c6069f16bf09d1ac4ebe686a3063ce392a0ea2b7ec03f6b1)
        ];
        uint256[2][2] memory b = [
            [
                uint256(0x112481cb92f08c33f3b41dd04d01cccc74ea26dd31f17f3da66b624dd5ccc074),
                uint256(0x14550237c376595b16cb8a6107729731c341634464ba1a15c239e2047f0cc083)
            ],
            [
                uint256(0x2d6a1707745972d09054b5098b7abe2433d727e336a1f9933f9aa14748ad594e),
                uint256(0x255420d4a7200beb753a7ea90439f5790e06d7082c75c77ea40771acdc81643e)
            ]
        ];
        uint256 vkXS = addmod(19, addmod(mulmod(23, in0, BN254_R), mulmod(29, in1, BN254_R), BN254_R), BN254_R);
        uint256 rhs = addmod(77, mulmod(vkXS, 13, BN254_R), BN254_R);
        uint256 diff = addmod(37 * 41, BN254_R - rhs, BN254_R);
        uint256 cScalar = mulmod(diff, INV_17_BN254, BN254_R);

        uint256[2] memory c;
        uint256[3] memory mulIn = [uint256(1), uint256(2), cScalar];
        bool ok;
        assembly ("memory-safe") {
            ok := staticcall(gas(), 0x07, mulIn, 0x60, c, 0x40)
        }
        require(ok, "bn254 ecMul failed");

        proofEnvelope = abi.encode(a, b, c);
        publicInputs = new bytes32[](2);
        publicInputs[0] = bytes32(in0);
        publicInputs[1] = bytes32(in1);
    }

    function _bls12G1Mul(uint256 scalar) internal view returns (bytes memory out) {
        bytes memory input = abi.encodePacked(BLS12_G1_GEN, bytes32(scalar));
        out = new bytes(128);
        bool ok;
        assembly ("memory-safe") {
            ok := staticcall(gas(), 0x0c, add(input, 0x20), mload(input), add(out, 0x20), 128)
        }
        require(ok, "bls12 g1 msm failed");
    }

    function _bls12G2Mul(uint256 scalar) internal view returns (bytes memory out) {
        bytes memory input = abi.encodePacked(BLS12_G2_GEN, bytes32(scalar));
        out = new bytes(256);
        bool ok;
        assembly ("memory-safe") {
            ok := staticcall(gas(), 0x0e, add(input, 0x20), mload(input), add(out, 0x20), 256)
        }
        require(ok, "bls12 g2 msm failed");
    }

    function _deployBoundBls12381Adapter() internal returns (Bls12381VerifierAdapter) {
        bytes memory alpha1 = _bls12G1Mul(7);
        bytes memory beta2 = _bls12G2Mul(11);
        bytes memory gamma2 = _bls12G2Mul(13);
        bytes memory delta2 = _bls12G2Mul(17);
        bytes[] memory ic = new bytes[](3);
        ic[0] = _bls12G1Mul(19);
        ic[1] = _bls12G1Mul(23);
        ic[2] = _bls12G1Mul(29);
        return new Bls12381VerifierAdapter(BLS_IMAGE_ID, alpha1, beta2, gamma2, delta2, ic);
    }

    function _makeBoundBls12381Proof(bytes32 actionDigest, bytes32 modelId)
        internal
        view
        returns (bytes memory proofEnvelope, bytes32[] memory publicInputs)
    {
        uint256 in0 = uint256(actionDigest) % BLS12_381_R;
        uint256 in1 = uint256(modelId) % BLS12_381_R;
        bytes memory proofA = _bls12G1Mul(37);
        bytes memory proofB = _bls12G2Mul(41);

        uint256 vkXS =
            addmod(19, addmod(mulmod(23, in0, BLS12_381_R), mulmod(29, in1, BLS12_381_R), BLS12_381_R), BLS12_381_R);
        uint256 rhs = addmod(77, mulmod(vkXS, 13, BLS12_381_R), BLS12_381_R);
        uint256 diff = addmod(37 * 41, BLS12_381_R - rhs, BLS12_381_R);
        uint256 cScalar = mulmod(diff, INV_17_BLS12, BLS12_381_R);
        bytes memory proofC = _bls12G1Mul(cScalar);

        proofEnvelope = abi.encode(BLS_IMAGE_ID, proofA, proofB, proofC);
        publicInputs = new bytes32[](2);
        publicInputs[0] = bytes32(in0);
        publicInputs[1] = bytes32(in1);
    }

    function _evalStarkPoly(uint256[] memory coeffs, uint256 x, uint256 p) internal pure returns (uint256 acc) {
        uint256 i = coeffs.length;
        while (i > 0) {
            unchecked {
                --i;
            }
            acc = addmod(mulmod(acc, x, p), coeffs[i], p);
        }
    }

    struct BoundStarkCtx {
        uint256 p;
        uint256 inv2;
        uint32 traceLen;
        uint32 blowup;
        uint256 domainSize;
        uint256 numLayers;
        uint256 numQueries;
        uint256 omega;
        uint256 eta;
        uint256 lastStep;
        uint256 x0;
        uint256 cStep;
        uint256 kImg;
        uint256 finalState;
        uint256 z;
        uint256 wz;
        uint256 oodTraceZ;
        uint256 oodTraceGz;
        uint256 oodCompZ;
        bytes32 transcript;
    }

    function _makeBoundPqStarkProof(PqStarkVerifierAdapter adapter, bytes32 actionDigest, bytes32 modelId)
        internal
        view
        returns (bytes memory proofEnvelope, bytes32[] memory publicInputs)
    {
        BoundStarkCtx memory ctx;
        ctx.p = adapter.STARK_P();
        ctx.inv2 = (ctx.p + 1) / 2;
        ctx.traceLen = adapter.traceLength();
        ctx.blowup = adapter.blowupFactor();
        ctx.domainSize = uint256(ctx.traceLen) * uint256(ctx.blowup);
        ctx.numLayers = adapter.minFriLayers();
        ctx.numQueries = adapter.minQueries();
        ctx.omega = adapter.traceGenerator();
        ctx.eta = adapter.domainGenerator();
        ctx.lastStep = adapter.lastStepPoint();

        ctx.x0 = uint256(actionDigest) % ctx.p;
        ctx.cStep = uint256(modelId) % ctx.p;
        ctx.kImg = uint256(PQ_IMAGE_ID) % ctx.p;

        uint256[] memory trace = new uint256[](ctx.traceLen);
        trace[0] = ctx.x0;
        for (uint256 i = 0; i < uint256(ctx.traceLen) - 1; i++) {
            uint256 s = trace[i];
            uint256 s3 = mulmod(mulmod(s, s, ctx.p), s, ctx.p);
            trace[i + 1] = addmod(addmod(s3, mulmod(ctx.cStep, s, ctx.p), ctx.p), ctx.kImg, ctx.p);
        }
        ctx.finalState = trace[uint256(ctx.traceLen) - 1];

        uint256[] memory traceCoeffs = _interpolateCosetPoly(trace, 1, ctx.omega, ctx.p);
        uint256[] memory traceLde = new uint256[](ctx.domainSize);
        bytes32[] memory traceLeaves = new bytes32[](ctx.domainSize);
        {
            uint256 x = 3;
            for (uint256 j = 0; j < ctx.domainSize; j++) {
                uint256 tv = _evalStarkPoly(traceCoeffs, x, ctx.p);
                traceLde[j] = tv;
                traceLeaves[j] = keccak256(abi.encodePacked(tv));
                x = mulmod(x, ctx.eta, ctx.p);
            }
        }
        bytes32[][] memory traceTree = _buildMerkleTree(traceLeaves);
        bytes32 traceRoot = traceTree[traceTree.length - 1][0];

        ctx.transcript = keccak256(
            abi.encode(
                adapter.PQ_STARK_DOMAIN(),
                PQ_IMAGE_ID,
                ctx.x0,
                ctx.cStep,
                ctx.finalState,
                ctx.traceLen,
                ctx.blowup,
                traceRoot
            )
        );
        uint256[3] memory alphas = [
            uint256(keccak256(abi.encode(ctx.transcript, uint256(0)))) % ctx.p,
            uint256(keccak256(abi.encode(ctx.transcript, uint256(1)))) % ctx.p,
            uint256(keccak256(abi.encode(ctx.transcript, uint256(2)))) % ctx.p
        ];

        uint256[] memory compLde = new uint256[](ctx.domainSize);
        bytes32[] memory compLeaves = new bytes32[](ctx.domainSize);
        {
            uint256 x = 3;
            for (uint256 j = 0; j < ctx.domainSize; j++) {
                uint256 tv = traceLde[j];
                uint256 tvNext = traceLde[(j + ctx.blowup) % ctx.domainSize];
                uint256 b0 = mulmod(_starkSub(tv, ctx.x0, ctx.p), _starkModInv(_starkSub(x, 1, ctx.p), ctx.p), ctx.p);
                uint256 xMinusLast = _starkSub(x, ctx.lastStep, ctx.p);
                uint256 b1 = mulmod(_starkSub(tv, ctx.finalState, ctx.p), _starkModInv(xMinusLast, ctx.p), ctx.p);
                uint256 tv3 = mulmod(mulmod(tv, tv, ctx.p), tv, ctx.p);
                uint256 expectedNext = addmod(addmod(tv3, mulmod(ctx.cStep, tv, ctx.p), ctx.p), ctx.kImg, ctx.p);
                uint256 trans = _starkSub(tvNext, expectedNext, ctx.p);
                uint256 xPowN = _starkModExp(x, ctx.traceLen, ctx.p);
                uint256 qTrans =
                    mulmod(mulmod(trans, xMinusLast, ctx.p), _starkModInv(_starkSub(xPowN, 1, ctx.p), ctx.p), ctx.p);
                uint256 hv = addmod(
                    addmod(mulmod(alphas[0], b0, ctx.p), mulmod(alphas[1], b1, ctx.p), ctx.p),
                    mulmod(alphas[2], qTrans, ctx.p),
                    ctx.p
                );
                compLde[j] = hv;
                compLeaves[j] = keccak256(abi.encodePacked(hv));
                x = mulmod(x, ctx.eta, ctx.p);
            }
        }
        bytes32[][] memory compTree = _buildMerkleTree(compLeaves);
        bytes32 compRoot = compTree[compTree.length - 1][0];

        ctx.transcript = keccak256(abi.encode(ctx.transcript, compRoot));
        ctx.z = uint256(keccak256(abi.encode(ctx.transcript, bytes32("OOD_Z")))) % ctx.p;
        ctx.wz = mulmod(ctx.omega, ctx.z, ctx.p);
        ctx.oodTraceZ = _evalStarkPoly(traceCoeffs, ctx.z, ctx.p);
        ctx.oodTraceGz = _evalStarkPoly(traceCoeffs, ctx.wz, ctx.p);
        {
            uint256 zMinusLast = _starkSub(ctx.z, ctx.lastStep, ctx.p);
            uint256 b0 =
                mulmod(_starkSub(ctx.oodTraceZ, ctx.x0, ctx.p), _starkModInv(_starkSub(ctx.z, 1, ctx.p), ctx.p), ctx.p);
            uint256 b1 = mulmod(_starkSub(ctx.oodTraceZ, ctx.finalState, ctx.p), _starkModInv(zMinusLast, ctx.p), ctx.p);
            uint256 tz = ctx.oodTraceZ;
            uint256 tz3 = mulmod(mulmod(tz, tz, ctx.p), tz, ctx.p);
            uint256 expectedNext = addmod(addmod(tz3, mulmod(ctx.cStep, tz, ctx.p), ctx.p), ctx.kImg, ctx.p);
            uint256 trans = _starkSub(ctx.oodTraceGz, expectedNext, ctx.p);
            uint256 zPowN = _starkModExp(ctx.z, ctx.traceLen, ctx.p);
            uint256 qTrans =
                mulmod(mulmod(trans, zMinusLast, ctx.p), _starkModInv(_starkSub(zPowN, 1, ctx.p), ctx.p), ctx.p);
            ctx.oodCompZ = addmod(
                addmod(mulmod(alphas[0], b0, ctx.p), mulmod(alphas[1], b1, ctx.p), ctx.p),
                mulmod(alphas[2], qTrans, ctx.p),
                ctx.p
            );
        }

        ctx.transcript = keccak256(abi.encode(ctx.transcript, ctx.oodTraceZ, ctx.oodTraceGz, ctx.oodCompZ));
        uint256[3] memory gammas = [
            uint256(keccak256(abi.encode(ctx.transcript, uint256(10)))) % ctx.p,
            uint256(keccak256(abi.encode(ctx.transcript, uint256(11)))) % ctx.p,
            uint256(keccak256(abi.encode(ctx.transcript, uint256(12)))) % ctx.p
        ];

        uint256[][] memory friEvals = new uint256[][](ctx.numLayers + 1);
        friEvals[0] = new uint256[](ctx.domainSize);
        {
            uint256 x = 3;
            for (uint256 j = 0; j < ctx.domainSize; j++) {
                uint256 invXZ = _starkModInv(_starkSub(x, ctx.z, ctx.p), ctx.p);
                uint256 invXWz = _starkModInv(_starkSub(x, ctx.wz, ctx.p), ctx.p);
                uint256 d0 = mulmod(_starkSub(traceLde[j], ctx.oodTraceZ, ctx.p), invXZ, ctx.p);
                uint256 d1 = mulmod(_starkSub(traceLde[j], ctx.oodTraceGz, ctx.p), invXWz, ctx.p);
                uint256 d2 = mulmod(_starkSub(compLde[j], ctx.oodCompZ, ctx.p), invXZ, ctx.p);
                friEvals[0][j] = addmod(
                    addmod(mulmod(gammas[0], d0, ctx.p), mulmod(gammas[1], d1, ctx.p), ctx.p),
                    mulmod(gammas[2], d2, ctx.p),
                    ctx.p
                );
                x = mulmod(x, ctx.eta, ctx.p);
            }
        }

        bytes32[] memory friRoots = new bytes32[](ctx.numLayers);
        bytes32[][][] memory friTrees = new bytes32[][][](ctx.numLayers);
        uint256 curOffset = 3;
        uint256 curEta = ctx.eta;
        uint256 curSize = ctx.domainSize;

        for (uint256 layer = 0; layer < ctx.numLayers; layer++) {
            uint256 half = curSize >> 1;
            bytes32[] memory pairLeaves = new bytes32[](half);
            for (uint256 i = 0; i < half; i++) {
                pairLeaves[i] = keccak256(abi.encodePacked(friEvals[layer][i], friEvals[layer][i + half]));
            }
            friTrees[layer] = _buildMerkleTree(pairLeaves);
            friRoots[layer] = friTrees[layer][friTrees[layer].length - 1][0];

            ctx.transcript = keccak256(abi.encode(ctx.transcript, friRoots[layer]));
            uint256 beta = uint256(keccak256(abi.encode(ctx.transcript, bytes32("FRI_BETA"), layer))) % ctx.p;

            friEvals[layer + 1] = new uint256[](half);
            uint256 curX = curOffset;
            for (uint256 i = 0; i < half; i++) {
                uint256 fPos = friEvals[layer][i];
                uint256 fNeg = friEvals[layer][i + half];
                uint256 evenPart = mulmod(addmod(fPos, fNeg, ctx.p), ctx.inv2, ctx.p);
                uint256 oddPart =
                    mulmod(mulmod(_starkSub(fPos, fNeg, ctx.p), ctx.inv2, ctx.p), _starkModInv(curX, ctx.p), ctx.p);
                friEvals[layer + 1][i] = addmod(evenPart, mulmod(beta, oddPart, ctx.p), ctx.p);
                curX = mulmod(curX, curEta, ctx.p);
            }

            curOffset = mulmod(curOffset, curOffset, ctx.p);
            curEta = mulmod(curEta, curEta, ctx.p);
            curSize = half;
        }

        uint256[] memory fullFinalCoeffs = _interpolateCosetPoly(friEvals[ctx.numLayers], curOffset, curEta, ctx.p);
        uint256 maxLen = adapter.maxFinalPolyLength(ctx.numLayers);
        uint256[] memory finalPoly = new uint256[](maxLen);
        for (uint256 i = 0; i < maxLen; i++) {
            finalPoly[i] = fullFinalCoeffs[i];
        }
        ctx.transcript = keccak256(abi.encode(ctx.transcript, keccak256(abi.encodePacked(finalPoly))));

        PqStarkVerifierAdapter.QueryOpening[] memory queries = new PqStarkVerifierAdapter.QueryOpening[](ctx.numQueries);
        for (uint256 q = 0; q < ctx.numQueries; q++) {
            uint256 idx = uint256(keccak256(abi.encode(ctx.transcript, bytes32("QUERY"), q))) % ctx.domainSize;
            uint256[] memory siblingVals = new uint256[](ctx.numLayers);
            bytes32[][] memory friBranches = new bytes32[][](ctx.numLayers);
            uint256 curIdx = idx;
            uint256 layerSize = ctx.domainSize;
            for (uint256 layer = 0; layer < ctx.numLayers; layer++) {
                uint256 half = layerSize >> 1;
                uint256 pairIdx = curIdx % half;
                siblingVals[layer] = curIdx < half ? friEvals[layer][pairIdx + half] : friEvals[layer][pairIdx];
                friBranches[layer] = _openMerkleBranch(friTrees[layer], pairIdx);
                curIdx = pairIdx;
                layerSize = half;
            }
            queries[q] = PqStarkVerifierAdapter.QueryOpening({
                traceVal: traceLde[idx],
                traceBranch: _openMerkleBranch(traceTree, idx),
                compVal: compLde[idx],
                compBranch: _openMerkleBranch(compTree, idx),
                friSiblingVals: siblingVals,
                friBranches: friBranches
            });
        }

        PqStarkVerifierAdapter.StarkProof memory starkProof = PqStarkVerifierAdapter.StarkProof({
            imageId: PQ_IMAGE_ID,
            finalState: ctx.finalState,
            traceRoot: traceRoot,
            compRoot: compRoot,
            oodTraceZ: ctx.oodTraceZ,
            oodTraceGz: ctx.oodTraceGz,
            oodCompZ: ctx.oodCompZ,
            friRoots: friRoots,
            finalPoly: finalPoly,
            queries: queries
        });

        proofEnvelope = abi.encode(starkProof);
        publicInputs = new bytes32[](2);
        publicInputs[0] = bytes32(ctx.x0);
        publicInputs[1] = bytes32(ctx.cStep);
    }

    // -------------------------------------------------------------------------
    // Fase 2: Co-atestacao obrigatoria ZK + WAVS/SGX TEE em ActionGate
    // -------------------------------------------------------------------------

    function test_phase2_action_gate_and_bridge_require_both_zk_and_tee() public {
        Bn254Groth16Adapter boundBn254Adapter = _deployBoundBn254Adapter();
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, address(boundBn254Adapter));

        (ActionGate.ActionRequestV2 memory baseReq, bytes32 messageHash) = _buildProofEnvelopeRequestV2(
            MODEL_BN254, 1, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        (bytes memory proofEnvelope, bytes32[] memory publicInputs) = _makeBoundBn254Proof(messageHash, MODEL_BN254);
        bytes32 proofDigest = keccak256(abi.encode(proofEnvelope, publicInputs));
        bytes memory validTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, messageHash, proofDigest, uint64(block.timestamp)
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
        Bls12381VerifierAdapter boundBlsAdapter = _deployBoundBls12381Adapter();
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(boundBlsAdapter));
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

        // 1. Modelo migrado para BLS12-381 executa com prova real vinculada a (msgBls, MODEL_BLS12) + TEE.
        (ActionGate.ActionRequestV2 memory blsReq, bytes32 msgBls) = _buildProofEnvelopeRequestV2(
            MODEL_BLS12,
            1,
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            gate.CAP_PROOF_ENVELOPE(),
            bytes32(0),
            bytes32(0)
        );
        (bytes memory blsEnvelope, bytes32[] memory blsInputs) = _makeBoundBls12381Proof(msgBls, MODEL_BLS12);
        bytes memory blsTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            msgBls,
            keccak256(abi.encode(blsEnvelope, blsInputs)),
            uint64(block.timestamp)
        );
        blsReq.proofEnvelope = blsEnvelope;
        blsReq.proofPublicInputs = blsInputs;
        blsReq.teeAttestation = blsTee;

        ActionGate.GateResult memory blsRes = gate.executeRequestV2(blsReq);
        assertTrue(blsRes.approved);
        assertEq(blsRes.reasonCode, ReasonCodes.APPROVED);

        // 2. Modelo PQ STARK executa com prova FRI real vinculada a (msgPq, MODEL_PQ) + TEE.
        (ActionGate.ActionRequestV2 memory pqReq, bytes32 msgPq) = _buildProofEnvelopeRequestV2(
            MODEL_PQ, 2, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        (bytes memory pqEnvelope, bytes32[] memory pqInputs) = _makeBoundPqStarkProof(pqAdapter, msgPq, MODEL_PQ);
        bytes memory pqTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH,
            msgPq,
            keccak256(abi.encode(pqEnvelope, pqInputs)),
            uint64(block.timestamp)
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
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            msgBn,
            keccak256(abi.encode(bnEnvelope, bnInputs)),
            uint64(block.timestamp)
        );
        bnReq.proofEnvelope = bnEnvelope;
        bnReq.proofPublicInputs = bnInputs;
        bnReq.teeAttestation = bnTee;
        ActionGate.GateResult memory bnRes = gate.executeRequestV2(bnReq);
        assertFalse(bnRes.approved);
        assertEq(bnRes.reasonCode, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);
    }

    /// @notice Garante que `ProofSchemeRouter.verifyBoundProofEnvelope` e `ActionGate._verifyProofEnvelopeCapability`
    ///         rejeitam replay cross-action, replay cross-model e vetores estáticos desvinculados com
    ///         `ReasonCodes.REJECTED_INVALID_PROOF` para BN254, BLS12-381 e PQ-STARK.
    function test_router_bound_envelope_rejects_cross_action_replay() public {
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(blsAdapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );

        // 1. Verificação vinculada direta no roteador para os 3 adaptadores canônicos.
        {
            (bytes memory bnEnv, bytes32[] memory bnIn) = _loadRealBn254Proof();
            (bool okBn, bytes32 rBn) =
                router.verifyBoundProofEnvelope(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, bnIn[0], bnIn[1], bnEnv, bnIn);
            assertTrue(okBn);
            assertEq(rBn, ReasonCodes.APPROVED);

            (bool okBnReplayAction, bytes32 rBnReplayAction) = router.verifyBoundProofEnvelope(
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16, keccak256("other-action"), bnIn[1], bnEnv, bnIn
            );
            assertFalse(okBnReplayAction);
            assertEq(rBnReplayAction, ReasonCodes.REJECTED_INVALID_PROOF);

            (bool okBnReplayModel, bytes32 rBnReplayModel) = router.verifyBoundProofEnvelope(
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16, bnIn[0], keccak256("other-model"), bnEnv, bnIn
            );
            assertFalse(okBnReplayModel);
            assertEq(rBnReplayModel, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        {
            (bytes memory blsEnv, bytes32[] memory blsIn) = _loadRealBls12381Proof();
            (bool okBls, bytes32 rBls) = router.verifyBoundProofEnvelope(
                ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, blsIn[0], blsIn[1], blsEnv, blsIn
            );
            assertTrue(okBls);
            assertEq(rBls, ReasonCodes.APPROVED);

            (bool okBlsReplayAction, bytes32 rBlsReplayAction) = router.verifyBoundProofEnvelope(
                ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, keccak256("other-action"), blsIn[1], blsEnv, blsIn
            );
            assertFalse(okBlsReplayAction);
            assertEq(rBlsReplayAction, ReasonCodes.REJECTED_INVALID_PROOF);

            (bool okBlsReplayModel, bytes32 rBlsReplayModel) = router.verifyBoundProofEnvelope(
                ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, blsIn[0], keccak256("other-model"), blsEnv, blsIn
            );
            assertFalse(okBlsReplayModel);
            assertEq(rBlsReplayModel, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        {
            (PqStarkVerifierAdapter.StarkProof memory pqProof, bytes32[] memory pqIn) = _loadRealPqStarkProofStruct();
            bytes memory pqEnv = abi.encode(pqProof);
            (bool okPq, bytes32 rPq) =
                router.verifyBoundProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, pqIn[0], pqIn[1], pqEnv, pqIn);
            assertTrue(okPq);
            assertEq(rPq, ReasonCodes.APPROVED);

            (bool okPqReplayAction, bytes32 rPqReplayAction) = router.verifyBoundProofEnvelope(
                ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, keccak256("other-action"), pqIn[1], pqEnv, pqIn
            );
            assertFalse(okPqReplayAction);
            assertEq(rPqReplayAction, ReasonCodes.REJECTED_INVALID_PROOF);

            (bool okPqReplayModel, bytes32 rPqReplayModel) = router.verifyBoundProofEnvelope(
                ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, pqIn[0], keccak256("other-model"), pqEnv, pqIn
            );
            assertFalse(okPqReplayModel);
            assertEq(rPqReplayModel, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // 2. Consumidor ActionGate: rejeita vetores estáticos e replay cross-action/cross-model fail-closed.
        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.bindModelProofScheme(MODEL_BLS12, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16);
        registry.bindModelProofScheme(MODEL_PQ, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);

        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer)));

        // 2a. Vetor estático PQ-STARK desvinculado de (msgStatic, MODEL_PQ) é rejeitado no ActionGate.
        {
            (ActionGate.ActionRequestV2 memory staticReq, bytes32 msgStatic) = _buildProofEnvelopeRequestV2(
                MODEL_PQ, 1, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
            );
            (PqStarkVerifierAdapter.StarkProof memory staticProof, bytes32[] memory staticInputs) =
                _loadRealPqStarkProofStruct();
            bytes memory staticEnv = abi.encode(staticProof);
            staticReq.proofEnvelope = staticEnv;
            staticReq.proofPublicInputs = staticInputs;
            staticReq.teeAttestation = _makeTeeAttestation(
                ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH,
                msgStatic,
                keccak256(abi.encode(staticEnv, staticInputs)),
                uint64(block.timestamp)
            );
            ActionGate.GateResult memory staticRes = gate.executeRequestV2(staticReq);
            assertFalse(staticRes.approved, "vetor PQ-STARK estatico desvinculado deve falhar no ActionGate");
            assertEq(staticRes.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);
            assertEq(gate.lastNonce(signerKey), 0);
        }

        // 2b. Prova PQ-STARK vinculada à Ação 1 aprova na Ação 1, mas replay na Ação 2 (nonce 2) é rejeitado.
        (ActionGate.ActionRequestV2 memory action1Req, bytes32 msgAction1) = _buildProofEnvelopeRequestV2(
            MODEL_PQ, 1, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        (bytes memory action1Env, bytes32[] memory action1Inputs) =
            _makeBoundPqStarkProof(pqAdapter, msgAction1, MODEL_PQ);
        action1Req.proofEnvelope = action1Env;
        action1Req.proofPublicInputs = action1Inputs;
        action1Req.teeAttestation = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH,
            msgAction1,
            keccak256(abi.encode(action1Env, action1Inputs)),
            uint64(block.timestamp)
        );
        ActionGate.GateResult memory action1Res = gate.executeRequestV2(action1Req);
        assertTrue(action1Res.approved);
        assertEq(action1Res.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 1);

        (ActionGate.ActionRequestV2 memory action2Req, bytes32 msgAction2) = _buildProofEnvelopeRequestV2(
            MODEL_PQ, 2, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        action2Req.proofEnvelope = action1Env;
        action2Req.proofPublicInputs = action1Inputs;
        action2Req.teeAttestation = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH,
            msgAction2,
            keccak256(abi.encode(action1Env, action1Inputs)),
            uint64(block.timestamp)
        );
        ActionGate.GateResult memory action2Res = gate.executeRequestV2(action2Req);
        assertFalse(action2Res.approved, "replay cross-action de prova PQ-STARK deve falhar fechado");
        assertEq(action2Res.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);
        assertEq(gate.lastNonce(signerKey), 1);

        // 2c. Prova BLS12-381 vinculada a MODEL_BLS12 rejeitada ao ser reexecutada para MODEL_BLS12_ALT.
        Bls12381VerifierAdapter boundBlsAdapter = _deployBoundBls12381Adapter();
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(boundBlsAdapter));
        bytes32 modelBlsAlt = keccak256("model-bls12-381-alt");
        registry.setModel(modelBlsAlt, address(modelBls12));
        registry.bindModelProofScheme(modelBlsAlt, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16);

        (ActionGate.ActionRequestV2 memory crossModelReq, bytes32 msgCrossModel) = _buildProofEnvelopeRequestV2(
            modelBlsAlt,
            2,
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            gate.CAP_PROOF_ENVELOPE(),
            bytes32(0),
            bytes32(0)
        );
        (bytes memory wrongModelEnv, bytes32[] memory wrongModelInputs) =
            _makeBoundBls12381Proof(msgCrossModel, MODEL_BLS12);
        crossModelReq.proofEnvelope = wrongModelEnv;
        crossModelReq.proofPublicInputs = wrongModelInputs;
        crossModelReq.teeAttestation = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            msgCrossModel,
            keccak256(abi.encode(wrongModelEnv, wrongModelInputs)),
            uint64(block.timestamp)
        );
        ActionGate.GateResult memory crossModelRes = gate.executeRequestV2(crossModelReq);
        assertFalse(crossModelRes.approved, "replay cross-model de prova BLS12-381 deve falhar fechado");
        assertEq(crossModelRes.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);
        assertEq(gate.lastNonce(signerKey), 1);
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
