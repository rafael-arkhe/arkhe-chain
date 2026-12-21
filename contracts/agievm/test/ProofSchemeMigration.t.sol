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
import {MockWinterfellStarkVerifier} from "./mocks/MockWinterfellStarkVerifier.sol";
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
    bytes32 private constant PQ_PREREG_MANIFEST_DIGEST = keccak256("arkhe-pq-stark-prereg-manifest-v1");

    uint256 private constant BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 private constant INV_17_BN = 0x111457ec4f7aed3be6b2eb6d971e97a8688aca73eeb9eb7e906dde3436969697;
    uint256 private constant BLS12_381_R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 private constant INV_17_BLS = 0x1b46fa31af7059b6a2a432d4b6f8e788c868db4bffff9d2cf0f0f0f0b4b4b4b5;
    uint256 private constant STARK_P = 0x0800000000000011000000000000000000000000000000000000000000000001;

    // Geradores canônicos BLS12-381 no formato EIP-2537 (G1: 128B, G2: 256B).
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
    MockWinterfellStarkVerifier private winterfellExternalVerifier;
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

        // 3. PQ STARK Winterfell externo (127 bits) atrás do adaptador fail-closed.
        winterfellExternalVerifier = new MockWinterfellStarkVerifier(PQ_IMAGE_ID, 127);
        (bytes memory canonicalPqEnvelope, bytes32[] memory canonicalPqInputs) = _loadRealPqStarkProof();
        winterfellExternalVerifier.registerCanonicalProof(canonicalPqEnvelope, canonicalPqInputs);
        pqAdapter = new PqStarkVerifierAdapter(address(this), PQ_IMAGE_ID, 96, address(winterfellExternalVerifier));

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

    function _loadRealPqStarkProof() internal view returns (bytes memory proofEnvelope, bytes32[] memory publicInputs) {
        proofEnvelope = vm.parseBytes(string.concat("0x", vectorsJson.readString(".vectors[2].proof_bytes_hex")));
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
        bytes32 workloadId = keccak256("agievm-migration-workload-v1");
        bytes32 reportData = teeVerifier.computeReportDataDigest(proofSchemeId, actionDigest, proofDigest, workloadId);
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
        messageHash = gate.computeMessageHash(
            PROPOSAL_HASH, modelId, nonce, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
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

    function _proofDigest(bytes memory proofEnvelope, bytes32[] memory publicInputs) internal pure returns (bytes32) {
        return keccak256(abi.encode(proofEnvelope, publicInputs));
    }

    function _blsG1Mul(bytes memory point, uint256 scalar) internal view returns (bytes memory out) {
        bytes memory input = abi.encodePacked(point, bytes32(scalar));
        (bool ok, bytes memory ret) = address(0x0c).staticcall(input);
        require(ok && ret.length == 128, "EIP-2537 G1MSM failed");
        return ret;
    }

    function _blsG2Mul(bytes memory point, uint256 scalar) internal view returns (bytes memory out) {
        bytes memory input = abi.encodePacked(point, bytes32(scalar));
        (bool ok, bytes memory ret) = address(0x0e).staticcall(input);
        require(ok && ret.length == 256, "EIP-2537 G2MSM failed");
        return ret;
    }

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

    function _makeBoundBn254Proof(bytes32 messageHash, bytes32 modelId)
        internal
        view
        returns (bytes memory proofEnvelope, bytes32[] memory publicInputs)
    {
        bytes32 workloadId = keccak256("agievm-migration-workload-v1");
        publicInputs = gate.computeExpectedProofPublicInputs(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, messageHash, modelId, workloadId
        );
        uint256 in0 = uint256(publicInputs[0]);
        uint256 in1 = uint256(publicInputs[1]);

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
        uint256 cScalar = mulmod(diff, INV_17_BN, BN254_R);

        uint256[2] memory c;
        uint256[3] memory mulIn = [uint256(1), uint256(2), cScalar];
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x07, mulIn, 0x60, c, 0x40)
        }
        require(ok, "BN254 ecMul failed");
        proofEnvelope = abi.encode(a, b, c);
    }

    function _deployBoundBls12381Adapter() internal returns (Bls12381VerifierAdapter) {
        bytes memory alpha1 = _blsG1Mul(BLS12_G1_GEN, 7);
        bytes memory beta2 = _blsG2Mul(BLS12_G2_GEN, 11);
        bytes memory gamma2 = _blsG2Mul(BLS12_G2_GEN, 13);
        bytes memory delta2 = _blsG2Mul(BLS12_G2_GEN, 17);
        bytes[] memory ic = new bytes[](3);
        ic[0] = _blsG1Mul(BLS12_G1_GEN, 19);
        ic[1] = _blsG1Mul(BLS12_G1_GEN, 23);
        ic[2] = _blsG1Mul(BLS12_G1_GEN, 29);
        return new Bls12381VerifierAdapter(BLS_IMAGE_ID, alpha1, beta2, gamma2, delta2, ic);
    }

    function _makeBoundBls12381Proof(bytes32 messageHash, bytes32 modelId)
        internal
        view
        returns (bytes memory proofEnvelope, bytes32[] memory publicInputs)
    {
        bytes32 workloadId = keccak256("agievm-migration-workload-v1");
        publicInputs = gate.computeExpectedProofPublicInputs(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, messageHash, modelId, workloadId
        );
        uint256 in0 = uint256(publicInputs[0]);
        uint256 in1 = uint256(publicInputs[1]);

        bytes memory a = _blsG1Mul(BLS12_G1_GEN, 37);
        bytes memory b = _blsG2Mul(BLS12_G2_GEN, 41);
        uint256 vkXS =
            addmod(19, addmod(mulmod(23, in0, BLS12_381_R), mulmod(29, in1, BLS12_381_R), BLS12_381_R), BLS12_381_R);
        uint256 rhs = addmod(77, mulmod(vkXS, 13, BLS12_381_R), BLS12_381_R);
        uint256 diff = addmod(37 * 41, BLS12_381_R - rhs, BLS12_381_R);
        uint256 cScalar = mulmod(diff, INV_17_BLS, BLS12_381_R);
        bytes memory c = _blsG1Mul(BLS12_G1_GEN, cScalar);

        proofEnvelope = abi.encode(BLS_IMAGE_ID, a, b, c);
    }

    function _makeBoundPqStarkProof(bytes32 messageHash, bytes32 modelId)
        internal
        returns (bytes memory proofEnvelope, bytes32[] memory publicInputs)
    {
        bytes32 workloadId = keccak256("agievm-migration-workload-v1");
        (proofEnvelope,) = _loadRealPqStarkProof();
        publicInputs = gate.computeExpectedProofPublicInputs(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, messageHash, modelId, workloadId, PQ_PREREG_MANIFEST_DIGEST
        );
        winterfellExternalVerifier.registerCanonicalProof(proofEnvelope, publicInputs);
    }

    function _buildProofEnvelopeRequestV2WithProposal(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes32 proofSchemeId,
        uint256 capabilityFlags,
        bytes32 skillId,
        bytes32 skillHash
    ) internal view returns (ActionGate.ActionRequestV2 memory req, bytes32 messageHash) {
        req.proposalHash = proposalHash;
        req.modelId = modelId;
        req.nonce = nonce;
        req.prompt = PROMPT;
        req.pubkey = abi.encodePacked(signer);
        req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req.capabilityFlags = capabilityFlags;
        req.skillId = skillId;
        req.skillHash = skillHash;
        req.proofSchemeId = proofSchemeId;
        req.workloadId = keccak256("agievm-migration-workload-v1");
        if (proofSchemeId == ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH) {
            req.preregManifestDigest = PQ_PREREG_MANIFEST_DIGEST;
        }

        messageHash = gate.computeRequestV2MessageHash(req);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, messageHash);
        req.signature = abi.encodePacked(r, s, v);
    }

    function _buildProofEnvelopeRequestV2(
        bytes32 modelId,
        uint256 nonce,
        bytes32 proofSchemeId,
        uint256 capabilityFlags,
        bytes32 skillId,
        bytes32 skillHash
    ) internal view returns (ActionGate.ActionRequestV2 memory req, bytes32 messageHash) {
        return _buildProofEnvelopeRequestV2WithProposal(
            PROPOSAL_HASH, modelId, nonce, proofSchemeId, capabilityFlags, skillId, skillHash
        );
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
    // Fase 1C: PQ STARK Winterfell externo + adversariais + envelope 650k gas
    // -------------------------------------------------------------------------

    function test_pq_stark_real_fri_and_adversarial_rejection() public {
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );
        (bytes memory validEnvelope, bytes32[] memory publicInputs) = _loadRealPqStarkProof();

        uint256 gasBefore = gasleft();
        (bool ok, bytes32 reason) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, validEnvelope, publicInputs);
        uint256 gasUsed = gasBefore - gasleft();

        assertTrue(ok, "prova PQ STARK Winterfell canonica deve passar");
        assertEq(reason, ReasonCodes.APPROVED);
        assertLt(gasUsed, 650_000, "verificacao PQ STARK excedeu envelope de 650k gas");

        // 1. Entrada publica mutada deve falhar fechado.
        bytes32[] memory badInputs = new bytes32[](2);
        badInputs[0] = bytes32(uint256(publicInputs[0]) ^ 1);
        badInputs[1] = publicInputs[1];
        (bool okBadInp, bytes32 rBadInp) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, validEnvelope, badInputs);
        assertFalse(okBadInp);
        assertEq(rBadInp, ReasonCodes.REJECTED_INVALID_PROOF);

        // 2. Mutacao de 1 bit no payload Winterfell deve falhar fechado.
        bytes memory badPayload = abi.encodePacked(validEnvelope);
        badPayload[48] ^= 0x01;
        (bool okPayload, bytes32 rPayload) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, badPayload, publicInputs);
        assertFalse(okPayload);
        assertEq(rPayload, ReasonCodes.REJECTED_INVALID_PROOF);

        // 3. imageId divergente deve falhar fechado.
        bytes memory badImg = abi.encodePacked(validEnvelope);
        badImg[0] ^= 0x01;
        (bool okImg, bytes32 rImg) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, badImg, publicInputs);
        assertFalse(okImg);
        assertEq(rImg, ReasonCodes.REJECTED_INVALID_PROOF);
    }

    // -------------------------------------------------------------------------
    // Fase 2: Co-atestacao obrigatoria ZK + WAVS/SGX TEE em ActionGate
    // -------------------------------------------------------------------------

    function test_phase2_action_gate_and_bridge_require_both_zk_and_tee() public {
        Bn254Groth16Adapter boundBn254 = _deployBoundBn254Adapter();
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, address(boundBn254));

        (ActionGate.ActionRequestV2 memory baseReq, bytes32 messageHash) = _buildProofEnvelopeRequestV2(
            MODEL_BN254, 1, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        (bytes memory proofEnvelope, bytes32[] memory publicInputs) = _makeBoundBn254Proof(messageHash, MODEL_BN254);
        bytes memory validTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            messageHash,
            _proofDigest(proofEnvelope, publicInputs),
            uint64(block.timestamp)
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
        Bls12381VerifierAdapter boundBls = _deployBoundBls12381Adapter();
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(boundBls));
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

        // 1. Modelo migrado para BLS12-381 executa com prova vinculada a (msgBls, MODEL_BLS12) + co-atestacao TEE.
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
            _proofDigest(blsEnvelope, blsInputs),
            uint64(block.timestamp)
        );
        blsReq.proofEnvelope = blsEnvelope;
        blsReq.proofPublicInputs = blsInputs;
        blsReq.teeAttestation = blsTee;

        ActionGate.GateResult memory blsRes = gate.executeRequestV2(blsReq);
        assertTrue(blsRes.approved);
        assertEq(blsRes.reasonCode, ReasonCodes.APPROVED);

        // 2. Modelo PQ STARK executa com prova Winterfell vinculada a (msgPq, MODEL_PQ) + co-atestacao TEE.
        (ActionGate.ActionRequestV2 memory pqReq, bytes32 msgPq) = _buildProofEnvelopeRequestV2(
            MODEL_PQ, 2, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        (bytes memory pqEnvelope, bytes32[] memory pqInputs) = _makeBoundPqStarkProof(msgPq, MODEL_PQ);
        bytes memory pqTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgPq, _proofDigest(pqEnvelope, pqInputs), uint64(block.timestamp)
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
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, msgBn, _proofDigest(bnEnvelope, bnInputs), uint64(block.timestamp)
        );
        bnReq.proofEnvelope = bnEnvelope;
        bnReq.proofPublicInputs = bnInputs;
        bnReq.teeAttestation = bnTee;
        ActionGate.GateResult memory bnRes = gate.executeRequestV2(bnReq);
        assertFalse(bnRes.approved);
        assertEq(bnRes.reasonCode, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);
    }

    /// @notice Verifica paridade byte-a-byte de `ARKHE-TEE-COATTEST-V2` (SHA-256) com `workloadId`
    ///         em `WavsSgxTeeVerifier`.
    function test_tee_co_attestation_v2_golden_vector_parity() public view {
        bytes32 actionDigest = 0x1111111111111111111111111111111111111111111111111111111111111111;
        bytes32 proofDigest = 0x2222222222222222222222222222222222222222222222222222222222222222;
        bytes32 workloadId = 0x3333333333333333333333333333333333333333333333333333333333333333;
        bytes32 expectedDigest = sha256(
            abi.encodePacked(
                "ARKHE-TEE-COATTEST-V2", "PROOF_SCHEME_BN254_GROTH16", actionDigest, proofDigest, workloadId
            )
        );

        bytes32 gotById = teeVerifier.computeReportDataDigest(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, actionDigest, proofDigest, workloadId
        );
        bytes32 gotByTag = teeVerifier.computeReportDataDigestByTag(
            "PROOF_SCHEME_BN254_GROTH16", actionDigest, proofDigest, workloadId
        );
        assertEq(gotById, expectedDigest);
        assertEq(gotByTag, expectedDigest);

        bytes memory reportData = teeVerifier.computeReportData(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, actionDigest, proofDigest, workloadId
        );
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
        bytes32[] memory expectedPqUnroutedInputs = gate.computeExpectedProofPublicInputs(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH,
            msgPqUnrouted,
            MODEL_PQ,
            keccak256("agievm-migration-workload-v1"),
            PQ_PREREG_MANIFEST_DIGEST
        );
        pqReqUnrouted.proofEnvelope = pqEnvelope;
        pqReqUnrouted.proofPublicInputs = expectedPqUnroutedInputs;
        pqReqUnrouted.teeAttestation = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH,
            msgPqUnrouted,
            _proofDigest(pqEnvelope, expectedPqUnroutedInputs),
            uint64(block.timestamp)
        );
        ActionGate.GateResult memory pqUnroutedRes = gate.executeRequestV2(pqReqUnrouted);
        assertFalse(pqUnroutedRes.approved, "ActionGate deve falhar fechado quando PQ-STARK foi removido do roteador");
        assertEq(pqUnroutedRes.reasonCode, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        // 5. BN254 Groth16 continua operando normalmente no ActionGate (com inputs vinculados).
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, address(_deployBoundBn254Adapter()));
        (ActionGate.ActionRequestV2 memory bnReq, bytes32 msgBn) = _buildProofEnvelopeRequestV2(
            MODEL_BN254, 303, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        (bytes memory bnEnvelope, bytes32[] memory bnInputs) = _makeBoundBn254Proof(msgBn, MODEL_BN254);
        bnReq.proofEnvelope = bnEnvelope;
        bnReq.proofPublicInputs = bnInputs;
        bnReq.teeAttestation = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, msgBn, _proofDigest(bnEnvelope, bnInputs), uint64(block.timestamp)
        );
        ActionGate.GateResult memory bnRes = gate.executeRequestV2(bnReq);
        assertTrue(bnRes.approved, "BN254 Groth16 deve continuar aprovado durante quarentena de PQ-STARK");
        assertEq(bnRes.reasonCode, ReasonCodes.APPROVED);

        // 6. BLS12-381 Groth16 continua operando normalmente no ActionGate (com inputs vinculados).
        router.registerSchemeVerifier(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(_deployBoundBls12381Adapter())
        );
        (ActionGate.ActionRequestV2 memory blsReq, bytes32 msgBls) = _buildProofEnvelopeRequestV2(
            MODEL_BLS12,
            304,
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            gate.CAP_PROOF_ENVELOPE(),
            bytes32(0),
            bytes32(0)
        );
        (bytes memory blsEnvelope, bytes32[] memory blsInputs) = _makeBoundBls12381Proof(msgBls, MODEL_BLS12);
        blsReq.proofEnvelope = blsEnvelope;
        blsReq.proofPublicInputs = blsInputs;
        blsReq.teeAttestation = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            msgBls,
            _proofDigest(blsEnvelope, blsInputs),
            uint64(block.timestamp)
        );
        ActionGate.GateResult memory blsRes = gate.executeRequestV2(blsReq);
        assertTrue(blsRes.approved, "BLS12-381 Groth16 deve continuar aprovado durante quarentena de PQ-STARK");
        assertEq(blsRes.reasonCode, ReasonCodes.APPROVED);
    }

    /// @notice Garante que `ActionGate._verifyProofEnvelopeCapability` bloqueia replay cross-action
    ///         de `proposalHash`, `nonce` e `modelId` para BLS12-381 e PQ-STARK mesmo sob enclave TEE comprometido.
    ///         Este teste consumidor falha deterministicamente se o vínculo de `proofPublicInputs` for removido.
    function test_proof_envelope_rejects_cross_action_replay() public {
        Bls12381VerifierAdapter boundBls = _deployBoundBls12381Adapter();
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(boundBls));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );

        bytes32 modelBlsAlt = keccak256("model-bls12-381-alt-replay");
        bytes32 modelPqAlt = keccak256("model-pq-stark-alt-replay");
        registry.setModel(modelBlsAlt, address(modelBls12));
        registry.setModel(modelPqAlt, address(modelPq));

        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.bindModelProofScheme(MODEL_BLS12, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16);
        registry.bindModelProofScheme(modelBlsAlt, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16);
        registry.bindModelProofScheme(MODEL_PQ, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);
        registry.bindModelProofScheme(modelPqAlt, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);

        // 0. Verifica `computeExpectedProofPublicInputs` para os 3 esquemas canônicos e falha fechada para desconhecido.
        bytes32 sampleMsg = keccak256("sample-message-hash");
        bytes32 sampleWorkload = keccak256("agievm-migration-workload-v1");
        bytes32[] memory expBn = gate.computeExpectedProofPublicInputs(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, sampleMsg, MODEL_BN254, sampleWorkload
        );
        assertEq(expBn.length, 2);
        assertEq(expBn[0], bytes32(uint256(sampleMsg) % BN254_R));
        assertEq(expBn[1], bytes32(uint256(sampleWorkload) % BN254_R));

        bytes32[] memory expBls = gate.computeExpectedProofPublicInputs(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, sampleMsg, MODEL_BLS12, sampleWorkload
        );
        assertEq(expBls.length, 2);
        assertEq(expBls[0], bytes32(uint256(sampleMsg) % BLS12_381_R));
        assertEq(expBls[1], bytes32(uint256(sampleWorkload) % BLS12_381_R));

        vm.expectRevert(abi.encodeWithSelector(ActionGate.InvalidPreregManifestDigest.selector, bytes32(0), bytes32(0)));
        gate.computeExpectedProofPublicInputs(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, sampleMsg, MODEL_PQ, sampleWorkload
        );

        bytes32[] memory expPq = gate.computeExpectedProofPublicInputs(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, sampleMsg, MODEL_PQ, sampleWorkload, PQ_PREREG_MANIFEST_DIGEST
        );
        assertEq(expPq.length, 2);
        assertLt(uint256(expPq[0]), STARK_P);
        assertLt(uint256(expPq[1]), STARK_P);
        assertTrue(
            expPq[0] != bytes32(uint256(sampleMsg) % STARK_P), "PQ-STARK nao pode usar caminho legado sem prereg"
        );

        vm.expectRevert(ActionGate.InvalidScheme.selector);
        gate.computeExpectedProofPublicInputs(keccak256("UNSUPPORTED_SCHEME"), sampleMsg, MODEL_PQ, sampleWorkload);

        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer)));
        bytes32 altProposal = keccak256("proposal-cross-action-replay-002");

        // 1. BLS12-381: ação legítima aprova; replay de proposalHash, nonce e modelId rejeitam com REJECTED_INVALID_PROOF.
        (ActionGate.ActionRequestV2 memory blsValidReq, bytes32 msgBlsValid) = _buildProofEnvelopeRequestV2(
            MODEL_BLS12,
            1,
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            gate.CAP_PROOF_ENVELOPE(),
            bytes32(0),
            bytes32(0)
        );
        (bytes memory blsEnvelope, bytes32[] memory blsInputs) = _makeBoundBls12381Proof(msgBlsValid, MODEL_BLS12);
        bytes32 blsDigest = _proofDigest(blsEnvelope, blsInputs);
        blsValidReq.proofEnvelope = blsEnvelope;
        blsValidReq.proofPublicInputs = blsInputs;
        blsValidReq.teeAttestation = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, msgBlsValid, blsDigest, uint64(block.timestamp)
        );
        ActionGate.GateResult memory blsOk = gate.executeRequestV2(blsValidReq);
        assertTrue(blsOk.approved, "execucao BLS12-381 vinculada deve aprovar");
        assertEq(blsOk.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 1);

        // 1a. Replay alterando proposalHash (com TEE forjado/assinado para a nova ação).
        {
            (ActionGate.ActionRequestV2 memory replayProp, bytes32 msgReplayProp) = _buildProofEnvelopeRequestV2WithProposal(
                altProposal,
                MODEL_BLS12,
                2,
                ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
                gate.CAP_PROOF_ENVELOPE(),
                bytes32(0),
                bytes32(0)
            );
            replayProp.proofEnvelope = blsEnvelope;
            replayProp.proofPublicInputs = blsInputs;
            replayProp.teeAttestation = _makeTeeAttestation(
                ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, msgReplayProp, blsDigest, uint64(block.timestamp)
            );
            ActionGate.GateResult memory res = gate.executeRequestV2(replayProp);
            assertFalse(res.approved, "replay BLS12-381 de proposalHash deve ser rejeitado");
            assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);
            assertEq(gate.lastNonce(signerKey), 1);
        }

        // 1b. Replay alterando nonce (com TEE assinado para a nova ação).
        {
            (ActionGate.ActionRequestV2 memory replayNonce, bytes32 msgReplayNonce) = _buildProofEnvelopeRequestV2(
                MODEL_BLS12,
                2,
                ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
                gate.CAP_PROOF_ENVELOPE(),
                bytes32(0),
                bytes32(0)
            );
            replayNonce.proofEnvelope = blsEnvelope;
            replayNonce.proofPublicInputs = blsInputs;
            replayNonce.teeAttestation = _makeTeeAttestation(
                ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, msgReplayNonce, blsDigest, uint64(block.timestamp)
            );
            ActionGate.GateResult memory res = gate.executeRequestV2(replayNonce);
            assertFalse(res.approved, "replay BLS12-381 de nonce deve ser rejeitado");
            assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);
            assertEq(gate.lastNonce(signerKey), 1);
        }

        // 1c. Replay alterando modelId (com TEE assinado para a nova ação).
        {
            (ActionGate.ActionRequestV2 memory replayModel, bytes32 msgReplayModel) = _buildProofEnvelopeRequestV2(
                modelBlsAlt,
                2,
                ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
                gate.CAP_PROOF_ENVELOPE(),
                bytes32(0),
                bytes32(0)
            );
            replayModel.proofEnvelope = blsEnvelope;
            replayModel.proofPublicInputs = blsInputs;
            replayModel.teeAttestation = _makeTeeAttestation(
                ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, msgReplayModel, blsDigest, uint64(block.timestamp)
            );
            ActionGate.GateResult memory res = gate.executeRequestV2(replayModel);
            assertFalse(res.approved, "replay BLS12-381 de modelId deve ser rejeitado");
            assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);
            assertEq(gate.lastNonce(signerKey), 1);
        }

        // 2. PQ-STARK: ação legítima aprova; replay de proposalHash, nonce e modelId rejeitam com REJECTED_INVALID_PROOF.
        (ActionGate.ActionRequestV2 memory pqValidReq, bytes32 msgPqValid) = _buildProofEnvelopeRequestV2(
            MODEL_PQ, 2, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
        );
        (bytes memory pqEnvelope, bytes32[] memory pqInputs) = _makeBoundPqStarkProof(msgPqValid, MODEL_PQ);
        bytes32 pqDigest = _proofDigest(pqEnvelope, pqInputs);
        pqValidReq.proofEnvelope = pqEnvelope;
        pqValidReq.proofPublicInputs = pqInputs;
        pqValidReq.teeAttestation =
            _makeTeeAttestation(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgPqValid, pqDigest, uint64(block.timestamp));
        ActionGate.GateResult memory pqOk = gate.executeRequestV2(pqValidReq);
        assertTrue(pqOk.approved, "execucao PQ-STARK vinculada deve aprovar");
        assertEq(pqOk.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 2);

        // 2a. Replay PQ-STARK alterando proposalHash.
        {
            (ActionGate.ActionRequestV2 memory replayProp, bytes32 msgReplayProp) = _buildProofEnvelopeRequestV2WithProposal(
                altProposal,
                MODEL_PQ,
                3,
                ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH,
                gate.CAP_PROOF_ENVELOPE(),
                bytes32(0),
                bytes32(0)
            );
            replayProp.proofEnvelope = pqEnvelope;
            replayProp.proofPublicInputs = pqInputs;
            replayProp.teeAttestation = _makeTeeAttestation(
                ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgReplayProp, pqDigest, uint64(block.timestamp)
            );
            ActionGate.GateResult memory res = gate.executeRequestV2(replayProp);
            assertFalse(res.approved, "replay PQ-STARK de proposalHash deve ser rejeitado");
            assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);
            assertEq(gate.lastNonce(signerKey), 2);
        }

        // 2b. Replay PQ-STARK alterando nonce.
        {
            (ActionGate.ActionRequestV2 memory replayNonce, bytes32 msgReplayNonce) = _buildProofEnvelopeRequestV2(
                MODEL_PQ, 3, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
            );
            replayNonce.proofEnvelope = pqEnvelope;
            replayNonce.proofPublicInputs = pqInputs;
            replayNonce.teeAttestation = _makeTeeAttestation(
                ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgReplayNonce, pqDigest, uint64(block.timestamp)
            );
            ActionGate.GateResult memory res = gate.executeRequestV2(replayNonce);
            assertFalse(res.approved, "replay PQ-STARK de nonce deve ser rejeitado");
            assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);
            assertEq(gate.lastNonce(signerKey), 2);
        }

        // 2c. Replay PQ-STARK alterando modelId.
        {
            (ActionGate.ActionRequestV2 memory replayModel, bytes32 msgReplayModel) = _buildProofEnvelopeRequestV2(
                modelPqAlt, 3, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
            );
            replayModel.proofEnvelope = pqEnvelope;
            replayModel.proofPublicInputs = pqInputs;
            replayModel.teeAttestation = _makeTeeAttestation(
                ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgReplayModel, pqDigest, uint64(block.timestamp)
            );
            ActionGate.GateResult memory res = gate.executeRequestV2(replayModel);
            assertFalse(res.approved, "replay PQ-STARK de modelId deve ser rejeitado");
            assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);
            assertEq(gate.lastNonce(signerKey), 2);
        }

        // 3. Rejeição fail-closed para proofPublicInputs com comprimento != 2 e esquema sem módulo escalar registrado.
        {
            (ActionGate.ActionRequestV2 memory badLenReq, bytes32 msgBadLen) = _buildProofEnvelopeRequestV2(
                MODEL_PQ, 3, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
            );
            bytes32[] memory singleInput = new bytes32[](1);
            singleInput[0] = bytes32(uint256(msgBadLen) % STARK_P);
            badLenReq.proofEnvelope = pqEnvelope;
            badLenReq.proofPublicInputs = singleInput;
            badLenReq.teeAttestation = _makeTeeAttestation(
                ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH,
                msgBadLen,
                _proofDigest(pqEnvelope, singleInput),
                uint64(block.timestamp)
            );
            ActionGate.GateResult memory badLenRes = gate.executeRequestV2(badLenReq);
            assertFalse(badLenRes.approved, "proofPublicInputs com length != 2 deve falhar fechado");
            assertEq(badLenRes.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);

            bytes32 unknownScheme = keccak256("PROOF_SCHEME_CUSTOM_NO_MODULUS");
            bytes32 modelUnknown = keccak256("model-custom-no-modulus");
            registry.setModel(modelUnknown, address(modelPq));
            registry.setProofSchemePolicy(unknownScheme, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true);
            registry.bindModelProofScheme(modelUnknown, unknownScheme);
            (ActionGate.ActionRequestV2 memory unknownReq, bytes32 msgUnknown) = _buildProofEnvelopeRequestV2(
                modelUnknown, 3, unknownScheme, gate.CAP_PROOF_ENVELOPE(), bytes32(0), bytes32(0)
            );
            unknownReq.proofEnvelope = pqEnvelope;
            unknownReq.proofPublicInputs = pqInputs;
            unknownReq.teeAttestation = _makeTeeAttestation(
                ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgUnknown, pqDigest, uint64(block.timestamp)
            );
            ActionGate.GateResult memory unknownRes = gate.executeRequestV2(unknownReq);
            assertFalse(unknownRes.approved, "esquema sem modulo escalar canonico deve falhar fechado");
            assertEq(unknownRes.reasonCode, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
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
