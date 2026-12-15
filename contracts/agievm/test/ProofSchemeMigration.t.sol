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
import {ArkheValidityBridge, IProofSchemeVerifier as IBridgeProofSchemeVerifier} from "@root-contracts/ArkheValidityBridge.sol";

/// @title ProofSchemeMigrationTest
/// @notice Suíte Foundry end-to-end validando chaves de verificação Groth16 fixadas (BN254 e BLS12-381
///         com pré-compilados reais EIP-196/197 e EIP-2537), fail-closed em PQ STARK e co-atestação TEE.
/// forge-config: default.evm_version = "prague"
contract ProofSchemeMigrationTest is Test {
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
        _configureRealBn254Vk();
        bn254Adapter = new Bn254Groth16Adapter(address(groth16));

        blsAdapter = new Bls12381VerifierAdapter(BLS_IMAGE_ID, _realBls12381Vk());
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
        bridge.setProofSchemeRouter(IBridgeProofSchemeVerifier(address(router)));
        bridge.setTeeVerifier(address(teeVerifier));
        bridge.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ArkheValidityBridge.ProofSchemeStatus.ACTIVE, initialSunset, true
        );
    }

    // -------------------------------------------------------------------------
    // Vetores criptográficos Groth16 reais (circuito R1CS w1*w2=x0, w1+w2=x1)
    // -------------------------------------------------------------------------

    function _configureRealBn254Vk() internal {
        uint256[2] memory alpha1 = [
            uint256(0x1916cbbc32bb057a615bfc8e233257fb6409f7a89d3cc75bbfb97e46e034a51d),
            uint256(0x231c0ce93b1e846b653122f7d98ac46a52b643c9bd47b176bf6f15c4b73a8f93)
        ];
        uint256[2][2] memory beta2 = [
            [
                uint256(0x00da647afe6300443f23d28ca1abdfb859d5f4e7364f1e479c5830bfb9d9398c),
                uint256(0x13d932c6c8c5bc8cfb7aec2b9753f7d9fea6eb8ceb3b549397e1aee5cc7a74f1)
            ],
            [
                uint256(0x160cb9c032f997872bfabace643c47e91a8162d92bd298e7c13daed5ea01d61d),
                uint256(0x1c635c31cc04a34a2f583edb75acc572c753a761f9fd7e33eab053118fe0144a)
            ]
        ];
        uint256[2][2] memory gamma2 = [
            [
                uint256(0x030138c5e69f6e293ca9873c2846d4371aafbf1add81cc3e6fd47de675f16a29),
                uint256(0x12a987c9e8b764407a1f37a281b4f003da6e71bdcc2c9b6c1e3b46967b041b26)
            ],
            [
                uint256(0x0ca2e014d255ee7d56f68b7e78183c62377cc156ca3da8bfa83c88e65b33ab3c),
                uint256(0x1f323516ff9e5d9b759be13107004230a1a6bb482e5067c8755f3d62e4cd1fcd)
            ]
        ];
        uint256[2][2] memory delta2 = [
            [
                uint256(0x0c3a8c155f2d6af9b82ac4c221dff5376f0671d1d6adf05b94035c943ebd5861),
                uint256(0x1da6c5cda76249759c0ac50b018ebb12a1698ba60e18cfb7b37bd963ebc71b4d)
            ],
            [
                uint256(0x0f293c12a2cf4398b497fb0c50097bd8eaa47fc141e6e80b5069d7f3356d556b),
                uint256(0x24ba9062694da2367fd6de2cf73f8adc2bc653b1b69ba45189e2ef6b7ec23ea1)
            ]
        ];
        uint256[2][3] memory ic = [
            [
                uint256(0x1c651623a6eac8e101cf0d31c34b30e9d488f48ac5509e8601ef042d1eb9ba81),
                uint256(0x1b7ee1daf04160225b71e4a9850146b804068ad1783707af0890eb181d2a51db)
            ],
            [
                uint256(0x1a1e85115e4f792194699253da78a2e467c031a838963121f22b6a0008192c89),
                uint256(0x075cdeb27c5d8fdc892e9b2a68ea8e9109d903e45391015d3275c4158c9514b2)
            ],
            [
                uint256(0x04ed974301cb8e21999f0ab1a55fd305b25a3fa5af67f9f004031cd21aa4c2e0),
                uint256(0x178868693c3364e06e489b4a350503675e53e5aea9ce0ac870448a6be773df5b)
            ]
        ];
        groth16.setVerifyingKey(alpha1, beta2, gamma2, delta2, ic);
    }

    function _realBn254Proof() internal pure returns (bytes memory proofEnvelope, bytes32[] memory publicInputs) {
        // Testemunha real w1=6, w2=7 => x0=42, x1=13
        uint256[2] memory a = [
            uint256(0x2e0f2a7c9f857bab1b37c825bb527256451ad7936661b2f677a8f9e39e30cc49),
            uint256(0x02994d7ea4284dcf414289e83644d3972006b21a371b036e4dca932bce41b9b2)
        ];
        uint256[2][2] memory b = [
            [
                uint256(0x2207bd22134f9e5c4f312daa5b61f996f8fc8c23f54bf5537cb1164cef78cefc),
                uint256(0x23807507394e7961854e5e3b8269496dc0d9629290db214de269fa2c4beec3f3)
            ],
            [
                uint256(0x15988a8aa19d8fe521d893b8f5f6467f1332bb9bb83583a1507fc68ef9fb35dc),
                uint256(0x19cb1f3974399d14ae82e96f973505318a03440ac860d2b85e17fdfc3a5ab0a2)
            ]
        ];
        uint256[2] memory c = [
            uint256(0x17f4d71e211482c506f92c5837c61d79f82632bc2bd826018b550f3b00ad2244),
            uint256(0x17447e642df592a7531588a09ddee50290d1ee8d562049ba76f05df480a20449)
        ];
        proofEnvelope = abi.encode(a, b, c);
        publicInputs = new bytes32[](2);
        publicInputs[0] = bytes32(uint256(42));
        publicInputs[1] = bytes32(uint256(13));
    }

    function _realBls12381Vk() internal pure returns (Bls12381VerifierAdapter.VerifyingKey memory vk) {
        vk.alpha = [
            uint256(0x0439adfe7a9e001345a3ecb4d8158ee3),
            uint256(0x096493b47d2cc6ecb0ce8c248695ec01120ae112e8d3e6c82db42f960b319c5b),
            uint256(0x03cd9dd8d9c3b930a0910ef07e04c76e),
            uint256(0x30ebaa9e7b677e6f71281113529bfa8457fd396ba164303194a886aed5e80d6d)
        ];
        vk.beta = [
            uint256(0x045063cd7af9986aa4c701adf099f393),
            uint256(0x965369828a087a8d8f700921465ebf0bf6a0af99e5006a00c338f4cc258166da),
            uint256(0x146c8cd5abebf4ec1893ad47f8ec646a),
            uint256(0xc8d7cbe2434b8ad7c871d078e5e921b463803be86368e75829ab31afb362031f),
            uint256(0x0af5b220bc19d8b04e4bd6a6d83abf25),
            uint256(0xdae51749f4cb74d2fdada844a169a6562d7ca904b1680c530647f3460168ebc6),
            uint256(0x0ba57d6b029ffd455f9ae5cae4d3ec19),
            uint256(0x02db1952a2c8f3e04a1f298f9d3a620a4e2630283ec45315bc5485e6cb1139dc)
        ];
        vk.gamma = [
            uint256(0x155e5747bce6f1ed9151449b648371d1),
            uint256(0x86e6aa529be6cd4563697acccdd8f1fad627694ac5a5eade57ce504a487ab17e),
            uint256(0x013550a263f2fcf99679442bc8925ebb),
            uint256(0xa4726beaf54cc8c5f5cd8088fd9ba8180ac451f837322869f0a0a6e767ac21db),
            uint256(0x126abd305671febd47ca9062b693c96b),
            uint256(0xe1361630bf8718bc5534189d183ba8daeeaf9fec677ea2b0147d3ffe079e85d3),
            uint256(0x01f58705e023df625a753882e28d8c02),
            uint256(0x68d8ea1cc670fbb39ab11d766f467faca3b266a60fbbde81a2d3c5f73494bdbe)
        ];
        vk.delta = [
            uint256(0x1686e4213b82c8bafbd51aac415dd57f),
            uint256(0x627ee9500ee981c09e14e2a68520dcda99eb240508f6340049170dc34e78adb1),
            uint256(0x0e2ff4bc07210591d2b0590d00b53c0a),
            uint256(0xc5871ec76e9da267f31fee2cd811955eba3a66429ac15bcdd1b2ba6f0b2eb071),
            uint256(0x0062c1d773ecd26d66d8519915a41dff),
            uint256(0x9016feb4e0fd9df2d6acd0636a5390151e3eecb26275b8c72001f7ab8d70dfc1),
            uint256(0x0978ac01f16d5077b1bd90d74f6ea66f),
            uint256(0xe1e6c45594237ba4f1cdbba9b777dad47ddf5915bc82c736d1d7d99bd03d016d)
        ];
        vk.ic = new uint256[4][](3);
        vk.ic[0] = [
            uint256(0x058c0d85e963b36dc8929d0a7a18c066),
            uint256(0xb9a726c0a292fec25c6084a41b6eab5332518a8cc6fa6a28f9f117514e5b72c1),
            uint256(0x060f6d318f4e0a9c0dd793e7c19c8eb1),
            uint256(0x63d1dc526bbe627521ab8acfd5aa3208697bbf098a63d1e9c129e554a79ea058)
        ];
        vk.ic[1] = [
            uint256(0x0cf959e07ac0a2bc47d34d491877bca9),
            uint256(0x9fdb8e2cdf65f580db8ddfde945b5886155eeacc2d7e0f6db827fee3c006e192),
            uint256(0x19523a41331f5bda48990b430993b25f),
            uint256(0xa59593a35fcc710578a5a7e115084808358302b75b9109a945c52cf9efd744f7)
        ];
        vk.ic[2] = [
            uint256(0x044219d3f7d326be573f71291f4ae813),
            uint256(0x1241b47c336e19cd67116a7b540f5e04482f363f018e5501b71b480f7106f9ba),
            uint256(0x0e6d1dc9ff6a5818854e3ff2c07f252e),
            uint256(0x027e271b338fb443bdabf7119068ff3ad8775fb07a9542a9faef1f0191a7ac83)
        ];
    }

    function _realBls12381Proof() internal pure returns (bytes memory proofEnvelope, bytes32[] memory publicInputs) {
        // Testemunha real w1=7, w2=11 => x0=77, x1=18
        uint256[4] memory proofA = [
            uint256(0x03b88d16d7b4a1a786ccee6829d17a1e),
            uint256(0xb4c2c0a69c2324516e846fb1a536ccc498b56c8c297f3279ee1524bec9b15859),
            uint256(0x17b9f3465501f14b22c1ac07285c0717),
            uint256(0xc654932fa443a37d30265f359fe59a5813067db421aa9ed8e2b80ba1a0626e3e)
        ];
        uint256[8] memory proofB = [
            uint256(0x0759183ae92c6dcc47ec6441eed47177),
            uint256(0xa62e89616c8872200bee3962601a03ea754fe0ae02001422463dcaff9fc840dc),
            uint256(0x0083df1343a09f585cbf751913a33ea9),
            uint256(0x06340f6865a5f3f32bd1a50d8faf3de22873c738c07dab8a32a0714ac663f94c),
            uint256(0x110a0248bea080ef516e5d476c6f30a5),
            uint256(0x572e8a9099a1ced8e9b9e52c213a4e45df8c4ba6c538f303a54a77f30c4d8ac5),
            uint256(0x1443a51f4149ab1dfd3bedceb1a3f8cb),
            uint256(0x4a50b04ee382d168afad66c6eb04fba07fedc036dfe41d479440a1fdb9400b72)
        ];
        uint256[4] memory proofC = [
            uint256(0x0405970e9253b2a34e2f6b8eaac5ae9b),
            uint256(0xacf51560c9b195b996c641960a6344316ef7b490e26d99945186ce3eed64a4a7),
            uint256(0x06428d33c06c3e54d4187c951722e559),
            uint256(0x099cdaec139a46b402942f8979402946bdaf4c1c5d9f5869536c87345732118d)
        ];
        proofEnvelope = abi.encode(BLS_IMAGE_ID, proofA, proofB, proofC);
        publicInputs = new bytes32[](2);
        publicInputs[0] = bytes32(uint256(77));
        publicInputs[1] = bytes32(uint256(18));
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
    // Fase 1: Verificador BN254 Groth16 (VK fixada + pré-compilados 0x06/0x07/0x08)
    // -------------------------------------------------------------------------

    function test_phase1_bn254_router_verifies_real_groth16_and_rejects_forgery() public view {
        (bytes memory proofEnvelope, bytes32[] memory publicInputs) = _realBn254Proof();

        uint256 gasBefore = gasleft();
        (bool ok, bytes32 reason) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, proofEnvelope, publicInputs);
        uint256 gasUsed = gasBefore - gasleft();

        assertTrue(ok, "prova Groth16 BN254 real deve passar no pre-compilado 0x08");
        assertEq(reason, ReasonCodes.APPROVED);
        assertLt(gasUsed, 300_000, "verificacao BN254 excedeu envelope de gas");

        // Adulteracao de 1 bit no envelope deve falhar fechado.
        bytes memory tampered = abi.encodePacked(proofEnvelope);
        tampered[31] ^= 0x01;
        (bool okTampered, bytes32 reasonTampered) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, tampered, publicInputs);
        assertFalse(okTampered);
        assertEq(reasonTampered, ReasonCodes.REJECTED_INVALID_PROOF);

        // Entradas publicas alteradas devem falhar fechado.
        bytes32[] memory alteredInputs = new bytes32[](2);
        alteredInputs[0] = bytes32(uint256(43));
        alteredInputs[1] = bytes32(uint256(13));
        (bool okAltered, bytes32 reasonAltered) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, proofEnvelope, alteredInputs);
        assertFalse(okAltered);
        assertEq(reasonAltered, ReasonCodes.REJECTED_INVALID_PROOF);

        // Esquema desconhecido deve falhar fechado com REJECTED_UNSUPPORTED_PROOF_SCHEME.
        (bool okUnknown, bytes32 reasonUnknown) =
            router.verifyProofEnvelope(keccak256("UNKNOWN_SCHEME"), proofEnvelope, publicInputs);
        assertFalse(okUnknown);
        assertEq(reasonUnknown, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
    }

    // -------------------------------------------------------------------------
    // Fase 2: Validação estrita do construtor e pareamento real BLS12-381 (EIP-2537)
    // -------------------------------------------------------------------------

    function test_bls12381_constructor_rejects_identity_out_of_curve_and_degenerate_vks() public {
        // 1. Ponto identidade em alpha deve reverter.
        Bls12381VerifierAdapter.VerifyingKey memory zeroAlpha = _realBls12381Vk();
        zeroAlpha.alpha = [uint256(0), 0, 0, 0];
        vm.expectRevert(Bls12381VerifierAdapter.InvalidVerifyingKey.selector);
        new Bls12381VerifierAdapter(BLS_IMAGE_ID, zeroAlpha);

        // 2. Ponto fora da curva em G1 (IC[1]) deve reverter.
        Bls12381VerifierAdapter.VerifyingKey memory badIc = _realBls12381Vk();
        badIc.ic[1][3] ^= 1;
        vm.expectRevert(Bls12381VerifierAdapter.InvalidVerifyingKey.selector);
        new Bls12381VerifierAdapter(BLS_IMAGE_ID, badIc);

        // 3. Ponto fora da curva em G2 (beta) deve reverter.
        Bls12381VerifierAdapter.VerifyingKey memory badBeta = _realBls12381Vk();
        badBeta.beta[7] ^= 1;
        vm.expectRevert(Bls12381VerifierAdapter.InvalidVerifyingKey.selector);
        new Bls12381VerifierAdapter(BLS_IMAGE_ID, badBeta);

        // 4. VK degenerada (beta == gamma) deve reverter.
        Bls12381VerifierAdapter.VerifyingKey memory degenerate = _realBls12381Vk();
        degenerate.gamma = degenerate.beta;
        vm.expectRevert(Bls12381VerifierAdapter.InvalidVerifyingKey.selector);
        new Bls12381VerifierAdapter(BLS_IMAGE_ID, degenerate);
    }

    function test_bls12381_verifies_real_proof_within_gas_envelope_and_rejects_forgeries() public view {
        (bytes memory proofEnvelope, bytes32[] memory publicInputs) = _realBls12381Proof();

        uint256 gasBefore = gasleft();
        (bool ok, bytes32 reason) =
            blsAdapter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, proofEnvelope, publicInputs);
        uint256 gasUsed = gasBefore - gasleft();

        assertTrue(ok, "prova Groth16 BLS12-381 real deve passar nos pre-compilados EIP-2537");
        assertEq(reason, ReasonCodes.APPROVED);
        assertLt(gasUsed, 420_000, "verificacao BLS12-381 excedeu envelope de 420000 gas");

        // 1. Payload identidade (A=0, B=0, C=0) deve falhar fechado com REJECTED_INVALID_PROOF.
        uint256[4] memory zeroG1;
        uint256[8] memory zeroG2;
        bytes memory identityEnvelope = abi.encode(BLS_IMAGE_ID, zeroG1, zeroG2, zeroG1);
        (bool okId, bytes32 reasonId) =
            blsAdapter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, identityEnvelope, publicInputs);
        assertFalse(okId);
        assertEq(reasonId, ReasonCodes.REJECTED_INVALID_PROOF);

        // 2. Entradas publicas divergentes devem falhar fechado.
        bytes32[] memory wrongInputs = new bytes32[](2);
        wrongInputs[0] = bytes32(uint256(78));
        wrongInputs[1] = bytes32(uint256(18));
        (bool okWrong, bytes32 reasonWrong) =
            blsAdapter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, proofEnvelope, wrongInputs);
        assertFalse(okWrong);
        assertEq(reasonWrong, ReasonCodes.REJECTED_INVALID_PROOF);

        // 3. Entrada publica >= modulo escalar F_r da BLS12-381 deve falhar fechado.
        bytes32[] memory overflowInputs = new bytes32[](2);
        overflowInputs[0] = bytes32(blsAdapter.BLS12_381_SCALAR_FIELD());
        overflowInputs[1] = bytes32(uint256(18));
        (bool okOverflow, bytes32 reasonOverflow) =
            blsAdapter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, proofEnvelope, overflowInputs);
        assertFalse(okOverflow);
        assertEq(reasonOverflow, ReasonCodes.REJECTED_INVALID_PROOF);

        // 4. Envelope com 1 bit adulterado deve falhar fechado.
        bytes memory tampered = abi.encodePacked(proofEnvelope);
        tampered[63] ^= 0x01;
        (bool okTampered, bytes32 reasonTampered) =
            blsAdapter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, tampered, publicInputs);
        assertFalse(okTampered);
        assertEq(reasonTampered, ReasonCodes.REJECTED_INVALID_PROOF);
    }

    // -------------------------------------------------------------------------
    // Fase 3: PQ STARK fail-closed + remoção no roteador e revogação no registro
    // -------------------------------------------------------------------------

    function test_pq_stark_fails_closed_and_governance_removes_and_revokes_it() public {
        bytes32[] memory inputs = new bytes32[](2);
        inputs[0] = bytes32(uint256(77));
        inputs[1] = bytes32(uint256(18));

        // 1. PqStarkVerifierAdapter falha fechado para toda e qualquer chamada.
        (bool okDirect, bytes32 reasonDirect) =
            pqAdapter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, bytes("forged-pq-payload"), inputs);
        assertFalse(okDirect);
        assertEq(reasonDirect, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        // 2. Mesmo se previamente registrado, roteador falha fechado; governança remove e revoga.
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));
        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.bindModelProofScheme(MODEL_PQ, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);

        (bool okViaRouter, bytes32 reasonViaRouter) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, bytes("forged-pq-payload"), inputs);
        assertFalse(okViaRouter);
        assertEq(reasonViaRouter, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        // Governança remove do ProofSchemeRouter e revoga no ModelRegistry.
        router.removeSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);
        registry.revokeProofScheme(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);

        assertEq(router.resolveSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH), address(0));
        (bool active, bytes32 policyReason,) = registry.evaluateProofScheme(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);
        assertFalse(active);
        assertEq(policyReason, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);

        // Submissão via ActionGate com PQ STARK + TEE válido é rejeitada.
        (bytes memory sigPq, bytes32 msgPq) = _signAction(MODEL_PQ, 1);
        bytes memory pqPayload = bytes("self-signed-pq-seal");
        bytes memory pqTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgPq, keccak256(pqPayload), uint64(block.timestamp)
        );
        ActionGate.GateResult memory pqRes = gate.executeHighValueAction(
            ActionGate.HighValueActionRequest({
                proposalHash: PROPOSAL_HASH,
                modelId: MODEL_PQ,
                nonce: 1,
                prompt: PROMPT,
                signature: sigPq,
                pubkey: abi.encodePacked(signer),
                signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
                proofSchemeId: ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH,
                proofEnvelope: pqPayload,
                proofPublicInputs: inputs,
                teeAttestation: pqTee
            })
        );
        assertFalse(pqRes.approved);
        assertEq(pqRes.reasonCode, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);
    }

    // -------------------------------------------------------------------------
    // Fase 4: Co-atestação obrigatória ZK + TEE e cutover BN254 -> BLS12-381
    // -------------------------------------------------------------------------

    function test_action_gate_dual_factor_and_staged_cutover_to_bls12_381() public {
        // 1. BN254 real + TEE aprova; sem TEE falha; prova adulterada falha.
        (bytes memory sigBn, bytes32 msgBn) = _signAction(MODEL_BN254, 1);
        (bytes memory bnEnvelope, bytes32[] memory bnInputs) = _realBn254Proof();
        bytes memory bnTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, msgBn, keccak256(bnEnvelope), uint64(block.timestamp)
        );

        ActionGate.GateResult memory noTeeRes = gate.executeHighValueAction(
            ActionGate.HighValueActionRequest({
                proposalHash: PROPOSAL_HASH,
                modelId: MODEL_BN254,
                nonce: 1,
                prompt: PROMPT,
                signature: sigBn,
                pubkey: abi.encodePacked(signer),
                signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
                proofSchemeId: ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
                proofEnvelope: bnEnvelope,
                proofPublicInputs: bnInputs,
                teeAttestation: ""
            })
        );
        assertFalse(noTeeRes.approved);
        assertEq(noTeeRes.reasonCode, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION);

        ActionGate.GateResult memory okBnRes = gate.executeHighValueAction(
            ActionGate.HighValueActionRequest({
                proposalHash: PROPOSAL_HASH,
                modelId: MODEL_BN254,
                nonce: 1,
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
        assertTrue(okBnRes.approved);
        assertEq(okBnRes.reasonCode, ReasonCodes.APPROVED);

        // 2. Cutover para BLS12-381 + depreciação de BN254.
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(blsAdapter));
        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.bindModelProofScheme(MODEL_BLS12, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16);
        registry.deprecateProofScheme(ReasonCodes.PROOF_SCHEME_BN254_GROTH16);

        // 3. BLS12-381 real + TEE aprova no ActionGate.
        (bytes memory sigBls, bytes32 msgBls) = _signAction(MODEL_BLS12, 2);
        (bytes memory blsEnvelope, bytes32[] memory blsInputs) = _realBls12381Proof();
        bytes memory blsTee = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, msgBls, keccak256(blsEnvelope), uint64(block.timestamp)
        );

        ActionGate.GateResult memory okBlsRes = gate.executeHighValueAction(
            ActionGate.HighValueActionRequest({
                proposalHash: PROPOSAL_HASH,
                modelId: MODEL_BLS12,
                nonce: 2,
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
        assertTrue(okBlsRes.approved);
        assertEq(okBlsRes.reasonCode, ReasonCodes.APPROVED);

        // 4. BN254 depreciado falha fechado preservando histórico em ModelRegistry.resolve().
        (bytes memory sigBn2, bytes32 msgBn2) = _signAction(MODEL_BN254, 3);
        bytes memory bnTee2 = _makeTeeAttestation(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, msgBn2, keccak256(bnEnvelope), uint64(block.timestamp)
        );
        ActionGate.GateResult memory depRes = gate.executeHighValueAction(
            ActionGate.HighValueActionRequest({
                proposalHash: PROPOSAL_HASH,
                modelId: MODEL_BN254,
                nonce: 3,
                prompt: PROMPT,
                signature: sigBn2,
                pubkey: abi.encodePacked(signer),
                signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
                proofSchemeId: ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
                proofEnvelope: bnEnvelope,
                proofPublicInputs: bnInputs,
                teeAttestation: bnTee2
            })
        );
        assertFalse(depRes.approved);
        assertEq(depRes.reasonCode, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);
        assertEq(registry.resolve(MODEL_BN254), address(modelBn254));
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

    // -------------------------------------------------------------------------
    // Fail-closed: envelopes forjados BLS12-381 e PQ STARK rejeitados nos consumidores
    // -------------------------------------------------------------------------

    /// @notice Garante que envelopes forjados para BLS12-381 (rejeição criptográfica com VK fixada)
    ///         e PQ STARK (fail-closed incondicional) são rejeitados em `ActionGate` e `ArkheValidityBridge`.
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

        // 1. Envelope BLS12-381 adulterado deve ser rejeitado com REJECTED_INVALID_PROOF em ActionGate.
        (bytes memory sigBls, bytes32 msgBls) = _signAction(MODEL_BLS12, 101);
        (bytes memory validBlsEnvelope, bytes32[] memory blsInputs) = _realBls12381Proof();
        bytes memory forgedBlsEnvelope = abi.encodePacked(validBlsEnvelope);
        forgedBlsEnvelope[63] ^= 0x01;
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

        // 2. Envelope PQ STARK forjado deve ser rejeitado com REJECTED_UNSUPPORTED_PROOF_SCHEME em ActionGate.
        (bytes memory sigPq, bytes32 msgPq) = _signAction(MODEL_PQ, 102);
        bytes32[] memory pqInputs = new bytes32[](2);
        pqInputs[0] = keccak256("forged-pq-state-root");
        pqInputs[1] = bytes32(uint256(102));
        bytes memory forgedPqEnvelope = bytes("forged-pq-stark-envelope");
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
            abi.encodeWithSelector(
                ArkheValidityBridge.SettlementRejected.selector, ReasonCodes.REJECTED_INVALID_PROOF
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

    /// @notice Garante no ponto de costura (seam) que `PqStarkVerifierAdapter` retorna incondicionalmente
    ///         `(false, REJECTED_UNSUPPORTED_PROOF_SCHEME)` para quaisquer entradas.
    function test_pq_stark_adapter_returns_unsupported_scheme_unconditionally() public view {
        bytes32[] memory inputs = new bytes32[](2);
        inputs[0] = keccak256("seam-state-root");
        inputs[1] = bytes32(uint256(7));
        bytes32[] memory emptyInputs = new bytes32[](0);
        bytes memory forgedPq = bytes("forged-pq-stark-envelope");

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

        (bytes memory blsEnvelope, bytes32[] memory blsInputs) = _realBls12381Proof();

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
