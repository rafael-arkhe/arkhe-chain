// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ArkheValidityBridge, IProofSchemeVerifier} from "@root-contracts/ArkheValidityBridge.sol";
import {Groth16Verifier} from "@root-contracts/Groth16Verifier.sol";
import {WavsSgxTeeVerifier} from "../src/WavsSgxTeeVerifier.sol";
import {AutomataDcapQuoteAdapter} from "../src/AutomataDcapQuoteAdapter.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {Bn254Groth16Adapter} from "../src/Bn254Groth16Adapter.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ProofSchemeRouter} from "../src/ProofSchemeRouter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {MockAutomataDcapAttestation} from "./mocks/MockAutomataDcapAttestation.sol";
import {MockDcapQuoteVerifier} from "./mocks/MockDcapQuoteVerifier.sol";
import {SafetyPlaneStub, SeamS7Stub} from "./mocks/SafetyPlaneStub.sol";

/// @title DualFactorBn254TeeTest
/// @notice Suíte end-to-end Foundry validando:
///         1. Verificador real BN254 Groth16 com pré-compilados EVM (0x06, 0x07, 0x08);
///         2. Verificador on-chain TEE WAVS/SGX (medições fixadas, TTL, TCB, quórum low-s);
///         3. Liquidação duplo fator obrigatória em `ArkheValidityBridge`;
///         4. Ciclo de vida e rotação de `proofSchemeId` em `ModelRegistry` preservando `resolve()` para `replay()`;
///         5. Verificação simultânea BN254 + TEE e ordem M1 em `ActionGate`.
contract DualFactorBn254TeeTest is Test {
    uint256 private constant BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 private constant INV_TAU_DELTA = 0x111457ec4f7aed3be6b2eb6d971e97a8688aca73eeb9eb7e906dde3436969697;

    uint256 private constant AGENT_PK = 0xA11CE;
    uint256 private constant WAVS_PK_1 = 0x11111111;
    uint256 private constant WAVS_PK_2 = 0x22222222;
    uint256 private constant ROGUE_PK = 0x99999999;

    bytes32 private constant GATE_VERSION = keccak256("agievm-stage3-bn254-tee-v1");
    bytes32 private constant POLICY_ID = keccak256("policy-high-value-dual-factor");
    bytes32 private constant MODEL_ID_HV = keccak256("model-high-value-bn254-tee-v1");
    bytes32 private constant MODEL_ID_V2 = keccak256("model-high-value-v2");
    bytes32 private constant PROPOSAL_HASH = keccak256("high-value-proposal-001");
    bytes private constant PROMPT = bytes("executar liquidacao de alto valor");
    bytes private constant DEFAULT_REPLY = bytes("ok-duplo-fator");
    bytes32 private constant FIXED_SEED = keccak256("seed-duplo-fator");

    bytes32 private constant PINNED_MR_ENCLAVE = bytes32(uint256(0xaaaa));
    bytes32 private constant PINNED_MR_SIGNER = bytes32(uint256(0xbbbb));
    bytes32 private constant UNPINNED_MR_ENCLAVE = bytes32(uint256(0xcccc));
    bytes32 private constant TCB_UP_TO_DATE = keccak256("UpToDate");
    bytes32 private constant TCB_REVOKED = keccak256("Revoked");
    bytes32 private constant DEFAULT_WORKLOAD_ID = keccak256("agievm-dual-factor-workload-v1");
    bytes private constant DEFAULT_DCAP_QUOTE = hex"03000200000000000102030405060708";

    Groth16Verifier private zkVerifier;
    WavsSgxTeeVerifier private teeVerifier;
    MockDcapQuoteVerifier private defaultDcapVerifier;
    ArkheValidityBridge private bridge;

    SafetyPlaneStub private safetyPlane;
    ECDSAVerifier private sigVerifier;
    ModelRegistry private registry;
    MockChatModel private mockModel;
    ActionGate private gate;

    address private agentSigner;
    address private wavs1;
    address private wavs2;

    function setUp() public {
        vm.warp(1_797_156_960);

        agentSigner = vm.addr(AGENT_PK);
        wavs1 = vm.addr(WAVS_PK_1);
        wavs2 = vm.addr(WAVS_PK_2);

        zkVerifier = new Groth16Verifier(address(this));
        _configureDeterministicVk();

        teeVerifier = new WavsSgxTeeVerifier(address(this), 3600);
        defaultDcapVerifier = new MockDcapQuoteVerifier(true, TCB_UP_TO_DATE);
        teeVerifier.setDcapQuoteVerifier(address(defaultDcapVerifier), true);
        teeVerifier.setQuorumThreshold(2);
        teeVerifier.setPinnedMeasurement(PINNED_MR_ENCLAVE, PINNED_MR_SIGNER, true);
        teeVerifier.setWavsSigner(wavs1, true);
        teeVerifier.setWavsSigner(wavs2, true);

        bridge = new ArkheValidityBridge(address(this));
        bridge.setVerifier(address(zkVerifier));
        bridge.setTeeVerifier(address(teeVerifier));

        safetyPlane = new SafetyPlaneStub();
        sigVerifier = new ECDSAVerifier();
        registry = new ModelRegistry();
        registry.registerProofScheme(ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1, true);

        mockModel = new MockChatModel("high-value-model", DEFAULT_REPLY, keccak256("salt"));
        mockModel.setFixedSeed(true, FIXED_SEED);
        registry.setModelWithScheme(MODEL_ID_HV, address(mockModel), ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1);

        gate = new ActionGate(safetyPlane, sigVerifier, registry, GATE_VERSION, POLICY_ID);
        gate.setSeamS7(new SeamS7Stub());
        gate.setDualFactorVerifiers(address(zkVerifier), address(teeVerifier));
    }

    function _configureDeterministicVk() internal {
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

        zkVerifier.setVerifyingKey(alpha1, beta2, gamma2, delta2, ic);
    }

    /// @dev Gera uma prova BN254 Groth16 matematicamente válida para quaisquer `(in0, in1)` mod r.
    function _makeValidProof(uint256 in0, uint256 in1)
        internal
        view
        returns (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c)
    {
        a = [
            uint256(0x24f253a56d4badbe5f105ae102f14cf23ecb3a3892640ed1edb49c9d9e45d063),
            uint256(0x1392ab50e020ade3c6069f16bf09d1ac4ebe686a3063ce392a0ea2b7ec03f6b1)
        ];
        b = [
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
        uint256 cScalar = mulmod(diff, INV_TAU_DELTA, BN254_R);

        // Calcula C = cScalar * G1_GEN(1, 2) via pré-compilado EVM 0x07 (ecMul).
        uint256[3] memory mulIn = [uint256(1), uint256(2), cScalar];
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x07, mulIn, 0x60, c, 0x40)
        }
        require(ok, "ecMul failed");
    }

    function _makeTeeAttestation(
        bytes32 digest,
        bytes32 mrEnclave,
        bytes32 mrSigner,
        uint64 fetchedAt,
        bytes32 tcbStatusHash,
        uint256 pk1,
        uint256 pk2
    ) internal view returns (bytes memory) {
        bytes32 rdHead = keccak256(abi.encodePacked("ARKHE-TEE", digest));
        bytes memory reportData = abi.encodePacked(rdHead, bytes32(0));
        return _makeTeeAttestationCustom(
            digest, reportData, mrEnclave, mrSigner, fetchedAt, tcbStatusHash, pk1, pk2, DEFAULT_DCAP_QUOTE
        );
    }

    function _makeTeeAttestationCustom(
        bytes32 digest,
        bytes memory reportData,
        bytes32 mrEnclave,
        bytes32 mrSigner,
        uint64 fetchedAt,
        bytes32 tcbStatusHash,
        uint256 pk1,
        uint256 pk2,
        bytes memory rawDcapQuote
    ) internal view returns (bytes memory) {
        bytes32 signingDigest = teeVerifier.computeAttestationDigest(
            digest, reportData, mrEnclave, mrSigner, fetchedAt, tcbStatusHash
        );

        bytes[] memory sigs = new bytes[](2);
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(pk1, signingDigest);
        sigs[0] = abi.encodePacked(r1, s1, v1);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(pk2, signingDigest);
        sigs[1] = abi.encodePacked(r2, s2, v2);

        return abi.encode(
            WavsSgxTeeVerifier.TeeAttestationPayload({
                digest: digest,
                reportData: reportData,
                mrEnclave: mrEnclave,
                mrSigner: mrSigner,
                collateralFetchedAt: fetchedAt,
                tcbStatusHash: tcbStatusHash,
                signatures: sigs,
                rawDcapQuote: rawDcapQuote
            })
        );
    }

    function _signAction(uint256 pk, bytes32 proposalHash, bytes32 modelId, uint256 nonce, bytes memory prompt)
        internal
        view
        returns (bytes memory sig, bytes32 msgHash)
    {
        msgHash = gate.computeMessageHash(
            proposalHash, modelId, nonce, prompt, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, msgHash);
        sig = abi.encodePacked(r, s, v);
    }

    /// 1. Groth16Verifier aceita prova BN254 válida e rejeita 1-bit flip em prova ou entrada pública.
    function test_groth16_bn254_accepts_valid_and_rejects_1bit_tampering() public view {
        uint256[2] memory inputs = [uint256(0x123456789abcdef0), uint256(42)];
        (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = _makeValidProof(inputs[0], inputs[1]);

        assertTrue(zkVerifier.verifyProof(a, b, c, inputs));

        // 1-bit flip em A.x
        uint256[2] memory badA = [a[0] ^ 1, a[1]];
        assertFalse(zkVerifier.verifyProof(badA, b, c, inputs));

        // 1-bit flip em entrada pública
        uint256[2] memory badInputs = [inputs[0], inputs[1] ^ 1];
        assertFalse(zkVerifier.verifyProof(a, b, c, badInputs));
    }

    /// 2. Groth16Verifier sem VK configurada falha fechado.
    function test_groth16_unconfigured_vk_fails_closed() public {
        Groth16Verifier fresh = new Groth16Verifier(address(this));
        uint256[2] memory inputs = [uint256(1), uint256(2)];
        (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = _makeValidProof(inputs[0], inputs[1]);
        assertFalse(fresh.verifyProof(a, b, c, inputs));
    }

    /// 3. ArkheValidityBridge exige BN254 + TEE simultâneos e rejeita fator único, colateral expirado,
    ///    medição não fixada e esquema depreciado.
    function test_validity_bridge_dual_factor_and_scheme_deprecation() public {
        uint256 blockNum = 100;
        bytes32 stateRoot = keccak256("state-root-block-100");
        bytes32 schemeId = bridge.PROOF_SCHEME_BN254_GROTH16_TEE_V1();
        uint256[2] memory inputs = [uint256(stateRoot) % BN254_R, blockNum];
        (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = _makeValidProof(inputs[0], inputs[1]);

        bytes32 settlementDigest = bridge.computeSettlementDigest(blockNum, stateRoot, schemeId);
        bytes memory validTee = _makeTeeAttestation(
            settlementDigest,
            PINNED_MR_ENCLAVE,
            PINNED_MR_SIGNER,
            uint64(block.timestamp - 60),
            TCB_UP_TO_DATE,
            WAVS_PK_1,
            WAVS_PK_2
        );

        // Sem TEE -> MissingTeeAttestation
        vm.expectRevert(ArkheValidityBridge.MissingTeeAttestation.selector);
        bridge.settleBlockWithProof(blockNum, stateRoot, schemeId, a, b, c, inputs, "");

        // Colateral TEE expirado (> 3600s) -> InvalidTeeAttestation
        bytes memory staleTee = _makeTeeAttestation(
            settlementDigest,
            PINNED_MR_ENCLAVE,
            PINNED_MR_SIGNER,
            uint64(block.timestamp - 7200),
            TCB_UP_TO_DATE,
            WAVS_PK_1,
            WAVS_PK_2
        );
        vm.expectRevert(ArkheValidityBridge.InvalidTeeAttestation.selector);
        bridge.settleBlockWithProof(blockNum, stateRoot, schemeId, a, b, c, inputs, staleTee);

        // Medição de enclave não fixada -> InvalidTeeAttestation
        bytes memory unpinnedTee = _makeTeeAttestation(
            settlementDigest,
            UNPINNED_MR_ENCLAVE,
            PINNED_MR_SIGNER,
            uint64(block.timestamp - 60),
            TCB_UP_TO_DATE,
            WAVS_PK_1,
            WAVS_PK_2
        );
        vm.expectRevert(ArkheValidityBridge.InvalidTeeAttestation.selector);
        bridge.settleBlockWithProof(blockNum, stateRoot, schemeId, a, b, c, inputs, unpinnedTee);

        // Prova BN254 forjada mesmo com TEE válido -> InvalidValidityProof
        uint256[2] memory badA = [a[0] ^ 1, a[1]];
        vm.expectRevert(ArkheValidityBridge.InvalidValidityProof.selector);
        bridge.settleBlockWithProof(blockNum, stateRoot, schemeId, badA, b, c, inputs, validTee);

        // Ambos válidos simultaneamente -> liquidação aprovada
        bridge.settleBlockWithProof(blockNum, stateRoot, schemeId, a, b, c, inputs, validTee);
        assertEq(bridge.settledBlocks(blockNum), stateRoot);

        // Esquema não-BN254 ativo (ex.: BLS12-381) não pode liquidar pela entrada legada BN254.
        bridge.registerProofScheme(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16);
        bytes32 blsDigest =
            bridge.computeSettlementDigest(blockNum + 1, stateRoot, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16);
        bytes memory blsTee = _makeTeeAttestation(
            blsDigest,
            PINNED_MR_ENCLAVE,
            PINNED_MR_SIGNER,
            uint64(block.timestamp - 60),
            TCB_UP_TO_DATE,
            WAVS_PK_1,
            WAVS_PK_2
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                ArkheValidityBridge.SettlementRejected.selector, bridge.REJECTED_UNSUPPORTED_PROOF_SCHEME()
            )
        );
        bridge.settleBlockWithProof(
            blockNum + 1, stateRoot, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, a, b, c, inputs, blsTee
        );

        // Depreciação de esquema sob governança bloqueia liquidações futuras
        bridge.deprecateProofScheme(schemeId);
        uint256 blockNum2 = 101;
        bytes32 stateRoot2 = keccak256("state-root-block-101");
        uint256[2] memory inputs2 = [uint256(stateRoot2) % BN254_R, blockNum2];
        (uint256[2] memory a2, uint256[2][2] memory b2, uint256[2] memory c2) = _makeValidProof(inputs2[0], inputs2[1]);
        bytes32 digest2 = bridge.computeSettlementDigest(blockNum2, stateRoot2, schemeId);
        bytes memory tee2 = _makeTeeAttestation(
            digest2,
            PINNED_MR_ENCLAVE,
            PINNED_MR_SIGNER,
            uint64(block.timestamp - 60),
            TCB_UP_TO_DATE,
            WAVS_PK_1,
            WAVS_PK_2
        );

        vm.expectRevert(
            abi.encodeWithSelector(
                ArkheValidityBridge.DeprecatedProofScheme.selector, schemeId, bridge.REJECTED_DEPRECATED_PROOF_SCHEME()
            )
        );
        bridge.settleBlockWithProof(blockNum2, stateRoot2, schemeId, a2, b2, c2, inputs2, tee2);

        // Revogação também permanece bloqueada fail-closed com REJECTED_DEPRECATED_PROOF_SCHEME.
        bridge.revokeProofScheme(schemeId);
        vm.expectRevert(
            abi.encodeWithSelector(
                ArkheValidityBridge.DeprecatedProofScheme.selector, schemeId, bridge.REJECTED_DEPRECATED_PROOF_SCHEME()
            )
        );
        bridge.settleBlockWithProof(blockNum2, stateRoot2, schemeId, a2, b2, c2, inputs2, tee2);
    }

    function _buildDualFactorRequestV2(
        uint256 pk,
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes memory prompt,
        uint256 capabilityFlags,
        bytes32 skillId,
        bytes32 skillHash,
        bytes32 proofSchemeId
    ) internal view returns (ActionGate.ActionRequestV2 memory req, bytes32 msgHash) {
        req.proposalHash = proposalHash;
        req.modelId = modelId;
        req.nonce = nonce;
        req.prompt = prompt;
        req.pubkey = abi.encodePacked(vm.addr(pk));
        req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req.capabilityFlags = capabilityFlags;
        req.skillId = skillId;
        req.skillHash = skillHash;
        req.proofSchemeId = proofSchemeId;
        req.workloadId = DEFAULT_WORKLOAD_ID;

        msgHash = gate.computeRequestV2MessageHash(req);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, msgHash);
        req.signature = abi.encodePacked(r, s, v);
    }

    function _computeDualFactorTeeDigest(
        bytes32 proofSchemeId,
        bytes32 msgHash,
        uint256[2] memory a,
        uint256[2][2] memory b,
        uint256[2] memory c,
        uint256[2] memory pubInputs,
        bytes32 workloadId
    ) internal view returns (bytes32) {
        bytes32 proofDigest = keccak256(abi.encode(a, b, c, pubInputs));
        return teeVerifier.computeReportDataDigest(proofSchemeId, msgHash, proofDigest, workloadId);
    }

    /// 4. ActionGate: ação de alto valor exige BN254 + TEE simultâneos e bloqueia chamada single-factor.
    function test_action_gate_high_value_dual_factor_and_negative_cases() public {
        bytes memory pubkey = abi.encodePacked(agentSigner);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        (bytes memory singleSig,) = _signAction(AGENT_PK, PROPOSAL_HASH, MODEL_ID_HV, 1, PROMPT);

        // Chamada single-factor (executeAction) para modelo que exige duplo fator falha fechado sem consumir nonce.
        ActionGate.GateResult memory singleRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID_HV,
            1,
            PROMPT,
            singleSig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(singleRes.approved);
        assertEq(singleRes.reasonCode, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION);
        assertEq(gate.lastNonce(signerKey), 0);

        (ActionGate.ActionRequestV2 memory baseReq, bytes32 msgHash) = _buildDualFactorRequestV2(
            AGENT_PK,
            PROPOSAL_HASH,
            MODEL_ID_HV,
            1,
            PROMPT,
            gate.CAP_DUAL_FACTOR_BN254_TEE(),
            bytes32(0),
            bytes32(0),
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1
        );

        uint256[2] memory pubInputs = [uint256(msgHash) % BN254_R, uint256(DEFAULT_WORKLOAD_ID) % BN254_R];
        (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = _makeValidProof(pubInputs[0], pubInputs[1]);
        bytes32 teeDigest = _computeDualFactorTeeDigest(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1, msgHash, a, b, c, pubInputs, DEFAULT_WORKLOAD_ID
        );
        bytes memory validTee = _makeTeeAttestation(
            teeDigest,
            PINNED_MR_ENCLAVE,
            PINNED_MR_SIGNER,
            uint64(block.timestamp - 30),
            TCB_UP_TO_DATE,
            WAVS_PK_1,
            WAVS_PK_2
        );

        // Prova BN254 forjada -> REJECTED_INVALID_ZK_PROOF sem consumir nonce nem chamar chat()
        // Ao longo de todas as tentativas rejeitadas + 1 tentativa válida, chat() só pode ser invocado exatamente 1 vez.
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);
        baseReq.dualFactor = ActionGate.DualFactorProof({
            a: [a[0] ^ 1, a[1]],
            b: b,
            c: c,
            publicInputs: pubInputs,
            workloadId: DEFAULT_WORKLOAD_ID,
            teeAttestation: validTee
        });
        ActionGate.GateResult memory forgedRes = gate.executeRequestV2(baseReq);
        assertFalse(forgedRes.approved);
        assertEq(forgedRes.reasonCode, ReasonCodes.REJECTED_INVALID_ZK_PROOF);
        assertEq(gate.lastNonce(signerKey), 0);

        // TEE com TCB revogado -> REJECTED_INVALID_TEE_ATTESTATION sem consumir nonce
        bytes memory revokedTcbTee = _makeTeeAttestation(
            teeDigest,
            PINNED_MR_ENCLAVE,
            PINNED_MR_SIGNER,
            uint64(block.timestamp - 30),
            TCB_REVOKED,
            WAVS_PK_1,
            WAVS_PK_2
        );
        baseReq.dualFactor = ActionGate.DualFactorProof({
            a: a, b: b, c: c, publicInputs: pubInputs, workloadId: DEFAULT_WORKLOAD_ID, teeAttestation: revokedTcbTee
        });
        ActionGate.GateResult memory revokedRes = gate.executeRequestV2(baseReq);
        assertFalse(revokedRes.approved);
        assertEq(revokedRes.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        assertEq(gate.lastNonce(signerKey), 0);

        // TEE com assinante duplicado no quórum -> REJECTED_INVALID_TEE_ATTESTATION
        bytes memory dupSignerTee = _makeTeeAttestation(
            teeDigest,
            PINNED_MR_ENCLAVE,
            PINNED_MR_SIGNER,
            uint64(block.timestamp - 30),
            TCB_UP_TO_DATE,
            WAVS_PK_1,
            WAVS_PK_1
        );
        baseReq.dualFactor = ActionGate.DualFactorProof({
            a: a, b: b, c: c, publicInputs: pubInputs, workloadId: DEFAULT_WORKLOAD_ID, teeAttestation: dupSignerTee
        });
        ActionGate.GateResult memory dupRes = gate.executeRequestV2(baseReq);
        assertFalse(dupRes.approved);
        assertEq(dupRes.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        assertEq(gate.lastNonce(signerKey), 0);

        // TEE com assinante não autorizado -> REJECTED_INVALID_TEE_ATTESTATION
        bytes memory rogueTee = _makeTeeAttestation(
            teeDigest,
            PINNED_MR_ENCLAVE,
            PINNED_MR_SIGNER,
            uint64(block.timestamp - 30),
            TCB_UP_TO_DATE,
            WAVS_PK_1,
            ROGUE_PK
        );
        baseReq.dualFactor = ActionGate.DualFactorProof({
            a: a, b: b, c: c, publicInputs: pubInputs, workloadId: DEFAULT_WORKLOAD_ID, teeAttestation: rogueTee
        });
        ActionGate.GateResult memory rogueRes = gate.executeRequestV2(baseReq);
        assertFalse(rogueRes.approved);
        assertEq(rogueRes.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);

        // Ambos fatores válidos -> aprovado, nonce consumido, chat() invocado (única chamada esperada)
        baseReq.dualFactor = ActionGate.DualFactorProof({
            a: a, b: b, c: c, publicInputs: pubInputs, workloadId: DEFAULT_WORKLOAD_ID, teeAttestation: validTee
        });
        ActionGate.GateResult memory okRes = gate.executeRequestV2(baseReq);
        assertTrue(okRes.approved);
        assertEq(okRes.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 1);
    }

    /// 5. Rotação e depreciação de esquema em ModelRegistry: retorna REJECTED_DEPRECATED_PROOF_SCHEME
    ///    sem consumir nonce, mas preserva ModelRegistry.resolve(modelId) para replay histórico.
    function test_scheme_deprecation_blocks_execution_and_preserves_replay_resolution() public {
        bytes memory pubkey = abi.encodePacked(agentSigner);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        (ActionGate.ActionRequestV2 memory req, bytes32 msgHash) = _buildDualFactorRequestV2(
            AGENT_PK,
            PROPOSAL_HASH,
            MODEL_ID_HV,
            1,
            PROMPT,
            gate.CAP_DUAL_FACTOR_BN254_TEE(),
            bytes32(0),
            bytes32(0),
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1
        );

        // Governança deprecia PROOF_SCHEME_BN254_GROTH16_TEE_V1 e registra esquema sucessor.
        registry.deprecateProofScheme(ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1);
        bytes32 schemeV2 = keccak256("PROOF_SCHEME_BLS12_381_TEE_V2");
        registry.registerProofScheme(schemeV2, true);
        registry.setModelWithScheme(MODEL_ID_V2, address(mockModel), schemeV2);

        // Resolução histórica para replay() permanece intacta!
        assertEq(registry.resolve(MODEL_ID_HV), address(mockModel));
        assertEq(registry.proofSchemeOf(MODEL_ID_HV), ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1);
        assertEq(
            uint8(registry.proofSchemeStatus(ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1)),
            uint8(ModelRegistry.ProofSchemeStatus.DEPRECATED)
        );

        uint256[2] memory pubInputs = [uint256(msgHash) % BN254_R, uint256(DEFAULT_WORKLOAD_ID) % BN254_R];
        (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = _makeValidProof(pubInputs[0], pubInputs[1]);
        bytes32 teeDigest = _computeDualFactorTeeDigest(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1, msgHash, a, b, c, pubInputs, DEFAULT_WORKLOAD_ID
        );
        bytes memory validTee = _makeTeeAttestation(
            teeDigest,
            PINNED_MR_ENCLAVE,
            PINNED_MR_SIGNER,
            uint64(block.timestamp - 30),
            TCB_UP_TO_DATE,
            WAVS_PK_1,
            WAVS_PK_2
        );

        // Qualquer execução mirando o modelo depreciado retorna REJECTED_DEPRECATED_PROOF_SCHEME
        // antes de consumir nonce ou invocar chat().
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 0);
        req.dualFactor = ActionGate.DualFactorProof({
            a: a, b: b, c: c, publicInputs: pubInputs, workloadId: DEFAULT_WORKLOAD_ID, teeAttestation: validTee
        });
        ActionGate.GateResult memory res = gate.executeRequestV2(req);
        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);
        assertEq(gate.lastNonce(signerKey), 0);
    }

    /// 5b. ActionGate rejeita downgrade via CAP_DUAL_FACTOR_BN254_TEE em modelos BLS12-381/PQ STARK
    ///     e rejeita BN254 depreciado/revogado mesmo em modelos sem vínculo explícito de esquema.
    function test_action_gate_rejects_dual_factor_downgrade_and_deprecated_bn254() public {
        bytes memory pubkey = abi.encodePacked(agentSigner);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        bytes32 modelBls = keccak256("model-bls12-381-active");
        bytes32 modelPq = keccak256("model-pq-stark-active");
        bytes32 modelUnbound = keccak256("model-unbound-legacy");

        registry.registerProofScheme(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, true);
        registry.registerProofScheme(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, true);
        registry.setModelWithScheme(modelBls, address(mockModel), ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16);
        registry.setModelWithScheme(modelPq, address(mockModel), ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);
        registry.setModel(modelUnbound, address(mockModel));

        // 1. Modelo vinculado a BLS12-381 tentando executar via CAP_DUAL_FACTOR_BN254_TEE (com proofSchemeId BLS ou 0).
        {
            (ActionGate.ActionRequestV2 memory reqBls, bytes32 msgBls) = _buildDualFactorRequestV2(
                AGENT_PK,
                PROPOSAL_HASH,
                modelBls,
                1,
                PROMPT,
                gate.CAP_DUAL_FACTOR_BN254_TEE(),
                bytes32(0),
                bytes32(0),
                ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16
            );
            uint256[2] memory inputs = [uint256(msgBls) % BN254_R, uint256(DEFAULT_WORKLOAD_ID) % BN254_R];
            (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = _makeValidProof(inputs[0], inputs[1]);
            bytes memory tee = _makeTeeAttestation(
                msgBls,
                PINNED_MR_ENCLAVE,
                PINNED_MR_SIGNER,
                uint64(block.timestamp - 30),
                TCB_UP_TO_DATE,
                WAVS_PK_1,
                WAVS_PK_2
            );
            reqBls.dualFactor = ActionGate.DualFactorProof({
                a: a, b: b, c: c, publicInputs: inputs, workloadId: DEFAULT_WORKLOAD_ID, teeAttestation: tee
            });
            ActionGate.GateResult memory resBls = gate.executeRequestV2(reqBls);
            assertFalse(resBls.approved);
            assertEq(resBls.reasonCode, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
            assertEq(gate.lastNonce(signerKey), 0);

            (ActionGate.ActionRequestV2 memory reqBlsZero, bytes32 msgBlsZero) = _buildDualFactorRequestV2(
                AGENT_PK,
                PROPOSAL_HASH,
                modelBls,
                1,
                PROMPT,
                gate.CAP_DUAL_FACTOR_BN254_TEE(),
                bytes32(0),
                bytes32(0),
                bytes32(0)
            );
            uint256[2] memory inputsZero = [uint256(msgBlsZero) % BN254_R, uint256(DEFAULT_WORKLOAD_ID) % BN254_R];
            (uint256[2] memory az, uint256[2][2] memory bz, uint256[2] memory cz) =
                _makeValidProof(inputsZero[0], inputsZero[1]);
            bytes memory teeZero = _makeTeeAttestation(
                msgBlsZero,
                PINNED_MR_ENCLAVE,
                PINNED_MR_SIGNER,
                uint64(block.timestamp - 30),
                TCB_UP_TO_DATE,
                WAVS_PK_1,
                WAVS_PK_2
            );
            reqBlsZero.dualFactor = ActionGate.DualFactorProof({
                a: az, b: bz, c: cz, publicInputs: inputsZero, workloadId: DEFAULT_WORKLOAD_ID, teeAttestation: teeZero
            });
            ActionGate.GateResult memory resBlsZero = gate.executeRequestV2(reqBlsZero);
            assertFalse(resBlsZero.approved);
            assertEq(resBlsZero.reasonCode, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
            assertEq(gate.lastNonce(signerKey), 0);
        }

        // 2. Modelo vinculado a PQ STARK tentando executar via CAP_DUAL_FACTOR_BN254_TEE.
        {
            (ActionGate.ActionRequestV2 memory reqPq, bytes32 msgPq) = _buildDualFactorRequestV2(
                AGENT_PK,
                PROPOSAL_HASH,
                modelPq,
                1,
                PROMPT,
                gate.CAP_DUAL_FACTOR_BN254_TEE(),
                bytes32(0),
                bytes32(0),
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1
            );
            uint256[2] memory inputs = [uint256(msgPq) % BN254_R, uint256(DEFAULT_WORKLOAD_ID) % BN254_R];
            (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = _makeValidProof(inputs[0], inputs[1]);
            bytes memory tee = _makeTeeAttestation(
                msgPq,
                PINNED_MR_ENCLAVE,
                PINNED_MR_SIGNER,
                uint64(block.timestamp - 30),
                TCB_UP_TO_DATE,
                WAVS_PK_1,
                WAVS_PK_2
            );
            reqPq.dualFactor = ActionGate.DualFactorProof({
                a: a, b: b, c: c, publicInputs: inputs, workloadId: DEFAULT_WORKLOAD_ID, teeAttestation: tee
            });
            ActionGate.GateResult memory resPq = gate.executeRequestV2(reqPq);
            assertFalse(resPq.approved);
            assertEq(resPq.reasonCode, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
            assertEq(gate.lastNonce(signerKey), 0);
        }

        // 3. Modelo sem vínculo explícito de esquema com req.proofSchemeId não-BN254 é rejeitado.
        {
            (ActionGate.ActionRequestV2 memory reqUnboundBls, bytes32 msgUnboundBls) = _buildDualFactorRequestV2(
                AGENT_PK,
                PROPOSAL_HASH,
                modelUnbound,
                1,
                PROMPT,
                gate.CAP_DUAL_FACTOR_BN254_TEE(),
                bytes32(0),
                bytes32(0),
                ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16
            );
            uint256[2] memory inputs = [uint256(msgUnboundBls) % BN254_R, uint256(DEFAULT_WORKLOAD_ID) % BN254_R];
            (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = _makeValidProof(inputs[0], inputs[1]);
            bytes memory tee = _makeTeeAttestation(
                msgUnboundBls,
                PINNED_MR_ENCLAVE,
                PINNED_MR_SIGNER,
                uint64(block.timestamp - 30),
                TCB_UP_TO_DATE,
                WAVS_PK_1,
                WAVS_PK_2
            );
            reqUnboundBls.dualFactor = ActionGate.DualFactorProof({
                a: a, b: b, c: c, publicInputs: inputs, workloadId: DEFAULT_WORKLOAD_ID, teeAttestation: tee
            });
            ActionGate.GateResult memory resUnboundBls = gate.executeRequestV2(reqUnboundBls);
            assertFalse(resUnboundBls.approved);
            assertEq(resUnboundBls.reasonCode, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
            assertEq(gate.lastNonce(signerKey), 0);
        }

        // 4. Modelo sem vínculo explícito executando via CAP_DUAL_FACTOR_BN254_TEE é bloqueado após depreciação BN254.
        registry.deprecateProofScheme(ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1);
        {
            (ActionGate.ActionRequestV2 memory reqDeprecated, bytes32 msgDeprecated) = _buildDualFactorRequestV2(
                AGENT_PK,
                PROPOSAL_HASH,
                modelUnbound,
                1,
                PROMPT,
                gate.CAP_DUAL_FACTOR_BN254_TEE(),
                bytes32(0),
                bytes32(0),
                bytes32(0)
            );
            uint256[2] memory inputs = [uint256(msgDeprecated) % BN254_R, uint256(DEFAULT_WORKLOAD_ID) % BN254_R];
            (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = _makeValidProof(inputs[0], inputs[1]);
            bytes memory tee = _makeTeeAttestation(
                msgDeprecated,
                PINNED_MR_ENCLAVE,
                PINNED_MR_SIGNER,
                uint64(block.timestamp - 30),
                TCB_UP_TO_DATE,
                WAVS_PK_1,
                WAVS_PK_2
            );
            reqDeprecated.dualFactor = ActionGate.DualFactorProof({
                a: a, b: b, c: c, publicInputs: inputs, workloadId: DEFAULT_WORKLOAD_ID, teeAttestation: tee
            });
            ActionGate.GateResult memory resDeprecated = gate.executeRequestV2(reqDeprecated);
            assertFalse(resDeprecated.approved);
            assertEq(resDeprecated.reasonCode, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);
            assertEq(gate.lastNonce(signerKey), 0);
        }
    }

    /// 6. Matriz cruzada: executeRequestV2 combina trust decay + skill pin + duplo fator BN254 + TEE.
    function test_dual_factor_combines_trust_decay_and_skill_pin_enforcement() public {
        bytes memory pubkey = abi.encodePacked(agentSigner);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        bytes32 skillId = keccak256("juno.highvalue.skill.v1");
        bytes32 skillHash = sha256("high-value-skill-manifest-v1");

        address skillGovernance = address(0x5112);
        AegisPolicyRegistry policyReg = new AegisPolicyRegistry();
        policyReg.setGovernance(skillGovernance);
        gate.setPolicyRegistry(policyReg);
        gate.setTrustDecayConfig(1e17, 600_000, true);

        uint256 combinedFlags = gate.CAP_SKILL_PIN() | gate.CAP_DUAL_FACTOR_BN254_TEE();
        (ActionGate.ActionRequestV2 memory req, bytes32 msgHash) = _buildDualFactorRequestV2(
            AGENT_PK,
            PROPOSAL_HASH,
            MODEL_ID_HV,
            1,
            PROMPT,
            combinedFlags,
            skillId,
            skillHash,
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1
        );

        uint256[2] memory pubInputs = [uint256(msgHash) % BN254_R, uint256(DEFAULT_WORKLOAD_ID) % BN254_R];
        (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = _makeValidProof(pubInputs[0], pubInputs[1]);
        bytes32 teeDigest = _computeDualFactorTeeDigest(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1, msgHash, a, b, c, pubInputs, DEFAULT_WORKLOAD_ID
        );
        bytes memory validTee = _makeTeeAttestation(
            teeDigest,
            PINNED_MR_ENCLAVE,
            PINNED_MR_SIGNER,
            uint64(block.timestamp - 30),
            TCB_UP_TO_DATE,
            WAVS_PK_1,
            WAVS_PK_2
        );
        req.dualFactor = ActionGate.DualFactorProof({
            a: a, b: b, c: c, publicInputs: pubInputs, workloadId: DEFAULT_WORKLOAD_ID, teeAttestation: validTee
        });

        // 1. Sem atestação de confiança -> REJECTED_LOW_TRUST mesmo com BN254 + TEE válidos.
        ActionGate.GateResult memory noTrustRes = gate.executeRequestV2(req);
        assertFalse(noTrustRes.approved);
        assertEq(noTrustRes.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
        assertEq(gate.lastNonce(signerKey), 0);

        // 2. Com atestação fresca mas skill não pinado -> REJECTED_UNPINNED_SKILL.
        gate.setAgentTrustAttestation(
            signerKey,
            1_000_000,
            uint64(vm.getBlockTimestamp()),
            keccak256("acal-functional-evidence-df-v1"),
            gate.TAU_CONFIRMADO()
        );
        ActionGate.GateResult memory noSkillRes = gate.executeRequestV2(req);
        assertFalse(noSkillRes.approved);
        assertEq(noSkillRes.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
        assertEq(gate.lastNonce(signerKey), 0);

        // 3. Com atestação fresca + skill pinado + BN254 + TEE -> APPROVED e receiptHash V2 rederivável.
        vm.prank(skillGovernance);
        policyReg.pinSkill(skillId, skillHash);
        ActionGate.GateResult memory okRes = gate.executeRequestV2(req);
        assertTrue(okRes.approved);
        assertEq(okRes.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 1);

        bytes32 expectedProofDigest = keccak256(abi.encode(req.dualFactor));
        bytes32 expectedReceiptHash = keccak256(
            abi.encode(
                PROPOSAL_HASH,
                MODEL_ID_HV,
                uint256(1),
                okRes.chatSeed,
                okRes.replyHash,
                GATE_VERSION,
                POLICY_ID,
                ReasonCodes.SCHEME_ECDSA_SECP256K1,
                combinedFlags,
                ActionGate.ActionType.CHAT,
                keccak256(bytes("")),
                skillId,
                skillHash,
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1,
                expectedProofDigest
            )
        );
        assertEq(okRes.receiptHash, expectedReceiptHash);
    }

    function _execHighValueActionWithTee(uint256 nonce, bytes memory teeAttestation)
        internal
        returns (ActionGate.GateResult memory)
    {
        (ActionGate.ActionRequestV2 memory req, bytes32 msgHash) = _buildDualFactorRequestV2(
            AGENT_PK,
            PROPOSAL_HASH,
            MODEL_ID_HV,
            nonce,
            PROMPT,
            gate.CAP_DUAL_FACTOR_BN254_TEE(),
            bytes32(0),
            bytes32(0),
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1
        );
        uint256[2] memory gateInputs = [uint256(msgHash) % BN254_R, uint256(DEFAULT_WORKLOAD_ID) % BN254_R];
        (uint256[2] memory ga, uint256[2][2] memory gb, uint256[2] memory gc) =
            _makeValidProof(gateInputs[0], gateInputs[1]);
        req.dualFactor = ActionGate.DualFactorProof({
            a: ga,
            b: gb,
            c: gc,
            publicInputs: gateInputs,
            workloadId: DEFAULT_WORKLOAD_ID,
            teeAttestation: teeAttestation
        });
        return gate.executeRequestV2(req);
    }

    function _settleBridgeWithTee(
        uint256 blockNum,
        bytes32 stateRoot,
        bytes memory teeAttestation,
        bool expectInvalidTee
    ) internal {
        bytes32 schemeId = bridge.PROOF_SCHEME_BN254_GROTH16_TEE_V1();
        uint256[2] memory bridgeInputs = [uint256(stateRoot) % BN254_R, blockNum];
        (uint256[2] memory ba, uint256[2][2] memory bb, uint256[2] memory bc) =
            _makeValidProof(bridgeInputs[0], bridgeInputs[1]);
        if (expectInvalidTee) {
            vm.expectRevert(ArkheValidityBridge.InvalidTeeAttestation.selector);
        }
        bridge.settleBlockWithProof(blockNum, stateRoot, schemeId, ba, bb, bc, bridgeInputs, teeAttestation);
    }

    /// 6. ActionGate e ArkheValidityBridge rejeitam reportData não vinculado ao digest,
    ///    status TCB não permitido e citações Intel DCAP ausentes/inválidas/revertentes.
    function test_action_gate_rejects_unbound_report_data_and_invalid_dcap_quote() public {
        // Estado padrão de uma instância fresca: reportData vinculado ao digest e DCAP obrigatório por padrão (fail-closed).
        assertTrue(teeVerifier.enforceKeccakReportData());
        assertTrue(teeVerifier.requireDcapQuote());
        WavsSgxTeeVerifier defaultFreshTee = new WavsSgxTeeVerifier(address(this), 3600);
        assertTrue(defaultFreshTee.enforceKeccakReportData());
        assertTrue(defaultFreshTee.requireDcapQuote());
        assertEq(defaultFreshTee.dcapQuoteVerifier(), address(0));

        // setDcapQuoteVerifier(address(0), true) deve reverter com ZeroAddress.
        vm.expectRevert(WavsSgxTeeVerifier.ZeroAddress.selector);
        defaultFreshTee.setDcapQuoteVerifier(address(0), true);

        // Setters sob onlyGovernance rejeitam chamadores não autorizados, tcbStatusHash nulo e address(0) obrigatório.
        vm.startPrank(agentSigner);
        vm.expectRevert(WavsSgxTeeVerifier.Unauthorized.selector);
        teeVerifier.setEnforceKeccakReportData(false);
        vm.expectRevert(WavsSgxTeeVerifier.Unauthorized.selector);
        teeVerifier.setAllowedTcbStatus(TCB_REVOKED, true);
        vm.expectRevert(WavsSgxTeeVerifier.Unauthorized.selector);
        teeVerifier.setDcapQuoteVerifier(address(0), true);
        vm.stopPrank();

        vm.expectRevert(WavsSgxTeeVerifier.InvalidTcbStatus.selector);
        teeVerifier.setAllowedTcbStatus(bytes32(0), true);
        vm.expectRevert(WavsSgxTeeVerifier.ZeroAddress.selector);
        teeVerifier.setDcapQuoteVerifier(address(0), true);

        bytes32 signerKey =
            keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(agentSigner)));
        (, bytes32 msgHash) = _buildDualFactorRequestV2(
            AGENT_PK,
            PROPOSAL_HASH,
            MODEL_ID_HV,
            1,
            PROMPT,
            gate.CAP_DUAL_FACTOR_BN254_TEE(),
            bytes32(0),
            bytes32(0),
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1
        );
        bytes32 gateTeeDigest;
        {
            uint256[2] memory gateInputs = [uint256(msgHash) % BN254_R, uint256(DEFAULT_WORKLOAD_ID) % BN254_R];
            (uint256[2] memory ga, uint256[2][2] memory gb, uint256[2] memory gc) =
                _makeValidProof(gateInputs[0], gateInputs[1]);
            gateTeeDigest = _computeDualFactorTeeDigest(
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1, msgHash, ga, gb, gc, gateInputs, DEFAULT_WORKLOAD_ID
            );
        }

        uint256 blockNum = 200;
        bytes32 stateRoot = keccak256("state-root-block-200");
        bytes32 settlementDigest =
            bridge.computeSettlementDigest(blockNum, stateRoot, bridge.PROOF_SCHEME_BN254_GROTH16_TEE_V1());
        uint64 fetchedAt = uint64(block.timestamp - 30);

        // 1. reportData não vinculado ao digest (cabeçalho não-nulo diferente de keccak256("ARKHE-TEE" || digest)).
        bytes memory unboundReportData = abi.encodePacked(keccak256("unbound-report-data"), bytes32(0));
        ActionGate.GateResult memory unboundRes = _execHighValueActionWithTee(
            1,
            _makeTeeAttestationCustom(
                gateTeeDigest,
                unboundReportData,
                PINNED_MR_ENCLAVE,
                PINNED_MR_SIGNER,
                fetchedAt,
                TCB_UP_TO_DATE,
                WAVS_PK_1,
                WAVS_PK_2,
                ""
            )
        );
        assertFalse(unboundRes.approved);
        assertEq(unboundRes.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        assertEq(gate.lastNonce(signerKey), 0);

        bytes memory unboundBridgeTee = _makeTeeAttestationCustom(
            settlementDigest,
            unboundReportData,
            PINNED_MR_ENCLAVE,
            PINNED_MR_SIGNER,
            fetchedAt,
            TCB_UP_TO_DATE,
            WAVS_PK_1,
            WAVS_PK_2,
            ""
        );
        _settleBridgeWithTee(blockNum, stateRoot, unboundBridgeTee, true);

        // 2. Status TCB revogado dinamicamente via setAllowedTcbStatus é rejeitado em ambos consumidores.
        bytes32 tcbSwHardening = keccak256("SwHardeningNeeded");
        teeVerifier.setAllowedTcbStatus(tcbSwHardening, true);
        assertTrue(teeVerifier.allowedTcbStatuses(tcbSwHardening));
        teeVerifier.setAllowedTcbStatus(tcbSwHardening, false);
        assertFalse(teeVerifier.allowedTcbStatuses(tcbSwHardening));

        ActionGate.GateResult memory disallowedTcbRes = _execHighValueActionWithTee(
            1,
            _makeTeeAttestation(
                gateTeeDigest, PINNED_MR_ENCLAVE, PINNED_MR_SIGNER, fetchedAt, tcbSwHardening, WAVS_PK_1, WAVS_PK_2
            )
        );
        assertFalse(disallowedTcbRes.approved);
        assertEq(disallowedTcbRes.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);

        bytes memory disallowedTcbBridgeTee = _makeTeeAttestation(
            settlementDigest, PINNED_MR_ENCLAVE, PINNED_MR_SIGNER, fetchedAt, tcbSwHardening, WAVS_PK_1, WAVS_PK_2
        );
        _settleBridgeWithTee(blockNum, stateRoot, disallowedTcbBridgeTee, true);

        // 3. Verificação DCAP obrigatória: verificador recém-implantado com address(0) falha fechado.
        WavsSgxTeeVerifier unconfiguredDcapTee = new WavsSgxTeeVerifier(address(this), 3600);
        unconfiguredDcapTee.setQuorumThreshold(2);
        unconfiguredDcapTee.setPinnedMeasurement(PINNED_MR_ENCLAVE, PINNED_MR_SIGNER, true);
        unconfiguredDcapTee.setWavsSigner(wavs1, true);
        unconfiguredDcapTee.setWavsSigner(wavs2, true);
        assertTrue(unconfiguredDcapTee.requireDcapQuote());
        assertEq(unconfiguredDcapTee.dcapQuoteVerifier(), address(0));

        bytes memory sampleQuote = hex"0102030405060708";
        bytes memory gateQuoteTee = _makeTeeAttestationCustom(
            gateTeeDigest,
            abi.encodePacked(keccak256(abi.encodePacked("ARKHE-TEE", gateTeeDigest)), bytes32(0)),
            PINNED_MR_ENCLAVE,
            PINNED_MR_SIGNER,
            fetchedAt,
            TCB_UP_TO_DATE,
            WAVS_PK_1,
            WAVS_PK_2,
            sampleQuote
        );
        bytes memory bridgeQuoteTee = _makeTeeAttestationCustom(
            settlementDigest,
            abi.encodePacked(keccak256(abi.encodePacked("ARKHE-TEE", settlementDigest)), bytes32(0)),
            PINNED_MR_ENCLAVE,
            PINNED_MR_SIGNER,
            fetchedAt,
            TCB_UP_TO_DATE,
            WAVS_PK_1,
            WAVS_PK_2,
            sampleQuote
        );

        gate.setDualFactorVerifiers(address(zkVerifier), address(unconfiguredDcapTee));
        bridge.setTeeVerifier(address(unconfiguredDcapTee));
        ActionGate.GateResult memory zeroVerifierRes = _execHighValueActionWithTee(1, gateQuoteTee);
        assertFalse(zeroVerifierRes.approved);
        assertEq(zeroVerifierRes.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);

        // setDcapQuoteVerifier(address(0), true) reverte com ZeroAddress.
        vm.expectRevert(WavsSgxTeeVerifier.ZeroAddress.selector);
        teeVerifier.setDcapQuoteVerifier(address(0), true);

        defaultFreshTee.setQuorumThreshold(2);
        defaultFreshTee.setPinnedMeasurement(PINNED_MR_ENCLAVE, PINNED_MR_SIGNER, true);
        defaultFreshTee.setWavsSigner(wavs1, true);
        defaultFreshTee.setWavsSigner(wavs2, true);
        assertFalse(defaultFreshTee.verifyAttestation(gateTeeDigest, gateQuoteTee));
        assertFalse(defaultFreshTee.verifyAttestation(settlementDigest, bridgeQuoteTee));

        gate.setDualFactorVerifiers(address(zkVerifier), address(teeVerifier));
        bridge.setTeeVerifier(address(teeVerifier));

        // 4. Verificador DCAP configurado: rawDcapQuote vazio falha fechado.
        MockDcapQuoteVerifier mockDcap = new MockDcapQuoteVerifier(true, TCB_UP_TO_DATE);
        teeVerifier.setDcapQuoteVerifier(address(mockDcap), true);

        ActionGate.GateResult memory emptyQuoteRes = _execHighValueActionWithTee(
            1,
            _makeTeeAttestationCustom(
                gateTeeDigest,
                abi.encodePacked(keccak256(abi.encodePacked("ARKHE-TEE", gateTeeDigest)), bytes32(0)),
                PINNED_MR_ENCLAVE,
                PINNED_MR_SIGNER,
                fetchedAt,
                TCB_UP_TO_DATE,
                WAVS_PK_1,
                WAVS_PK_2,
                ""
            )
        );
        assertFalse(emptyQuoteRes.approved);
        assertEq(emptyQuoteRes.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);

        bytes memory emptyQuoteBridgeTee = _makeTeeAttestationCustom(
            settlementDigest,
            abi.encodePacked(keccak256(abi.encodePacked("ARKHE-TEE", settlementDigest)), bytes32(0)),
            PINNED_MR_ENCLAVE,
            PINNED_MR_SIGNER,
            fetchedAt,
            TCB_UP_TO_DATE,
            WAVS_PK_1,
            WAVS_PK_2,
            ""
        );
        _settleBridgeWithTee(blockNum, stateRoot, emptyQuoteBridgeTee, true);

        // 5. Citação DCAP inválida (valid == false) falha fechado.
        mockDcap.setResult(false, TCB_UP_TO_DATE, false);
        ActionGate.GateResult memory invalidQuoteRes = _execHighValueActionWithTee(1, gateQuoteTee);
        assertFalse(invalidQuoteRes.approved);
        assertEq(invalidQuoteRes.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);

        _settleBridgeWithTee(blockNum, stateRoot, bridgeQuoteTee, true);

        // 6. Verificador DCAP que reverte é capturado em modo fail-closed.
        mockDcap.setResult(true, TCB_UP_TO_DATE, true);
        ActionGate.GateResult memory revertQuoteRes = _execHighValueActionWithTee(1, gateQuoteTee);
        assertFalse(revertQuoteRes.approved);
        assertEq(revertQuoteRes.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);

        _settleBridgeWithTee(blockNum, stateRoot, bridgeQuoteTee, true);

        // 7. Verificador DCAP que retorna status TCB não permitido falha fechado.
        mockDcap.setResult(true, TCB_REVOKED, false);
        ActionGate.GateResult memory badQuoteTcbRes = _execHighValueActionWithTee(1, gateQuoteTee);
        assertFalse(badQuoteTcbRes.approved);
        assertEq(badQuoteTcbRes.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);

        _settleBridgeWithTee(blockNum, stateRoot, bridgeQuoteTee, true);

        // 8. Citação DCAP válida com status TCB permitido aprova ActionGate e ArkheValidityBridge.
        mockDcap.setResult(true, TCB_UP_TO_DATE, false);
        ActionGate.GateResult memory okGateRes = _execHighValueActionWithTee(1, gateQuoteTee);
        assertTrue(okGateRes.approved);
        assertEq(okGateRes.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 1);

        _settleBridgeWithTee(blockNum, stateRoot, bridgeQuoteTee, false);
        assertEq(bridge.settledBlocks(blockNum), stateRoot);
    }

    /// 7. Falsificador de desvio: ambos os modos de alto valor em `executeRequestV2` (`CAP_DUAL_FACTOR_BN254_TEE` e
    ///    `CAP_PROOF_ENVELOPE`) impõem `_verifyAttestedTrust` antes de consumir nonce ou invocar `IChatModel.chat`.
    function test_high_value_overloads_enforce_attested_trust_decay() public {
        // Configura também o roteador e verificador TEE para o modo `CAP_PROOF_ENVELOPE` com `PROOF_SCHEME_BN254_GROTH16`.
        Bn254Groth16Adapter bn254Adapter = new Bn254Groth16Adapter(address(zkVerifier));
        ProofSchemeRouter router = new ProofSchemeRouter(address(this));
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, address(bn254Adapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.registerProofScheme(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, true);
        registry.setModelWithScheme(MODEL_ID_V2, address(mockModel), ReasonCodes.PROOF_SCHEME_BN254_GROTH16);
        WavsSgxTeeVerifier structTeeVerifier = new WavsSgxTeeVerifier(address(this), 3600);
        structTeeVerifier.setDcapQuoteVerifier(address(defaultDcapVerifier), true);
        structTeeVerifier.setPinnedMeasurement(PINNED_MR_ENCLAVE, PINNED_MR_SIGNER, true);
        structTeeVerifier.setAuthorizedAttestor(wavs1, true);
        gate.setProofSchemeRouter(router);
        gate.setTeeAttestationVerifier(structTeeVerifier);

        bytes memory pubkey = abi.encodePacked(agentSigner);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        uint64 t0 = uint64(vm.getBlockTimestamp());

        gate.setTrustDecayConfig(1e17, 600_000, true);
        gate.setAgentTrustAttestation(
            signerKey, 1_000_000, t0, keccak256("acal-functional-evidence-df-v2"), gate.TAU_CONFIRMADO()
        );

        // Dia 0 (CAP_DUAL_FACTOR_BN254_TEE): aprova e atualiza nonce para 1.
        {
            (ActionGate.ActionRequestV2 memory req1, bytes32 msgHash1) = _buildDualFactorRequestV2(
                AGENT_PK,
                PROPOSAL_HASH,
                MODEL_ID_HV,
                1,
                PROMPT,
                gate.CAP_DUAL_FACTOR_BN254_TEE(),
                bytes32(0),
                bytes32(0),
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1
            );
            uint256[2] memory pubInputs1 = [uint256(msgHash1) % BN254_R, uint256(DEFAULT_WORKLOAD_ID) % BN254_R];
            (uint256[2] memory a1, uint256[2][2] memory b1, uint256[2] memory c1) =
                _makeValidProof(pubInputs1[0], pubInputs1[1]);
            bytes32 teeDigest1 = _computeDualFactorTeeDigest(
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1, msgHash1, a1, b1, c1, pubInputs1, DEFAULT_WORKLOAD_ID
            );
            bytes memory tee1 = _makeTeeAttestation(
                teeDigest1, PINNED_MR_ENCLAVE, PINNED_MR_SIGNER, t0 - 30, TCB_UP_TO_DATE, WAVS_PK_1, WAVS_PK_2
            );
            req1.dualFactor = ActionGate.DualFactorProof({
                a: a1, b: b1, c: c1, publicInputs: pubInputs1, workloadId: DEFAULT_WORKLOAD_ID, teeAttestation: tee1
            });
            ActionGate.GateResult memory okDf = gate.executeRequestV2(req1);
            assertTrue(okDf.approved);
            assertEq(gate.lastNonce(signerKey), 1);
        }

        // Dia 0 (CAP_PROOF_ENVELOPE): aprova e atualiza nonce para 2.
        {
            (ActionGate.ActionRequestV2 memory req2, bytes32 msgHash2) = _buildDualFactorRequestV2(
                AGENT_PK,
                PROPOSAL_HASH,
                MODEL_ID_V2,
                2,
                PROMPT,
                gate.CAP_PROOF_ENVELOPE(),
                bytes32(0),
                bytes32(0),
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16
            );
            uint256[2] memory pubInputs2 = [uint256(msgHash2) % BN254_R, uint256(DEFAULT_WORKLOAD_ID) % BN254_R];
            (uint256[2] memory a2, uint256[2][2] memory b2, uint256[2] memory c2) =
                _makeValidProof(pubInputs2[0], pubInputs2[1]);
            bytes memory proofEnvelope2 = abi.encode(a2, b2, c2);
            bytes32[] memory proofInputs2 = new bytes32[](2);
            proofInputs2[0] = bytes32(pubInputs2[0]);
            proofInputs2[1] = bytes32(pubInputs2[1]);
            bytes32 reportData2 = structTeeVerifier.computeReportDataDigest(
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
                msgHash2,
                keccak256(abi.encode(proofEnvelope2, proofInputs2)),
                DEFAULT_WORKLOAD_ID
            );
            bytes32 attestDigest2 = structTeeVerifier.computeCoAttestationDigestV2(
                PINNED_MR_ENCLAVE, PINNED_MR_SIGNER, reportData2, t0, TCB_UP_TO_DATE
            );
            (uint8 tv2, bytes32 tr2, bytes32 ts2) = vm.sign(WAVS_PK_1, attestDigest2);
            bytes memory teeStruct2 = abi.encode(
                PINNED_MR_ENCLAVE,
                PINNED_MR_SIGNER,
                reportData2,
                t0,
                TCB_UP_TO_DATE,
                abi.encodePacked(tr2, ts2, tv2),
                DEFAULT_DCAP_QUOTE
            );

            req2.proofEnvelope = proofEnvelope2;
            req2.proofPublicInputs = proofInputs2;
            req2.teeAttestation = teeStruct2;
            ActionGate.GateResult memory okReq = gate.executeRequestV2(req2);
            assertTrue(okReq.approved);
            assertEq(gate.lastNonce(signerKey), 2);
        }

        // Avança 6 dias -> effective_trust cai abaixo de 600_000.
        uint64 t6 = t0 + 6 days;
        vm.warp(t6);
        assertLt(gate.getEffectiveTrust(signerKey), 600_000);

        // Dia 6: provas ZK e TEE válidas e frescas, mas confiança decaída bloqueia AMBOS os fluxos sem chamar chat().
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 0);

        // Fluxo 1: CAP_DUAL_FACTOR_BN254_TEE -> REJECTED_LOW_TRUST sem consumir nonce nem chamar chat().
        {
            (ActionGate.ActionRequestV2 memory req3, bytes32 msgHash3) = _buildDualFactorRequestV2(
                AGENT_PK,
                PROPOSAL_HASH,
                MODEL_ID_HV,
                3,
                PROMPT,
                gate.CAP_DUAL_FACTOR_BN254_TEE(),
                bytes32(0),
                bytes32(0),
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1
            );
            uint256[2] memory pubInputs3 = [uint256(msgHash3) % BN254_R, uint256(DEFAULT_WORKLOAD_ID) % BN254_R];
            (uint256[2] memory a3, uint256[2][2] memory b3, uint256[2] memory c3) =
                _makeValidProof(pubInputs3[0], pubInputs3[1]);
            bytes32 teeDigest3 = _computeDualFactorTeeDigest(
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1, msgHash3, a3, b3, c3, pubInputs3, DEFAULT_WORKLOAD_ID
            );
            bytes memory tee3 = _makeTeeAttestation(
                teeDigest3, PINNED_MR_ENCLAVE, PINNED_MR_SIGNER, t6 - 30, TCB_UP_TO_DATE, WAVS_PK_1, WAVS_PK_2
            );
            req3.dualFactor = ActionGate.DualFactorProof({
                a: a3, b: b3, c: c3, publicInputs: pubInputs3, workloadId: DEFAULT_WORKLOAD_ID, teeAttestation: tee3
            });
            ActionGate.GateResult memory rejectedDf = gate.executeRequestV2(req3);
            assertFalse(rejectedDf.approved);
            assertEq(rejectedDf.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
            assertEq(gate.lastNonce(signerKey), 2);
        }

        // Fluxo 2: CAP_PROOF_ENVELOPE -> REJECTED_LOW_TRUST sem consumir nonce nem chamar chat().
        {
            (ActionGate.ActionRequestV2 memory req4, bytes32 msgHash4) = _buildDualFactorRequestV2(
                AGENT_PK,
                PROPOSAL_HASH,
                MODEL_ID_V2,
                3,
                PROMPT,
                gate.CAP_PROOF_ENVELOPE(),
                bytes32(0),
                bytes32(0),
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16
            );
            uint256[2] memory pubInputs4 = [uint256(msgHash4) % BN254_R, uint256(DEFAULT_WORKLOAD_ID) % BN254_R];
            (uint256[2] memory a4, uint256[2][2] memory b4, uint256[2] memory c4) =
                _makeValidProof(pubInputs4[0], pubInputs4[1]);
            bytes memory proofEnvelope4 = abi.encode(a4, b4, c4);
            bytes32[] memory proofInputs4 = new bytes32[](2);
            proofInputs4[0] = bytes32(pubInputs4[0]);
            proofInputs4[1] = bytes32(pubInputs4[1]);
            bytes32 reportData4 = structTeeVerifier.computeReportDataDigest(
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
                msgHash4,
                keccak256(abi.encode(proofEnvelope4, proofInputs4)),
                DEFAULT_WORKLOAD_ID
            );
            bytes32 attestDigest4 = structTeeVerifier.computeCoAttestationDigestV2(
                PINNED_MR_ENCLAVE, PINNED_MR_SIGNER, reportData4, t6, TCB_UP_TO_DATE
            );
            (uint8 tv4, bytes32 tr4, bytes32 ts4) = vm.sign(WAVS_PK_1, attestDigest4);
            bytes memory teeStruct4 = abi.encode(
                PINNED_MR_ENCLAVE,
                PINNED_MR_SIGNER,
                reportData4,
                t6,
                TCB_UP_TO_DATE,
                abi.encodePacked(tr4, ts4, tv4),
                DEFAULT_DCAP_QUOTE
            );

            req4.proofEnvelope = proofEnvelope4;
            req4.proofPublicInputs = proofInputs4;
            req4.teeAttestation = teeStruct4;
            ActionGate.GateResult memory rejectedReq = gate.executeRequestV2(req4);
            assertFalse(rejectedReq.approved);
            assertEq(rejectedReq.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
            assertEq(gate.lastNonce(signerKey), 2);
        }
    }

    /// 7. executeAction (9 argumentos) rejeita modelos duplo fator e esquemas revogados
    ///    sem consumir nonce nem invocar chat().
    function test_nine_arg_execute_action_rejects_dual_factor_and_revoked_models() public {
        AegisPolicyRegistry policyReg = new AegisPolicyRegistry();
        bytes32 skillId = keccak256("skill-dual-factor-guard-v1");
        bytes32 skillHash = keccak256("skill-dual-factor-guard-hash-v1");
        address policyGov = makeAddr("dual-factor-policy-governance");
        policyReg.setGovernance(policyGov);
        vm.prank(policyGov);
        policyReg.pinSkill(skillId, skillHash);
        gate.setPolicyRegistry(policyReg);

        bytes memory pubkey = abi.encodePacked(agentSigner);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        ActionGate.ActionRequestV2 memory skillReq;
        skillReq.proposalHash = PROPOSAL_HASH;
        skillReq.modelId = MODEL_ID_HV;
        skillReq.nonce = 1;
        skillReq.prompt = PROMPT;
        skillReq.pubkey = pubkey;
        skillReq.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        skillReq.capabilityFlags = gate.CAP_SKILL_PIN();
        skillReq.skillId = skillId;
        skillReq.skillHash = skillHash;
        bytes32 skillDigest = gate.computeRequestV2MessageHash(skillReq);
        (uint8 vs, bytes32 rs, bytes32 ss) = vm.sign(AGENT_PK, skillDigest);
        skillReq.signature = abi.encodePacked(rs, ss, vs);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        // 7a. Modelo com esquema duplo fator ativo -> REJECTED_MISSING_TEE_ATTESTATION
        ActionGate.GateResult memory dfSkillRes = gate.executeRequestV2(skillReq);
        assertFalse(dfSkillRes.approved);
        assertEq(dfSkillRes.reasonCode, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION);
        assertEq(gate.lastNonce(signerKey), 0);

        // 7b. Esquema de prova revogado -> REJECTED_DEPRECATED_PROOF_SCHEME
        registry.revokeProofScheme(ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1);

        ActionGate.GateResult memory revSkillRes = gate.executeRequestV2(skillReq);
        assertFalse(revSkillRes.approved);
        assertEq(revSkillRes.reasonCode, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);
        assertEq(gate.lastNonce(signerKey), 0);
    }

    function _makeCoAttestationV2ForVerifier(
        WavsSgxTeeVerifier targetTee,
        bytes32 proofSchemeId,
        bytes32 actionDigest,
        bytes32 proofDigest,
        bytes32 workloadId,
        uint64 issuedAt,
        bytes32 tcbStatusHash,
        bytes memory rawDcapQuote
    ) internal view returns (bytes memory) {
        bytes32 reportDataDigest = targetTee.computeReportDataDigest(
            proofSchemeId, actionDigest, proofDigest, workloadId
        );
        bytes32 digest = keccak256(
            abi.encode(
                targetTee.TEE_CO_ATTESTATION_DOMAIN(),
                block.chainid,
                address(targetTee),
                targetTee.measurementKey(PINNED_MR_ENCLAVE, PINNED_MR_SIGNER),
                reportDataDigest,
                issuedAt,
                tcbStatusHash
            )
        );
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(WAVS_PK_1, digest);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(WAVS_PK_2, digest);
        bytes memory sigsPacked = abi.encodePacked(r1, s1, v1, r2, s2, v2);
        return abi.encode(
            PINNED_MR_ENCLAVE, PINNED_MR_SIGNER, reportDataDigest, issuedAt, tcbStatusHash, sigsPacked, rawDcapQuote
        );
    }

    struct SeamFixture {
        WavsSgxTeeVerifier tee;
        bytes32 signerKey;
        uint64 nowTs;
        ActionGate.ActionRequestV2 v2Req;
        bytes32 v2MsgHash;
        uint256 blockNum;
        bytes32 stateRoot;
        bytes32 bridgeDigest;
        bytes brEnvelope;
        bytes32[] brInputs;
    }

    function _setupDcapSeamFixture() internal returns (SeamFixture memory fx) {
        Bn254Groth16Adapter bn254Adapter = new Bn254Groth16Adapter(address(zkVerifier));
        ProofSchemeRouter router = new ProofSchemeRouter(address(this));
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, address(bn254Adapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );

        registry.registerProofScheme(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, true);
        registry.setModelWithScheme(MODEL_ID_V2, address(mockModel), ReasonCodes.PROOF_SCHEME_BN254_GROTH16);

        fx.tee = new WavsSgxTeeVerifier(address(this), 3600);
        assertTrue(fx.tee.requireDcapQuote(), "WavsSgxTeeVerifier deve exigir DCAP por padrao");
        vm.expectRevert(WavsSgxTeeVerifier.ZeroAddress.selector);
        fx.tee.setDcapQuoteVerifier(address(0), true);

        fx.tee.setQuorumThreshold(2);
        fx.tee.setPinnedMeasurement(PINNED_MR_ENCLAVE, PINNED_MR_SIGNER, true);
        fx.tee.setWavsSigner(wavs1, true);
        fx.tee.setWavsSigner(wavs2, true);

        gate.setProofSchemeRouter(router);
        gate.setTeeAttestationVerifier(fx.tee);

        bridge.setProofSchemeRouter(IProofSchemeVerifier(address(router)));
        bridge.setTeeVerifier(address(fx.tee));
        bridge.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ArkheValidityBridge.ProofSchemeStatus.ACTIVE, 0, true
        );

        bytes memory pubkey = abi.encodePacked(agentSigner);
        fx.signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        fx.nowTs = uint64(block.timestamp);

        (fx.v2Req, fx.v2MsgHash) = _buildDualFactorRequestV2(
            AGENT_PK,
            PROPOSAL_HASH,
            MODEL_ID_V2,
            1,
            PROMPT,
            gate.CAP_PROOF_ENVELOPE(),
            bytes32(0),
            bytes32(0),
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16
        );
        (fx.v2Req.proofEnvelope, fx.v2Req.proofPublicInputs) =
            _makeBn254Envelope(uint256(fx.v2MsgHash) % BN254_R, uint256(DEFAULT_WORKLOAD_ID) % BN254_R);

        fx.blockNum = 777;
        fx.stateRoot = keccak256("state-root-dcap-seam-777");
        fx.bridgeDigest = bridge.computeSettlementDigest(fx.blockNum, fx.stateRoot);
        (fx.brEnvelope, fx.brInputs) = _makeBn254Envelope(uint256(fx.stateRoot) % BN254_R, fx.blockNum);
    }

    function _makeBn254Envelope(uint256 in0, uint256 in1)
        internal
        view
        returns (bytes memory envelope, bytes32[] memory inputs)
    {
        (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = _makeValidProof(in0, in1);
        envelope = abi.encode(a, b, c);
        inputs = new bytes32[](2);
        inputs[0] = bytes32(in0);
        inputs[1] = bytes32(in1);
    }

    function _assertConsumersRejectTee(SeamFixture memory fx, bytes32 tcbStatusHash, bytes memory rawQuote) internal {
        fx.v2Req.teeAttestation = _makeCoAttestationV2ForVerifier(
            fx.tee,
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            fx.v2MsgHash,
            keccak256(abi.encode(fx.v2Req.proofEnvelope, fx.v2Req.proofPublicInputs)),
            DEFAULT_WORKLOAD_ID,
            fx.nowTs,
            tcbStatusHash,
            rawQuote
        );
        ActionGate.GateResult memory v2Res = gate.executeRequestV2(fx.v2Req);
        assertFalse(v2Res.approved);
        assertEq(v2Res.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        assertEq(gate.lastNonce(fx.signerKey), 0);

        bytes memory brTee = _makeCoAttestationV2ForVerifier(
            fx.tee,
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            fx.bridgeDigest,
            keccak256(fx.brEnvelope),
            bytes32(fx.blockNum),
            fx.nowTs,
            tcbStatusHash,
            rawQuote
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                ArkheValidityBridge.SettlementRejected.selector, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION
            )
        );
        bridge.settleBlockWithCoAttestedProof(
            fx.blockNum, fx.stateRoot, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, fx.brEnvelope, fx.brInputs, brTee
        );
        assertEq(bridge.settledBlocks(fx.blockNum), bytes32(0));
    }

    /// 8. Falsificador de desvio DCAP: ActionGate.executeRequestV2 (CAP_PROOF_ENVELOPE)
    ///    e ArkheValidityBridge.settleBlockWithCoAttestedProof rejeitam bypass DCAP em verifyTeeAttestation().
    function test_execute_high_value_and_v2_reject_dcap_bypass_on_verify_tee_attestation() public {
        SeamFixture memory fx = _setupDcapSeamFixture();
        bytes memory sampleQuote = hex"03000200000000000102030405060708";

        // 0 chamadas em todos os casos rejeitados + exatamente 1 chamada no caso válido final (v2Ok).
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);

        // 1. dcapQuoteVerifier == address(0) falha fechado nos consumidores.
        _assertConsumersRejectTee(fx, TCB_UP_TO_DATE, sampleQuote);

        // 2. Configura MockDcapQuoteVerifier: rawDcapQuote vazio falha fechado nos consumidores.
        MockDcapQuoteVerifier mockDcap = new MockDcapQuoteVerifier(true, TCB_UP_TO_DATE);
        fx.tee.setDcapQuoteVerifier(address(mockDcap), true);
        _assertConsumersRejectTee(fx, TCB_UP_TO_DATE, "");

        // 3. Status TCB revogado falha fechado nos consumidores.
        _assertConsumersRejectTee(fx, TCB_REVOKED, sampleQuote);

        // 4. IDcapQuoteVerifier revertendo falha fechado nos consumidores.
        mockDcap.setResult(true, TCB_UP_TO_DATE, true);
        _assertConsumersRejectTee(fx, TCB_UP_TO_DATE, sampleQuote);

        // 5. Citação DCAP válida com TCB permitido aprova os consumidores.
        mockDcap.setResult(true, TCB_UP_TO_DATE, false);

        fx.v2Req.teeAttestation = _makeCoAttestationV2ForVerifier(
            fx.tee,
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            fx.v2MsgHash,
            keccak256(abi.encode(fx.v2Req.proofEnvelope, fx.v2Req.proofPublicInputs)),
            DEFAULT_WORKLOAD_ID,
            fx.nowTs,
            TCB_UP_TO_DATE,
            sampleQuote
        );

        ActionGate.GateResult memory v2Ok = gate.executeRequestV2(fx.v2Req);
        assertTrue(v2Ok.approved);
        assertEq(v2Ok.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(fx.signerKey), 1);

        bytes memory brTeeOk = _makeCoAttestationV2ForVerifier(
            fx.tee,
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            fx.bridgeDigest,
            keccak256(fx.brEnvelope),
            bytes32(fx.blockNum),
            fx.nowTs,
            TCB_UP_TO_DATE,
            sampleQuote
        );
        bridge.settleBlockWithCoAttestedProof(
            fx.blockNum, fx.stateRoot, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, fx.brEnvelope, fx.brInputs, brTeeOk
        );
        assertEq(bridge.settledBlocks(fx.blockNum), fx.stateRoot);
    }

    /// 8. Falsificador de desvio DCAP em `verifyTeeAttestation()`:
    ///    `ActionGate.executeRequestV2` (CAP_PROOF_ENVELOPE) e `ArkheValidityBridge.settleBlockWithCoAttestedProof`
    ///    devem falhar fechado quando falta citacao DCAP valida, sem consumir nonce nem invocar `IChatModel.chat()`.
    function test_execute_high_value_and_v2_reject_dcap_bypass_on_co_attestation_payload() public {
        Bn254Groth16Adapter bn254Adapter = new Bn254Groth16Adapter(address(zkVerifier));
        ProofSchemeRouter router = new ProofSchemeRouter(address(this));
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, address(bn254Adapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            ProofSchemeRouter.ProofSchemeStatus.ACTIVE,
            uint64(block.timestamp + 30 days),
            true
        );

        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            ModelRegistry.ProofSchemeStatus.ACTIVE,
            uint64(block.timestamp + 30 days),
            true
        );
        registry.setModelWithScheme(MODEL_ID_V2, address(mockModel), ReasonCodes.PROOF_SCHEME_BN254_GROTH16);

        // Instancia fresca de WavsSgxTeeVerifier deve impor requireDcapQuote == true por padrao.
        WavsSgxTeeVerifier freshTee = new WavsSgxTeeVerifier(address(this), 3600);
        freshTee.setPinnedMeasurement(PINNED_MR_ENCLAVE, true);
        freshTee.setAuthorizedAttestor(wavs1, true);

        gate.setProofSchemeRouter(router);
        gate.setTeeAttestationVerifier(freshTee);

        bridge.setProofSchemeRouter(IProofSchemeVerifier(address(router)));
        bridge.setTeeVerifier(address(freshTee));
        bridge.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            ArkheValidityBridge.ProofSchemeStatus.ACTIVE,
            uint64(block.timestamp + 30 days),
            true
        );

        bytes memory pubkey = abi.encodePacked(agentSigner);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        uint64 issuedAt = uint64(block.timestamp);

        // Ao longo das 3 tentativas rejeitadas + 1 tentativa válida com DCAP, chat() só pode ser invocado 1 vez.
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);

        // 8a. ActionGate.executeRequestV2 (CAP_PROOF_ENVELOPE) rejeita atestacao legada sem DCAP.
        {
            (ActionGate.ActionRequestV2 memory req, bytes32 msgHash) = _buildDualFactorRequestV2(
                AGENT_PK,
                PROPOSAL_HASH,
                MODEL_ID_V2,
                1,
                PROMPT,
                gate.CAP_PROOF_ENVELOPE(),
                bytes32(0),
                bytes32(0),
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16
            );
            uint256[2] memory pubInputs = [uint256(msgHash) % BN254_R, uint256(DEFAULT_WORKLOAD_ID) % BN254_R];
            (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) =
                _makeValidProof(pubInputs[0], pubInputs[1]);
            bytes memory proofEnvelope = abi.encode(a, b, c);
            bytes32[] memory proofInputs = new bytes32[](2);
            proofInputs[0] = bytes32(pubInputs[0]);
            proofInputs[1] = bytes32(pubInputs[1]);

            bytes32 reportData = freshTee.computeReportDataDigest(
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
                msgHash,
                keccak256(abi.encode(proofEnvelope, proofInputs)),
                DEFAULT_WORKLOAD_ID
            );
            bytes32 attestDigest = freshTee.computeAttestationDigest(PINNED_MR_ENCLAVE, reportData, issuedAt);
            (uint8 tv, bytes32 tr, bytes32 ts) = vm.sign(WAVS_PK_1, attestDigest);
            bytes memory legacyTee = abi.encode(PINNED_MR_ENCLAVE, reportData, issuedAt, abi.encodePacked(tr, ts, tv));

            req.proofEnvelope = proofEnvelope;
            req.proofPublicInputs = proofInputs;
            req.teeAttestation = legacyTee;

            ActionGate.GateResult memory v2Res = gate.executeRequestV2(req);
            assertFalse(v2Res.approved);
            assertEq(v2Res.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
            assertEq(gate.lastNonce(signerKey), 0);
        }

        // 8b. ArkheValidityBridge.settleBlockWithCoAttestedProof rejeita atestacao legada sem DCAP.
        {
            uint256 blockNum = 777;
            bytes32 stateRoot = keccak256("state-root-dcap-bypass-777");
            bytes32 settlementDigest = bridge.computeSettlementDigest(blockNum, stateRoot);
            uint256[2] memory pubInputs = [uint256(stateRoot) % BN254_R, blockNum];
            (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) =
                _makeValidProof(pubInputs[0], pubInputs[1]);
            bytes memory proofEnvelope = abi.encode(a, b, c);
            bytes32[] memory proofInputs = new bytes32[](2);
            proofInputs[0] = bytes32(pubInputs[0]);
            proofInputs[1] = bytes32(pubInputs[1]);

            bytes32 reportData = freshTee.computeReportDataDigest(
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16, settlementDigest, keccak256(proofEnvelope), bytes32(blockNum)
            );
            bytes32 attestDigest = freshTee.computeAttestationDigest(PINNED_MR_ENCLAVE, reportData, issuedAt);
            (uint8 tv, bytes32 tr, bytes32 ts) = vm.sign(WAVS_PK_1, attestDigest);
            bytes memory legacyTee = abi.encode(PINNED_MR_ENCLAVE, reportData, issuedAt, abi.encodePacked(tr, ts, tv));

            vm.expectRevert(
                abi.encodeWithSelector(
                    ArkheValidityBridge.SettlementRejected.selector, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION
                )
            );
            bridge.settleBlockWithCoAttestedProof(
                blockNum, stateRoot, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, proofEnvelope, proofInputs, legacyTee
            );
            assertEq(bridge.settledBlocks(blockNum), bytes32(0));
        }

        // 8c. TeeCoAttestationPayload com status TCB não permitido falha fechado; com citação DCAP válida aprova via executeRequestV2.
        MockDcapQuoteVerifier dcapVerifier = new MockDcapQuoteVerifier(true, TCB_REVOKED);
        freshTee.setDcapQuoteVerifier(address(dcapVerifier), true);
        freshTee.setPinnedMeasurement(PINNED_MR_ENCLAVE, PINNED_MR_SIGNER, true);

        // Disallowed TCB status returned by IDcapQuoteVerifier -> rejeita sem consumir nonce.
        {
            (ActionGate.ActionRequestV2 memory req, bytes32 msgHash) = _buildDualFactorRequestV2(
                AGENT_PK,
                PROPOSAL_HASH,
                MODEL_ID_V2,
                1,
                PROMPT,
                gate.CAP_PROOF_ENVELOPE(),
                bytes32(0),
                bytes32(0),
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16
            );
            uint256[2] memory pubInputs = [uint256(msgHash) % BN254_R, uint256(DEFAULT_WORKLOAD_ID) % BN254_R];
            (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) =
                _makeValidProof(pubInputs[0], pubInputs[1]);
            bytes memory proofEnvelope = abi.encode(a, b, c);
            bytes32[] memory proofInputs = new bytes32[](2);
            proofInputs[0] = bytes32(pubInputs[0]);
            proofInputs[1] = bytes32(pubInputs[1]);

            bytes32 reportData = freshTee.computeReportDataDigest(
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
                msgHash,
                keccak256(abi.encode(proofEnvelope, proofInputs)),
                DEFAULT_WORKLOAD_ID
            );
            bytes32 coDigest = freshTee.computeCoAttestationDigest(
                PINNED_MR_ENCLAVE, PINNED_MR_SIGNER, reportData, issuedAt, TCB_UP_TO_DATE
            );
            (uint8 tv, bytes32 tr, bytes32 ts) = vm.sign(WAVS_PK_1, coDigest);
            bytes memory coTee = abi.encode(
                WavsSgxTeeVerifier.TeeCoAttestationPayload({
                    mrEnclave: PINNED_MR_ENCLAVE,
                    mrSigner: PINNED_MR_SIGNER,
                    reportDataDigest: reportData,
                    issuedAt: issuedAt,
                    tcbStatusHash: TCB_UP_TO_DATE,
                    signaturesPacked: abi.encodePacked(tr, ts, tv),
                    rawDcapQuote: hex"03000200deadbeef"
                })
            );

            req.proofEnvelope = proofEnvelope;
            req.proofPublicInputs = proofInputs;
            req.teeAttestation = coTee;

            ActionGate.GateResult memory badTcbRes = gate.executeRequestV2(req);
            assertFalse(badTcbRes.approved);
            assertEq(badTcbRes.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
            assertEq(gate.lastNonce(signerKey), 0);

            // Agora com citação DCAP válida e TCB UpToDate -> aprova e consome nonce 1.
            dcapVerifier.setResult(true, TCB_UP_TO_DATE, false);
            ActionGate.GateResult memory okHvRes = gate.executeRequestV2(req);
            assertTrue(okHvRes.approved);
            assertEq(okHvRes.reasonCode, ReasonCodes.APPROVED);
            assertEq(gate.lastNonce(signerKey), 1);
        }
    }

    function _buildSgxV3HighSQuote(bytes32 reportDataHead, bytes32 mrEnclave, bytes32 mrSigner)
        internal
        pure
        returns (bytes memory quote)
    {
        // Header (48 bytes) + SGX EnclaveReport (384 bytes) + sigDataLen (4 bytes) + P-256 sig (64 bytes, high-s)
        quote = new bytes(48 + 384 + 4 + 64);
        // version = 3 (LE), attKeyType = 2 (LE), teeType = SGX (0)
        quote[0] = 0x03;
        quote[2] = 0x02;
        // qeSvn = 1, pceSvn = 1
        quote[8] = 0x01;
        quote[10] = 0x01;
        // Intel QE Vendor ID (16 bytes em offset 12..28)
        bytes16 qeVendorId = 0x939a7233f79c4ca9940a0db3957f0607;
        for (uint256 i = 0; i < 16; i++) {
            quote[12 + i] = qeVendorId[i];
        }
        // EnclaveReport (offset 48): attributes = 0 (DEBUG == 0), mrEnclave em +64, mrSigner em +128, reportData em +320
        assembly {
            mstore(add(add(quote, 0x20), 112), mrEnclave)
            mstore(add(add(quote, 0x20), 176), mrSigner)
            mstore(add(add(quote, 0x20), 368), reportDataHead)
            // sigDataLen = 64 (0x40000000 em LE no offset 432)
            mstore8(add(add(quote, 0x20), 432), 0x40)
            // Assinatura P-256 com componente `s` high-s (P256_HALF_N < s < P256_N)
            mstore(add(add(quote, 0x20), 436), 0x4e011b2d17d3fda5bb689a9ba1c8ee22d7ec20447cc6b07ddc9fd922e1e6af6b)
            mstore(add(add(quote, 0x20), 468), 0xf000000000000000000000000000000000000000000000000000000000000001)
        }
    }

    /// 9. Costura end-to-end com `AutomataDcapQuoteAdapter`:
    ///    Valida que `ActionGate.executeRequestV2` e `ArkheValidityBridge.settleBlockWithCoAttestedProof`
    ///    aprovam citações Intel DCAP com assinatura P-256 `high-s` via `AutomataDcapQuoteAdapter`
    ///    e falham fechado (sem consumir nonce, chamar `chat()` ou liquidar bloco) quando a Automata
    ///    retorna `false` ou reverte.
    function test_action_gate_and_bridge_verify_dcap_via_automata_adapter() public {
        Bn254Groth16Adapter bn254Adapter = new Bn254Groth16Adapter(address(zkVerifier));
        ProofSchemeRouter router = new ProofSchemeRouter(address(this));
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, address(bn254Adapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            ProofSchemeRouter.ProofSchemeStatus.ACTIVE,
            uint64(block.timestamp + 30 days),
            true
        );

        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            ModelRegistry.ProofSchemeStatus.ACTIVE,
            uint64(block.timestamp + 30 days),
            true
        );
        registry.setModelWithScheme(MODEL_ID_V2, address(mockModel), ReasonCodes.PROOF_SCHEME_BN254_GROTH16);

        MockAutomataDcapAttestation automataMock = new MockAutomataDcapAttestation();
        AutomataDcapQuoteAdapter adapter =
            new AutomataDcapQuoteAdapter(address(this), address(automataMock), address(0x50CC), 5_000_000, false);

        WavsSgxTeeVerifier automataTee = new WavsSgxTeeVerifier(address(this), 3600);
        automataTee.setPinnedMeasurement(PINNED_MR_ENCLAVE, PINNED_MR_SIGNER, true);
        automataTee.setAuthorizedAttestor(wavs1, true);
        automataTee.setDcapQuoteVerifier(address(adapter), true);

        gate.setProofSchemeRouter(router);
        gate.setTeeAttestationVerifier(automataTee);

        bridge.setProofSchemeRouter(IProofSchemeVerifier(address(router)));
        bridge.setTeeVerifier(address(automataTee));
        bridge.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            ArkheValidityBridge.ProofSchemeStatus.ACTIVE,
            uint64(block.timestamp + 30 days),
            true
        );

        bytes memory pubkey = abi.encodePacked(agentSigner);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        uint64 issuedAt = uint64(block.timestamp);

        // Apenas a tentativa válida no ActionGate deve invocar `IChatModel.chat()`.
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);

        // 9a. Fluxo ActionGate.executeRequestV2 com citação SGX v3 high-s via AutomataDcapQuoteAdapter.
        {
            (ActionGate.ActionRequestV2 memory req, bytes32 msgHash) = _buildDualFactorRequestV2(
                AGENT_PK,
                PROPOSAL_HASH,
                MODEL_ID_V2,
                1,
                PROMPT,
                gate.CAP_PROOF_ENVELOPE(),
                bytes32(0),
                bytes32(0),
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16
            );
            uint256[2] memory pubInputs = [uint256(msgHash) % BN254_R, uint256(DEFAULT_WORKLOAD_ID) % BN254_R];
            (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) =
                _makeValidProof(pubInputs[0], pubInputs[1]);
            bytes memory proofEnvelope = abi.encode(a, b, c);
            bytes32[] memory proofInputs = new bytes32[](2);
            proofInputs[0] = bytes32(pubInputs[0]);
            proofInputs[1] = bytes32(pubInputs[1]);

            bytes32 reportData = automataTee.computeReportDataDigest(
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
                msgHash,
                keccak256(abi.encode(proofEnvelope, proofInputs)),
                DEFAULT_WORKLOAD_ID
            );
            bytes32 coDigest = automataTee.computeCoAttestationDigest(
                PINNED_MR_ENCLAVE, PINNED_MR_SIGNER, reportData, issuedAt, TCB_UP_TO_DATE
            );
            (uint8 tv, bytes32 tr, bytes32 ts) = vm.sign(WAVS_PK_1, coDigest);
            bytes memory highSQuote = _buildSgxV3HighSQuote(reportData, PINNED_MR_ENCLAVE, PINNED_MR_SIGNER);
            bytes memory coTee = abi.encode(
                WavsSgxTeeVerifier.TeeCoAttestationPayload({
                    mrEnclave: PINNED_MR_ENCLAVE,
                    mrSigner: PINNED_MR_SIGNER,
                    reportDataDigest: reportData,
                    issuedAt: issuedAt,
                    tcbStatusHash: TCB_UP_TO_DATE,
                    signaturesPacked: abi.encodePacked(tr, ts, tv),
                    rawDcapQuote: highSQuote
                })
            );

            req.proofEnvelope = proofEnvelope;
            req.proofPublicInputs = proofInputs;
            req.teeAttestation = coTee;

            // Automata retorna false -> fail-closed sem consumir nonce.
            automataMock.setForceFail(true, bytes("X509_CERT_EXPIRED"));
            ActionGate.GateResult memory failRes = gate.executeRequestV2(req);
            assertFalse(failRes.approved);
            assertEq(failRes.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
            assertEq(gate.lastNonce(signerKey), 0);
            automataMock.setForceFail(false, "");

            // Automata reverte -> fail-closed sem consumir nonce.
            automataMock.setShouldRevert(true);
            ActionGate.GateResult memory revRes = gate.executeRequestV2(req);
            assertFalse(revRes.approved);
            assertEq(revRes.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
            assertEq(gate.lastNonce(signerKey), 0);
            automataMock.setShouldRevert(false);

            // Automata aprova citação high-s -> ActionGate aprova e consome nonce 1.
            ActionGate.GateResult memory okRes = gate.executeRequestV2(req);
            assertTrue(okRes.approved);
            assertEq(okRes.reasonCode, ReasonCodes.APPROVED);
            assertEq(gate.lastNonce(signerKey), 1);
        }

        // 9b. Fluxo ArkheValidityBridge.settleBlockWithCoAttestedProof com citação SGX v3 high-s via AutomataDcapQuoteAdapter.
        {
            uint256 blockNum = 888;
            bytes32 stateRoot = keccak256("state-root-automata-adapter-888");
            bytes32 settlementDigest = bridge.computeSettlementDigest(blockNum, stateRoot);
            uint256[2] memory pubInputs = [uint256(stateRoot) % BN254_R, blockNum];
            (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) =
                _makeValidProof(pubInputs[0], pubInputs[1]);
            bytes memory proofEnvelope = abi.encode(a, b, c);
            bytes32[] memory proofInputs = new bytes32[](2);
            proofInputs[0] = bytes32(pubInputs[0]);
            proofInputs[1] = bytes32(pubInputs[1]);

            bytes32 reportData = automataTee.computeReportDataDigest(
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16, settlementDigest, keccak256(proofEnvelope), bytes32(blockNum)
            );
            bytes32 coDigest = automataTee.computeCoAttestationDigest(
                PINNED_MR_ENCLAVE, PINNED_MR_SIGNER, reportData, issuedAt, TCB_UP_TO_DATE
            );
            (uint8 tv, bytes32 tr, bytes32 ts) = vm.sign(WAVS_PK_1, coDigest);
            bytes memory highSQuote = _buildSgxV3HighSQuote(reportData, PINNED_MR_ENCLAVE, PINNED_MR_SIGNER);
            bytes memory coTee = abi.encode(
                WavsSgxTeeVerifier.TeeCoAttestationPayload({
                    mrEnclave: PINNED_MR_ENCLAVE,
                    mrSigner: PINNED_MR_SIGNER,
                    reportDataDigest: reportData,
                    issuedAt: issuedAt,
                    tcbStatusHash: TCB_UP_TO_DATE,
                    signaturesPacked: abi.encodePacked(tr, ts, tv),
                    rawDcapQuote: highSQuote
                })
            );

            // Automata retorna false -> bridge rejeita fail-closed.
            automataMock.setForceFail(true, bytes("PCK_CERT_REVOKED_BY_CRL"));
            vm.expectRevert(
                abi.encodeWithSelector(
                    ArkheValidityBridge.SettlementRejected.selector, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION
                )
            );
            bridge.settleBlockWithCoAttestedProof(
                blockNum, stateRoot, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, proofEnvelope, proofInputs, coTee
            );
            assertEq(bridge.settledBlocks(blockNum), bytes32(0));
            automataMock.setForceFail(false, "");

            // Automata reverte -> bridge rejeita fail-closed.
            automataMock.setShouldRevert(true);
            vm.expectRevert(
                abi.encodeWithSelector(
                    ArkheValidityBridge.SettlementRejected.selector, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION
                )
            );
            bridge.settleBlockWithCoAttestedProof(
                blockNum, stateRoot, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, proofEnvelope, proofInputs, coTee
            );
            assertEq(bridge.settledBlocks(blockNum), bytes32(0));
            automataMock.setShouldRevert(false);

            // Automata aprova citação high-s -> bridge liquida o bloco.
            bridge.settleBlockWithCoAttestedProof(
                blockNum, stateRoot, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, proofEnvelope, proofInputs, coTee
            );
            assertEq(bridge.settledBlocks(blockNum), stateRoot);
        }
    }
}
