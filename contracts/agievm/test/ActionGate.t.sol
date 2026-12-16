// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {IProofSchemeVerifier} from "../src/IProofSchemeVerifier.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ProofSchemeRouter} from "../src/ProofSchemeRouter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlane} from "../src/SafetyPlane.sol";
import {WavsSgxTeeVerifier} from "../src/WavsSgxTeeVerifier.sol";
import {MockDcapQuoteVerifier} from "./mocks/MockDcapQuoteVerifier.sol";
import {SafetyPlaneStub} from "./mocks/SafetyPlaneStub.sol";

contract RevertingAegisPolicyRegistry {
    function verifySkill(bytes32, bytes32) external pure returns (bool, bytes32) {
        revert("AEGIS_POLICY_REGISTRY_UNAVAILABLE");
    }
}

contract AlwaysValidProofVerifier is IProofSchemeVerifier {
    function verifyProofEnvelope(bytes32, bytes calldata, bytes32[] calldata)
        external
        pure
        override
        returns (bool, bytes32)
    {
        return (true, ReasonCodes.APPROVED);
    }
}

contract ActionGateTest is Test {
    uint256 private constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant OTHER_PK = 0xB0B;

    bytes32 private constant GATE_VERSION = keccak256("agievm-stage0-v0.1.0");
    bytes32 private constant POLICY_ID = keccak256("policy-stage0-default");
    bytes32 private constant MODEL_ID = keccak256("chatevm-mock-v0");
    bytes32 private constant MODEL_ID_ALT = keccak256("chatevm-mock-alt");
    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-001");
    bytes private constant PROMPT = bytes("verificar acao stage0");
    bytes private constant DEFAULT_REPLY = bytes("resposta-stage0-ok");
    bytes32 private constant FIXED_SEED = keccak256("seed-stage0-deterministica");

    SafetyPlaneStub private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private registry;
    MockChatModel private mockModel;
    ActionGate private gate;
    address private signer;

    event ReceiptAnchored(
        bytes32 indexed receiptHash,
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        bytes32 chatSeed,
        bytes32 replyHash,
        bytes32 gateVersion,
        bytes32 policyId,
        bytes32 signatureScheme
    );

    event SkillReceiptAnchored(
        bytes32 indexed receiptHash,
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        bytes32 skillId,
        bytes32 skillHash,
        bytes32 chatSeed,
        bytes32 replyHash,
        bytes32 gateVersion,
        bytes32 policyId,
        bytes32 signatureScheme
    );

    function setUp() public {
        signer = vm.addr(SIGNER_PK);
        safetyPlane = new SafetyPlaneStub();
        verifier = new ECDSAVerifier();
        registry = new ModelRegistry();
        mockModel = new MockChatModel("mock-chatevm-stage0", DEFAULT_REPLY, keccak256("salt-1"));
        mockModel.setFixedSeed(true, FIXED_SEED);
        registry.setModel(MODEL_ID, address(mockModel));
        gate = new ActionGate(safetyPlane, verifier, registry, GATE_VERSION, POLICY_ID);
    }

    function _signAction(uint256 pk, bytes32 proposalHash, bytes32 modelId, uint256 nonce, bytes memory prompt)
        internal
        view
        returns (bytes memory sig, bytes32 digest)
    {
        digest = gate.computeMessageHash(proposalHash, modelId, nonce, prompt);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        sig = abi.encodePacked(r, s, v);
    }

    /// 1. Assinatura válida aprova, chama IChatModel.chat() e emite ReceiptAnchored com chatSeed.
    function test_valid_signature_approves_and_calls_chat() public {
        (bytes memory sig,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);

        bytes32 expectedReplyHash = keccak256(DEFAULT_REPLY);
        bytes32 expectedReceiptHash = keccak256(
            abi.encode(
                PROPOSAL_HASH,
                MODEL_ID,
                uint256(1),
                FIXED_SEED,
                expectedReplyHash,
                GATE_VERSION,
                POLICY_ID,
                ReasonCodes.SCHEME_ECDSA_SECP256K1
            )
        );

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);
        vm.expectEmit(true, true, true, true, address(gate));
        emit ReceiptAnchored(
            expectedReceiptHash,
            PROPOSAL_HASH,
            MODEL_ID,
            FIXED_SEED,
            expectedReplyHash,
            GATE_VERSION,
            POLICY_ID,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        ActionGate.GateResult memory res =
            gate.executeAction(PROPOSAL_HASH, MODEL_ID, 1, PROMPT, sig, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1);

        assertTrue(res.approved);
        assertEq(res.reasonCode, ReasonCodes.APPROVED);
        assertEq(res.chatSeed, FIXED_SEED);
        assertEq(res.replyHash, expectedReplyHash);
        assertEq(res.receiptHash, expectedReceiptHash);
        assertEq(keccak256(res.reply), expectedReplyHash);
    }

    /// 2. Assinatura inválida rejeita com REJECTED_INVALID_SIGNATURE e NÃO chama chat().
    function test_invalid_signature_rejects_and_does_not_call_chat() public {
        // Assina com outra chave privada que não corresponde ao pubkey informado.
        (bytes memory wrongSig,) = _signAction(OTHER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, wrongSig, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assertEq(res.receiptHash, bytes32(0));
        assertEq(res.chatSeed, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    /// 3. Assinatura maleável (high-s) rejeita com REJECTED_INVALID_SIGNATURE e NÃO chama chat().
    function test_high_s_signature_rejects() public {
        bytes32 digest = gate.computeMessageHash(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);

        // Constrói assinatura maleável equivalente na metade superior da ordem secp256k1.
        bytes32 highS = bytes32(SECP256K1_N - uint256(s));
        uint8 flippedV = v == 27 ? 28 : 27;
        bytes memory malleableSig = abi.encodePacked(r, highS, flippedV);
        bytes memory pubkey = abi.encodePacked(signer);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, malleableSig, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assertEq(res.receiptHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    /// 4. Nonce repetido rejeita com REJECTED_REPLAY_NONCE e NÃO chama chat().
    function test_repeated_nonce_rejects_and_does_not_call_chat() public {
        (bytes memory sig1,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);

        // Primeira execução com nonce 1 deve aprovar.
        ActionGate.GateResult memory first =
            gate.executeAction(PROPOSAL_HASH, MODEL_ID, 1, PROMPT, sig1, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1);
        assertTrue(first.approved);

        // Reexecução com o mesmo nonce 1 deve rejeitar sem chamar chat().
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory replayRes =
            gate.executeAction(PROPOSAL_HASH, MODEL_ID, 1, PROMPT, sig1, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1);

        assertFalse(replayRes.approved);
        assertEq(replayRes.reasonCode, ReasonCodes.REJECTED_REPLAY_NONCE);
        assertEq(replayRes.receiptHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    /// 5. Esquema não suportado (ED25519) rejeita antes da verificação com REJECTED_UNSUPPORTED_SIGNATURE_SCHEME e NÃO chama chat().
    function test_unsupported_scheme_rejects_before_verification() public {
        // Assinatura e pubkey propositalmente inválidos para ECDSA para provar rejeição antes da recuperação.
        bytes memory dummyEd25519Sig = hex"deadbeef";
        bytes memory dummyEd25519Pubkey = hex"1234";

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, dummyEd25519Sig, dummyEd25519Pubkey, ReasonCodes.SCHEME_ED25519
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        assertEq(res.receiptHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    /// 6. Veto do SafetyPlaneStub bloqueia execução com REJECTED_SAFETY_PLANE e NÃO chama chat().
    function test_safety_plane_veto_blocks_execution() public {
        assertTrue(safetyPlane.IS_STAGE0_STUB());
        safetyPlane.setProposalVeto(PROPOSAL_HASH, true);

        (bytes memory sig,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);

        // Nem o verificador de assinatura nem o modelo devem ser chamados após veto do SafetyPlane.
        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 0);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res =
            gate.executeAction(PROPOSAL_HASH, MODEL_ID, 1, PROMPT, sig, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1);

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_SAFETY_PLANE);
        assertEq(res.receiptHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    /// 7. Interface IChatModel corresponde exatamente ao whitepaper ChatEVM e ancora answer.seed no recibo.
    function test_chat_interface_matches_whitepaper() public {
        // Verifica seletores exatos das funções do whitepaper ChatEVM.
        assertEq(IChatModel.chat.selector, bytes4(keccak256("chat(bytes)")));
        assertEq(IChatModel.replay.selector, bytes4(keccak256("replay(bytes,bytes32)")));
        assertEq(IChatModel.card.selector, bytes4(keccak256("card()")));

        // Verifica retorno direto de Answer{read, reply, seed} via chat(), replay() e card().
        IChatModel model = IChatModel(address(mockModel));
        IChatModel.Answer memory directAnswer = model.chat(PROMPT);
        assertEq(keccak256(directAnswer.read), keccak256(PROMPT));
        assertEq(keccak256(directAnswer.reply), keccak256(DEFAULT_REPLY));
        assertEq(directAnswer.seed, FIXED_SEED);

        IChatModel.Answer memory replayAnswer = model.replay(PROMPT, directAnswer.seed);
        assertEq(keccak256(replayAnswer.read), keccak256(PROMPT));
        assertEq(keccak256(replayAnswer.reply), keccak256(DEFAULT_REPLY));
        assertEq(replayAnswer.seed, directAnswer.seed);
        assertEq(keccak256(bytes(model.card())), keccak256(bytes("mock-chatevm-stage0")));

        // Verifica que o ActionGate invoca chat(bytes) e ancora a seed exata em ReceiptAnchored.
        (bytes memory sig,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);

        vm.recordLogs();
        ActionGate.GateResult memory res =
            gate.executeAction(PROPOSAL_HASH, MODEL_ID, 1, PROMPT, sig, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1);

        assertTrue(res.approved);
        assertEq(res.chatSeed, directAnswer.seed);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].emitter, address(gate));
        (
            bytes32 loggedSeed,
            bytes32 loggedReplyHash,
            bytes32 loggedGateVersion,
            bytes32 loggedPolicyId,
            bytes32 loggedScheme
        ) = abi.decode(logs[0].data, (bytes32, bytes32, bytes32, bytes32, bytes32));
        assertEq(loggedSeed, directAnswer.seed);
        assertEq(loggedReplyHash, keccak256(directAnswer.reply));
        assertEq(loggedGateVersion, GATE_VERSION);
        assertEq(loggedPolicyId, POLICY_ID);
        assertEq(loggedScheme, ReasonCodes.SCHEME_ECDSA_SECP256K1);
    }

    /// 8. ActionGate resolve modelId via ModelRegistry e invoca o contrato de modelo resolvido.
    function test_model_registry_resolves_model_id() public {
        bytes memory altReply = bytes("resposta-modelo-alternativo");
        bytes32 altSeed = keccak256("seed-modelo-alternativo");
        MockChatModel altModel = new MockChatModel("mock-chatevm-alt", altReply, keccak256("salt-alt"));
        altModel.setFixedSeed(true, altSeed);

        // Controle de acesso: endereço não-deployer não pode registrar modelo.
        vm.prank(address(0xBEEF));
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.setModel(MODEL_ID_ALT, address(altModel));

        // Deployer registra MODEL_ID_ALT -> altModel.
        registry.setModel(MODEL_ID_ALT, address(altModel));
        assertEq(registry.resolve(MODEL_ID_ALT), address(altModel));

        (bytes memory sig,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID_ALT, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);

        // Deve chamar altModel e NÃO mockModel.
        vm.expectCall(address(altModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        ActionGate.GateResult memory res =
            gate.executeAction(PROPOSAL_HASH, MODEL_ID_ALT, 1, PROMPT, sig, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1);

        assertTrue(res.approved);
        assertEq(res.chatSeed, altSeed);
        assertEq(res.replyHash, keccak256(altReply));
        assertEq(keccak256(res.reply), keccak256(altReply));
    }

    /// Fuzz 1: qualquer assinatura maleável (high-s) deve rejeitar com REJECTED_INVALID_SIGNATURE sem chamar chat().
    function testFuzz_high_s_signature_rejects(
        uint256 rawPk,
        bytes32 proposalHash,
        uint256 nonce,
        bytes calldata prompt
    ) public {
        uint256 pk = bound(rawPk, 1, SECP256K1_N - 1);
        nonce = bound(nonce, 1, type(uint256).max);

        address fuzzSigner = vm.addr(pk);
        bytes32 digest = gate.computeMessageHash(proposalHash, MODEL_ID, nonce, prompt);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);

        bytes32 highS = bytes32(SECP256K1_N - uint256(s));
        uint8 flippedV = v == 27 ? 28 : 27;
        bytes memory malleableSig = abi.encodePacked(r, highS, flippedV);
        bytes memory pubkey = abi.encodePacked(fuzzSigner);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            proposalHash, MODEL_ID, nonce, prompt, malleableSig, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assertEq(res.receiptHash, bytes32(0));
        assertEq(res.chatSeed, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    /// Fuzz 2: qualquer valor v fora de {27, 28} deve rejeitar com REJECTED_INVALID_SIGNATURE sem chamar chat().
    function testFuzz_invalid_v_rejects_without_calling_chat(
        uint8 invalidV,
        bytes32 proposalHash,
        uint256 nonce,
        bytes calldata prompt
    ) public {
        vm.assume(invalidV != 27 && invalidV != 28);
        nonce = bound(nonce, 1, type(uint256).max);

        bytes32 digest = gate.computeMessageHash(proposalHash, MODEL_ID, nonce, prompt);
        (, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        bytes memory badVSig = abi.encodePacked(r, s, invalidV);
        bytes memory pubkey = abi.encodePacked(signer);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            proposalHash, MODEL_ID, nonce, prompt, badVSig, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assertEq(res.receiptHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    /// Fuzz 3 (M1): veto do SafetyPlane sempre precede verificação de assinatura e execução de chat().
    function testFuzz_safety_plane_veto_precedes_signature_and_execution(
        uint8 vetoMode,
        bytes32 proposalHash,
        uint256 nonce,
        bytes calldata prompt,
        bytes calldata arbitrarySig
    ) public {
        uint8 mode = vetoMode % 3;
        if (mode == 0) {
            safetyPlane.setVetoAll(true);
        } else if (mode == 1) {
            safetyPlane.setProposalVeto(proposalHash, true);
        } else {
            safetyPlane.setModelVeto(MODEL_ID, true);
        }

        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 0);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            proposalHash,
            MODEL_ID,
            nonce,
            prompt,
            arbitrarySig,
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_SAFETY_PLANE);
        assertEq(res.receiptHash, bytes32(0));
        assertEq(res.chatSeed, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    /// Fuzz 4: ModelRegistry resolve modelId de forma imutável (sem proxy), bloqueia não-deployer e rejeita modelo desconhecido sem chamar chat().
    function testFuzz_model_registry_immutable_resolution(
        bytes32 modelId,
        address modelAddr,
        address unauthorizedCaller
    ) public {
        vm.assume(modelId != bytes32(0) && modelId != MODEL_ID);
        vm.assume(modelAddr != address(0));
        vm.assume(unauthorizedCaller != address(this));

        assertEq(registry.deployer(), address(this));
        assertEq(registry.resolve(modelId), address(0));

        // Modelo não registrado deve rejeitar com REJECTED_UNKNOWN_MODEL e não chamar chat().
        (bytes memory sig,) = _signAction(SIGNER_PK, PROPOSAL_HASH, modelId, 1, PROMPT);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory unknownRes = gate.executeAction(
            PROPOSAL_HASH, modelId, 1, PROMPT, sig, abi.encodePacked(signer), ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(unknownRes.approved);
        assertEq(unknownRes.reasonCode, ReasonCodes.REJECTED_UNKNOWN_MODEL);

        // Não-deployer não pode registrar modelo.
        vm.prank(unauthorizedCaller);
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.setModel(modelId, modelAddr);

        // Deployer registra e resolve exatamente o endereço informado.
        registry.setModel(modelId, modelAddr);
        assertEq(registry.resolve(modelId), modelAddr);
    }

    /// Fuzz 5: assinatura válida aprova, atualiza lastNonce e ancora recibo S3 com chatSeed e modelId.
    function testFuzz_valid_signature_approves_and_anchors_receipt(
        uint256 rawPk,
        bytes32 proposalHash,
        uint256 nonce,
        bytes calldata prompt
    ) public {
        uint256 pk = bound(rawPk, 1, SECP256K1_N - 1);
        nonce = bound(nonce, 1, type(uint256).max);

        address fuzzSigner = vm.addr(pk);
        bytes memory pubkey = abi.encodePacked(fuzzSigner);
        (bytes memory sig,) = _signAction(pk, proposalHash, MODEL_ID, nonce, prompt);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, prompt), 1);
        vm.recordLogs();

        ActionGate.GateResult memory res =
            gate.executeAction(proposalHash, MODEL_ID, nonce, prompt, sig, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1);

        assertTrue(res.approved);
        assertEq(res.reasonCode, ReasonCodes.APPROVED);
        assertEq(res.chatSeed, FIXED_SEED);
        assertEq(res.replyHash, keccak256(DEFAULT_REPLY));

        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        assertEq(gate.lastNonce(signerKey), nonce);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].topics[1], res.receiptHash);
        assertEq(logs[0].topics[2], proposalHash);
        assertEq(logs[0].topics[3], MODEL_ID);
    }

    function _buildSignedSkillRequestV2(
        ActionGate targetGate,
        uint256 pk,
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes memory prompt,
        bytes32 skillId,
        bytes32 skillHash,
        uint256 capabilityFlags
    ) internal view returns (ActionGate.ActionRequestV2 memory req) {
        req.proposalHash = proposalHash;
        req.modelId = modelId;
        req.nonce = nonce;
        req.prompt = prompt;
        req.pubkey = abi.encodePacked(vm.addr(pk));
        req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req.capabilityFlags = capabilityFlags;
        req.skillId = skillId;
        req.skillHash = skillHash;

        bytes32 digest = targetGate.computeRequestV2MessageHash(req);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        req.signature = abi.encodePacked(r, s, v);
    }

    /// 6. ActionGate resolve AegisPolicyRegistry via SafetyPlane e rejeita skill não pinado, hash divergente e revogado sem chamar chat() nem consumir nonce.
    function test_aegis_skill_verification_via_safety_plane_enforces_distinct_reason_codes() public {
        vm.warp(1_700_000_000);

        address governance = address(0x607E);
        address relayer = address(0xAE1A);
        bytes32 skillId = keccak256("juno-1:5145:skill.swap.v1");
        bytes32 skillHash = sha256("juno-skill-manifest-v1");
        bytes32 tamperedHash = sha256("juno-skill-manifest-tampered");
        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        AegisPolicyRegistry policyReg = new AegisPolicyRegistry();
        policyReg.setGovernance(governance);
        vm.prank(governance);
        policyReg.setRelayer(relayer);

        uint256 policyVersion = policyReg.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            keccak256("scope:skill:governed"),
            uint64(block.timestamp + 7 days),
            keccak256("policy-doc-skill-v1")
        );

        SafetyPlane prodSafetyPlane = new SafetyPlane(policyReg);
        prodSafetyPlane.setActivePolicy(POLICY_ID, policyVersion);
        prodSafetyPlane.setModelAllowed(MODEL_ID, true);

        ActionGate skillGate = new ActionGate(prodSafetyPlane, verifier, registry, GATE_VERSION, POLICY_ID);
        prodSafetyPlane.setAuthorizedGate(address(skillGate));

        assertEq(address(skillGate.resolvePolicyRegistry()), address(policyReg));

        uint256 capSkill = skillGate.CAP_SKILL_PIN();

        // Apenas os 2 caminhos aprovados (C e D antes de 48h) devem invocar IChatModel.chat().
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 2);

        // A. Skill não pinado -> REJECTED_UNPINNED_SKILL, sem chat() e sem atualizar lastNonce.
        ActionGate.ActionRequestV2 memory reqUnpinned = _buildSignedSkillRequestV2(
            skillGate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT, skillId, skillHash, capSkill
        );
        ActionGate.GateResult memory resUnpinned = skillGate.executeRequestV2(reqUnpinned);
        assertFalse(resUnpinned.approved);
        assertEq(resUnpinned.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
        assertEq(skillGate.lastNonce(signerKey), 0);

        // Governance pina o skill.
        vm.prank(governance);
        policyReg.pinSkill(skillId, skillHash);

        // B. Hash divergente -> REJECTED_SKILL_HASH_MISMATCH, sem chat() e sem atualizar lastNonce.
        ActionGate.ActionRequestV2 memory reqMismatch = _buildSignedSkillRequestV2(
            skillGate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT, skillId, tamperedHash, capSkill
        );
        ActionGate.GateResult memory resMismatch = skillGate.executeRequestV2(reqMismatch);
        assertFalse(resMismatch.approved);
        assertEq(resMismatch.reasonCode, ReasonCodes.REJECTED_SKILL_HASH_MISMATCH);
        assertEq(skillGate.lastNonce(signerKey), 0);

        // B2. Flag de capacidade desconhecida -> REJECTED_POLICY_VIOLATION, fail-closed sem chat() nem nonce.
        ActionGate.ActionRequestV2 memory reqUnknownCap = _buildSignedSkillRequestV2(
            skillGate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT, skillId, skillHash, capSkill | (1 << 15)
        );
        ActionGate.GateResult memory resUnknownCap = skillGate.executeRequestV2(reqUnknownCap);
        assertFalse(resUnknownCap.approved);
        assertEq(resUnknownCap.reasonCode, ReasonCodes.REJECTED_POLICY_VIOLATION);
        assertEq(skillGate.lastNonce(signerKey), 0);

        // C. Skill pinado e íntegro -> APPROVED, atualiza lastNonce, chama chat() e emite recibo V2 rederivável.
        ActionGate.GateResult memory resOk = skillGate.executeRequestV2(reqUnpinned);
        assertTrue(resOk.approved);
        assertEq(resOk.reasonCode, ReasonCodes.APPROVED);
        assertEq(skillGate.lastNonce(signerKey), 1);

        bytes32 expectedV2ReceiptHash = keccak256(
            abi.encode(
                PROPOSAL_HASH,
                MODEL_ID,
                uint256(1),
                resOk.chatSeed,
                resOk.replyHash,
                GATE_VERSION,
                POLICY_ID,
                ReasonCodes.SCHEME_ECDSA_SECP256K1,
                capSkill,
                ActionGate.ActionType.CHAT,
                keccak256(bytes("")),
                skillId,
                skillHash,
                bytes32(0),
                bytes32(0)
            )
        );
        assertEq(resOk.receiptHash, expectedV2ReceiptHash);

        // D. Revogação emergencial (48h timelock): ainda ativo em 48h - 1, rejeitado em 48h.
        uint256 t0 = vm.getBlockTimestamp();
        vm.prank(relayer);
        policyReg.emergencyRevokeSkill(skillId, keccak256("cve-2026-skill"));

        vm.warp(t0 + 48 hours - 1);
        ActionGate.ActionRequestV2 memory reqBeforeCutoff = _buildSignedSkillRequestV2(
            skillGate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 2, PROMPT, skillId, skillHash, capSkill
        );
        ActionGate.GateResult memory resBeforeCutoff = skillGate.executeRequestV2(reqBeforeCutoff);
        assertTrue(resBeforeCutoff.approved);
        assertEq(skillGate.lastNonce(signerKey), 2);

        vm.warp(t0 + 48 hours);
        ActionGate.ActionRequestV2 memory reqRevoked = _buildSignedSkillRequestV2(
            skillGate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 3, PROMPT, skillId, skillHash, capSkill
        );
        ActionGate.GateResult memory resRevoked = skillGate.executeRequestV2(reqRevoked);
        assertFalse(resRevoked.approved);
        assertEq(resRevoked.reasonCode, ReasonCodes.REJECTED_REVOKED_SKILL);
        assertEq(skillGate.lastNonce(signerKey), 2);
    }

    /// 7. ActionGate falha em modo fail-closed quando AegisPolicyRegistry está ausente ou reverte.
    function test_aegis_skill_verification_fails_closed_when_registry_missing_or_reverting() public {
        bytes32 skillId = keccak256("juno-1:5145:skill.failclosed.v1");
        bytes32 skillHash = sha256("fail-closed-v1");

        // Nenhum dos caminhos fail-closed deve invocar IChatModel.chat().
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        // `gate` usa SafetyPlaneStub sem policyRegistry configurado -> fail-closed.
        ActionGate.ActionRequestV2 memory req = _buildSignedSkillRequestV2(
            gate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT, skillId, skillHash, gate.CAP_SKILL_PIN()
        );
        ActionGate.GateResult memory resMissing = gate.executeRequestV2(req);
        assertFalse(resMissing.approved);
        assertEq(resMissing.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);

        // Vinculando contrato que reverte em verifySkill -> fail-closed.
        RevertingAegisPolicyRegistry revertingReg = new RevertingAegisPolicyRegistry();
        gate.setPolicyRegistry(AegisPolicyRegistry(address(revertingReg)));

        ActionGate.GateResult memory resReverting = gate.executeRequestV2(req);
        assertFalse(resReverting.approved);
        assertEq(resReverting.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
    }

    /// 8. Sobrecarga de 9 argumentos emite SkillReceiptAnchored junto a ReceiptAnchored com receiptHash de 10 campos.
    function test_nine_arg_execute_action_emits_skill_receipt_anchored_with_10_field_hash() public {
        bytes32 skillId = keccak256("juno-1:5145:skill.audit.v1");
        bytes32 skillHash = sha256("juno-skill-audit-v1");
        bytes memory pubkey = abi.encodePacked(signer);

        AegisPolicyRegistry policyReg = new AegisPolicyRegistry();
        address skillGov = address(0x607E);
        policyReg.setGovernance(skillGov);
        vm.prank(skillGov);
        policyReg.pinSkill(skillId, skillHash);
        gate.setPolicyRegistry(policyReg);

        bytes32 digest = gate.computeMessageHash(PROPOSAL_HASH, MODEL_ID, 1, PROMPT, skillId, skillHash);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        bytes memory sig = abi.encodePacked(r, s, v);

        bytes32 expectedReplyHash = keccak256(DEFAULT_REPLY);
        bytes32 expectedReceiptHash = keccak256(
            abi.encode(
                PROPOSAL_HASH,
                MODEL_ID,
                uint256(1),
                FIXED_SEED,
                expectedReplyHash,
                GATE_VERSION,
                POLICY_ID,
                ReasonCodes.SCHEME_ECDSA_SECP256K1,
                skillId,
                skillHash
            )
        );

        vm.expectEmit(true, true, true, true, address(gate));
        emit ReceiptAnchored(
            expectedReceiptHash,
            PROPOSAL_HASH,
            MODEL_ID,
            FIXED_SEED,
            expectedReplyHash,
            GATE_VERSION,
            POLICY_ID,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        vm.expectEmit(true, true, true, true, address(gate));
        emit SkillReceiptAnchored(
            expectedReceiptHash,
            PROPOSAL_HASH,
            MODEL_ID,
            skillId,
            skillHash,
            FIXED_SEED,
            expectedReplyHash,
            GATE_VERSION,
            POLICY_ID,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, skillId, skillHash, sig, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertTrue(res.approved);
        assertEq(res.reasonCode, ReasonCodes.APPROVED);
        assertEq(res.receiptHash, expectedReceiptHash);
    }

    function _makeV2CoAttestation(
        WavsSgxTeeVerifier tee,
        uint256 attestorPk,
        bytes32 mrEnclave,
        bytes32 mrSigner,
        bytes32 proofSchemeId,
        bytes32 actionDigest,
        bytes32 proofDigest,
        uint64 issuedAt,
        bytes32 tcbStatusHash,
        bytes memory rawDcapQuote
    ) internal view returns (bytes memory) {
        bytes32 reportDataDigest = tee.computeReportDataDigest(proofSchemeId, actionDigest, proofDigest);
        bytes32 digest = keccak256(
            abi.encode(
                tee.TEE_CO_ATTESTATION_DOMAIN(),
                block.chainid,
                address(tee),
                tee.measurementKey(mrEnclave, mrSigner),
                reportDataDigest,
                issuedAt,
                tcbStatusHash
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(attestorPk, digest);
        return abi.encode(
            mrEnclave, mrSigner, reportDataDigest, issuedAt, tcbStatusHash, abi.encodePacked(r, s, v), rawDcapQuote
        );
    }

    /// 9. Costura fail-closed: ActionGate.executeHighValueAction e executeRequestV2 rejeitam
    ///    citação DCAP ausente, verificador address(0), envelope legado 4-tupla, TCB revogado e revert DCAP.
    function test_action_gate_high_value_rejects_unverified_dcap_quote() public {
        vm.warp(1_800_000_000);

        uint256 attestorPk = 0x7EE1;
        address attestor = vm.addr(attestorPk);
        bytes32 mrEnclave = keccak256("agievm-seam-mrenclave");
        bytes32 mrSigner = keccak256("agievm-seam-mrsigner");
        bytes32 tcbUpToDate = keccak256("UpToDate");
        bytes32 tcbRevoked = keccak256("Revoked");
        bytes memory sampleQuote = hex"0300020000000000aabbccdd";

        AlwaysValidProofVerifier proofVerifier = new AlwaysValidProofVerifier();
        ProofSchemeRouter router = new ProofSchemeRouter(address(this));
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, address(proofVerifier));

        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.setModel(MODEL_ID_ALT, address(mockModel));
        registry.bindModelProofScheme(MODEL_ID_ALT, ReasonCodes.PROOF_SCHEME_BN254_GROTH16);

        WavsSgxTeeVerifier tee = new WavsSgxTeeVerifier(address(this), 3600);
        assertTrue(tee.requireDcapQuote(), "requireDcapQuote deve iniciar true por padrao");
        vm.expectRevert(WavsSgxTeeVerifier.ZeroAddress.selector);
        tee.setDcapQuoteVerifier(address(0), true);

        tee.setPinnedMeasurement(mrEnclave, mrSigner, true);
        tee.setPinnedMeasurement(mrEnclave, true);
        tee.setAuthorizedAttestor(attestor, true);

        gate.setProofSchemeRouter(router);
        gate.setTeeAttestationVerifier(tee);

        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        bytes memory proofEnvelope = abi.encode(bytes32(uint256(1)));
        bytes32[] memory proofInputs = new bytes32[](1);
        proofInputs[0] = bytes32(uint256(1));

        (bytes memory sig, bytes32 msgHash) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID_ALT, 1, PROMPT);
        uint64 nowTs = uint64(block.timestamp);

        ActionGate.HighValueActionRequest memory hvReq = ActionGate.HighValueActionRequest({
            proposalHash: PROPOSAL_HASH,
            modelId: MODEL_ID_ALT,
            nonce: 1,
            prompt: PROMPT,
            signature: sig,
            pubkey: pubkey,
            signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
            proofSchemeId: ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            proofEnvelope: proofEnvelope,
            proofPublicInputs: proofInputs,
            teeAttestation: _makeV2CoAttestation(
                tee,
                attestorPk,
                mrEnclave,
                mrSigner,
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
                msgHash,
                keccak256(proofEnvelope),
                nowTs,
                tcbUpToDate,
                sampleQuote
            )
        });

        // 0 chamadas nos 6 casos rejeitados + exatamente 1 chamada no caso válido final.
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);

        // 1. Verificador DCAP = address(0) (padrão pós-deploy) falha fechado.
        ActionGate.GateResult memory resZero = gate.executeHighValueAction(hvReq);
        assertFalse(resZero.approved);
        assertEq(resZero.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        assertEq(gate.lastNonce(signerKey), 0);

        // 2. Configura MockDcapQuoteVerifier e testa envelope legado 4-tupla ECDSA-only.
        MockDcapQuoteVerifier mockDcap = new MockDcapQuoteVerifier(true, tcbUpToDate);
        tee.setDcapQuoteVerifier(address(mockDcap), true);

        {
            bytes32 rdLegacy =
                tee.computeReportDataDigest(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, msgHash, keccak256(proofEnvelope));
            bytes32 legacyDigest = tee.computeAttestationDigest(mrEnclave, rdLegacy, nowTs);
            (uint8 lv, bytes32 lr, bytes32 ls) = vm.sign(attestorPk, legacyDigest);
            hvReq.teeAttestation = abi.encode(mrEnclave, rdLegacy, nowTs, abi.encodePacked(lr, ls, lv));

            ActionGate.GateResult memory resLegacy = gate.executeHighValueAction(hvReq);
            assertFalse(resLegacy.approved);
            assertEq(resLegacy.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
            assertEq(gate.lastNonce(signerKey), 0);
        }

        // 3. V2 com rawDcapQuote vazio falha fechado.
        hvReq.teeAttestation = _makeV2CoAttestation(
            tee,
            attestorPk,
            mrEnclave,
            mrSigner,
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            msgHash,
            keccak256(proofEnvelope),
            nowTs,
            tcbUpToDate,
            ""
        );
        ActionGate.GateResult memory resEmpty = gate.executeHighValueAction(hvReq);
        assertFalse(resEmpty.approved);
        assertEq(resEmpty.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        assertEq(gate.lastNonce(signerKey), 0);

        // 4. V2 com tcbStatusHash revogado falha fechado.
        hvReq.teeAttestation = _makeV2CoAttestation(
            tee,
            attestorPk,
            mrEnclave,
            mrSigner,
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            msgHash,
            keccak256(proofEnvelope),
            nowTs,
            tcbRevoked,
            sampleQuote
        );
        ActionGate.GateResult memory resRevokedTcb = gate.executeHighValueAction(hvReq);
        assertFalse(resRevokedTcb.approved);
        assertEq(resRevokedTcb.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        assertEq(gate.lastNonce(signerKey), 0);

        // 5. V2 com IDcapQuoteVerifier revertendo falha fechado.
        hvReq.teeAttestation = _makeV2CoAttestation(
            tee,
            attestorPk,
            mrEnclave,
            mrSigner,
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            msgHash,
            keccak256(proofEnvelope),
            nowTs,
            tcbUpToDate,
            sampleQuote
        );
        mockDcap.setResult(true, tcbUpToDate, true);
        ActionGate.GateResult memory resRevert = gate.executeHighValueAction(hvReq);
        assertFalse(resRevert.approved);
        assertEq(resRevert.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        assertEq(gate.lastNonce(signerKey), 0);

        // 6. executeRequestV2 (CAP_PROOF_ENVELOPE) também rejeita quando DCAP falha.
        ActionGate.ActionRequestV2 memory v2Req;
        v2Req.proposalHash = PROPOSAL_HASH;
        v2Req.modelId = MODEL_ID_ALT;
        v2Req.nonce = 1;
        v2Req.prompt = PROMPT;
        v2Req.pubkey = pubkey;
        v2Req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        v2Req.capabilityFlags = gate.CAP_PROOF_ENVELOPE();
        v2Req.proofSchemeId = ReasonCodes.PROOF_SCHEME_BN254_GROTH16;
        v2Req.proofEnvelope = proofEnvelope;
        v2Req.proofPublicInputs = proofInputs;
        bytes32 v2MsgHash = gate.computeRequestV2MessageHash(v2Req);
        (uint8 v2v, bytes32 v2r, bytes32 v2s) = vm.sign(SIGNER_PK, v2MsgHash);
        v2Req.signature = abi.encodePacked(v2r, v2s, v2v);
        v2Req.teeAttestation = _makeV2CoAttestation(
            tee,
            attestorPk,
            mrEnclave,
            mrSigner,
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            v2MsgHash,
            keccak256(proofEnvelope),
            nowTs,
            tcbUpToDate,
            sampleQuote
        );
        mockDcap.setResult(false, bytes32(0), false);
        ActionGate.GateResult memory resV2Invalid = gate.executeRequestV2(v2Req);
        assertFalse(resV2Invalid.approved);
        assertEq(resV2Invalid.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        assertEq(gate.lastNonce(signerKey), 0);

        // 7. Com DCAP válido e TCB permitido, executeHighValueAction aprova, consome nonce e invoca chat().
        mockDcap.setResult(true, tcbUpToDate, false);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);
        ActionGate.GateResult memory resOk = gate.executeHighValueAction(hvReq);
        assertTrue(resOk.approved);
        assertEq(resOk.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 1);
    }
}
