// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlane} from "../src/SafetyPlane.sol";
import {SafetyPlaneStub} from "../src/SafetyPlaneStub.sol";

contract RevertingAegisPolicyRegistry {
    function verifySkill(bytes32, bytes32) external pure returns (bool, bytes32) {
        revert("AEGIS_POLICY_REGISTRY_UNAVAILABLE");
    }
}

contract ActionGateTest is Test {
    uint256 private constant SECP256K1_N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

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

    function _signAction(
        uint256 pk,
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes memory prompt
    ) internal view returns (bytes memory sig, bytes32 digest) {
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

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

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
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            wrongSig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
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
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            malleableSig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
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
        ActionGate.GateResult memory first = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig1,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertTrue(first.approved);

        // Reexecução com o mesmo nonce 1 deve rejeitar sem chamar chat().
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory replayRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig1,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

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
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            dummyEd25519Sig,
            dummyEd25519Pubkey,
            ReasonCodes.SCHEME_ED25519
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

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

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
        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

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

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID_ALT,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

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
            proposalHash,
            MODEL_ID,
            nonce,
            prompt,
            malleableSig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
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
            proposalHash,
            MODEL_ID,
            nonce,
            prompt,
            badVSig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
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
            PROPOSAL_HASH,
            modelId,
            1,
            PROMPT,
            sig,
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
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

        ActionGate.GateResult memory res = gate.executeAction(
            proposalHash,
            MODEL_ID,
            nonce,
            prompt,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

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

    function _signSkillAction(
        ActionGate targetGate,
        uint256 pk,
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes memory prompt,
        bytes32 skillId,
        bytes32 skillHash
    ) internal view returns (bytes memory sig, bytes32 digest) {
        digest = targetGate.computeMessageHash(
            proposalHash, modelId, nonce, prompt, skillId, skillHash
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        sig = abi.encodePacked(r, s, v);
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

        ActionGate skillGate =
            new ActionGate(prodSafetyPlane, verifier, registry, GATE_VERSION, POLICY_ID);
        prodSafetyPlane.setAuthorizedGate(address(skillGate));

        assertEq(address(skillGate.resolvePolicyRegistry()), address(policyReg));

        // Apenas os 2 caminhos aprovados (C e D antes de 48h) devem invocar IChatModel.chat().
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 2);

        // A. Skill não pinado -> REJECTED_UNPINNED_SKILL, sem chat() e sem atualizar lastNonce.
        (bytes memory sigUnpinned,) = _signSkillAction(
            skillGate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT, skillId, skillHash
        );
        ActionGate.GateResult memory resUnpinned = skillGate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            skillId,
            skillHash,
            sigUnpinned,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(resUnpinned.approved);
        assertEq(resUnpinned.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
        assertEq(skillGate.lastNonce(signerKey), 0);

        // Governance pina o skill.
        vm.prank(governance);
        policyReg.pinSkill(skillId, skillHash);

        // B. Hash divergente -> REJECTED_SKILL_HASH_MISMATCH, sem chat() e sem atualizar lastNonce.
        (bytes memory sigMismatch,) = _signSkillAction(
            skillGate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT, skillId, tamperedHash
        );
        ActionGate.GateResult memory resMismatch = skillGate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            skillId,
            tamperedHash,
            sigMismatch,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(resMismatch.approved);
        assertEq(resMismatch.reasonCode, ReasonCodes.REJECTED_SKILL_HASH_MISMATCH);
        assertEq(skillGate.lastNonce(signerKey), 0);

        // C. Skill pinado e íntegro -> APPROVED, atualiza lastNonce e chama chat().
        ActionGate.GateResult memory resOk = skillGate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            skillId,
            skillHash,
            sigUnpinned,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertTrue(resOk.approved);
        assertEq(resOk.reasonCode, ReasonCodes.APPROVED);
        assertEq(skillGate.lastNonce(signerKey), 1);

        // D. Revogação emergencial (48h timelock): ainda ativo em 48h - 1, rejeitado em 48h.
        uint256 t0 = block.timestamp;
        vm.prank(relayer);
        policyReg.emergencyRevokeSkill(skillId, keccak256("cve-2026-skill"));

        vm.warp(t0 + 48 hours - 1);
        (bytes memory sigBeforeCutoff,) = _signSkillAction(
            skillGate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 2, PROMPT, skillId, skillHash
        );
        ActionGate.GateResult memory resBeforeCutoff = skillGate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            2,
            PROMPT,
            skillId,
            skillHash,
            sigBeforeCutoff,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertTrue(resBeforeCutoff.approved);
        assertEq(skillGate.lastNonce(signerKey), 2);

        vm.warp(t0 + 48 hours);
        (bytes memory sigRevoked,) = _signSkillAction(
            skillGate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 3, PROMPT, skillId, skillHash
        );
        ActionGate.GateResult memory resRevoked = skillGate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            3,
            PROMPT,
            skillId,
            skillHash,
            sigRevoked,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(resRevoked.approved);
        assertEq(resRevoked.reasonCode, ReasonCodes.REJECTED_REVOKED_SKILL);
        assertEq(skillGate.lastNonce(signerKey), 2);
    }

    /// 7. ActionGate falha em modo fail-closed quando AegisPolicyRegistry está ausente ou reverte.
    function test_aegis_skill_verification_fails_closed_when_registry_missing_or_reverting() public {
        bytes32 skillId = keccak256("juno-1:5145:skill.failclosed.v1");
        bytes32 skillHash = sha256("fail-closed-v1");
        bytes memory pubkey = abi.encodePacked(signer);

        // Nenhum dos caminhos fail-closed deve invocar IChatModel.chat().
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        // `gate` usa SafetyPlaneStub sem policyRegistry configurado -> fail-closed.
        (bytes memory sig,) = _signSkillAction(
            gate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT, skillId, skillHash
        );
        ActionGate.GateResult memory resMissing = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            skillId,
            skillHash,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(resMissing.approved);
        assertEq(resMissing.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);

        // Vinculando contrato que reverte em verifySkill -> fail-closed.
        RevertingAegisPolicyRegistry revertingReg = new RevertingAegisPolicyRegistry();
        gate.setPolicyRegistry(AegisPolicyRegistry(address(revertingReg)));

        ActionGate.GateResult memory resReverting = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            skillId,
            skillHash,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(resReverting.approved);
        assertEq(resReverting.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
    }

    // -------------------------------------------------------------------------
    // Supervisão de vivacidade Juno x/clock v2 (Heartbeat TTL fail-closed)
    // -------------------------------------------------------------------------

    /// 9. Quando heartbeatEnforced == true e nenhum heartbeat foi registrado, rejeita com REJECTED_INDETERMINATE.
    function test_heartbeat_missing_rejects_indeterminate_without_chat_or_nonce_mutation() public {
        vm.warp(1_730_000_000);
        gate.setHeartbeatConfig(true, 60);

        (bytes memory sig,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
        assertEq(gate.lastNonce(signerKey), 0);
        assertEq(vm.getRecordedLogs().length, 0);
    }

    /// 10. Quando heartbeatTtlSeconds == 0 com heartbeatEnforced == true, falha fechado mesmo com heartbeat registrado.
    function test_heartbeat_zero_ttl_while_enforced_rejects_indeterminate() public {
        vm.warp(1_730_000_000);
        address relayer = address(0x1234);
        gate.setHeartbeatRelayer(relayer);
        vm.prank(relayer);
        gate.recordHeartbeat(100, uint64(block.timestamp), keccak256("juno-block-100"));

        gate.setHeartbeatConfig(true, 0);

        (bytes memory sig,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
        assertEq(gate.lastNonce(signerKey), 0);
    }

    /// 11. Heartbeat expirado (block.timestamp == lastHeartbeatTimestamp + heartbeatTtlSeconds + 1) rejeita e novo heartbeat recupera.
    function test_heartbeat_ttl_expiration_and_fresh_recovery() public {
        uint64 t0 = 1_730_000_000;
        uint64 ttl = 60;
        vm.warp(t0);

        address relayer = address(0x5678);
        gate.setHeartbeatRelayer(relayer);
        gate.setHeartbeatConfig(true, ttl);

        bytes32 proof1 = keccak256("juno-proof-101");
        vm.prank(relayer);
        gate.recordHeartbeat(101, t0, proof1);
        assertEq(gate.lastHeartbeatBlockHeight(), 101);
        assertEq(gate.lastHeartbeatTimestamp(), t0);
        assertEq(gate.lastHeartbeatProofHash(), proof1);

        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        // No limite exato (t0 + ttl) ainda está fresco e aprova.
        vm.warp(uint256(t0) + uint256(ttl));
        (bytes memory sig1,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        ActionGate.GateResult memory okAtBoundary = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig1,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertTrue(okAtBoundary.approved);
        assertEq(okAtBoundary.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 1);

        // Em t0 + ttl + 1 expira e falha fechado com REJECTED_INDETERMINATE sem chamar chat() nem mutar nonce.
        vm.warp(uint256(t0) + uint256(ttl) + 1);
        (bytes memory sig2,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 2, PROMPT);
        ActionGate.GateResult memory staleRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            2,
            PROMPT,
            sig2,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(staleRes.approved);
        assertEq(staleRes.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
        assertEq(gate.lastNonce(signerKey), 1);

        // Após unjail e novo heartbeat monotônico, o ActionGate volta a aprovar sem redeploy.
        bytes32 proof2 = keccak256("juno-proof-102");
        vm.prank(relayer);
        gate.recordHeartbeat(102, uint64(block.timestamp), proof2);

        // Verifica que apenas a execução recuperada chama chat() (exatamente 1 vez a partir daqui).
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);
        ActionGate.GateResult memory recoveredRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            2,
            PROMPT,
            sig2,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertTrue(recoveredRes.approved);
        assertEq(recoveredRes.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 2);
    }

    /// 11b. Heartbeat expirado (t0 + ttl + 1) garante zero chamadas a IChatModel.chat() e nonce intacto.
    function test_heartbeat_expired_makes_zero_chat_calls() public {
        uint64 t0 = 1_730_000_000;
        uint64 ttl = 60;
        vm.warp(t0);

        address relayer = address(0x5678);
        gate.setHeartbeatRelayer(relayer);
        gate.setHeartbeatConfig(true, ttl);
        vm.prank(relayer);
        gate.recordHeartbeat(101, t0, keccak256("juno-proof-101"));

        vm.warp(uint256(t0) + uint256(ttl) + 1);
        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        (bytes memory sig,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
        assertEq(gate.lastNonce(signerKey), 0);
    }

    /// 12. Controle de acesso, monotonicidade estrita e limite de desvio futuro em recordHeartbeat.
    function test_record_heartbeat_access_control_monotonicity_and_future_skew() public {
        uint64 t0 = 1_730_000_000;
        vm.warp(t0);
        address relayer = address(0xABCD);
        address intruder = address(0xBEEF);

        // Somente deployer pode configurar relayer e política de heartbeat.
        vm.prank(intruder);
        vm.expectRevert(ActionGate.Unauthorized.selector);
        gate.setHeartbeatRelayer(relayer);

        vm.prank(intruder);
        vm.expectRevert(ActionGate.Unauthorized.selector);
        gate.setHeartbeatConfig(true, 60);

        gate.setHeartbeatRelayer(relayer);

        // Não-relayer reverte.
        vm.prank(intruder);
        vm.expectRevert(ActionGate.UnauthorizedHeartbeatRelayer.selector);
        gate.recordHeartbeat(10, t0, keccak256("p10"));

        // Proof hash zero reverte.
        vm.prank(relayer);
        vm.expectRevert(ActionGate.InvalidHeartbeatProofHash.selector);
        gate.recordHeartbeat(10, t0, bytes32(0));

        // Timestamp muito no futuro (> block.timestamp + MAX_HEARTBEAT_FUTURE_SKEW_SECONDS) reverte.
        uint64 maxSkew = gate.MAX_HEARTBEAT_FUTURE_SKEW_SECONDS();
        uint64 tooFarFuture = t0 + maxSkew + 1;
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                ActionGate.HeartbeatTimestampTooFarInFuture.selector,
                tooFarFuture,
                uint256(t0) + uint256(maxSkew)
            )
        );
        gate.recordHeartbeat(10, tooFarFuture, keccak256("p10-future"));

        // Registro válido inicial.
        vm.prank(relayer);
        gate.recordHeartbeat(10, t0, keccak256("p10"));

        // Altura igual ou menor reverte.
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(ActionGate.NonMonotonicHeartbeatHeight.selector, uint64(10), uint64(10))
        );
        gate.recordHeartbeat(10, t0, keccak256("p10-dup"));

        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(ActionGate.NonMonotonicHeartbeatHeight.selector, uint64(9), uint64(10))
        );
        gate.recordHeartbeat(9, t0, keccak256("p9"));

        // Timestamp regressivo reverte.
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                ActionGate.NonMonotonicHeartbeatTimestamp.selector, uint64(t0 - 1), t0
            )
        );
        gate.recordHeartbeat(11, t0 - 1, keccak256("p11-back"));
    }
}
