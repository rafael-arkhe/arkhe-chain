// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlaneStub} from "../src/SafetyPlaneStub.sol";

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
}
