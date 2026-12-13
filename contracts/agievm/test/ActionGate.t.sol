// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ActionGate} from "../src/ActionGate.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlaneStub} from "../src/SafetyPlaneStub.sol";

interface Vm {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }

    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function expectCall(address callee, bytes calldata data, uint64 count) external;
    function expectEmit(bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData, address emitter)
        external;
    function expectRevert(bytes4 selector) external;
    function prank(address msgSender) external;
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory entries);
}

contract ActionGateTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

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
    ) internal returns (bytes memory sig, bytes32 digest) {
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

        assert(res.approved);
        assert(res.reasonCode == ReasonCodes.APPROVED);
        assert(res.chatSeed == FIXED_SEED);
        assert(res.replyHash == expectedReplyHash);
        assert(res.receiptHash == expectedReceiptHash);
        assert(keccak256(res.reply) == expectedReplyHash);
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

        assert(!res.approved);
        assert(res.reasonCode == ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assert(res.receiptHash == bytes32(0));
        assert(res.chatSeed == bytes32(0));
        assert(vm.getRecordedLogs().length == 0);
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

        assert(!res.approved);
        assert(res.reasonCode == ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assert(res.receiptHash == bytes32(0));
        assert(vm.getRecordedLogs().length == 0);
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
        assert(first.approved);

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

        assert(!replayRes.approved);
        assert(replayRes.reasonCode == ReasonCodes.REJECTED_REPLAY_NONCE);
        assert(replayRes.receiptHash == bytes32(0));
        assert(vm.getRecordedLogs().length == 0);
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

        assert(!res.approved);
        assert(res.reasonCode == ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        assert(res.receiptHash == bytes32(0));
        assert(vm.getRecordedLogs().length == 0);
    }

    /// 6. Veto do SafetyPlaneStub bloqueia execução com REJECTED_SAFETY_PLANE e NÃO chama chat().
    function test_safety_plane_veto_blocks_execution() public {
        assert(safetyPlane.IS_STAGE0_STUB());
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

        assert(!res.approved);
        assert(res.reasonCode == ReasonCodes.REJECTED_SAFETY_PLANE);
        assert(res.receiptHash == bytes32(0));
        assert(vm.getRecordedLogs().length == 0);
    }

    /// 7. Interface IChatModel corresponde exatamente ao whitepaper ChatEVM e ancora answer.seed no recibo.
    function test_chat_interface_matches_whitepaper() public {
        // Verifica seletores exatos das funções do whitepaper ChatEVM.
        assert(IChatModel.chat.selector == bytes4(keccak256("chat(bytes)")));
        assert(IChatModel.replay.selector == bytes4(keccak256("replay(bytes,bytes32)")));
        assert(IChatModel.card.selector == bytes4(keccak256("card()")));

        // Verifica retorno direto de Answer{read, reply, seed} via chat(), replay() e card().
        IChatModel model = IChatModel(address(mockModel));
        IChatModel.Answer memory directAnswer = model.chat(PROMPT);
        assert(keccak256(directAnswer.read) == keccak256(PROMPT));
        assert(keccak256(directAnswer.reply) == keccak256(DEFAULT_REPLY));
        assert(directAnswer.seed == FIXED_SEED);

        IChatModel.Answer memory replayAnswer = model.replay(PROMPT, directAnswer.seed);
        assert(keccak256(replayAnswer.read) == keccak256(PROMPT));
        assert(keccak256(replayAnswer.reply) == keccak256(DEFAULT_REPLY));
        assert(replayAnswer.seed == directAnswer.seed);
        assert(keccak256(bytes(model.card())) == keccak256(bytes("mock-chatevm-stage0")));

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

        assert(res.approved);
        assert(res.chatSeed == directAnswer.seed);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assert(logs.length == 1);
        assert(logs[0].emitter == address(gate));
        (bytes32 loggedSeed, bytes32 loggedReplyHash, bytes32 loggedGateVersion, bytes32 loggedPolicyId, bytes32 loggedScheme) =
            abi.decode(logs[0].data, (bytes32, bytes32, bytes32, bytes32, bytes32));
        assert(loggedSeed == directAnswer.seed);
        assert(loggedReplyHash == keccak256(directAnswer.reply));
        assert(loggedGateVersion == GATE_VERSION);
        assert(loggedPolicyId == POLICY_ID);
        assert(loggedScheme == ReasonCodes.SCHEME_ECDSA_SECP256K1);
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
        assert(registry.resolve(MODEL_ID_ALT) == address(altModel));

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

        assert(res.approved);
        assert(res.chatSeed == altSeed);
        assert(res.replyHash == keccak256(altReply));
        assert(keccak256(res.reply) == keccak256(altReply));
    }
}
