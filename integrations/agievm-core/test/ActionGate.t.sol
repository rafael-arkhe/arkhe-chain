// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ActionGate} from "../src/ActionGate.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {IModelRegistry} from "../src/IModelRegistry.sol";
import {ISafetyPlane} from "../src/ISafetyPlane.sol";
import {IVerifier} from "../src/IVerifier.sol";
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

    bytes32 private constant GATE_VERSION = keccak256("agievm-core-stage0-v0.1.0");
    bytes32 private constant POLICY_ID = keccak256("policy-stage0-default");
    bytes32 private constant MODEL_ID = keccak256("chatevm-mock-v0");
    bytes32 private constant MODEL_ID_ALT = keccak256("chatevm-mock-alt");
    bytes32 private constant MODEL_ID_UNKNOWN = keccak256("chatevm-unknown");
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
        registry.registerModel(MODEL_ID, address(mockModel));
        gate = new ActionGate(
            ISafetyPlane(address(safetyPlane)),
            IVerifier(address(verifier)),
            IModelRegistry(address(registry)),
            GATE_VERSION,
            POLICY_ID
        );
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

    /// 1. Construtor rejeita endereços zero para qualquer interface modular.
    function test_constructor_rejects_zero_addresses() public {
        vm.expectRevert(ActionGate.ZeroAddress.selector);
        new ActionGate(
            ISafetyPlane(address(0)),
            IVerifier(address(verifier)),
            IModelRegistry(address(registry)),
            GATE_VERSION,
            POLICY_ID
        );

        vm.expectRevert(ActionGate.ZeroAddress.selector);
        new ActionGate(
            ISafetyPlane(address(safetyPlane)),
            IVerifier(address(0)),
            IModelRegistry(address(registry)),
            GATE_VERSION,
            POLICY_ID
        );

        vm.expectRevert(ActionGate.ZeroAddress.selector);
        new ActionGate(
            ISafetyPlane(address(safetyPlane)),
            IVerifier(address(verifier)),
            IModelRegistry(address(0)),
            GATE_VERSION,
            POLICY_ID
        );
    }

    /// 2. Assinatura válida aprova, chama IChatModel.chat() e emite ReceiptAnchored (S3) com chatSeed e modelId.
    function test_valid_signature_approves_and_emits_receipt() public {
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

    /// 3. Assinatura inválida rejeita com REJECTED_INVALID_SIGNATURE e nunca chama IChatModel.chat().
    function test_invalid_signature_rejects_and_does_not_call_chat() public {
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

    /// 4. Assinatura maleável (high-s) rejeita com REJECTED_INVALID_SIGNATURE e nunca chama IChatModel.chat().
    function test_high_s_signature_rejects() public {
        bytes32 digest = gate.computeMessageHash(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);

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

    /// 5. Byte v fora de {27, 28} rejeita com REJECTED_INVALID_SIGNATURE e nunca chama IChatModel.chat().
    function test_invalid_v_byte_rejects() public {
        bytes32 digest = gate.computeMessageHash(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        (, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        bytes memory pubkey = abi.encodePacked(signer);

        uint8[3] memory invalidVs = [uint8(0), uint8(26), uint8(29)];
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        for (uint256 i = 0; i < invalidVs.length; i++) {
            bytes memory badVSig = abi.encodePacked(r, s, invalidVs[i]);

            vm.recordLogs();

            ActionGate.GateResult memory res = gate.executeAction(
                PROPOSAL_HASH,
                MODEL_ID,
                1,
                PROMPT,
                badVSig,
                pubkey,
                ReasonCodes.SCHEME_ECDSA_SECP256K1
            );

            assert(!res.approved);
            assert(res.reasonCode == ReasonCodes.REJECTED_INVALID_SIGNATURE);
            assert(res.receiptHash == bytes32(0));
            assert(vm.getRecordedLogs().length == 0);
        }
    }

    /// 6. Nonce repetido rejeita com REJECTED_REPLAY_NONCE e nunca chama IChatModel.chat().
    function test_repeated_nonce_rejects_and_does_not_call_chat() public {
        (bytes memory sig1,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);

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

    /// 7. Esquema não suportado (ED25519) rejeita antes da recuperação e nunca chama IChatModel.chat().
    function test_unsupported_scheme_rejects_before_verification() public {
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

    /// 8. Modelo desconhecido rejeita com REJECTED_UNKNOWN_MODEL e nunca chama IChatModel.chat().
    function test_unknown_model_rejects_and_does_not_call_chat() public {
        (bytes memory sig,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID_UNKNOWN, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID_UNKNOWN,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assert(!res.approved);
        assert(res.reasonCode == ReasonCodes.REJECTED_UNKNOWN_MODEL);
        assert(res.receiptHash == bytes32(0));
        assert(vm.getRecordedLogs().length == 0);
    }

    /// 9. Teste M1: veto do SafetyPlaneStub bloqueia na ordem estrita safety plane -> gate -> execution.
    function test_m1_safety_plane_veto_blocks_before_verifier_and_chat() public {
        assert(safetyPlane.IS_STAGE0_STUB());
        safetyPlane.setProposalVeto(PROPOSAL_HASH, true);

        (bytes memory sig,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);

        // Garante 0 chamadas ao verificador de assinatura, ao registro de modelos e ao modelo de chat.
        vm.expectCall(address(verifier), abi.encodeWithSelector(IVerifier.verify.selector), 0);
        vm.expectCall(address(registry), abi.encodeWithSelector(IModelRegistry.resolve.selector), 0);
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

    /// 10. Interface IChatModel corresponde ao whitepaper ChatEVM e replay(prompt, chatSeed) reproduz o recibo.
    function test_chat_interface_matches_whitepaper_and_replays_receipt() public {
        assert(IChatModel.chat.selector == bytes4(keccak256("chat(bytes)")));
        assert(IChatModel.replay.selector == bytes4(keccak256("replay(bytes,bytes32)")));
        assert(IChatModel.card.selector == bytes4(keccak256("card()")));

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

        // Verificador externo re-deriva os campos do evento S3 e valida replay() diretamente no modelo.
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assert(logs.length == 1);
        assert(logs[0].emitter == address(gate));
        bytes32 loggedModelId = logs[0].topics[3];
        assert(loggedModelId == MODEL_ID);

        (bytes32 loggedSeed, bytes32 loggedReplyHash, bytes32 loggedGateVersion, bytes32 loggedPolicyId, bytes32 loggedScheme) =
            abi.decode(logs[0].data, (bytes32, bytes32, bytes32, bytes32, bytes32));
        assert(loggedSeed == FIXED_SEED);
        assert(loggedReplyHash == keccak256(DEFAULT_REPLY));
        assert(loggedGateVersion == GATE_VERSION);
        assert(loggedPolicyId == POLICY_ID);
        assert(loggedScheme == ReasonCodes.SCHEME_ECDSA_SECP256K1);

        IChatModel resolvedModel = IChatModel(registry.resolve(loggedModelId));
        IChatModel.Answer memory replayed = resolvedModel.replay(PROMPT, loggedSeed);
        assert(keccak256(replayed.read) == keccak256(PROMPT));
        assert(keccak256(replayed.reply) == loggedReplyHash);
        assert(replayed.seed == loggedSeed);
        assert(keccak256(bytes(resolvedModel.card())) == keccak256(bytes("mock-chatevm-stage0")));
    }

    /// 11. ModelRegistry é imutável (write-once, sem proxy) e resolve modelId corretamente no ActionGate.
    function test_model_registry_immutable_mapping_and_resolution() public {
        bytes memory altReply = bytes("resposta-modelo-alternativo");
        bytes32 altSeed = keccak256("seed-modelo-alternativo");
        MockChatModel altModel = new MockChatModel("mock-chatevm-alt", altReply, keccak256("salt-alt"));
        altModel.setFixedSeed(true, altSeed);

        // Apenas o deployer pode registrar novos modelos.
        vm.prank(address(0xBEEF));
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.registerModel(MODEL_ID_ALT, address(altModel));

        // Registro de MODEL_ID já existente falha fechado (mapeamento imutável).
        vm.expectRevert(ModelRegistry.ModelAlreadyRegistered.selector);
        registry.registerModel(MODEL_ID, address(altModel));

        // Registro de MODEL_ID_ALT -> altModel sucede e é resolvido pelo ActionGate.
        registry.registerModel(MODEL_ID_ALT, address(altModel));
        assert(registry.resolve(MODEL_ID_ALT) == address(altModel));

        (bytes memory sig,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID_ALT, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);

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
