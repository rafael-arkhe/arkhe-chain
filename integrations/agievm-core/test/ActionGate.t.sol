// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ActionGate} from "../src/ActionGate.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {ISafetyPlane, SafetyPlaneStub} from "../src/SafetyPlaneStub.sol";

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
    function expectRevert(bytes calldata revertData) external;
    function prank(address msgSender) external;
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory entries);
}

/// @notice Implementação determinística de IChatModel usada nos testes unitários do Stage 0.
contract MockChatModel is IChatModel {
    string private _card;
    bytes private _defaultReply;
    bytes32 private _fixedSeed;

    constructor(string memory modelCard, bytes memory defaultReply, bytes32 fixedSeed) {
        _card = modelCard;
        _defaultReply = defaultReply;
        _fixedSeed = fixedSeed;
    }

    function chat(bytes calldata prompt) external view override returns (Answer memory) {
        return Answer({read: prompt, reply: _defaultReply, seed: _fixedSeed});
    }

    function replay(bytes calldata prompt, bytes32 seed) external view override returns (Answer memory) {
        return Answer({read: prompt, reply: _defaultReply, seed: seed});
    }

    function card() external view override returns (string memory) {
        return _card;
    }
}

/// @notice Substituto de ISafetyPlane que sempre veta ações para validar substituição M1.
contract AlwaysVetoSafetyPlane is ISafetyPlane {
    function isActionAllowed(bytes32, bytes32) external pure override returns (bool, bytes32) {
        return (false, ReasonCodes.REJECTED_SAFETY_PLANE);
    }
}

contract ActionGateTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant SECP256K1_N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant OTHER_PK = 0xB0B;

    bytes32 private constant GATE_VERSION = keccak256("agievm-stage0-monolithic-v0.1.0");
    bytes32 private constant POLICY_ID = keccak256("policy-stage0-default");
    bytes32 private constant MODEL_ID = keccak256("chatevm-stage0-primary");
    bytes32 private constant MODEL_ID_ALT = keccak256("chatevm-stage0-alt");
    bytes32 private constant MODEL_ID_UNKNOWN = keccak256("chatevm-stage0-unknown");
    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-001");
    bytes private constant PROMPT = bytes("verificar acao stage0 monolitica");
    bytes private constant DEFAULT_REPLY = bytes("resposta-stage0-ok");
    bytes private constant ALT_REPLY = bytes("resposta-modelo-alternativo");
    bytes32 private constant FIXED_SEED = keccak256("seed-stage0-deterministica");
    bytes32 private constant ALT_SEED = keccak256("seed-modelo-alternativo");

    SafetyPlaneStub private safetyPlane;
    MockChatModel private mockModel;
    MockChatModel private altModel;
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
        mockModel = new MockChatModel("mock-chatevm-primary", DEFAULT_REPLY, FIXED_SEED);
        altModel = new MockChatModel("mock-chatevm-alt", ALT_REPLY, ALT_SEED);

        // Deploy Stage 0 em apenas dois contratos: SafetyPlaneStub e ActionGate.
        safetyPlane = new SafetyPlaneStub();

        bytes32[] memory modelIds = new bytes32[](2);
        address[] memory modelAddresses = new address[](2);
        modelIds[0] = MODEL_ID;
        modelAddresses[0] = address(mockModel);
        modelIds[1] = MODEL_ID_ALT;
        modelAddresses[1] = address(altModel);

        gate = new ActionGate(safetyPlane, GATE_VERSION, POLICY_ID, modelIds, modelAddresses);
    }

    function _signAction(
        ActionGate targetGate,
        uint256 pk,
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes memory prompt
    ) internal returns (bytes memory sig, bytes32 digest) {
        digest = targetGate.computeMessageHash(proposalHash, modelId, nonce, prompt);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        sig = abi.encodePacked(r, s, v);
    }

    /// 1. Assinatura válida aprova, chama IChatModel.chat() e emite recibo S3 com chatSeed e modelId.
    function test_valid_signature_approves_and_emits_s3_receipt() public {
        (bytes memory sig,) = _signAction(gate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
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

    /// 2. Assinatura inválida rejeita com REJECTED_INVALID_SIGNATURE e garante zero chamadas a chat() (S2).
    function test_invalid_signature_rejects_and_never_calls_chat() public {
        (bytes memory wrongSig,) = _signAction(gate, OTHER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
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

    /// 3. Assinatura maleável (high-s) rejeita com REJECTED_INVALID_SIGNATURE e nunca chama chat().
    function test_high_s_signature_rejects_and_never_calls_chat() public {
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

    /// 4. Valores de v fora de {27, 28} rejeitam com REJECTED_INVALID_SIGNATURE e nunca chamam chat().
    function test_invalid_v_signature_rejects_and_never_calls_chat() public {
        bytes32 digest = gate.computeMessageHash(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        bytes memory pubkey = abi.encodePacked(signer);

        uint8[4] memory badVs = [uint8(0), uint8(1), uint8(26), uint8(29)];
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        for (uint256 i = 0; i < badVs.length; ++i) {
            assert(badVs[i] != v);
            bytes memory badVSig = abi.encodePacked(r, s, badVs[i]);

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
            assert(vm.getRecordedLogs().length == 0);
        }
    }

    /// 5. Esquema não suportado (ED25519) rejeita com REJECTED_UNSUPPORTED_SIGNATURE_SCHEME e não chama chat().
    function test_unsupported_scheme_rejects_and_never_calls_chat() public {
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            hex"deadbeef",
            hex"1234",
            ReasonCodes.SCHEME_ED25519
        );

        assert(!res.approved);
        assert(res.reasonCode == ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        assert(res.receiptHash == bytes32(0));
        assert(vm.getRecordedLogs().length == 0);
    }

    /// 6. Nonce repetido rejeita com REJECTED_REPLAY_NONCE e nunca chama chat().
    function test_repeated_nonce_rejects_and_never_calls_chat() public {
        (bytes memory sig1,) = _signAction(gate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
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

    /// 7. Modelo desconhecido rejeita com REJECTED_UNKNOWN_MODEL e nunca chama chat().
    function test_unknown_model_rejects_and_never_calls_chat() public {
        (bytes memory sig,) = _signAction(gate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID_UNKNOWN, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.expectCall(address(altModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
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

    /// 8. Ordem M1: veto do SafetyPlane interrompe execução ANTES da verificação de assinatura e de chat().
    function test_m1_safety_plane_veto_halts_before_signature_and_chat() public {
        assert(safetyPlane.IS_STAGE0_STUB());
        safetyPlane.setProposalVeto(PROPOSAL_HASH, true);

        // Passa propositalmente assinatura e esquema inválidos para provar que o SafetyPlane
        // executa e veta ANTES de qualquer checagem de esquema/assinatura.
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            hex"deadbeef",
            hex"1234",
            ReasonCodes.SCHEME_ED25519
        );

        assert(!res.approved);
        assert(res.reasonCode == ReasonCodes.REJECTED_SAFETY_PLANE);
        assert(res.receiptHash == bytes32(0));
        assert(vm.getRecordedLogs().length == 0);

        // Valida também substituição direta de ISafetyPlane por um contrato de veto dedicado.
        AlwaysVetoSafetyPlane vetoPlane = new AlwaysVetoSafetyPlane();
        bytes32[] memory ids = new bytes32[](1);
        address[] memory addrs = new address[](1);
        ids[0] = MODEL_ID;
        addrs[0] = address(mockModel);

        ActionGate substitutedGate = new ActionGate(vetoPlane, GATE_VERSION, POLICY_ID, ids, addrs);
        (bytes memory validSig,) = _signAction(substitutedGate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);

        ActionGate.GateResult memory subRes = substitutedGate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            validSig,
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assert(!subRes.approved);
        assert(subRes.reasonCode == ReasonCodes.REJECTED_SAFETY_PLANE);
    }

    /// 9. ModelRegistry imutável valida parâmetros no construtor e roteia para o modelo registrado.
    function test_immutable_model_registry_constructor_and_routing() public {
        assert(gate.resolve(MODEL_ID) == address(mockModel));
        assert(gate.resolve(MODEL_ID_ALT) == address(altModel));
        assert(gate.resolve(MODEL_ID_UNKNOWN) == address(0));

        // Roteamento para MODEL_ID_ALT chama exclusivamente altModel.
        (bytes memory sig,) = _signAction(gate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID_ALT, 1, PROMPT);
        vm.expectCall(address(altModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID_ALT,
            1,
            PROMPT,
            sig,
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assert(res.approved);
        assert(res.chatSeed == ALT_SEED);
        assert(res.replyHash == keccak256(ALT_REPLY));

        // Construtor rejeita safetyPlane nulo.
        bytes32[] memory emptyIds = new bytes32[](0);
        address[] memory emptyAddrs = new address[](0);
        vm.expectRevert(ActionGate.ZeroAddress.selector);
        new ActionGate(ISafetyPlane(address(0)), GATE_VERSION, POLICY_ID, emptyIds, emptyAddrs);

        // Construtor rejeita listas de tamanhos divergentes.
        bytes32[] memory oneId = new bytes32[](1);
        oneId[0] = MODEL_ID;
        vm.expectRevert(ModelRegistry.ModelListLengthMismatch.selector);
        new ActionGate(safetyPlane, GATE_VERSION, POLICY_ID, oneId, emptyAddrs);

        // Construtor rejeita modelId nulo.
        bytes32[] memory zeroId = new bytes32[](1);
        address[] memory oneAddr = new address[](1);
        oneAddr[0] = address(mockModel);
        vm.expectRevert(ModelRegistry.InvalidModelId.selector);
        new ActionGate(safetyPlane, GATE_VERSION, POLICY_ID, zeroId, oneAddr);

        // Construtor rejeita endereço nulo de modelo.
        address[] memory zeroAddr = new address[](1);
        vm.expectRevert(ModelRegistry.ZeroModelAddress.selector);
        new ActionGate(safetyPlane, GATE_VERSION, POLICY_ID, oneId, zeroAddr);

        // Construtor rejeita modelId duplicado.
        bytes32[] memory dupIds = new bytes32[](2);
        address[] memory dupAddrs = new address[](2);
        dupIds[0] = MODEL_ID;
        dupIds[1] = MODEL_ID;
        dupAddrs[0] = address(mockModel);
        dupAddrs[1] = address(altModel);
        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.DuplicateModelId.selector, MODEL_ID));
        new ActionGate(safetyPlane, GATE_VERSION, POLICY_ID, dupIds, dupAddrs);
    }

    /// 10. Interface IChatModel corresponde exatamente aos seletores do whitepaper ChatEVM.
    function test_chat_model_whitepaper_abi_selectors() public view {
        assert(IChatModel.chat.selector == bytes4(keccak256("chat(bytes)")));
        assert(IChatModel.replay.selector == bytes4(keccak256("replay(bytes,bytes32)")));
        assert(IChatModel.card.selector == bytes4(keccak256("card()")));

        IChatModel model = IChatModel(address(mockModel));
        IChatModel.Answer memory chatAns = model.chat(PROMPT);
        IChatModel.Answer memory replayAns = model.replay(PROMPT, chatAns.seed);

        assert(keccak256(chatAns.read) == keccak256(PROMPT));
        assert(keccak256(chatAns.reply) == keccak256(DEFAULT_REPLY));
        assert(chatAns.seed == FIXED_SEED);
        assert(keccak256(replayAns.reply) == keccak256(chatAns.reply));
        assert(replayAns.seed == chatAns.seed);
        assert(keccak256(bytes(model.card())) == keccak256(bytes("mock-chatevm-primary")));
    }
}
