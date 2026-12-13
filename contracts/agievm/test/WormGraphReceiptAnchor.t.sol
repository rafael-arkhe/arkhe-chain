// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ActionGate} from "../src/ActionGate.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlaneStub} from "../src/SafetyPlaneStub.sol";
import {WormGraphReceiptAnchor} from "../src/WormGraphReceiptAnchor.sol";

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

contract WormGraphReceiptAnchorTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant OTHER_PK = 0xB0B;

    bytes32 private constant GATE_VERSION = keccak256("agievm-stage1-v0.1.0");
    bytes32 private constant POLICY_ID = keccak256("policy-stage1-default");
    bytes32 private constant MODEL_ID = keccak256("chatevm-mock-v1");
    bytes32 private constant PROPOSAL_1 = keccak256("proposal-cycle-1");
    bytes32 private constant PROPOSAL_2 = keccak256("proposal-cycle-2");
    bytes32 private constant PROPOSAL_3 = keccak256("proposal-cycle-3");
    bytes private constant PROMPT_1 = bytes("cycle-1:COLLECT_METRICS");
    bytes private constant PROMPT_2 = bytes("cycle-2:OPTIMIZE_CONGESTION");
    bytes private constant PROMPT_3 = bytes("cycle-3:MAINTAIN_STEADY_STATE");
    bytes private constant DEFAULT_REPLY = bytes("resposta-stage1-ok");

    SafetyPlaneStub private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private registry;
    MockChatModel private mockModel;
    ActionGate private gate;
    WormGraphReceiptAnchor private anchor;
    address private signer;

    event ReceiptAnchored(
        bytes32 indexed receiptHash,
        bytes32 indexed parentHash,
        bytes32 indexed modelId,
        bytes32 chatSeed,
        uint64 sequence,
        bytes32 mmrRoot
    );

    function setUp() public {
        signer = vm.addr(SIGNER_PK);
        safetyPlane = new SafetyPlaneStub();
        verifier = new ECDSAVerifier();
        registry = new ModelRegistry();
        mockModel = new MockChatModel("mock-chatevm-stage1", DEFAULT_REPLY, keccak256("salt-stage1"));
        registry.setModel(MODEL_ID, address(mockModel));
        gate = new ActionGate(safetyPlane, verifier, registry, GATE_VERSION, POLICY_ID);
        anchor = new WormGraphReceiptAnchor(address(0));
        anchor.setActionGate(address(gate));
        gate.setReceiptAnchor(anchor);
    }

    function _signAction(
        uint256 pk,
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes memory prompt
    ) internal returns (bytes memory sig) {
        bytes32 digest = gate.computeMessageHash(proposalHash, modelId, nonce, prompt);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        sig = abi.encodePacked(r, s, v);
    }

    /// 1. Chamadores não autorizados não podem invocar `anchorReceipt`.
    function test_unauthorized_caller_cannot_anchor_receipt() public {
        vm.prank(address(0xBEEF));
        vm.expectRevert(WormGraphReceiptAnchor.Unauthorized.selector);
        anchor.anchorReceipt(keccak256("r1"), MODEL_ID, keccak256("seed1"));

        // Nem o próprio deployer pode chamar anchorReceipt diretamente; apenas ActionGate.
        vm.expectRevert(WormGraphReceiptAnchor.Unauthorized.selector);
        anchor.anchorReceipt(keccak256("r1"), MODEL_ID, keccak256("seed1"));
    }

    /// 2. Vínculo de ActionGate e ReceiptAnchor é restrito ao deployer e imutável após definido.
    function test_binding_is_deployer_only_and_one_time() public {
        WormGraphReceiptAnchor freshAnchor = new WormGraphReceiptAnchor(address(0));

        vm.prank(address(0xCAFE));
        vm.expectRevert(WormGraphReceiptAnchor.Unauthorized.selector);
        freshAnchor.setActionGate(address(gate));

        vm.expectRevert(WormGraphReceiptAnchor.ZeroAddress.selector);
        freshAnchor.setActionGate(address(0));

        freshAnchor.setActionGate(address(gate));
        vm.expectRevert(WormGraphReceiptAnchor.ActionGateAlreadySet.selector);
        freshAnchor.setActionGate(address(gate));

        vm.prank(address(0xCAFE));
        vm.expectRevert(ActionGate.Unauthorized.selector);
        gate.setReceiptAnchor(freshAnchor);

        vm.expectRevert(ActionGate.ReceiptAnchorAlreadySet.selector);
        gate.setReceiptAnchor(freshAnchor);
    }

    /// 3. Execuções aprovadas emitem `ReceiptAnchored` com sequência monotônica, `parentHash` encadeado e `mmrRoot`.
    function test_approved_actions_anchor_monotonic_receipt_chain_and_mmr() public {
        bytes memory pubkey = abi.encodePacked(signer);

        // Ciclo 1
        bytes memory sig1 = _signAction(SIGNER_PK, PROPOSAL_1, MODEL_ID, 1, PROMPT_1);
        IChatModel.Answer memory expectedAns1 = mockModel.chat(PROMPT_1);
        bytes32 expectedReceipt1 = keccak256(
            abi.encode(
                PROPOSAL_1,
                MODEL_ID,
                uint256(1),
                expectedAns1.seed,
                keccak256(expectedAns1.reply),
                GATE_VERSION,
                POLICY_ID,
                ReasonCodes.SCHEME_ECDSA_SECP256K1
            )
        );
        bytes32 expectedMmr1 = expectedReceipt1;

        vm.expectEmit(true, true, true, true, address(anchor));
        emit ReceiptAnchored(
            expectedReceipt1,
            bytes32(0),
            MODEL_ID,
            expectedAns1.seed,
            1,
            expectedMmr1
        );

        ActionGate.GateResult memory res1 = gate.executeAction(
            PROPOSAL_1, MODEL_ID, 1, PROMPT_1, sig1, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assert(res1.approved);
        assert(anchor.sequence() == 1);
        assert(anchor.latestReceiptHash() == expectedReceipt1);
        assert(anchor.mmrRoot() == expectedMmr1);

        // Ciclo 2
        bytes memory sig2 = _signAction(SIGNER_PK, PROPOSAL_2, MODEL_ID, 2, PROMPT_2);
        IChatModel.Answer memory expectedAns2 = mockModel.chat(PROMPT_2);
        bytes32 expectedReceipt2 = keccak256(
            abi.encode(
                PROPOSAL_2,
                MODEL_ID,
                uint256(2),
                expectedAns2.seed,
                keccak256(expectedAns2.reply),
                GATE_VERSION,
                POLICY_ID,
                ReasonCodes.SCHEME_ECDSA_SECP256K1
            )
        );
        bytes32 expectedMmr2 = keccak256(abi.encodePacked(expectedReceipt1, expectedReceipt2));

        vm.expectEmit(true, true, true, true, address(anchor));
        emit ReceiptAnchored(
            expectedReceipt2,
            expectedReceipt1,
            MODEL_ID,
            expectedAns2.seed,
            2,
            expectedMmr2
        );

        ActionGate.GateResult memory res2 = gate.executeAction(
            PROPOSAL_2, MODEL_ID, 2, PROMPT_2, sig2, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assert(res2.approved);
        assert(anchor.sequence() == 2);
        assert(anchor.latestReceiptHash() == expectedReceipt2);
        assert(anchor.mmrRoot() == expectedMmr2);

        // Ciclo 3 (testa bagging de múltiplos picos: peaks[1] e peaks[0])
        bytes memory sig3 = _signAction(SIGNER_PK, PROPOSAL_3, MODEL_ID, 3, PROMPT_3);
        IChatModel.Answer memory expectedAns3 = mockModel.chat(PROMPT_3);
        bytes32 expectedReceipt3 = keccak256(
            abi.encode(
                PROPOSAL_3,
                MODEL_ID,
                uint256(3),
                expectedAns3.seed,
                keccak256(expectedAns3.reply),
                GATE_VERSION,
                POLICY_ID,
                ReasonCodes.SCHEME_ECDSA_SECP256K1
            )
        );
        bytes32 expectedMmr3 = keccak256(abi.encodePacked(expectedMmr2, expectedReceipt3));

        ActionGate.GateResult memory res3 = gate.executeAction(
            PROPOSAL_3, MODEL_ID, 3, PROMPT_3, sig3, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assert(res3.approved);
        assert(anchor.sequence() == 3);
        assert(anchor.latestReceiptHash() == expectedReceipt3);
        assert(anchor.mmrRoot() == expectedMmr3);

        WormGraphReceiptAnchor.AnchoredReceipt memory stored2 = anchor.getReceipt(2);
        assert(stored2.receiptHash == expectedReceipt2);
        assert(stored2.parentHash == expectedReceipt1);
        assert(stored2.modelId == MODEL_ID);
        assert(stored2.chatSeed == expectedAns2.seed);
        assert(stored2.sequence == 2);
        assert(stored2.mmrRoot == expectedMmr2);

        // Verificação via replay() do whitepaper IChatModel.
        IChatModel.Answer memory replayed2 = mockModel.replay(PROMPT_2, stored2.chatSeed);
        assert(replayed2.seed == stored2.chatSeed);
        assert(keccak256(replayed2.reply) == res2.replyHash);
    }

    /// 4. Veto do SafetyPlaneStub não chama `chat()` nem `anchorReceipt()` e não emite `ReceiptAnchored`.
    function test_safety_plane_veto_emits_no_receipt_anchored() public {
        safetyPlane.setProposalVeto(PROPOSAL_1, true);
        bytes memory sig = _signAction(SIGNER_PK, PROPOSAL_1, MODEL_ID, 1, PROMPT_1);
        bytes memory pubkey = abi.encodePacked(signer);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.expectCall(address(anchor), abi.encodeWithSelector(WormGraphReceiptAnchor.anchorReceipt.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_1, MODEL_ID, 1, PROMPT_1, sig, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assert(!res.approved);
        assert(res.reasonCode == ReasonCodes.REJECTED_SAFETY_PLANE);
        assert(anchor.sequence() == 0);
        assert(anchor.latestReceiptHash() == bytes32(0));
        assert(vm.getRecordedLogs().length == 0);
    }

    /// 5. Falha na verificação de assinatura não chama `chat()` nem `anchorReceipt()` e não emite `ReceiptAnchored`.
    function test_invalid_signature_emits_no_receipt_anchored() public {
        bytes memory badSig = _signAction(OTHER_PK, PROPOSAL_1, MODEL_ID, 1, PROMPT_1);
        bytes memory pubkey = abi.encodePacked(signer);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.expectCall(address(anchor), abi.encodeWithSelector(WormGraphReceiptAnchor.anchorReceipt.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_1, MODEL_ID, 1, PROMPT_1, badSig, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assert(!res.approved);
        assert(res.reasonCode == ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assert(anchor.sequence() == 0);
        assert(anchor.latestReceiptHash() == bytes32(0));
        assert(vm.getRecordedLogs().length == 0);
    }
}
