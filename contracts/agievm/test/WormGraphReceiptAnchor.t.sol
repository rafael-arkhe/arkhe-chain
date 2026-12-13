// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ActionGate} from "../src/ActionGate.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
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
    function expectEmit(bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData, address emitter)
        external;
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata revertData) external;
    function prank(address msgSender) external;
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory entries);
}

contract WormGraphReceiptAnchorTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant SIGNER_PK = 0xA11CE;
    address private constant SUBMITTER = address(0x50B177E2);
    address private constant UNAUTHORIZED = address(0xBAD00001);

    bytes32 private constant TENANT_HASH = keccak256("tenant-custody-01");
    bytes32 private constant STREAM_HASH = keccak256("wormgraph");
    bytes32 private constant PROFILE_DIGEST = keccak256("AKG-MMR-v2");
    bytes32 private constant ROOT_1 = keccak256("mmr-root-leaf-1");
    bytes32 private constant ROOT_3 = keccak256("mmr-root-leaf-3");
    bytes32 private constant ROOT_7 = keccak256("mmr-root-leaf-7");
    bytes32 private constant COVERED_1 = keccak256("record-hash-1");
    bytes32 private constant COVERED_3 = keccak256("record-hash-3");
    bytes32 private constant COVERED_7 = keccak256("record-hash-7");
    bytes32 private constant RECEIPT_1 = keccak256("action-gate-receipt-1");
    bytes32 private constant RECEIPT_3 = keccak256("action-gate-receipt-3");

    WormGraphReceiptAnchor private anchor;

    event ReceiptAnchored(
        bytes32 indexed streamKey,
        bytes32 indexed mmrRoot,
        bytes32 indexed actionGateReceiptHash,
        uint64 leafCount,
        uint64 mmrSize,
        bytes32 coveredUpToHash,
        bytes32 profileDigest,
        address submitter
    );

    function setUp() public {
        anchor = new WormGraphReceiptAnchor(SUBMITTER);
    }

    /// 1. Submetedor autorizado ancora checkpoint inicial e emite ReceiptAnchored.
    function test_authorized_submitter_anchors_and_emits_event() public {
        bytes32 expectedStreamKey = anchor.computeStreamKey(TENANT_HASH, STREAM_HASH);

        vm.expectEmit(true, true, true, true, address(anchor));
        emit ReceiptAnchored(
            expectedStreamKey, ROOT_1, RECEIPT_1, 1, 1, COVERED_1, PROFILE_DIGEST, SUBMITTER
        );

        vm.prank(SUBMITTER);
        bool newlyAnchored = anchor.anchorCheckpoint(
            TENANT_HASH, STREAM_HASH, 1, 1, ROOT_1, PROFILE_DIGEST, COVERED_1, RECEIPT_1
        );

        assert(newlyAnchored);
        assert(anchor.latestLeafCount(expectedStreamKey) == 1);
        assert(anchor.verifyCheckpointRoot(TENANT_HASH, STREAM_HASH, 1, ROOT_1));
        assert(!anchor.verifyCheckpointRoot(TENANT_HASH, STREAM_HASH, 1, ROOT_3));
        assert(anchor.receiptToRoot(RECEIPT_1) == ROOT_1);

        WormGraphReceiptAnchor.CheckpointRecord memory rec =
            anchor.getCheckpoint(TENANT_HASH, STREAM_HASH, 1);
        assert(rec.leafCount == 1);
        assert(rec.mmrSize == 1);
        assert(rec.mmrRoot == ROOT_1);
        assert(rec.profileDigest == PROFILE_DIGEST);
        assert(rec.coveredUpToHash == COVERED_1);
        assert(rec.actionGateReceiptHash == RECEIPT_1);
        assert(rec.submitter == SUBMITTER);
    }

    /// 2. Avanço monotônico de leafCount (1 -> 3 -> 7) é aceito e preserva histórico.
    function test_monotonic_leaf_count_advancement_succeeds() public {
        vm.prank(SUBMITTER);
        assert(
            anchor.anchorCheckpoint(
                TENANT_HASH, STREAM_HASH, 1, 1, ROOT_1, PROFILE_DIGEST, COVERED_1, RECEIPT_1
            )
        );

        vm.prank(SUBMITTER);
        assert(
            anchor.anchorCheckpoint(
                TENANT_HASH, STREAM_HASH, 3, 4, ROOT_3, PROFILE_DIGEST, COVERED_3, RECEIPT_3
            )
        );

        vm.prank(SUBMITTER);
        assert(
            anchor.anchorCheckpoint(
                TENANT_HASH, STREAM_HASH, 7, 11, ROOT_7, PROFILE_DIGEST, COVERED_7, bytes32(0)
            )
        );

        WormGraphReceiptAnchor.CheckpointRecord memory latest =
            anchor.getLatestCheckpoint(TENANT_HASH, STREAM_HASH);
        assert(latest.leafCount == 7);
        assert(latest.mmrSize == 11);
        assert(latest.mmrRoot == ROOT_7);

        // Checkpoints anteriores permanecem verificáveis para auditoria.
        assert(anchor.verifyCheckpointRoot(TENANT_HASH, STREAM_HASH, 1, ROOT_1));
        assert(anchor.verifyCheckpointRoot(TENANT_HASH, STREAM_HASH, 3, ROOT_3));
        assert(anchor.verifyCheckpointRoot(TENANT_HASH, STREAM_HASH, 7, ROOT_7));
    }

    /// 3. Contagem de folhas não monotônica (regressão) reverte com NonMonotonicLeafCount.
    function test_non_monotonic_leaf_count_reverts() public {
        vm.prank(SUBMITTER);
        anchor.anchorCheckpoint(
            TENANT_HASH, STREAM_HASH, 3, 4, ROOT_3, PROFILE_DIGEST, COVERED_3, RECEIPT_3
        );

        vm.prank(SUBMITTER);
        vm.expectRevert(
            abi.encodeWithSelector(WormGraphReceiptAnchor.NonMonotonicLeafCount.selector, uint64(2), uint64(3))
        );
        anchor.anchorCheckpoint(
            TENANT_HASH, STREAM_HASH, 2, 3, ROOT_1, PROFILE_DIGEST, COVERED_1, RECEIPT_1
        );
    }

    /// 4. Replay idempotente exato retorna false sem emitir novo evento; replay conflitante reverte.
    function test_idempotent_replay_and_conflicting_replay() public {
        vm.prank(SUBMITTER);
        assert(
            anchor.anchorCheckpoint(
                TENANT_HASH, STREAM_HASH, 3, 4, ROOT_3, PROFILE_DIGEST, COVERED_3, RECEIPT_3
            )
        );

        // Replay idempotente exato: retorna false e não emite logs.
        vm.recordLogs();
        vm.prank(SUBMITTER);
        bool replayed = anchor.anchorCheckpoint(
            TENANT_HASH, STREAM_HASH, 3, 4, ROOT_3, PROFILE_DIGEST, COVERED_3, RECEIPT_3
        );
        assert(!replayed);
        assert(vm.getRecordedLogs().length == 0);

        // Replay conflitante com outra raiz no mesmo leafCount: deve reverter.
        vm.prank(SUBMITTER);
        vm.expectRevert(
            abi.encodeWithSelector(
                WormGraphReceiptAnchor.ConflictingCheckpointReplay.selector, uint64(3), ROOT_3, ROOT_7
            )
        );
        anchor.anchorCheckpoint(
            TENANT_HASH, STREAM_HASH, 3, 4, ROOT_7, PROFILE_DIGEST, COVERED_3, RECEIPT_3
        );
    }

    /// 5. Submetedor não autorizado reverte com UnauthorizedSubmitter e não emite eventos.
    function test_unauthorized_submitter_reverts_without_event() public {
        vm.recordLogs();
        vm.prank(UNAUTHORIZED);
        vm.expectRevert(
            abi.encodeWithSelector(WormGraphReceiptAnchor.UnauthorizedSubmitter.selector, UNAUTHORIZED)
        );
        anchor.anchorCheckpoint(
            TENANT_HASH, STREAM_HASH, 1, 1, ROOT_1, PROFILE_DIGEST, COVERED_1, RECEIPT_1
        );
        assert(vm.getRecordedLogs().length == 0);
    }

    /// 6. Parâmetros inválidos (leafCount zero, mmrSize < leafCount, root zero) revertem.
    function test_invalid_parameters_revert() public {
        vm.prank(SUBMITTER);
        vm.expectRevert(WormGraphReceiptAnchor.InvalidCheckpointParameters.selector);
        anchor.anchorCheckpoint(
            TENANT_HASH, STREAM_HASH, 0, 0, ROOT_1, PROFILE_DIGEST, COVERED_1, RECEIPT_1
        );

        vm.prank(SUBMITTER);
        vm.expectRevert(WormGraphReceiptAnchor.InvalidCheckpointParameters.selector);
        anchor.anchorCheckpoint(
            TENANT_HASH, STREAM_HASH, 3, 2, ROOT_3, PROFILE_DIGEST, COVERED_3, RECEIPT_3
        );

        vm.prank(SUBMITTER);
        vm.expectRevert(WormGraphReceiptAnchor.InvalidCheckpointParameters.selector);
        anchor.anchorCheckpoint(
            TENANT_HASH, STREAM_HASH, 1, 1, bytes32(0), PROFILE_DIGEST, COVERED_1, RECEIPT_1
        );
    }

    /// 7. Apenas deployer pode autorizar ou revogar submetedores.
    function test_submitter_governance_restricted_to_deployer() public {
        vm.prank(UNAUTHORIZED);
        vm.expectRevert(
            abi.encodeWithSelector(WormGraphReceiptAnchor.UnauthorizedDeployer.selector, UNAUTHORIZED)
        );
        anchor.setSubmitter(UNAUTHORIZED, true);

        // Deployer revoga SUBMITTER.
        anchor.setSubmitter(SUBMITTER, false);
        vm.prank(SUBMITTER);
        vm.expectRevert(
            abi.encodeWithSelector(WormGraphReceiptAnchor.UnauthorizedSubmitter.selector, SUBMITTER)
        );
        anchor.anchorCheckpoint(
            TENANT_HASH, STREAM_HASH, 1, 1, ROOT_1, PROFILE_DIGEST, COVERED_1, RECEIPT_1
        );
    }

    /// 8. Integração com ActionGate.sol: apenas ações aprovadas geram receiptHash vinculado ao MMR.
    function test_links_approved_action_gate_receipt_to_mmr_root() public {
        address signer = vm.addr(SIGNER_PK);
        SafetyPlaneStub safetyPlane = new SafetyPlaneStub();
        ECDSAVerifier verifier = new ECDSAVerifier();
        ModelRegistry registry = new ModelRegistry();
        bytes32 modelId = keccak256("chatevm-mock-v0");
        MockChatModel mockModel =
            new MockChatModel("mock-chatevm-stage1", bytes("ok-htn-leaf"), keccak256("salt"));
        registry.setModel(modelId, address(mockModel));
        ActionGate gate = new ActionGate(
            safetyPlane,
            verifier,
            registry,
            keccak256("agievm-stage1-v0.1.0"),
            keccak256("policy-stage1")
        );

        bytes32 proposalHash = keccak256("proposal-htn-01");
        bytes memory prompt = bytes("MAINTAIN_STEADY_STATE");
        bytes32 digest = gate.computeMessageHash(proposalHash, modelId, 1, prompt);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        bytes memory sig = abi.encodePacked(r, s, v);

        ActionGate.GateResult memory res = gate.executeAction(
            proposalHash,
            modelId,
            1,
            prompt,
            sig,
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assert(res.approved);
        assert(res.receiptHash != bytes32(0));

        vm.prank(SUBMITTER);
        bool newlyAnchored = anchor.anchorCheckpoint(
            TENANT_HASH, STREAM_HASH, 1, 1, ROOT_1, PROFILE_DIGEST, COVERED_1, res.receiptHash
        );
        assert(newlyAnchored);
        assert(anchor.receiptToRoot(res.receiptHash) == ROOT_1);
    }
}
