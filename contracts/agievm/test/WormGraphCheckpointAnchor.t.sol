// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {WormGraphCheckpointAnchor} from "../src/WormGraphCheckpointAnchor.sol";

interface VmCheckpoint {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }

    function expectEmit(bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData, address emitter)
        external;
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata revertData) external;
    function prank(address msgSender) external;
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory entries);
    function warp(uint256 newTimestamp) external;
}

contract WormGraphCheckpointAnchorTest {
    VmCheckpoint private constant vm =
        VmCheckpoint(address(uint160(uint256(keccak256("hevm cheat code")))));

    address private constant SUBMITTER = address(0x1111111111111111111111111111111111111111);
    address private constant ATTACKER = address(0xBEEF);

    bytes32 private constant TENANT_A = keccak256("tenant-stage1");
    bytes32 private constant TENANT_B = keccak256("tenant-stage2");
    bytes32 private constant STREAM_MAIN = keccak256("wormgraph");
    bytes32 private constant STREAM_AUDIT = keccak256("audit");
    bytes32 private constant PROFILE_DIGEST = keccak256("AKG-MMR-v2");
    bytes32 private constant ROOT_3 = keccak256("mmr-root-3");
    bytes32 private constant ROOT_5 = keccak256("mmr-root-5");
    bytes32 private constant ROOT_ALT = keccak256("mmr-root-alt");
    bytes32 private constant COVERED_3 = keccak256("leaf-3");
    bytes32 private constant COVERED_5 = keccak256("leaf-5");
    bytes32 private constant RECEIPT_HASH = keccak256("action-gate-receipt-1");

    WormGraphCheckpointAnchor private anchor;

    event CheckpointAnchored(
        bytes32 indexed tenantHash,
        bytes32 indexed streamHash,
        uint64 indexed leafCount,
        uint64 mmrSize,
        bytes32 mmrRoot,
        bytes32 profileDigest,
        bytes32 coveredUpTo,
        bytes32 actionGateReceiptHash,
        uint64 anchoredAt,
        address submitter
    );

    function setUp() public {
        anchor = new WormGraphCheckpointAnchor(SUBMITTER);
    }

    /// 1. Controle de acesso restringe `anchorCheckpoint` a submissores autorizados e gestão ao owner.
    function test_access_control_blocks_unauthorized_submitters_and_revoked_keys() public {
        vm.prank(ATTACKER);
        vm.expectRevert(WormGraphCheckpointAnchor.Unauthorized.selector);
        anchor.anchorCheckpoint(
            TENANT_A, STREAM_MAIN, 3, 4, ROOT_3, PROFILE_DIGEST, COVERED_3, RECEIPT_HASH
        );

        vm.prank(ATTACKER);
        vm.expectRevert(WormGraphCheckpointAnchor.Unauthorized.selector);
        anchor.setAuthorizedSubmitter(ATTACKER, true);

        vm.expectRevert(WormGraphCheckpointAnchor.ZeroAddress.selector);
        anchor.setAuthorizedSubmitter(address(0), true);

        // Revoga SUBMITTER e valida bloqueio imediato.
        anchor.setAuthorizedSubmitter(SUBMITTER, false);
        vm.prank(SUBMITTER);
        vm.expectRevert(WormGraphCheckpointAnchor.Unauthorized.selector);
        anchor.anchorCheckpoint(
            TENANT_A, STREAM_MAIN, 3, 4, ROOT_3, PROFILE_DIGEST, COVERED_3, RECEIPT_HASH
        );
    }

    /// 2. Ancora checkpoint, emite evento e retorna tupla ABI estática de exatamente 256 bytes (8 palavras).
    function test_anchor_and_get_checkpoint_returns_256_byte_abi_layout() public {
        vm.warp(1_700_000_042);

        vm.expectEmit(true, true, true, true, address(anchor));
        emit CheckpointAnchored(
            TENANT_A,
            STREAM_MAIN,
            3,
            4,
            ROOT_3,
            PROFILE_DIGEST,
            COVERED_3,
            RECEIPT_HASH,
            1_700_000_042,
            SUBMITTER
        );

        vm.prank(SUBMITTER);
        bool newlyAnchored = anchor.anchorCheckpoint(
            TENANT_A, STREAM_MAIN, 3, 4, ROOT_3, PROFILE_DIGEST, COVERED_3, RECEIPT_HASH
        );
        assert(newlyAnchored);

        // Verifica o retorno raw de `getCheckpoint` (exatamente 8 * 32 = 256 bytes para `decode_checkpoint_record`).
        (bool ok, bytes memory raw) = address(anchor).staticcall(
            abi.encodeWithSelector(
                WormGraphCheckpointAnchor.getCheckpoint.selector, TENANT_A, STREAM_MAIN, uint64(3)
            )
        );
        assert(ok);
        assert(raw.length == 256);

        WormGraphCheckpointAnchor.CheckpointRecord memory rec =
            anchor.getCheckpoint(TENANT_A, STREAM_MAIN, 3);
        assert(rec.leafCount == 3);
        assert(rec.mmrSize == 4);
        assert(rec.mmrRoot == ROOT_3);
        assert(rec.profileDigest == PROFILE_DIGEST);
        assert(rec.coveredUpTo == COVERED_3);
        assert(rec.actionGateReceiptHash == RECEIPT_HASH);
        assert(rec.anchoredAt == 1_700_000_042);
        assert(rec.submitter == SUBMITTER);

        // Checkpoint ausente retorna leafCount == 0 em 256 bytes.
        WormGraphCheckpointAnchor.CheckpointRecord memory missing =
            anchor.getCheckpoint(TENANT_A, STREAM_MAIN, 99);
        assert(missing.leafCount == 0);
    }

    /// 3. Impõe monotonicidade estrita de `leafCount` por `(tenantHash, streamHash)` sem interferir em outros fluxos.
    function test_enforces_monotonic_leaf_count_per_tenant_and_stream() public {
        vm.prank(SUBMITTER);
        assert(
            anchor.anchorCheckpoint(
                TENANT_A, STREAM_MAIN, 5, 8, ROOT_5, PROFILE_DIGEST, COVERED_5, RECEIPT_HASH
            )
        );

        // leafCount regressivo no mesmo (TENANT_A, STREAM_MAIN) deve reverter.
        vm.prank(SUBMITTER);
        vm.expectRevert(
            abi.encodeWithSelector(
                WormGraphCheckpointAnchor.NonMonotonicLeafCount.selector, uint64(5), uint64(3)
            )
        );
        anchor.anchorCheckpoint(
            TENANT_A, STREAM_MAIN, 3, 4, ROOT_3, PROFILE_DIGEST, COVERED_3, RECEIPT_HASH
        );

        // Outro stream do mesmo tenant e outro tenant mantêm contadores independentes.
        vm.prank(SUBMITTER);
        assert(
            anchor.anchorCheckpoint(
                TENANT_A, STREAM_AUDIT, 2, 3, ROOT_3, PROFILE_DIGEST, COVERED_3, RECEIPT_HASH
            )
        );

        vm.prank(SUBMITTER);
        assert(
            anchor.anchorCheckpoint(
                TENANT_B, STREAM_MAIN, 1, 1, ROOT_3, PROFILE_DIGEST, COVERED_3, RECEIPT_HASH
            )
        );
    }

    /// 4. Reenvio idêntico é idempotente (retorna false sem logs); payload conflitante reverte.
    function test_idempotent_resubmission_and_conflict_rejection() public {
        vm.prank(SUBMITTER);
        assert(
            anchor.anchorCheckpoint(
                TENANT_A, STREAM_MAIN, 3, 4, ROOT_3, PROFILE_DIGEST, COVERED_3, RECEIPT_HASH
            )
        );

        vm.recordLogs();
        vm.prank(SUBMITTER);
        bool retry = anchor.anchorCheckpoint(
            TENANT_A, STREAM_MAIN, 3, 4, ROOT_3, PROFILE_DIGEST, COVERED_3, RECEIPT_HASH
        );
        assert(!retry);
        assert(vm.getRecordedLogs().length == 0);

        // Mesmo leafCount com mmrRoot divergente deve reverter (fail-closed).
        vm.prank(SUBMITTER);
        vm.expectRevert(
            abi.encodeWithSelector(
                WormGraphCheckpointAnchor.ConflictingCheckpoint.selector,
                TENANT_A,
                STREAM_MAIN,
                uint64(3)
            )
        );
        anchor.anchorCheckpoint(
            TENANT_A, STREAM_MAIN, 3, 4, ROOT_ALT, PROFILE_DIGEST, COVERED_3, RECEIPT_HASH
        );
    }

    /// 5. Rejeita parâmetros nulos ou métricas MMR inválidas.
    function test_rejects_invalid_stream_keys_metrics_and_digests() public {
        vm.prank(SUBMITTER);
        vm.expectRevert(WormGraphCheckpointAnchor.InvalidStreamKey.selector);
        anchor.anchorCheckpoint(
            bytes32(0), STREAM_MAIN, 3, 4, ROOT_3, PROFILE_DIGEST, COVERED_3, RECEIPT_HASH
        );

        vm.prank(SUBMITTER);
        vm.expectRevert(WormGraphCheckpointAnchor.InvalidCheckpointMetrics.selector);
        anchor.anchorCheckpoint(
            TENANT_A, STREAM_MAIN, 0, 1, ROOT_3, PROFILE_DIGEST, COVERED_3, RECEIPT_HASH
        );

        vm.prank(SUBMITTER);
        vm.expectRevert(WormGraphCheckpointAnchor.InvalidCheckpointMetrics.selector);
        anchor.anchorCheckpoint(
            TENANT_A, STREAM_MAIN, 5, 4, ROOT_3, PROFILE_DIGEST, COVERED_3, RECEIPT_HASH
        );

        vm.prank(SUBMITTER);
        vm.expectRevert(WormGraphCheckpointAnchor.InvalidCheckpointDigest.selector);
        anchor.anchorCheckpoint(
            TENANT_A, STREAM_MAIN, 3, 4, bytes32(0), PROFILE_DIGEST, COVERED_3, RECEIPT_HASH
        );
    }
}
