// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IGuardianHierarchy} from "../src/IGuardianHierarchy.sol";
import {ISafetyPlane, ISafetyPlaneV4, ISafetyPlaneV5} from "../src/ISafetyPlane.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlane} from "../src/SafetyPlane.sol";

/// @title SafetyPlaneEpQuorumTest
/// @notice Testes unitários e de integração da extensão EP-QUORUM em `SafetyPlane.sol`
///         (2-HIGH / 3-CRITICAL, janela `approval_window` de 24h a 72h e ordenação `requires_order`).
contract SafetyPlaneEpQuorumTest is Test {
    uint256 private constant WARDEN1_PK = 0x1111;
    uint256 private constant WARDEN2_PK = 0x2222;
    uint256 private constant WARDEN3_PK = 0x3333;
    address private constant GUARDIAN_BETA = address(0x60A2D1A2);
    address private constant APPROVER_EXTRA = address(0x60A2D1F0);
    address private constant OUTSIDER = address(0xDEAD);

    bytes32 private constant POLICY_HIGH = keccak256("policy-ep-quorum-high");
    bytes32 private constant POLICY_CRITICAL = keccak256("policy-ep-quorum-critical");
    bytes32 private constant POLICY_LOW = keccak256("policy-ep-quorum-low");
    bytes32 private constant MODEL_ID = keccak256("model-ep-quorum-v1");
    bytes32 private constant SCOPE_EP = keccak256("scope:ep-quorum:v1");
    bytes32 private constant PROPOSAL_HIGH = keccak256("proposal-ep-quorum-high-001");
    bytes32 private constant PROPOSAL_CRIT = keccak256("proposal-ep-quorum-critical-001");
    bytes32 private constant PROPOSAL_ORDER = keccak256("proposal-ep-quorum-ordered-001");

    AegisPolicyRegistry private policyRegistry;
    ECDSAVerifier private verifier;
    SafetyPlane private safetyPlane;
    address private warden1;
    address private warden2;
    address private warden3;

    function setUp() public {
        vm.warp(1_700_000_000);
        warden1 = vm.addr(WARDEN1_PK);
        warden2 = vm.addr(WARDEN2_PK);
        warden3 = vm.addr(WARDEN3_PK);

        policyRegistry = new AegisPolicyRegistry();
        policyRegistry.registerPolicy(
            POLICY_LOW,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.LOW,
            SCOPE_EP,
            uint64(block.timestamp + 30 days),
            keccak256("doc-low")
        );
        policyRegistry.registerPolicy(
            POLICY_HIGH,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.HIGH,
            SCOPE_EP,
            uint64(block.timestamp + 30 days),
            keccak256("doc-high")
        );
        policyRegistry.registerPolicy(
            POLICY_CRITICAL,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.CRITICAL,
            SCOPE_EP,
            uint64(block.timestamp + 30 days),
            keccak256("doc-critical")
        );

        verifier = new ECDSAVerifier();
        safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.setSignatureVerifier(verifier);
        safetyPlane.setModelAllowed(MODEL_ID, true);
        safetyPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.BETA, GUARDIAN_BETA);
        safetyPlane.setEpQuorumApprover(APPROVER_EXTRA, true);
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_HIGH,
                policyVersion: 1,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("bundle-high"),
                activatedAt: 0
            })
        );
        safetyPlane.configureWardenTriumvirate(warden1, warden2, warden3);
    }

    function _approveQuorumAction(bytes32 actionType, bytes32 targetId) internal {
        bytes32 actionHash = safetyPlane.computeRecoveryActionHash(actionType, targetId, safetyPlane.recoveryNonce());
        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(actionHash);
        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(actionHash);
    }

    function _enableEpQuorumEnforced(bool enabled) internal {
        _approveQuorumAction(safetyPlane.RECOVERY_SET_EP_QUORUM_ENFORCED(), keccak256(abi.encode(enabled)));
        vm.prank(warden1);
        safetyPlane.setEpQuorumEnforced(enabled);
    }

    function _enableEpQuorumLeashEnforced(bool enabled) internal {
        _approveQuorumAction(safetyPlane.RECOVERY_SET_EP_QUORUM_LEASH_ENFORCED(), keccak256(abi.encode(enabled)));
        vm.prank(warden1);
        safetyPlane.setEpQuorumLeashEnforced(enabled);
    }

    function _commitCriticalPolicyEpoch(uint64 epochId) internal {
        ISafetyPlane.AtomicPolicyEpoch memory nextEpoch = ISafetyPlane.AtomicPolicyEpoch({
            epochId: epochId,
            policyId: POLICY_CRITICAL,
            policyVersion: 1,
            requireRegisteredClaim: false,
            requireActionScope: false,
            policyBundleHash: keccak256("bundle-critical"),
            activatedAt: 0
        });
        _approveQuorumAction(safetyPlane.RECOVERY_SET_ACTIVE_POLICY(), keccak256(abi.encode(nextEpoch)));
        vm.prank(warden1);
        safetyPlane.commitAtomicPolicyEpoch(nextEpoch);
    }

    function _validLeashProof() internal view returns (ISafetyPlaneV5.LeashFullChainProof memory) {
        return ISafetyPlaneV5.LeashFullChainProof({
            rootBeaconHash: keccak256("leash-root-beacon-001"),
            tipBeaconHash: keccak256("leash-tip-beacon-004"),
            chainCommitmentHash: keccak256("leash-full-chain-commit-001"),
            chainDepth: 4,
            leashEpoch: 7,
            attestedAt: uint64(block.timestamp),
            expiresAt: uint64(block.timestamp + 1 hours),
            fullChainVerified: true
        });
    }

    function _validZombieBound() internal pure returns (ISafetyPlaneV5.ZombieBoundMetadata memory) {
        return ISafetyPlaneV5.ZombieBoundMetadata({
            maxZombieTtlSecs: 30,
            observedZombieCount: 0,
            maxZombieProcesses: 4,
            boundCommitmentHash: keccak256("zombie-bound-commit-001"),
            failClosedReaperArmed: true
        });
    }

    /// 1. 2-HIGH quorum unordered: requires 2 distinct approvers within 24h..72h window.
    function test_EpQuorum_2High_Unordered_Lifecycle() public {
        address[] memory emptyApprovers = new address[](0);
        vm.prank(warden1);
        safetyPlane.openEpQuorumRequest(
            PROPOSAL_HIGH, ISafetyPlaneV4.EpQuorumRiskTier.HIGH, 24 hours, false, emptyApprovers
        );

        (bool ok0, bytes32 reason0) = safetyPlane.verifyEpQuorum(PROPOSAL_HIGH);
        assertFalse(ok0);
        assertEq(reason0, ReasonCodes.REJECTED_EP_QUORUM_INSUFFICIENT);

        // First approval (1/2) -> still insufficient.
        vm.prank(warden2);
        safetyPlane.approveEpQuorum(PROPOSAL_HIGH);
        (bool ok1, bytes32 reason1) = safetyPlane.verifyEpQuorum(PROPOSAL_HIGH);
        assertFalse(ok1);
        assertEq(reason1, ReasonCodes.REJECTED_EP_QUORUM_INSUFFICIENT);

        // Duplicate approval from same approver must revert.
        vm.prank(warden2);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.EpQuorumAlreadyApproved.selector, PROPOSAL_HIGH, warden2));
        safetyPlane.approveEpQuorum(PROPOSAL_HIGH);

        // Second distinct approval (2/2) -> satisfied for HIGH, rejected for CRITICAL.
        vm.prank(warden1);
        safetyPlane.approveEpQuorum(PROPOSAL_HIGH);

        (bool ok2, bytes32 reason2) = safetyPlane.verifyEpQuorum(PROPOSAL_HIGH);
        assertTrue(ok2);
        assertEq(reason2, ReasonCodes.APPROVED);

        (bool okTierHigh, bytes32 reasonTierHigh) =
            safetyPlane.verifyEpQuorumForTier(PROPOSAL_HIGH, ISafetyPlaneV4.EpQuorumRiskTier.HIGH);
        assertTrue(okTierHigh);
        assertEq(reasonTierHigh, ReasonCodes.APPROVED);

        (bool okTierCrit, bytes32 reasonTierCrit) =
            safetyPlane.verifyEpQuorumForTier(PROPOSAL_HIGH, ISafetyPlaneV4.EpQuorumRiskTier.CRITICAL);
        assertFalse(okTierCrit);
        assertEq(reasonTierCrit, ReasonCodes.REJECTED_EP_QUORUM_RISK_MISMATCH);
    }

    /// 2. 3-CRITICAL quorum: requires 3 distinct approvers, accepts 72h upper window bound.
    function test_EpQuorum_3Critical_MaxWindow72h() public {
        address[] memory approvers = new address[](3);
        approvers[0] = warden1;
        approvers[1] = warden2;
        approvers[2] = warden3;

        vm.prank(GUARDIAN_BETA);
        safetyPlane.openEpQuorumRequest(
            PROPOSAL_CRIT, ISafetyPlaneV4.EpQuorumRiskTier.CRITICAL, 72 hours, false, approvers
        );

        // Approver not in proposal's configured allowlist is rejected.
        vm.prank(APPROVER_EXTRA);
        vm.expectRevert(
            abi.encodeWithSelector(SafetyPlane.EpQuorumApproverNotEligible.selector, PROPOSAL_CRIT, APPROVER_EXTRA)
        );
        safetyPlane.approveEpQuorum(PROPOSAL_CRIT);

        vm.prank(warden3);
        safetyPlane.approveEpQuorum(PROPOSAL_CRIT);
        vm.prank(warden1);
        safetyPlane.approveEpQuorum(PROPOSAL_CRIT);

        // 2/3 is still insufficient for CRITICAL.
        (bool ok2, bytes32 reason2) = safetyPlane.verifyEpQuorum(PROPOSAL_CRIT);
        assertFalse(ok2);
        assertEq(reason2, ReasonCodes.REJECTED_EP_QUORUM_INSUFFICIENT);

        // 3/3 satisfies CRITICAL.
        vm.prank(warden2);
        safetyPlane.approveEpQuorum(PROPOSAL_CRIT);
        (bool ok3, bytes32 reason3) =
            safetyPlane.verifyEpQuorumForTier(PROPOSAL_CRIT, ISafetyPlaneV4.EpQuorumRiskTier.CRITICAL);
        assertTrue(ok3);
        assertEq(reason3, ReasonCodes.APPROVED);

        // At exact expiration boundary (openedAt + 72 hours) still valid; +1s expires.
        uint256 openedAt = vm.getBlockTimestamp();
        vm.warp(openedAt + 72 hours);
        (bool okAtEdge,) = safetyPlane.verifyEpQuorum(PROPOSAL_CRIT);
        assertTrue(okAtEdge);

        vm.warp(openedAt + 72 hours + 1);
        (bool okExpired, bytes32 reasonExpired) = safetyPlane.verifyEpQuorum(PROPOSAL_CRIT);
        assertFalse(okExpired);
        assertEq(reasonExpired, ReasonCodes.REJECTED_EP_QUORUM_EXPIRED);
    }

    /// 3. Approval window bounds: <24h and >72h must revert fail-closed.
    function test_EpQuorum_WindowBounds_24hTo72h() public {
        address[] memory emptyApprovers = new address[](0);

        vm.prank(warden1);
        vm.expectRevert(
            abi.encodeWithSelector(
                SafetyPlane.InvalidEpQuorumWindow.selector, uint64(24 hours - 1), uint64(24 hours), uint64(72 hours)
            )
        );
        safetyPlane.openEpQuorumRequest(
            PROPOSAL_HIGH, ISafetyPlaneV4.EpQuorumRiskTier.HIGH, uint64(24 hours - 1), false, emptyApprovers
        );

        vm.prank(warden1);
        vm.expectRevert(
            abi.encodeWithSelector(
                SafetyPlane.InvalidEpQuorumWindow.selector, uint64(72 hours + 1), uint64(24 hours), uint64(72 hours)
            )
        );
        safetyPlane.openEpQuorumRequest(
            PROPOSAL_HIGH, ISafetyPlaneV4.EpQuorumRiskTier.HIGH, uint64(72 hours + 1), false, emptyApprovers
        );

        // NONE tier must also revert.
        vm.prank(warden1);
        vm.expectRevert(
            abi.encodeWithSelector(SafetyPlane.InvalidEpQuorumRiskTier.selector, ISafetyPlaneV4.EpQuorumRiskTier.NONE)
        );
        safetyPlane.openEpQuorumRequest(
            PROPOSAL_HIGH, ISafetyPlaneV4.EpQuorumRiskTier.NONE, 48 hours, false, emptyApprovers
        );
    }

    /// 4. requires_order == true enforces strict sequential approval order.
    function test_EpQuorum_RequiresOrder_Enforced() public {
        // Opening with requiresOrder=true and empty approvers reverts.
        address[] memory emptyApprovers = new address[](0);
        vm.prank(warden1);
        vm.expectRevert(SafetyPlane.EpQuorumInvalidApprovers.selector);
        safetyPlane.openEpQuorumRequest(
            PROPOSAL_ORDER, ISafetyPlaneV4.EpQuorumRiskTier.CRITICAL, 48 hours, true, emptyApprovers
        );

        address[] memory ordered = new address[](3);
        ordered[0] = warden1;
        ordered[1] = warden2;
        ordered[2] = APPROVER_EXTRA;

        vm.prank(warden1);
        safetyPlane.openEpQuorumRequest(
            PROPOSAL_ORDER, ISafetyPlaneV4.EpQuorumRiskTier.CRITICAL, 48 hours, true, ordered
        );

        // Out-of-order attempt (warden2 before warden1) reverts with EpQuorumOutOfOrder.
        vm.prank(warden2);
        vm.expectRevert(
            abi.encodeWithSelector(SafetyPlane.EpQuorumOutOfOrder.selector, PROPOSAL_ORDER, warden1, warden2)
        );
        safetyPlane.approveEpQuorum(PROPOSAL_ORDER);

        // Correct sequence: warden1 -> warden2 -> APPROVER_EXTRA.
        vm.prank(warden1);
        safetyPlane.approveEpQuorum(PROPOSAL_ORDER);

        vm.prank(APPROVER_EXTRA);
        vm.expectRevert(
            abi.encodeWithSelector(SafetyPlane.EpQuorumOutOfOrder.selector, PROPOSAL_ORDER, warden2, APPROVER_EXTRA)
        );
        safetyPlane.approveEpQuorum(PROPOSAL_ORDER);

        vm.prank(warden2);
        safetyPlane.approveEpQuorum(PROPOSAL_ORDER);

        vm.prank(APPROVER_EXTRA);
        safetyPlane.approveEpQuorum(PROPOSAL_ORDER);

        (bool ok, bytes32 reason) = safetyPlane.verifyEpQuorum(PROPOSAL_ORDER);
        assertTrue(ok);
        assertEq(reason, ReasonCodes.APPROVED);

        address[] memory recordedOrder = safetyPlane.getEpQuorumApprovalOrder(PROPOSAL_ORDER);
        assertEq(recordedOrder.length, 3);
        assertEq(recordedOrder[0], warden1);
        assertEq(recordedOrder[1], warden2);
        assertEq(recordedOrder[2], APPROVER_EXTRA);

        // Revoking an approver mid-window immediately invalidates the quorum (fail-closed).
        vm.prank(GUARDIAN_BETA);
        safetyPlane.revokeEpQuorumApprover(APPROVER_EXTRA);
        (bool okAfterRevoke, bytes32 reasonAfterRevoke) = safetyPlane.verifyEpQuorum(PROPOSAL_ORDER);
        assertFalse(okAfterRevoke);
        assertEq(reasonAfterRevoke, ReasonCodes.REJECTED_EP_QUORUM_INSUFFICIENT);
    }

    /// 5. Revocation, HOLD, circuit breaker, and SAFETY_VETO take precedence over EP-QUORUM.
    function test_EpQuorum_FailClosedPrecedenceAndRevocation() public {
        address[] memory emptyApprovers = new address[](0);
        vm.prank(warden1);
        safetyPlane.openEpQuorumRequest(
            PROPOSAL_HIGH, ISafetyPlaneV4.EpQuorumRiskTier.HIGH, 24 hours, false, emptyApprovers
        );
        vm.prank(warden1);
        safetyPlane.approveEpQuorum(PROPOSAL_HIGH);
        vm.prank(warden2);
        safetyPlane.approveEpQuorum(PROPOSAL_HIGH);

        (bool okInitial,) = safetyPlane.verifyEpQuorum(PROPOSAL_HIGH);
        assertTrue(okInitial);

        // HOLD overrides satisfied EP-QUORUM.
        vm.prank(GUARDIAN_BETA);
        safetyPlane.placeProposalHold(PROPOSAL_HIGH, ReasonCodes.SAFETY_HOLD);
        (bool okHold, bytes32 reasonHold) = safetyPlane.verifyEpQuorum(PROPOSAL_HIGH);
        assertFalse(okHold);
        assertEq(reasonHold, ReasonCodes.SAFETY_HOLD);

        // Explicit revocation fails closed even on another satisfied proposal.
        vm.prank(warden1);
        safetyPlane.openEpQuorumRequest(
            PROPOSAL_CRIT, ISafetyPlaneV4.EpQuorumRiskTier.HIGH, 24 hours, false, emptyApprovers
        );
        vm.prank(warden1);
        safetyPlane.approveEpQuorum(PROPOSAL_CRIT);
        vm.prank(warden2);
        safetyPlane.approveEpQuorum(PROPOSAL_CRIT);
        vm.prank(GUARDIAN_BETA);
        safetyPlane.revokeEpQuorum(PROPOSAL_CRIT, bytes32(0));

        (bool okRevoked, bytes32 reasonRevoked) = safetyPlane.verifyEpQuorum(PROPOSAL_CRIT);
        assertFalse(okRevoked);
        assertEq(reasonRevoked, ReasonCodes.REJECTED_EP_QUORUM_REVOKED);
    }

    /// 6. Optional enforcement in `isActionAllowed` when `epQuorumEnforced == true` for HIGH/CRITICAL policies.
    function test_EpQuorum_EnforcedInIsActionAllowed() public {
        // Default: epQuorumEnforced == false -> HIGH policy passes without EP-QUORUM.
        assertFalse(safetyPlane.epQuorumEnforced());
        (bool allowedDefault, bytes32 reasonDefault) = safetyPlane.isActionAllowed(PROPOSAL_HIGH, MODEL_ID);
        assertTrue(allowedDefault);
        assertEq(reasonDefault, ReasonCodes.APPROVED);

        // Enable enforcement via Warden Triumvirate 2-of-3 quorum.
        _enableEpQuorumEnforced(true);
        assertTrue(safetyPlane.epQuorumEnforced());

        // Without EP-QUORUM request -> REJECTED_EP_QUORUM_NOT_FOUND.
        (bool allowedMissing, bytes32 reasonMissing) = safetyPlane.isActionAllowed(PROPOSAL_HIGH, MODEL_ID);
        assertFalse(allowedMissing);
        assertEq(reasonMissing, ReasonCodes.REJECTED_EP_QUORUM_NOT_FOUND);

        // Open and satisfy 2-HIGH EP-QUORUM -> APPROVED.
        address[] memory emptyApprovers = new address[](0);
        vm.prank(warden1);
        safetyPlane.openEpQuorumRequest(
            PROPOSAL_HIGH, ISafetyPlaneV4.EpQuorumRiskTier.HIGH, 36 hours, false, emptyApprovers
        );
        vm.prank(warden1);
        safetyPlane.approveEpQuorum(PROPOSAL_HIGH);
        vm.prank(warden2);
        safetyPlane.approveEpQuorum(PROPOSAL_HIGH);

        (bool allowedAfter, bytes32 reasonAfter) = safetyPlane.isActionAllowed(PROPOSAL_HIGH, MODEL_ID);
        assertTrue(allowedAfter);
        assertEq(reasonAfter, ReasonCodes.APPROVED);

        // Unauthorized outsider cannot open or approve EP-QUORUM.
        vm.prank(OUTSIDER);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.openEpQuorumRequest(
            keccak256("outsider-prop"), ISafetyPlaneV4.EpQuorumRiskTier.HIGH, 24 hours, false, emptyApprovers
        );
    }

    /// 7. R-I36 + R-I37 (TR-33): CRITICAL EP-QUORUM rejeita ausência/invalidez de prova LEASH full-chain
    ///    e violações de metadados do bound Zombie; aprova somente após ancoragem íntegra e vigente.
    function test_tr33_safety_plane_rejects_critical_without_full_chain_leash() public {
        _commitCriticalPolicyEpoch(2);
        _enableEpQuorumEnforced(true);
        _enableEpQuorumLeashEnforced(true);
        assertTrue(safetyPlane.epQuorumLeashEnforced());

        bytes32 critProposal = keccak256("proposal-tr33-critical-leash-001");
        address[] memory emptyApprovers = new address[](0);

        vm.prank(warden1);
        safetyPlane.openEpQuorumRequest(
            critProposal, ISafetyPlaneV4.EpQuorumRiskTier.CRITICAL, 48 hours, false, emptyApprovers
        );
        vm.prank(warden1);
        safetyPlane.approveEpQuorum(critProposal);
        vm.prank(warden2);
        safetyPlane.approveEpQuorum(critProposal);
        vm.prank(warden3);
        safetyPlane.approveEpQuorum(critProposal);

        // Mesmo com quórum 3/3 satisfeito, CRITICAL sem prova LEASH full-chain (R-I36) falha fechado.
        (bool quorumOkMissing, bytes32 quorumReasonMissing) =
            safetyPlane.verifyEpQuorumForTier(critProposal, ISafetyPlaneV4.EpQuorumRiskTier.CRITICAL);
        assertFalse(quorumOkMissing);
        assertEq(quorumReasonMissing, ReasonCodes.REJECTED_EP_QUORUM_LEASH_REQUIRED);

        (bool actionOkMissing, bytes32 actionReasonMissing) = safetyPlane.isActionAllowed(critProposal, MODEL_ID);
        assertFalse(actionOkMissing);
        assertEq(actionReasonMissing, ReasonCodes.REJECTED_EP_QUORUM_LEASH_REQUIRED);

        // Prova LEASH parcial (fullChainVerified == false) reverte em modo fail-closed.
        ISafetyPlaneV5.LeashFullChainProof memory partialLeash = _validLeashProof();
        partialLeash.fullChainVerified = false;
        ISafetyPlaneV5.ZombieBoundMetadata memory validZombie = _validZombieBound();
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.InvalidLeashFullChainProof.selector, critProposal));
        safetyPlane.anchorEpQuorumLeashAndZombie(critProposal, partialLeash, validZombie);

        // Metadados Zombie com TTL fora do limite (> 60s) ou reaper desarmado revertem fail-closed (R-I37).
        ISafetyPlaneV5.LeashFullChainProof memory validLeash = _validLeashProof();
        ISafetyPlaneV5.ZombieBoundMetadata memory invalidZombieTtl = _validZombieBound();
        invalidZombieTtl.maxZombieTtlSecs = safetyPlane.EP_QUORUM_MAX_ZOMBIE_TTL() + 1;
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.InvalidZombieBoundMetadata.selector, critProposal));
        safetyPlane.anchorEpQuorumLeashAndZombie(critProposal, validLeash, invalidZombieTtl);

        ISafetyPlaneV5.ZombieBoundMetadata memory disarmedReaper = _validZombieBound();
        disarmedReaper.failClosedReaperArmed = false;
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.InvalidZombieBoundMetadata.selector, critProposal));
        safetyPlane.anchorEpQuorumLeashAndZombie(critProposal, validLeash, disarmedReaper);

        ISafetyPlaneV5.ZombieBoundMetadata memory exceededZombies = _validZombieBound();
        exceededZombies.observedZombieCount = exceededZombies.maxZombieProcesses + 1;
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.InvalidZombieBoundMetadata.selector, critProposal));
        safetyPlane.anchorEpQuorumLeashAndZombie(critProposal, validLeash, exceededZombies);

        // Outsider não pode ancorar prova LEASH/Zombie.
        vm.prank(OUTSIDER);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.anchorEpQuorumLeashAndZombie(critProposal, validLeash, validZombie);

        // Ancoragem válida de LEASH full-chain (R-I36) + Zombie bound (R-I37) libera verificação e ação.
        vm.prank(warden1);
        safetyPlane.anchorEpQuorumLeashAndZombie(critProposal, validLeash, validZombie);

        (bool quorumOkAnchored, bytes32 quorumReasonAnchored) =
            safetyPlane.verifyEpQuorumForTier(critProposal, ISafetyPlaneV4.EpQuorumRiskTier.CRITICAL);
        assertTrue(quorumOkAnchored);
        assertEq(quorumReasonAnchored, ReasonCodes.APPROVED);

        (bool actionOkAnchored, bytes32 actionReasonAnchored) = safetyPlane.isActionAllowed(critProposal, MODEL_ID);
        assertTrue(actionOkAnchored);
        assertEq(actionReasonAnchored, ReasonCodes.APPROVED);

        // Expiração da prova LEASH rejeita imediatamente em modo fail-closed.
        vm.warp(uint256(validLeash.expiresAt) + 1);
        (bool okExpired, bytes32 reasonExpired) = safetyPlane.isActionAllowed(critProposal, MODEL_ID);
        assertFalse(okExpired);
        assertEq(reasonExpired, ReasonCodes.REJECTED_EP_QUORUM_LEASH_EXPIRED);

        // Revogação explícita da ancoragem LEASH pelo Guardian BETA também falha fechado.
        vm.warp(uint256(validLeash.attestedAt) + 10);
        vm.prank(GUARDIAN_BETA);
        safetyPlane.revokeEpQuorumLeashAnchor(critProposal, bytes32(0));
        (bool okRevoked, bytes32 reasonRevoked) = safetyPlane.isActionAllowed(critProposal, MODEL_ID);
        assertFalse(okRevoked);
        assertEq(reasonRevoked, ReasonCodes.REJECTED_EP_QUORUM_LEASH_INVALID);
    }
}
