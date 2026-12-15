// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import "../Governance.sol";

interface Vm {
    function prank(address msgSender) external;
    function expectRevert(bytes4 revertSelector) external;
    function warp(uint256 newTimestamp) external;
}

/**
 * @title GovernanceTest
 * @dev Foundry-compatible unit tests for stored quorum enforcement, proposal existence
 *      checks, admin/member access control, and quorum snapshotting.
 */
contract GovernanceTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    Governance internal governance;
    address internal admin = address(0xA11CE);
    address internal member1 = address(0xB0B1);
    address internal member2 = address(0xB0B2);
    address internal member3 = address(0xB0B3);
    address internal unauthorized = address(0xBAD);

    uint256 internal constant INITIAL_QUORUM = 2;
    uint256 internal constant VOTING_PERIOD = 1 days;

    function setUp() public {
        governance = new Governance(admin, INITIAL_QUORUM);
        vm.prank(admin);
        governance.grantMember(member1);
        vm.prank(admin);
        governance.grantMember(member2);
        vm.prank(admin);
        governance.grantMember(member3);
    }

    function testConstructorRevertsOnZeroAdmin() public {
        vm.expectRevert(Governance.ZeroAddress.selector);
        new Governance(address(0), INITIAL_QUORUM);
    }

    function testConstructorRevertsOnZeroQuorum() public {
        vm.expectRevert(Governance.InvalidQuorumThreshold.selector);
        new Governance(admin, 0);
    }

    function testSetQuorumThresholdValidationAndAccessControl() public {
        vm.prank(unauthorized);
        vm.expectRevert(Governance.UnauthorizedAdmin.selector);
        governance.setQuorumThreshold(3);

        vm.prank(admin);
        vm.expectRevert(Governance.InvalidQuorumThreshold.selector);
        governance.setQuorumThreshold(0);

        vm.prank(admin);
        governance.setQuorumThreshold(3);
        require(governance.quorumThreshold() == 3, "quorum threshold should update");
    }

    function testCreateProposalRevertsOnZeroVotingPeriod() public {
        vm.prank(member1);
        vm.expectRevert(Governance.InvalidVotingPeriod.selector);
        governance.createProposal(keccak256("p-zero"), "zero period", 0);
    }

    function testFinalizeNonExistentProposalReverts() public {
        bytes32 missingId = keccak256("does-not-exist");

        vm.prank(member1);
        vm.expectRevert(Governance.ProposalNotFound.selector);
        governance.finalizeProposal(missingId);

        vm.prank(admin);
        vm.expectRevert(Governance.ProposalNotFound.selector);
        governance.finalizeProposal(missingId);
    }

    function testCannotFinalizeWithoutStoredQuorum() public {
        vm.prank(member1);
        bytes32 proposalId = governance.createProposal(keccak256("p-quorum"), "require quorum", VOTING_PERIOD);

        // Single vote is below stored quorum of 2; finalizing before deadline must revert.
        vm.prank(member1);
        governance.vote(proposalId, true);

        vm.prank(member1);
        vm.expectRevert(Governance.CannotFinalizeYet.selector);
        governance.finalizeProposal(proposalId);

        vm.prank(admin);
        vm.expectRevert(Governance.CannotFinalizeYet.selector);
        governance.finalizeProposal(proposalId);

        // After deadline with votesFor < quorumThreshold, proposal finalizes as Rejected.
        vm.warp(block.timestamp + VOTING_PERIOD + 1);
        vm.prank(member1);
        governance.finalizeProposal(proposalId);

        (,,,,,, Governance.Status status, bool exists) = governance.proposals(proposalId);
        require(exists, "proposal should exist");
        require(status == Governance.Status.Rejected, "proposal without quorum must be rejected");
    }

    function testProposalPassesWhenStoredQuorumReached() public {
        vm.prank(member1);
        bytes32 proposalId = governance.createProposal(keccak256("p-pass"), "valid quorum", VOTING_PERIOD);

        vm.prank(member1);
        governance.vote(proposalId, true);

        vm.prank(member2);
        governance.vote(proposalId, true);

        vm.prank(member2);
        governance.finalizeProposal(proposalId);

        (
            bytes32 storedHash,
            string memory storedDescription,
            uint256 votesFor,
            uint256 votesAgainst,,
            uint256 storedQuorum,
            Governance.Status status,
            bool exists
        ) = governance.proposals(proposalId);

        require(storedHash == keccak256("p-pass"), "hash mismatch");
        require(keccak256(bytes(storedDescription)) == keccak256(bytes("valid quorum")), "description mismatch");
        require(votesFor == 2, "votesFor mismatch");
        require(votesAgainst == 0, "votesAgainst mismatch");
        require(storedQuorum == INITIAL_QUORUM, "quorum mismatch");
        require(status == Governance.Status.Passed, "proposal should pass");
        require(exists, "proposal should exist");

        // Double finalization must revert.
        vm.prank(member1);
        vm.expectRevert(Governance.ProposalNotPending.selector);
        governance.finalizeProposal(proposalId);
    }

    function testUnauthorizedCallerReverts() public {
        vm.prank(unauthorized);
        vm.expectRevert(Governance.UnauthorizedMember.selector);
        governance.createProposal(keccak256("p-spam"), "spam", VOTING_PERIOD);

        vm.prank(member1);
        bytes32 proposalId = governance.createProposal(keccak256("p-auth"), "authorized", VOTING_PERIOD);

        vm.prank(unauthorized);
        vm.expectRevert(Governance.UnauthorizedMember.selector);
        governance.vote(proposalId, true);

        vm.prank(unauthorized);
        vm.expectRevert(Governance.UnauthorizedMember.selector);
        governance.finalizeProposal(proposalId);

        vm.prank(unauthorized);
        vm.expectRevert(Governance.UnauthorizedAdmin.selector);
        governance.grantMember(unauthorized);

        vm.prank(unauthorized);
        vm.expectRevert(Governance.UnauthorizedAdmin.selector);
        governance.revokeMember(member1);

        vm.prank(unauthorized);
        vm.expectRevert(Governance.UnauthorizedAdmin.selector);
        governance.transferAdmin(unauthorized);
    }

    function testRevokedMemberCannotAct() public {
        vm.prank(member1);
        bytes32 proposalId = governance.createProposal(keccak256("p-revoke"), "revoke test", VOTING_PERIOD);

        vm.prank(admin);
        governance.revokeMember(member2);

        vm.prank(member2);
        vm.expectRevert(Governance.UnauthorizedMember.selector);
        governance.vote(proposalId, true);

        vm.prank(member2);
        vm.expectRevert(Governance.UnauthorizedMember.selector);
        governance.createProposal(keccak256("p-revoke-2"), "revoked create", VOTING_PERIOD);

        vm.prank(member2);
        vm.expectRevert(Governance.UnauthorizedMember.selector);
        governance.finalizeProposal(proposalId);
    }

    function testQuorumThresholdSnapshotProtectsActiveProposals() public {
        vm.prank(member1);
        bytes32 activeProposal = governance.createProposal(keccak256("p-snap-1"), "active", VOTING_PERIOD);

        // Admin raises quorum to 3 after activeProposal is created.
        vm.prank(admin);
        governance.setQuorumThreshold(3);

        vm.prank(member1);
        bytes32 newProposal = governance.createProposal(keccak256("p-snap-2"), "new quorum", VOTING_PERIOD);

        // Two votes are sufficient for activeProposal (snapshotted at 2).
        vm.prank(member1);
        governance.vote(activeProposal, true);
        vm.prank(member2);
        governance.vote(activeProposal, true);

        vm.prank(member1);
        governance.finalizeProposal(activeProposal);
        (,,,,,, Governance.Status activeStatus,) = governance.proposals(activeProposal);
        require(activeStatus == Governance.Status.Passed, "active proposal should pass at snapshotted quorum");

        // Two votes are NOT sufficient for newProposal (snapshotted at 3).
        vm.prank(member1);
        governance.vote(newProposal, true);
        vm.prank(member2);
        governance.vote(newProposal, true);

        vm.prank(member1);
        vm.expectRevert(Governance.CannotFinalizeYet.selector);
        governance.finalizeProposal(newProposal);

        // Third vote reaches the new snapshotted quorum of 3.
        vm.prank(member3);
        governance.vote(newProposal, true);

        vm.prank(admin);
        governance.finalizeProposal(newProposal);
        (,,,,,, Governance.Status newStatus,) = governance.proposals(newProposal);
        require(newStatus == Governance.Status.Passed, "new proposal should pass at quorum 3");
    }

    function testVoteValidationEdgeCases() public {
        // Voting on non-existent proposal reverts.
        vm.prank(member1);
        vm.expectRevert(Governance.ProposalNotFound.selector);
        governance.vote(keccak256("missing"), true);

        vm.prank(member1);
        bytes32 proposalId = governance.createProposal(keccak256("p-edge"), "edge cases", VOTING_PERIOD);

        // Double vote reverts.
        vm.prank(member1);
        governance.vote(proposalId, false);

        vm.prank(member1);
        vm.expectRevert(Governance.AlreadyVoted.selector);
        governance.vote(proposalId, true);

        // Voting after deadline reverts.
        vm.warp(block.timestamp + VOTING_PERIOD + 1);
        vm.prank(member2);
        vm.expectRevert(Governance.VotingPeriodEnded.selector);
        governance.vote(proposalId, true);
    }
}
