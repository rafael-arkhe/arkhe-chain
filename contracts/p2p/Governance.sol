// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/**
 * @title Governance
 * @dev BFT multi-agent consensus and proposal ratification (OpenCLAW-P2P).
 *
 *      Security model:
 *      - Only the governance `admin` may manage authorized members, update the
 *        stored positive `quorumThreshold`, or transfer admin control.
 *      - Only authorized members may create proposals and cast votes.
 *      - Only `admin` or authorized members may finalize proposals, evaluated
 *        strictly against the positive `quorumThreshold` snapshotted at proposal
 *        creation time.
 */
contract Governance {
    enum Status {
        Pending,
        Passed,
        Rejected
    }

    struct Proposal {
        bytes32 proposalHash;
        string description;
        uint256 votesFor;
        uint256 votesAgainst;
        uint256 deadline;
        uint256 quorumThreshold;
        Status status;
        bool exists;
    }

    address public admin;
    uint256 public quorumThreshold;
    uint256 public proposalCount;

    mapping(address => bool) public authorizedMembers;
    mapping(bytes32 => Proposal) public proposals;
    mapping(bytes32 => mapping(address => bool)) public hasVoted;

    error UnauthorizedAdmin();
    error UnauthorizedMember();
    error ZeroAddress();
    error InvalidQuorumThreshold();
    error InvalidVotingPeriod();
    error ProposalNotFound();
    error ProposalAlreadyExists();
    error ProposalNotPending();
    error VotingPeriodEnded();
    error AlreadyVoted();
    error CannotFinalizeYet();

    event AdminTransferred(address indexed previousAdmin, address indexed newAdmin);
    event QuorumThresholdUpdated(uint256 previousThreshold, uint256 newThreshold, address indexed updatedBy);
    event MemberGranted(address indexed member, address indexed grantedBy);
    event MemberRevoked(address indexed member, address indexed revokedBy);
    event ProposalCreated(bytes32 indexed proposalId, string description, uint256 deadline);
    event VoteCast(bytes32 indexed proposalId, address indexed voter, bool approve);
    event ProposalFinalized(bytes32 indexed proposalId, Status status);

    modifier onlyAdmin() {
        if (msg.sender != admin) revert UnauthorizedAdmin();
        _;
    }

    modifier onlyAuthorizedMember() {
        if (!authorizedMembers[msg.sender]) revert UnauthorizedMember();
        _;
    }

    constructor(address initialAdmin, uint256 initialQuorumThreshold) {
        if (initialAdmin == address(0)) revert ZeroAddress();
        if (initialQuorumThreshold == 0) revert InvalidQuorumThreshold();
        admin = initialAdmin;
        quorumThreshold = initialQuorumThreshold;
        emit AdminTransferred(address(0), initialAdmin);
        emit QuorumThresholdUpdated(0, initialQuorumThreshold, initialAdmin);
    }

    function transferAdmin(address newAdmin) external onlyAdmin {
        if (newAdmin == address(0)) revert ZeroAddress();
        address previous = admin;
        admin = newAdmin;
        emit AdminTransferred(previous, newAdmin);
    }

    function setQuorumThreshold(uint256 newQuorumThreshold) external onlyAdmin {
        if (newQuorumThreshold == 0) revert InvalidQuorumThreshold();
        uint256 previous = quorumThreshold;
        quorumThreshold = newQuorumThreshold;
        emit QuorumThresholdUpdated(previous, newQuorumThreshold, msg.sender);
    }

    function grantMember(address member) external onlyAdmin {
        if (member == address(0)) revert ZeroAddress();
        authorizedMembers[member] = true;
        emit MemberGranted(member, msg.sender);
    }

    function revokeMember(address member) external onlyAdmin {
        if (member == address(0)) revert ZeroAddress();
        authorizedMembers[member] = false;
        emit MemberRevoked(member, msg.sender);
    }

    function createProposal(bytes32 proposalHash, string calldata description, uint256 votingPeriod)
        external
        onlyAuthorizedMember
        returns (bytes32)
    {
        if (votingPeriod == 0) revert InvalidVotingPeriod();

        uint256 sequence = proposalCount;
        proposalCount = sequence + 1;

        bytes32 proposalId = keccak256(abi.encodePacked(proposalHash, msg.sender, block.timestamp, sequence));
        if (proposals[proposalId].exists) revert ProposalAlreadyExists();

        uint256 deadline = block.timestamp + votingPeriod;
        uint256 snapshotQuorum = quorumThreshold;

        proposals[proposalId] = Proposal({
            proposalHash: proposalHash,
            description: description,
            votesFor: 0,
            votesAgainst: 0,
            deadline: deadline,
            quorumThreshold: snapshotQuorum,
            status: Status.Pending,
            exists: true
        });

        emit ProposalCreated(proposalId, description, deadline);
        return proposalId;
    }

    function vote(bytes32 proposalId, bool approve) external onlyAuthorizedMember {
        Proposal storage p = proposals[proposalId];
        if (!p.exists) revert ProposalNotFound();
        if (p.status != Status.Pending) revert ProposalNotPending();
        if (block.timestamp > p.deadline) revert VotingPeriodEnded();
        if (hasVoted[proposalId][msg.sender]) revert AlreadyVoted();

        hasVoted[proposalId][msg.sender] = true;
        if (approve) {
            p.votesFor += 1;
        } else {
            p.votesAgainst += 1;
        }

        emit VoteCast(proposalId, msg.sender, approve);
    }

    function finalizeProposal(bytes32 proposalId) external {
        if (msg.sender != admin && !authorizedMembers[msg.sender]) revert UnauthorizedMember();

        Proposal storage p = proposals[proposalId];
        if (!p.exists) revert ProposalNotFound();
        if (p.status != Status.Pending) revert ProposalNotPending();
        if (block.timestamp <= p.deadline && p.votesFor < p.quorumThreshold) {
            revert CannotFinalizeYet();
        }

        if (p.votesFor >= p.quorumThreshold) {
            p.status = Status.Passed;
        } else {
            p.status = Status.Rejected;
        }

        emit ProposalFinalized(proposalId, p.status);
    }
}
