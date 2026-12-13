// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IZkVerifier} from "./IZkVerifier.sol";

/**
 * @title Governance
 * @dev BFT multi-agent consensus and proposal ratification (OpenCLAW-P2P).
 *
 *      Security properties:
 *      - Only registered validators with positive voting weight may create,
 *        vote on, or finalize proposals.
 *      - Quorum threshold is enforced by the contract (`quorumThreshold`),
 *        never supplied by callers.
 *      - `proposalId` is derived from `address(this)`, `block.chainid`,
 *        `msg.sender`, `proposalHash`, and a monotonic `proposalNonce` to
 *        prevent same-block collisions and cross-chain replay.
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
        // Tightly packed metadata slot (25 bytes -> 1 storage slot)
        ProposalKind kind;
        Status status;
        bool exists;
    }

    uint256 public immutable quorumThreshold;
    uint256 public totalVotingWeight;
    uint256 public proposalNonce;

    mapping(address => uint256) public validatorWeight;
    mapping(bytes32 => Proposal) public proposals;

    error NotValidator();
    error ZeroAddress();
    error EmptyValidatorSet();
    error LengthMismatch();
    error DuplicateValidator();
    error ZeroWeight();
    error InvalidQuorumThreshold();
    error InvalidVotingPeriod();
    error ProposalNotFound();
    error ProposalNotPending();
    error ProposalExpired();
    error AlreadyVoted();
    error CannotFinalizeYet();

    event ValidatorRegistered(address indexed validator, uint256 weight);
    event ProposalCreated(
        bytes32 indexed proposalId,
        address indexed proposer,
        bytes32 indexed proposalHash,
        string description,
        uint256 deadline
    );
    event VoteCast(bytes32 indexed proposalId, address indexed voter, bool approve, uint256 weight);
    event ProposalFinalized(bytes32 indexed proposalId, Status status);

    modifier onlyValidator() {
        if (validatorWeight[msg.sender] == 0) revert NotValidator();
        _;
    }

    constructor(
        address[] memory initialValidators,
        uint256[] memory initialWeights,
        uint256 initialQuorumThreshold
    ) {
        uint256 count = initialValidators.length;
        if (count == 0) revert EmptyValidatorSet();
        if (count != initialWeights.length) revert LengthMismatch();

        uint256 totalWeight = 0;
        for (uint256 i = 0; i < count; i++) {
            address validator = initialValidators[i];
            uint256 weight = initialWeights[i];
            if (validator == address(0)) revert ZeroAddress();
            if (weight == 0) revert ZeroWeight();
            if (validatorWeight[validator] != 0) revert DuplicateValidator();

            validatorWeight[validator] = weight;
            totalWeight += weight;
            emit ValidatorRegistered(validator, weight);
        }

        if (initialQuorumThreshold == 0 || initialQuorumThreshold > totalWeight) {
            revert InvalidQuorumThreshold();
        }

        totalVotingWeight = totalWeight;
        quorumThreshold = initialQuorumThreshold;
    }

    function createProposal(
        bytes32 proposalHash,
        string calldata description,
        uint256 votingPeriod
    ) external onlyValidator returns (bytes32) {
        if (votingPeriod == 0) revert InvalidVotingPeriod();

        uint256 nonce = ++proposalNonce;
        bytes32 proposalId = keccak256(
            abi.encode(address(this), block.chainid, msg.sender, proposalHash, nonce)
        );

        uint256 deadline = block.timestamp + votingPeriod;
        proposals[proposalId] = Proposal({
            proposalHash: proposalHash,
            description: description,
            votesFor: 0,
            votesAgainst: 0,
            deadline: deadline,
            status: Status.Pending,
            exists: true
        });

        emit ProposalCreated(proposalId, msg.sender, proposalHash, description, deadline);
        return proposalId;
    }

    function vote(bytes32 proposalId, bool approve) external onlyValidator {
        Proposal storage p = proposals[proposalId];
        if (!p.exists) revert ProposalNotFound();
        if (p.status != Status.Pending) revert ProposalNotPending();
        if (block.timestamp > p.deadline) revert ProposalExpired();
        if (hasVoted[proposalId][msg.sender]) revert AlreadyVoted();

        uint256 weight = validatorWeight[msg.sender];
        hasVoted[proposalId][msg.sender] = true;
        if (approve) {
            p.votesFor += weight;
        } else {
            p.votesAgainst += weight;
        }
        if (nextEpoch != epoch + 1) revert StaleOrInvalidEpoch();

        emit VoteCast(proposalId, msg.sender, approve, weight);
    }

    function finalizeProposal(bytes32 proposalId) external onlyValidator {
        Proposal storage p = proposals[proposalId];
        if (!p.exists) revert ProposalNotFound();
        if (p.status != Status.Pending) revert ProposalNotPending();
        if (block.timestamp <= p.deadline && p.votesFor < quorumThreshold) {
            revert CannotFinalizeYet();
        }

        BftQuorumPublicValues memory pv = abi.decode(publicValues, (BftQuorumPublicValues));

        if (pv.chainId != block.chainid) revert InvalidChainId();
        if (pv.governanceContract != address(this)) revert InvalidGovernanceContract();
        if (pv.validatorSetHash != validatorSetHash) revert ValidatorSetHashMismatch();
        if (pv.epoch != epoch) revert StaleOrInvalidEpoch();
        if (pv.proposalId != proposalId) revert ProposalIdMismatch();
        if (pv.totalWeight != totalValidatorWeight) revert TotalWeightMismatch();

        // Enforce strict > 2/3 BFT quorum weight and upper bound <= totalValidatorWeight.
        if (
            pv.signedWeight > totalValidatorWeight ||
            pv.signedWeight * QUORUM_DENOMINATOR <= totalValidatorWeight * QUORUM_NUMERATOR
        ) {
            revert InsufficientBftQuorum();
        }

        if (!verifier.verifyProof(bftProgramVKey, publicValues, proofBytes)) {
            revert InvalidProof();
        }

        p.ratifiedEpoch = pv.epoch;
        p.certificateHash = pv.certificateHash;

        if (pv.approve) {
            p.status = Status.Passed;
            if (p.kind == ProposalKind.Action) {
                p.eta = uint64(block.timestamp + timelockDelay);
            } else if (p.kind == ProposalKind.EpochTransition) {
                if (p.nextEpoch != epoch + 1) revert StaleOrInvalidEpoch();
                uint64 previousEpoch = epoch;
                bytes32 previousHash = validatorSetHash;
                epoch = p.nextEpoch;
                validatorSetHash = p.nextValidatorSetHash;
                totalValidatorWeight = p.nextTotalWeight;
                p.status = Status.Executed;
                emit EpochTransitioned(
                    previousEpoch,
                    epoch,
                    previousHash,
                    validatorSetHash,
                    totalValidatorWeight
                );
            }
        } else {
            p.status = Status.Rejected;
        }

        emit ProposalRatified(
            proposalId,
            p.status,
            pv.epoch,
            pv.round,
            pv.signedWeight,
            pv.certificateHash,
            p.eta
        );
    }

    /**
     * @notice Executes a ratified Action proposal after its mandatory timelock delay has elapsed.
     */
    function executeProposal(bytes32 proposalId) external {
        Proposal storage p = proposals[proposalId];
        if (p.deadline == 0) revert ProposalNotFound();
        if (p.status != Status.Passed) revert ProposalNotPassed();
        if (p.kind != ProposalKind.Action || p.target == address(0)) {
            revert ProposalHasNoAction();
        }
        if (block.timestamp < p.eta) revert TimelockNotElapsed();

        p.status = Status.Executed;
        (bool ok,) = p.target.call(p.callData);
        if (!ok) revert ExecutionFailed();

        emit ProposalExecuted(proposalId, p.target);
    }

    /**
     * @notice Marks an expired pending proposal as Rejected.
     */
    function expireProposal(bytes32 proposalId) external {
        Proposal storage p = proposals[proposalId];
        if (p.deadline == 0) revert ProposalNotFound();
        if (p.status != Status.Pending) revert ProposalNotPending();
        if (block.timestamp <= p.deadline) revert ProposalNotExpired();

        p.status = Status.Rejected;
        emit ProposalRatified(proposalId, Status.Rejected, epoch, 0, 0, bytes32(0), 0);
    }

    /**
     * @notice Updates the BFT guest program verification key via timelocked self-governance.
     */
    function updateBftProgramVKey(bytes32 newVKey) external onlySelf {
        if (newVKey == bytes32(0)) revert InvalidVKey();
        bytes32 previous = bftProgramVKey;
        bftProgramVKey = newVKey;
        emit BftProgramVKeyUpdated(previous, newVKey);
    }

    /**
     * @notice Updates the governance timelock delay (>= MIN_TIMELOCK_DELAY) via self-governance.
     */
    function updateTimelockDelay(uint256 newDelay) external onlySelf {
        if (newDelay < MIN_TIMELOCK_DELAY) revert InvalidTimelockDelay();
        uint256 previous = timelockDelay;
        timelockDelay = newDelay;
        emit TimelockDelayUpdated(previous, newDelay);
    }

    function _createProposal(
        bytes32 proposalHash,
        string calldata description,
        ProposalKind kind,
        uint256 votingPeriod,
        address target,
        bytes memory callData,
        bytes32 nextValidatorSetHash,
        uint64 nextEpoch,
        uint256 nextTotalWeight
    ) internal returns (bytes32) {
        uint256 nonce = ++proposalNonce;
        bytes32 proposalId = keccak256(
            abi.encode(block.chainid, address(this), proposalHash, msg.sender, nonce)
        );
        uint256 deadline = block.timestamp + votingPeriod;

        proposals[proposalId] = Proposal({
            proposalHash: proposalHash,
            description: description,
            kind: kind,
            status: Status.Pending,
            deadline: uint64(deadline),
            eta: 0,
            ratifiedEpoch: 0,
            certificateHash: bytes32(0),
            target: target,
            nextEpoch: nextEpoch,
            callData: callData,
            nextValidatorSetHash: nextValidatorSetHash,
            nextTotalWeight: nextTotalWeight
        });

        emit ProposalCreated(proposalId, kind, proposalHash, description, deadline);
        return proposalId;
    }
}
