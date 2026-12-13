// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title WorkerCheckpointAnchor
/// @notice Append-only worker checkpoint anchor enforcing sequential monotonic sequence numbers,
///         previous checkpoint hash chaining, and single-submitter authorization.
contract WorkerCheckpointAnchor {
    bytes32 public constant DOMAIN =
        0x3937a7106edde37f707e4ad8096ff4e8198b837a6ce14635a04f0ee0e46450de;

    bytes32 public immutable worker;
    address public immutable submitter;

    uint64 public sequence;
    bytes32 public checkpointId;
    bytes32 public coreCommit;
    bytes32 public authorizationHead;

    event CheckpointAnchored(
        bytes32 indexed worker,
        bytes32 indexed checkpointId,
        uint64 sequence,
        bytes32 previous,
        bytes32 coreCommit,
        bytes32 authorizationHead
    );

    error Invalid();
    error Link();
    error Unauthorized();

    constructor(bytes32 worker_, address submitter_) {
        if (worker_ == bytes32(0) || submitter_ == address(0)) revert Invalid();
        worker = worker_;
        submitter = submitter_;
    }

    /// @notice Anchor the next worker checkpoint.
    /// @return newlyAnchored False on an exact idempotent replay; true when newly recorded.
    function anchor(
        uint64 next,
        bytes32 previous,
        bytes32 core,
        bytes32 authorization
    ) external returns (bool newlyAnchored) {
        if (msg.sender != submitter) revert Unauthorized();
        if (next == 0 || core == bytes32(0) || authorization == bytes32(0)) revert Invalid();

        bytes32 id = keccak256(abi.encode(DOMAIN, worker, next, previous, core, authorization));
        if (
            sequence == next &&
            checkpointId == id &&
            coreCommit == core &&
            authorizationHead == authorization
        ) {
            return false;
        }
        if (next != sequence + 1 || previous != checkpointId) revert Link();

        sequence = next;
        checkpointId = id;
        coreCommit = core;
        authorizationHead = authorization;

        emit CheckpointAnchored(worker, id, next, previous, core, authorization);
        return true;
    }
}
