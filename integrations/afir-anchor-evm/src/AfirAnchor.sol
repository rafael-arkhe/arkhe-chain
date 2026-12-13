// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title AfirAnchor
/// @notice Append-only checkpoint anchoring registry binding each device to a single
///         authorized submitter and enforcing strict MMR size monotonicity and hash chaining.
contract AfirAnchor {
    struct Head {
        bytes32 checkpointId;
        uint64 mmrSize;
    }

    struct AnchorRecord {
        bytes32 deviceId;
        bytes32 prevCkpt;
        bytes32 mmrRoot;
        uint64 mmrSize;
        uint64 anchoredAt;
    }

    address public immutable governance;

    mapping(bytes32 deviceId => address submitter) public submitterOf;
    mapping(bytes32 deviceId => Head) public heads;
    mapping(bytes32 checkpointId => AnchorRecord) public records;

    event DeviceBound(bytes32 indexed deviceId, address submitter);
    event Anchored(
        bytes32 indexed deviceId,
        bytes32 indexed checkpointId,
        bytes32 mmrRoot,
        uint64 mmrSize
    );

    error AlreadyBound();
    error Conflict();
    error Link();
    error Size();
    error Unauthorized();
    error ZeroAddress();

    constructor(address governance_) {
        if (governance_ == address(0)) revert ZeroAddress();
        governance = governance_;
    }

    /// @notice Bind a device identifier to a single authorized submitter (one-time, governance-only).
    function bindDevice(bytes32 deviceId, address submitter) external {
        if (msg.sender != governance) revert Unauthorized();
        if (deviceId == bytes32(0) || submitter == address(0)) revert ZeroAddress();
        if (submitterOf[deviceId] != address(0)) revert AlreadyBound();
        submitterOf[deviceId] = submitter;
        emit DeviceBound(deviceId, submitter);
    }

    /// @notice Anchor the next checkpoint for a bound device.
    /// @return newlyAnchored False on an exact idempotent replay; true when newly recorded.
    function anchor(
        bytes32 deviceId,
        bytes32 checkpointId,
        bytes32 prevCkpt,
        bytes32 mmrRoot,
        uint64 mmrSize
    ) external returns (bool newlyAnchored) {
        if (submitterOf[deviceId] != msg.sender || msg.sender == address(0)) revert Unauthorized();
        if (checkpointId == bytes32(0) || mmrRoot == bytes32(0) || mmrSize == 0) revert Size();

        AnchorRecord storage existing = records[checkpointId];
        if (existing.anchoredAt != 0) {
            if (
                existing.deviceId == deviceId &&
                existing.prevCkpt == prevCkpt &&
                existing.mmrRoot == mmrRoot &&
                existing.mmrSize == mmrSize
            ) {
                return false;
            }
            revert Conflict();
        }

        Head storage head = heads[deviceId];
        if (prevCkpt != head.checkpointId) revert Link();
        if (mmrSize <= head.mmrSize) revert Size();

        records[checkpointId] = AnchorRecord({
            deviceId: deviceId,
            prevCkpt: prevCkpt,
            mmrRoot: mmrRoot,
            mmrSize: mmrSize,
            anchoredAt: uint64(block.timestamp)
        });
        heads[deviceId] = Head({checkpointId: checkpointId, mmrSize: mmrSize});

        emit Anchored(deviceId, checkpointId, mmrRoot, mmrSize);
        return true;
    }
}
