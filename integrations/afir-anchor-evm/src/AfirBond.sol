// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

interface IRiscZeroVerifier {
    function verify(bytes calldata seal, bytes32 imageId, bytes32 journalDigest) external view;
}

/// @title IAfirBond
/// @notice Contrato de interface para caucionamento (bond) e slashing com commit-reveal anti-MEV,
///         pull-withdrawal para tesouraria e teto de unbondingPeriod.
interface IAfirBond {
    struct Bond {
        bytes32 keyDigest;
        address bonder;
        uint256 amount;
        uint64 unbondAt;
        bool slashed;
    }

    event Bonded(bytes32 indexed deviceId, bytes32 indexed keyDigest, address bonder, uint256 amount);
    event SlashCommitted(bytes32 indexed commitHash, address indexed challenger, uint256 commitBlock);
    event Slashed(
        bytes32 indexed deviceId,
        bytes32 idLow,
        bytes32 idHigh,
        address indexed challenger,
        uint256 paid,
        uint256 locked
    );
    event TreasuryWithdrawn(address indexed treasury, uint256 amount);
    event UnbondRequested(bytes32 indexed deviceId, uint64 availableAt);
    event Withdrawn(bytes32 indexed deviceId, address bonder, uint256 amount);

    error AlreadySlashed();
    error AlreadyUnbonding();
    error BondExists();
    error CommitExists();
    error CommitExpired();
    error CommitMissing();
    error CommitTooRecent();
    error Empty();
    error ImageId();
    error InsufficientBond();
    error Journal();
    error MinBond();
    error NoBond();
    error NotBonder();
    error NothingToWithdraw();
    error NotUnbonding();
    error Period();
    error Share();
    error TooEarly();
    error TransferFailed();
    error ZeroAddress();

    function MAX_UNBONDING_PERIOD() external view returns (uint64);
    function MIN_COMMIT_DELAY() external view returns (uint256);
    function MAX_COMMIT_AGE() external view returns (uint256);
    function treasury() external view returns (address);
    function claimableTreasury() external view returns (uint256);
    function slashCommits(address challenger, bytes32 commitHash) external view returns (uint256);

    function bond(bytes32 deviceId, bytes32 keyDigest) external payable;
    function requestUnbond(bytes32 deviceId) external;
    function withdraw(bytes32 deviceId) external;
    function commitSlash(bytes32 commitHash) external;
    function slash(bytes calldata seal, bytes calldata journal, bytes32 salt) external;
    function withdrawTreasury() external;
}

/// @title AfirBond
/// @notice Slashing bond escrow for AFIR devices verified by a RISC Zero fraud proof router.
contract AfirBond {
    struct Bond {
        bytes32 keyDigest;
        address bonder;
        uint256 amount;
        uint64 unbondAt;
        bool slashed;
    }

    IRiscZeroVerifier public immutable router;
    bytes32 public immutable imageId;
    uint256 public immutable minBond;
    uint64 public immutable unbondingPeriod;
    uint16 public immutable challengerShareBps;

    mapping(bytes32 deviceId => Bond) public bonds;

    event Bonded(bytes32 indexed deviceId, bytes32 indexed keyDigest, address bonder, uint256 amount);
    event Slashed(
        bytes32 indexed deviceId,
        bytes32 idLow,
        bytes32 idHigh,
        address indexed challenger,
        uint256 paid,
        uint256 locked
    );
    event UnbondRequested(bytes32 indexed deviceId, uint64 availableAt);
    event Withdrawn(bytes32 indexed deviceId, address bonder, uint256 amount);

    error AlreadySlashed();
    error AlreadyUnbonding();
    error BondExists();
    error Empty();
    error ImageId();
    error InsufficientBond();
    error Journal();
    error MinBond();
    error NoBond();
    error NotBonder();
    error NotUnbonding();
    error Period();
    error Share();
    error TooEarly();
    error TransferFailed();
    error ZeroAddress();

    constructor(
        address router_,
        bytes32 imageId_,
        uint256 minBond_,
        uint64 unbondingPeriod_,
        uint16 challengerShareBps_
    ) {
        if (router_ == address(0)) revert ZeroAddress();
        if (imageId_ == bytes32(0)) revert ImageId();
        if (minBond_ == 0) revert MinBond();
        if (unbondingPeriod_ == 0) revert Period();
        if (challengerShareBps_ > 10_000) revert Share();

        router = IRiscZeroVerifier(router_);
        imageId = imageId_;
        minBond = minBond_;
        unbondingPeriod = unbondingPeriod_;
        challengerShareBps = challengerShareBps_;
    }

    function bond(bytes32 deviceId, bytes32 keyDigest) external payable {
        if (deviceId == bytes32(0) || keyDigest == bytes32(0)) revert Empty();
        if (msg.value < minBond) revert InsufficientBond();
        if (bonds[deviceId].bonder != address(0)) revert BondExists();

        bonds[deviceId] =
            Bond({keyDigest: keyDigest, bonder: msg.sender, amount: msg.value, unbondAt: 0, slashed: false});
        emit Bonded(deviceId, keyDigest, msg.sender, msg.value);
    }

    function requestUnbond(bytes32 deviceId) external {
        Bond storage b = bonds[deviceId];
        if (b.bonder == address(0)) revert NoBond();
        if (b.bonder != msg.sender) revert NotBonder();
        if (b.slashed) revert AlreadySlashed();
        if (b.unbondAt != 0) revert AlreadyUnbonding();

        uint64 availableAt = uint64(block.timestamp) + unbondingPeriod;
        b.unbondAt = availableAt;
        emit UnbondRequested(deviceId, availableAt);
    }

    function withdraw(bytes32 deviceId) external {
        Bond storage b = bonds[deviceId];
        if (b.bonder == address(0)) revert NoBond();
        if (b.bonder != msg.sender) revert NotBonder();
        if (b.slashed) revert AlreadySlashed();
        if (b.unbondAt == 0) revert NotUnbonding();
        if (block.timestamp < b.unbondAt) revert TooEarly();

        address recipient = b.bonder;
        uint256 amount = b.amount;
        delete bonds[deviceId];

        (bool ok,) = recipient.call{value: amount}("");
        if (!ok) revert TransferFailed();
        emit Withdrawn(deviceId, recipient, amount);
    }

    function slash(bytes calldata seal, bytes calldata journal) external {
        if (journal.length != 128) revert Journal();
        (bytes32 deviceId, bytes32 keyDigest, bytes32 idLow, bytes32 idHigh) =
            abi.decode(journal, (bytes32, bytes32, bytes32, bytes32));
        if (deviceId == bytes32(0) || keyDigest == bytes32(0) || idLow == idHigh) revert Journal();

        Bond storage b = bonds[deviceId];
        if (b.bonder == address(0)) revert NoBond();
        if (b.slashed) revert AlreadySlashed();
        if (b.keyDigest != keyDigest) revert Journal();

        router.verify(seal, imageId, sha256(journal));

        uint256 total = b.amount;
        b.slashed = true;
        b.amount = 0;

        uint256 paid = (total * challengerShareBps) / 10_000;
        uint256 locked = total - paid;
        if (paid > 0) {
            (bool ok,) = msg.sender.call{value: paid}("");
            if (!ok) revert TransferFailed();
        }
        emit Slashed(deviceId, idLow, idHigh, msg.sender, paid, locked);
    }
}
