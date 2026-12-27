// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IZkVerifier} from "./IZkVerifier.sol";

/**
 * @title PaymentChannel
 * @notice Post-quantum streaming micropayment channels settled via zkVM SNARK proofs
 *         over native ML-DSA-65 `StreamingSettlement` vouchers (no secp256k1 keys required).
 * @dev Security guarantees:
 *      - Collision-safe `channelId` derived from `(chainid, address(this), sender, recipient, senderPubkeyHash, ++channelCreationNonce)`.
 *      - On-chain SNARK verification in `settleWithProof` binding `chainId`, `verifyingContract`,
 *        `channelId`, `senderPubkeyHash`, `cumulativeAmount`, and monotonic `nonce`.
 *      - Two-phase close (`initiateClose` -> challenge period in `[MIN_CHALLENGE_PERIOD, MAX_CHALLENGE_PERIOD]` -> `finalizeClose`)
 *        blocking unilateral fund drain while allowing higher-nonce dispute proofs during the window.
 *      - Pull-based withdrawals (`pendingWithdrawals` + `withdraw()`) replacing unsafe `.transfer()`.
 */
contract PaymentChannel {
    struct Channel {
        address sender;
        address recipient;
        bytes32 senderPubkeyHash;
        uint256 deposit;
        uint256 settledAmount;
        uint64 nonce;
        uint256 closeInitiatedAt;
        uint256 challengeDeadline;
        bool closed;
    }

    struct SettlementPublicValues {
        bytes32 workloadId;
        uint64 abiVersion;
        uint256 chainId;
        address verifyingContract;
        bytes32 channelId;
        bytes32 senderPubkeyHash;
        uint256 cumulativeAmount;
        uint64 nonce;
    }

    struct CooperativeCloseProposal {
        bool senderAgreed;
        uint256 senderAmount;
        bool recipientAgreed;
        uint256 recipientAmount;
    }

    /// @dev Versão canônica da ABI do cabeçalho de journal emitido por `arkhe-zkvm-guest`.
    uint64 public constant ZKVM_JOURNAL_ABI_VERSION = 1;
    /// @dev `BLAKE3("ARKHE:ZKVM:WORKLOAD:SETTLEMENT:v1")` comprometido no prefixo do journal.
    bytes32 public constant SETTLEMENT_WORKLOAD_ID = 0x0408daefc79c8e6b440565e8ce00b4100d0ffa9580a97d85aeeadedb97dee31b;

    /// @dev Minimum dispute window exceeding worst-case off-chain zkVM proving latency + L1 inclusion.
    uint256 public constant MIN_CHALLENGE_PERIOD = 1 hours;
    /// @dev Maximum dispute window preventing arbitrary capital lockup.
    uint256 public constant MAX_CHALLENGE_PERIOD = 7 days;
    /// @dev Minimum dispute bond required to initiate unilateral channel closure.
    uint256 public constant CLOSE_BOND = 0.01 ether;

    IZkVerifier public immutable verifier;
    address public immutable governance;
    bytes32 public settlementProgramVKey;
    uint256 public challengePeriod;
    uint256 public channelCreationNonce;

    mapping(bytes32 => Channel) public channels;
    mapping(bytes32 => address) public closeInitiators;
    mapping(bytes32 => uint256) public closeBonds;
    mapping(bytes32 => CooperativeCloseProposal) public cooperativeCloseProposals;
    mapping(address => uint256) public pendingWithdrawals;

    error ZeroAddress();
    error InvalidVKey();
    error ChallengePeriodOutOfBounds();
    error InsufficientCloseBond();
    error UnauthorizedGovernance();
    error InvalidDeposit();
    error InvalidRecipient();
    error InvalidSenderPubkeyHash();
    error ChannelNotFound();
    error ChannelAlreadyClosed();
    error CloseAlreadyInitiated();
    error CloseNotInitiated();
    error ChallengePeriodNotElapsed();
    error UnauthorizedParticipant();
    error InvalidChainId();
    error InvalidVerifyingContract();
    error WorkloadIdMismatch();
    error UnsupportedAbiVersion();
    error ChannelIdMismatch();
    error SenderPubkeyHashMismatch();
    error AmountExceedsDeposit();
    error AmountCannotDecrease();
    error StaleNonce();
    error InvalidProof();
    error NothingToWithdraw();
    error WithdrawalFailed();

    event ChannelOpened(
        bytes32 indexed channelId,
        address indexed sender,
        address indexed recipient,
        bytes32 senderPubkeyHash,
        uint256 deposit,
        uint256 creationNonce
    );
    event ChannelSettled(bytes32 indexed channelId, uint256 cumulativeAmount, uint64 nonce);
    event ChannelCloseInitiated(bytes32 indexed channelId, address indexed initiator, uint256 challengeDeadline);
    event CooperativeCloseProposed(bytes32 indexed channelId, address indexed participant, uint256 finalAmount);
    event CloseBondSlashed(
        bytes32 indexed channelId, address indexed initiator, address indexed recipient, uint256 amount
    );
    event ChannelClosed(bytes32 indexed channelId, uint256 recipientPayout, uint256 senderRefund);
    event WithdrawalClaimed(address indexed account, uint256 amount);
    event SettlementProgramVKeyUpdated(bytes32 previousVKey, bytes32 newVKey);
    event ChallengePeriodUpdated(uint256 previousPeriod, uint256 newPeriod);

    modifier onlyGovernance() {
        if (msg.sender != governance) revert UnauthorizedGovernance();
        _;
    }

    constructor(IZkVerifier _verifier, bytes32 _settlementProgramVKey, address _governance, uint256 _challengePeriod) {
        if (address(_verifier) == address(0) || _governance == address(0)) revert ZeroAddress();
        if (_settlementProgramVKey == bytes32(0)) revert InvalidVKey();
        if (_challengePeriod < MIN_CHALLENGE_PERIOD || _challengePeriod > MAX_CHALLENGE_PERIOD) {
            revert ChallengePeriodOutOfBounds();
        }

        verifier = _verifier;
        settlementProgramVKey = _settlementProgramVKey;
        governance = _governance;
        challengePeriod = _challengePeriod;
    }

    /**
     * @notice Opens a funded streaming payment channel pinned to the sender's ML-DSA-65 public key hash.
     * @param recipient Worker address eligible to receive settled payouts.
     * @param senderPubkeyHash BLAKE3 digest of the sender's ML-DSA-65 public key (1952 bytes).
     */
    function openChannel(address recipient, bytes32 senderPubkeyHash) external payable returns (bytes32) {
        if (msg.value == 0) revert InvalidDeposit();
        if (recipient == address(0) || recipient == msg.sender) revert InvalidRecipient();
        if (senderPubkeyHash == bytes32(0)) revert InvalidSenderPubkeyHash();

        uint256 creationNonce = ++channelCreationNonce;
        bytes32 channelId =
            keccak256(abi.encode(block.chainid, address(this), msg.sender, recipient, senderPubkeyHash, creationNonce));

        channels[channelId] = Channel({
            sender: msg.sender,
            recipient: recipient,
            senderPubkeyHash: senderPubkeyHash,
            deposit: msg.value,
            settledAmount: 0,
            nonce: 0,
            closeInitiatedAt: 0,
            challengeDeadline: 0,
            closed: false
        });

        emit ChannelOpened(channelId, msg.sender, recipient, senderPubkeyHash, msg.value, creationNonce);
        return channelId;
    }

    /**
     * @notice Settles a batch of ML-DSA-65 streaming vouchers via a single SNARK proof.
     * @dev Callable during normal operation or within an active close challenge window.
     */
    function settleWithProof(bytes32 channelId, bytes calldata publicValues, bytes calldata proofBytes) external {
        Channel storage chan = channels[channelId];
        if (chan.sender == address(0)) revert ChannelNotFound();
        if (chan.closed) revert ChannelAlreadyClosed();

        SettlementPublicValues memory pv = abi.decode(publicValues, (SettlementPublicValues));

        if (pv.workloadId != SETTLEMENT_WORKLOAD_ID) revert WorkloadIdMismatch();
        if (pv.abiVersion != ZKVM_JOURNAL_ABI_VERSION) revert UnsupportedAbiVersion();
        if (pv.chainId != block.chainid) revert InvalidChainId();
        if (pv.verifyingContract != address(this)) revert InvalidVerifyingContract();
        if (pv.channelId != channelId) revert ChannelIdMismatch();
        if (pv.senderPubkeyHash != chan.senderPubkeyHash) revert SenderPubkeyHashMismatch();
        if (pv.cumulativeAmount > chan.deposit) revert AmountExceedsDeposit();
        if (pv.cumulativeAmount < chan.settledAmount) revert AmountCannotDecrease();
        if (pv.nonce <= chan.nonce) revert StaleNonce();

        if (!verifier.verifyProof(settlementProgramVKey, publicValues, proofBytes)) {
            revert InvalidProof();
        }

        chan.settledAmount = pv.cumulativeAmount;
        chan.nonce = pv.nonce;

        emit ChannelSettled(channelId, pv.cumulativeAmount, pv.nonce);

        if (chan.challengeDeadline != 0 && closeInitiators[channelId] == chan.sender && closeBonds[channelId] > 0) {
            uint256 slashedBond = closeBonds[channelId];
            closeBonds[channelId] = 0;
            pendingWithdrawals[chan.recipient] += slashedBond;
            emit CloseBondSlashed(channelId, chan.sender, chan.recipient, slashedBond);
        }
    }

    /**
     * @notice Phase 1 of channel closure: starts the challenge window so the counterparty
     *         can submit a fresher ML-DSA-65 settlement proof before funds are finalized.
     */
    function initiateClose(bytes32 channelId) external payable {
        Channel storage chan = channels[channelId];
        if (chan.sender == address(0)) revert ChannelNotFound();
        if (chan.closed) revert ChannelAlreadyClosed();
        if (msg.sender != chan.sender && msg.sender != chan.recipient) {
            revert UnauthorizedParticipant();
        }
        if (chan.challengeDeadline != 0) revert CloseAlreadyInitiated();
        if (msg.value < CLOSE_BOND) revert InsufficientCloseBond();

        chan.closeInitiatedAt = block.timestamp;
        chan.challengeDeadline = block.timestamp + challengePeriod;
        closeInitiators[channelId] = msg.sender;
        closeBonds[channelId] = msg.value;

        emit ChannelCloseInitiated(channelId, msg.sender, chan.challengeDeadline);
    }

    /**
     * @notice Phase 2 of channel closure: finalizes balances after the challenge period elapses
     *         and credits pull-withdrawal balances for both recipient and sender.
     */
    function finalizeClose(bytes32 channelId) external {
        Channel storage chan = channels[channelId];
        if (chan.sender == address(0)) revert ChannelNotFound();
        if (chan.closed) revert ChannelAlreadyClosed();
        if (chan.challengeDeadline == 0) revert CloseNotInitiated();
        if (block.timestamp < chan.challengeDeadline) revert ChallengePeriodNotElapsed();

        chan.closed = true;
        uint256 payout = chan.settledAmount;
        uint256 refund = chan.deposit - payout;

        if (payout > 0) {
            pendingWithdrawals[chan.recipient] += payout;
        }
        if (refund > 0) {
            pendingWithdrawals[chan.sender] += refund;
        }

        uint256 bondRefund = closeBonds[channelId];
        if (bondRefund > 0) {
            closeBonds[channelId] = 0;
            pendingWithdrawals[closeInitiators[channelId]] += bondRefund;
        }

        emit ChannelClosed(channelId, payout, refund);
    }

    /**
     * @notice Instant cooperative channel closure when both sender and worker agree on `finalAmount`.
     */
    function cooperativeClose(bytes32 channelId, uint256 finalAmount) external {
        Channel storage chan = channels[channelId];
        if (chan.sender == address(0)) revert ChannelNotFound();
        if (chan.closed) revert ChannelAlreadyClosed();
        if (msg.sender != chan.sender && msg.sender != chan.recipient) {
            revert UnauthorizedParticipant();
        }
        if (finalAmount > chan.deposit) revert AmountExceedsDeposit();
        if (finalAmount < chan.settledAmount) revert AmountCannotDecrease();

        CooperativeCloseProposal storage proposal = cooperativeCloseProposals[channelId];
        if (msg.sender == chan.sender) {
            proposal.senderAgreed = true;
            proposal.senderAmount = finalAmount;
        } else {
            proposal.recipientAgreed = true;
            proposal.recipientAmount = finalAmount;
        }

        emit CooperativeCloseProposed(channelId, msg.sender, finalAmount);

        if (proposal.senderAgreed && proposal.recipientAgreed && proposal.senderAmount == proposal.recipientAmount) {
            chan.closed = true;
            chan.settledAmount = finalAmount;
            uint256 refund = chan.deposit - finalAmount;

            if (finalAmount > 0) {
                pendingWithdrawals[chan.recipient] += finalAmount;
            }
            if (refund > 0) {
                pendingWithdrawals[chan.sender] += refund;
            }

            uint256 bondRefund = closeBonds[channelId];
            if (bondRefund > 0) {
                closeBonds[channelId] = 0;
                pendingWithdrawals[closeInitiators[channelId]] += bondRefund;
            }

            emit ChannelClosed(channelId, finalAmount, refund);
        }
    }

    /**
     * @notice Pulls accumulated settled payouts or channel refunds safely via CEI pattern.
     */
    function withdraw() external {
        uint256 amount = pendingWithdrawals[msg.sender];
        if (amount == 0) revert NothingToWithdraw();

        pendingWithdrawals[msg.sender] = 0;
        (bool ok,) = payable(msg.sender).call{value: amount}("");
        if (!ok) revert WithdrawalFailed();

        emit WithdrawalClaimed(msg.sender, amount);
    }

    function updateSettlementProgramVKey(bytes32 newVKey) external onlyGovernance {
        if (newVKey == bytes32(0)) revert InvalidVKey();
        bytes32 previous = settlementProgramVKey;
        settlementProgramVKey = newVKey;
        emit SettlementProgramVKeyUpdated(previous, newVKey);
    }

    function updateChallengePeriod(uint256 newPeriod) external onlyGovernance {
        if (newPeriod < MIN_CHALLENGE_PERIOD || newPeriod > MAX_CHALLENGE_PERIOD) {
            revert ChallengePeriodOutOfBounds();
        }
        uint256 previous = challengePeriod;
        challengePeriod = newPeriod;
        emit ChallengePeriodUpdated(previous, newPeriod);
    }
}
