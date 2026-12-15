// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import "../PaymentChannel.sol";

interface Vm {
    function prank(address msgSender) external;
    function deal(address who, uint256 newBalance) external;
    function warp(uint256 newTimestamp) external;
    function expectRevert(bytes calldata revertData) external;
    function expectEmit(bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData) external;
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function addr(uint256 privateKey) external returns (address);
}

contract ReentrantRecipient {
    PaymentChannel internal immutable paymentChannel;
    bytes32 public targetChannelId;
    bool public attemptedReentry;
    bool public reentrySucceeded;

    constructor(PaymentChannel _paymentChannel) {
        paymentChannel = _paymentChannel;
    }

    function setTarget(bytes32 channelId) external {
        targetChannelId = channelId;
    }

    function closeNow(bytes32 channelId) external {
        paymentChannel.closeChannel(channelId);
    }

    receive() external payable {
        if (!attemptedReentry) {
            attemptedReentry = true;
            (bool ok,) = address(paymentChannel)
                .call(abi.encodeWithSelector(PaymentChannel.closeChannel.selector, targetChannelId));
            reentrySucceeded = ok;
        }
    }
}

/**
 * @title PaymentChannelTest
 * @dev Foundry-compatible unit tests for PaymentChannel challenge window enforcement,
 *      voucher settlement during the dispute window, and immediate recipient closure.
 */
contract PaymentChannelTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    event ChannelCloseInitiated(bytes32 indexed channelId, uint256 challengeEnd);
    event ChannelClosed(bytes32 indexed channelId);

    PaymentChannel internal channel;
    uint256 internal constant SENDER_PK = 0x1111111111111111111111111111111111111111111111111111111111111111;
    address internal sender;
    address internal recipient = address(0xB0B);
    address internal unauthorized = address(0xBAD);

    function setUp() public {
        channel = new PaymentChannel();
        sender = vm.addr(SENDER_PK);
        vm.deal(sender, 10 ether);
        vm.warp(1_700_000_000);
    }

    function _openDefaultChannel(uint256 deposit) internal returns (bytes32) {
        vm.prank(sender);
        return channel.openChannel{value: deposit}(recipient);
    }

    function _signVoucher(bytes32 channelId, uint256 amount, uint256 nonce) internal returns (bytes memory) {
        bytes32 settlementHash = channel.getSettlementHash(channelId, amount, nonce);
        bytes32 ethSignedMessageHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", settlementHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SENDER_PK, ethSignedMessageHash);
        return abi.encodePacked(r, s, v);
    }

    function testSenderCannotCloseChannelDirectly() public {
        bytes32 channelId = _openDefaultChannel(1 ether);

        vm.prank(sender);
        vm.expectRevert(bytes("Only recipient can close immediately"));
        channel.closeChannel(channelId);
    }

    function testNonSenderCannotInitiateClose() public {
        bytes32 channelId = _openDefaultChannel(1 ether);

        vm.prank(recipient);
        vm.expectRevert(bytes("Only sender can initiate close"));
        channel.initiateClose(channelId);

        vm.prank(unauthorized);
        vm.expectRevert(bytes("Only sender can initiate close"));
        channel.initiateClose(channelId);
    }

    function testDuplicateInitiateCloseReverts() public {
        bytes32 channelId = _openDefaultChannel(1 ether);
        uint256 expectedEnd = block.timestamp + channel.CHALLENGE_PERIOD();

        vm.prank(sender);
        channel.initiateClose(channelId);

        vm.warp(block.timestamp + 6 hours);
        vm.prank(sender);
        vm.expectRevert(bytes("Close already initiated"));
        channel.initiateClose(channelId);

        (,,,,,, uint256 challengeEnd) = channel.channels(channelId);
        require(challengeEnd == expectedEnd, "challengeEnd should not be reset");
    }

    function testFinalizeCloseWithoutInitiateReverts() public {
        bytes32 channelId = _openDefaultChannel(1 ether);

        vm.prank(sender);
        vm.expectRevert(bytes("Close not initiated"));
        channel.finalizeClose(channelId);
    }

    function testFinalizeCloseBeforeChallengePeriodReverts() public {
        bytes32 channelId = _openDefaultChannel(1 ether);
        uint256 expectedEnd = block.timestamp + channel.CHALLENGE_PERIOD();

        vm.expectEmit(true, false, false, true);
        emit ChannelCloseInitiated(channelId, expectedEnd);
        vm.prank(sender);
        channel.initiateClose(channelId);

        vm.prank(sender);
        vm.expectRevert(bytes("Challenge period active"));
        channel.finalizeClose(channelId);

        vm.warp(expectedEnd - 1);
        vm.prank(sender);
        vm.expectRevert(bytes("Challenge period active"));
        channel.finalizeClose(channelId);
    }

    function testUnauthorizedCannotFinalizeClose() public {
        bytes32 channelId = _openDefaultChannel(1 ether);
        uint256 expectedEnd = block.timestamp + channel.CHALLENGE_PERIOD();

        vm.prank(sender);
        channel.initiateClose(channelId);

        vm.warp(expectedEnd);
        vm.prank(unauthorized);
        vm.expectRevert(bytes("Unauthorized"));
        channel.finalizeClose(channelId);
    }

    function testRecipientCanSettleDuringChallengeWindowAndFinalizePaysUpdatedAmount() public {
        bytes32 channelId = _openDefaultChannel(1 ether);
        uint256 expectedEnd = block.timestamp + channel.CHALLENGE_PERIOD();

        vm.prank(sender);
        channel.initiateClose(channelId);

        // Recipient submits latest signed voucher midway through the challenge window
        vm.warp(block.timestamp + 12 hours);
        bytes memory sig = _signVoucher(channelId, 0.6 ether, 1);
        vm.prank(recipient);
        channel.settlePayment(channelId, 0.6 ether, 1, sig);

        uint256 senderBefore = sender.balance;
        uint256 recipientBefore = recipient.balance;

        // Finalize once challenge window elapses
        vm.warp(expectedEnd);
        vm.expectEmit(true, false, false, false);
        emit ChannelClosed(channelId);
        vm.prank(sender);
        channel.finalizeClose(channelId);

        require(recipient.balance == recipientBefore + 0.6 ether, "recipient payout mismatch");
        require(sender.balance == senderBefore + 0.4 ether, "sender refund mismatch");

        (,,,,, bool closed,) = channel.channels(channelId);
        require(closed, "channel should be closed");

        // Post-close calls must revert
        vm.prank(sender);
        vm.expectRevert(bytes("Already closed"));
        channel.finalizeClose(channelId);

        bytes memory sig2 = _signVoucher(channelId, 0.8 ether, 2);
        vm.prank(recipient);
        vm.expectRevert(bytes("Channel closed"));
        channel.settlePayment(channelId, 0.8 ether, 2, sig2);
    }

    function testRecipientCanFinalizeCloseAfterChallengeWindow() public {
        bytes32 channelId = _openDefaultChannel(1 ether);
        uint256 expectedEnd = block.timestamp + channel.CHALLENGE_PERIOD();

        vm.prank(sender);
        channel.initiateClose(channelId);

        bytes memory sig = _signVoucher(channelId, 0.25 ether, 1);
        vm.prank(recipient);
        channel.settlePayment(channelId, 0.25 ether, 1, sig);

        uint256 senderBefore = sender.balance;
        uint256 recipientBefore = recipient.balance;

        vm.warp(expectedEnd);
        vm.prank(recipient);
        channel.finalizeClose(channelId);

        require(recipient.balance == recipientBefore + 0.25 ether, "recipient payout mismatch");
        require(sender.balance == senderBefore + 0.75 ether, "sender refund mismatch");
    }

    function testRecipientCanCloseImmediately() public {
        bytes32 channelId = _openDefaultChannel(1 ether);

        bytes memory sig = _signVoucher(channelId, 0.3 ether, 1);
        vm.prank(recipient);
        channel.settlePayment(channelId, 0.3 ether, 1, sig);

        uint256 senderBefore = sender.balance;
        uint256 recipientBefore = recipient.balance;

        vm.prank(recipient);
        channel.closeChannel(channelId);

        require(recipient.balance == recipientBefore + 0.3 ether, "recipient payout mismatch");
        require(sender.balance == senderBefore + 0.7 ether, "sender refund mismatch");

        (,,,,, bool closed,) = channel.channels(channelId);
        require(closed, "channel should be closed");
    }

    function testRecipientCanCloseImmediatelyDuringChallengeWindow() public {
        bytes32 channelId = _openDefaultChannel(1 ether);

        vm.prank(sender);
        channel.initiateClose(channelId);

        uint256 senderBefore = sender.balance;
        uint256 recipientBefore = recipient.balance;

        vm.prank(recipient);
        channel.closeChannel(channelId);

        require(recipient.balance == recipientBefore, "recipient payout should be 0");
        require(sender.balance == senderBefore + 1 ether, "sender refund should be full deposit");

        vm.warp(block.timestamp + channel.CHALLENGE_PERIOD());
        vm.prank(sender);
        vm.expectRevert(bytes("Already closed"));
        channel.finalizeClose(channelId);
    }

    function testSmartContractRecipientCannotReenterOnClose() public {
        ReentrantRecipient smartRecipient = new ReentrantRecipient(channel);
        vm.prank(sender);
        bytes32 channelId = channel.openChannel{value: 1 ether}(address(smartRecipient));
        smartRecipient.setTarget(channelId);

        bytes memory sig = _signVoucher(channelId, 0.4 ether, 1);
        vm.prank(address(smartRecipient));
        channel.settlePayment(channelId, 0.4 ether, 1, sig);

        uint256 senderBefore = sender.balance;
        smartRecipient.closeNow(channelId);

        require(smartRecipient.attemptedReentry(), "reentry should have been attempted");
        require(!smartRecipient.reentrySucceeded(), "reentry must fail under CEI");
        require(address(smartRecipient).balance == 0.4 ether, "recipient should receive payout once");
        require(sender.balance == senderBefore + 0.6 ether, "sender refund mismatch");
    }
}
