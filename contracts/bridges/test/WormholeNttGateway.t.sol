// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ArkheRoyaltyGateway as WormholeArkheRoyaltyGateway} from "../src/wormhole-ntt/ArkheRoyaltyGateway.sol";
import {MockERC20, MockNttManager, MockWormholeCore, MockWormholeTransceiver} from "./mocks/BridgeMocks.sol";

contract WormholeNttGatewayTest is Test {
    uint16 private constant SOLANA_CHAIN_ID = 1;

    bytes32 private constant WORK_ID = keccak256("arkhe:work:ntt-001");
    bytes32 private constant PROVENANCE_HASH = keccak256("arkhe:provenance:ntt-001");
    bytes32 private constant CLIENT_NONCE = keccak256("ntt-nonce-1");
    bytes32 private constant SOLANA_RECIPIENT =
        bytes32(uint256(uint160(address(0x3333333333333333333333333333333333333333))));
    bytes32 private constant TRUSTED_EMITTER =
        bytes32(uint256(uint160(address(0x4444444444444444444444444444444444444444))));

    address private admin = makeAddr("admin");
    address private sender = makeAddr("sender");
    address private relayer = makeAddr("relayer");
    address private unauthorized = makeAddr("unauthorized");
    address private creator = makeAddr("creator");

    MockERC20 private token;
    MockNttManager private nttManager;
    MockWormholeCore private wormhole;
    MockWormholeTransceiver private transceiver;
    WormholeArkheRoyaltyGateway private gateway;

    function setUp() public {
        token = new MockERC20("Arkhe Royalty Token", "ARKHE", 9);
        nttManager = new MockNttManager(address(token), 50_000_000_000, MockNttManager.Mode.LOCKING);
        wormhole = new MockWormholeCore();
        transceiver = new MockWormholeTransceiver(address(wormhole), address(nttManager));
        nttManager.setTransceiver(address(transceiver));

        gateway = new WormholeArkheRoyaltyGateway(
            admin,
            address(token),
            address(nttManager),
            address(wormhole),
            address(transceiver),
            WormholeArkheRoyaltyGateway.NttMode.LOCKING
        );

        bytes32 relayerRole = gateway.RELAYER_ROLE();
        vm.startPrank(admin);
        gateway.grantRole(relayerRole, relayer);
        gateway.setTrustedEmitter(SOLANA_CHAIN_ID, TRUSTED_EMITTER);
        gateway.setTrustedSourceToken(SOLANA_CHAIN_ID, bytes32(uint256(uint160(address(token)))));
        vm.stopPrank();

        token.mint(sender, 20_000_000_000);
        vm.prank(sender);
        token.approve(address(gateway), 20_000_000_000);
    }

    function _buildOfficialEnvelope(
        uint16 sourceChainId,
        uint64 sequence,
        uint256 amount,
        bytes32 recipientBytes,
        WormholeArkheRoyaltyGateway.NttMode mode
    ) internal view returns (bytes memory transceiverPayload, bytes32 digest) {
        bytes memory arkhePayload =
            gateway.encodeNttPayload(WORK_ID, PROVENANCE_HASH, amount, recipientBytes, mode, CLIENT_NONCE);

        // Trim 9-decimal ARKHE token amount to 8-decimal Wormhole NTT TrimmedAmount (when divisible by 10),
        // exercising official NTT untrimming parity.
        uint8 trimmedDecimals = 8;
        uint64 trimmedAmount = uint64(amount / 10);

        bytes memory encodedNtt = gateway.encodeNativeTokenTransfer(
            WormholeArkheRoyaltyGateway.NativeTokenTransfer({
                trimmedDecimals: trimmedDecimals,
                trimmedAmount: trimmedAmount,
                sourceToken: bytes32(uint256(uint160(address(token)))),
                to: recipientBytes,
                toChain: 2,
                additionalPayload: arkhePayload
            })
        );
        bytes memory encodedManagerMsg = gateway.encodeNttManagerMessage(
            WormholeArkheRoyaltyGateway.NttManagerMessage({
                id: bytes32(uint256(sequence)),
                sender: TRUSTED_EMITTER,
                payload: encodedNtt
            })
        );
        digest = gateway.computeNttManagerMessageDigest(sourceChainId, encodedManagerMsg);
        transceiverPayload = gateway.encodeTransceiverMessage(
            WormholeArkheRoyaltyGateway.TransceiverMessage({
                sourceNttManagerAddress: TRUSTED_EMITTER,
                recipientNttManagerAddress: bytes32(uint256(uint160(address(nttManager)))),
                nttManagerPayload: encodedManagerMsg,
                transceiverPayload: ""
            })
        );
    }

    function testBridgesRoyaltyTokensViaWormholeNttWithProvenanceBinding() public {
        uint256 amount = 5_000_000_000;

        bytes32 expectedTransferId = gateway.computeTransferId(
            block.chainid, sender, WORK_ID, PROVENANCE_HASH, amount, SOLANA_CHAIN_ID, SOLANA_RECIPIENT, CLIENT_NONCE
        );
        bytes memory expectedPayload = gateway.encodeNttPayload(
            WORK_ID,
            PROVENANCE_HASH,
            amount,
            SOLANA_RECIPIENT,
            WormholeArkheRoyaltyGateway.NttMode.LOCKING,
            CLIENT_NONCE
        );

        vm.expectEmit(true, true, true, true, address(gateway));
        emit WormholeArkheRoyaltyGateway.RoyaltyTokensBridged(
            expectedTransferId,
            WORK_ID,
            PROVENANCE_HASH,
            sender,
            amount,
            SOLANA_CHAIN_ID,
            SOLANA_RECIPIENT,
            1,
            WormholeArkheRoyaltyGateway.NttMode.LOCKING
        );

        vm.prank(sender);
        (bytes32 transferId, uint64 nttSequence) = gateway.bridgeRoyaltyTokens(
            WORK_ID, PROVENANCE_HASH, amount, SOLANA_CHAIN_ID, SOLANA_RECIPIENT, false, CLIENT_NONCE
        );

        assertEq(transferId, expectedTransferId);
        assertEq(nttSequence, 1);
        assertEq(nttManager.getCurrentOutboundCapacity(), 45_000_000_000);
        // Custody must live exclusively in nttManager (gateway balance remains 0)
        assertEq(token.balanceOf(address(gateway)), 0);
        assertEq(token.balanceOf(address(nttManager)), amount);
        // Outbound transceiverInstructions MUST be valid empty TransceiverInstruction[], NOT 224-byte payload
        assertEq(nttManager.lastInstructions(), bytes(""));
        // Canonical 224-byte ARKHE_NTT_PAYLOAD_V1 MUST travel via NTT v2 additionalPayload
        assertEq(nttManager.lastAdditionalPayload(), expectedPayload);
        assertEq(expectedPayload.length, 224);

        // Negative guardrail: passing raw 224-byte ARKHE_NTT_PAYLOAD_V1 as transceiverInstructions MUST revert
        vm.prank(sender);
        token.approve(address(nttManager), amount);
        vm.prank(sender);
        vm.expectRevert();
        nttManager.transfer(
            amount, SOLANA_CHAIN_ID, SOLANA_RECIPIENT, bytes32(uint256(uint160(sender))), false, expectedPayload, ""
        );
    }

    function testVerifiesGuardianVaaDeliversInLockingModeEnforcesReplayAndRejectsUntrustedOrTampered() public {
        uint256 amount = 1_000_000_000;
        bytes32 creatorBytes32 = bytes32(uint256(uint160(creator)));
        (bytes memory envelope,) = _buildOfficialEnvelope(
            SOLANA_CHAIN_ID, 7, amount, creatorBytes32, WormholeArkheRoyaltyGateway.NttMode.LOCKING
        );
        bytes memory encodedVm = wormhole.encodeMockVm(SOLANA_CHAIN_ID, TRUSTED_EMITTER, 7, envelope, true);

        // Without locked custody in NttManager, inbound release must revert
        vm.prank(relayer);
        vm.expectRevert(bytes("MockNttManager: insufficient locked custody"));
        gateway.verifyAndCompleteSettlement(encodedVm, WORK_ID, PROVENANCE_HASH);
        assertEq(token.balanceOf(creator), 0);

        // Lock tokens via real outbound bridgeRoyaltyTokens (NO artificial token.mint(address(gateway), ...))
        vm.prank(sender);
        gateway.bridgeRoyaltyTokens(
            WORK_ID, PROVENANCE_HASH, amount * 2, SOLANA_CHAIN_ID, SOLANA_RECIPIENT, false, keccak256("lock-custody")
        );
        assertEq(token.balanceOf(address(gateway)), 0);
        assertEq(token.balanceOf(address(nttManager)), amount * 2);

        // Raw unwrapped 224-byte ARKHE_NTT_PAYLOAD_V1 in vm.payload MUST be rejected fail-closed
        bytes memory rawPayload = gateway.encodeNttPayload(
            WORK_ID, PROVENANCE_HASH, amount, creatorBytes32, WormholeArkheRoyaltyGateway.NttMode.LOCKING, CLIENT_NONCE
        );
        bytes memory rawPayloadVm = wormhole.encodeMockVm(SOLANA_CHAIN_ID, TRUSTED_EMITTER, 6, rawPayload, true);
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                WormholeArkheRoyaltyGateway.InvalidNttPayload.selector, "invalid TransceiverMessage prefix"
            )
        );
        gateway.verifyAndCompleteSettlement(rawPayloadVm, WORK_ID, PROVENANCE_HASH);

        // Unauthorized caller rejected
        vm.prank(unauthorized);
        vm.expectRevert();
        gateway.verifyAndCompleteSettlement(encodedVm, WORK_ID, PROVENANCE_HASH);

        // Provenance mismatch rejected
        bytes32 wrongProv = keccak256("tampered");
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(WormholeArkheRoyaltyGateway.ProvenanceBindingMismatch.selector, WORK_ID, wrongProv)
        );
        gateway.verifyAndCompleteSettlement(encodedVm, WORK_ID, wrongProv);

        // Valid VAA succeeds by unlocking from NttManager custody while gateway balance stays 0
        uint256 balanceBefore = token.balanceOf(creator);
        bytes32 expectedVaaHash = keccak256(abi.encode(SOLANA_CHAIN_ID, TRUSTED_EMITTER, uint64(7), envelope));

        vm.expectEmit(true, true, true, true, address(gateway));
        emit WormholeArkheRoyaltyGateway.WormholeRoyaltySettled(
            expectedVaaHash, WORK_ID, PROVENANCE_HASH, SOLANA_CHAIN_ID, TRUSTED_EMITTER, 7, amount, creator, relayer
        );

        vm.prank(relayer);
        bytes32 vaaHash = gateway.verifyAndCompleteSettlement(encodedVm, WORK_ID, PROVENANCE_HASH);

        assertEq(vaaHash, expectedVaaHash);
        assertEq(token.balanceOf(creator), balanceBefore + amount);
        assertEq(token.balanceOf(address(gateway)), 0);
        assertEq(token.balanceOf(address(nttManager)), amount);

        // Replay rejected and balance unchanged
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(WormholeArkheRoyaltyGateway.VaaAlreadyConsumed.selector, expectedVaaHash)
        );
        gateway.verifyAndCompleteSettlement(encodedVm, WORK_ID, PROVENANCE_HASH);
        assertEq(token.balanceOf(creator), amount);

        // Untrusted emitter rejected
        bytes32 untrustedEmitter = bytes32(uint256(uint160(address(0x9999999999999999999999999999999999999999))));
        bytes memory untrustedVm = wormhole.encodeMockVm(SOLANA_CHAIN_ID, untrustedEmitter, 8, envelope, true);
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                WormholeArkheRoyaltyGateway.UntrustedEmitter.selector, SOLANA_CHAIN_ID, untrustedEmitter
            )
        );
        gateway.verifyAndCompleteSettlement(untrustedVm, WORK_ID, PROVENANCE_HASH);

        // Invalid guardian quorum rejected
        bytes memory invalidQuorumVm = wormhole.encodeMockVm(SOLANA_CHAIN_ID, TRUSTED_EMITTER, 9, envelope, false);
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(WormholeArkheRoyaltyGateway.InvalidVaa.selector, "invalid guardian quorum")
        );
        gateway.verifyAndCompleteSettlement(invalidQuorumVm, WORK_ID, PROVENANCE_HASH);
    }

    function testMintsViaNttManagerInBurningModeQueuesAcrossRateLimitWarpAndRevertsOnShortDelivery() public {
        vm.prank(admin);
        gateway.setNttMode(WormholeArkheRoyaltyGateway.NttMode.BURNING);
        nttManager.setMode(MockNttManager.Mode.BURNING);

        uint256 amount = 2_500_000_000;
        bytes32 creatorBytes32 = bytes32(uint256(uint160(creator)));

        // Reverts when nttManager inbound delivery fails
        nttManager.setFailInboundDelivery(true);
        (bytes memory failEnv,) = _buildOfficialEnvelope(
            SOLANA_CHAIN_ID, 30, amount, creatorBytes32, WormholeArkheRoyaltyGateway.NttMode.BURNING
        );
        bytes memory failVm = wormhole.encodeMockVm(SOLANA_CHAIN_ID, TRUSTED_EMITTER, 30, failEnv, true);
        vm.prank(relayer);
        vm.expectRevert(bytes("MockNttManager: inbound delivery failed"));
        gateway.verifyAndCompleteSettlement(failVm, WORK_ID, PROVENANCE_HASH);
        nttManager.setFailInboundDelivery(false);

        // Reverts with TokenDeliveryFailed when nttManager short-delivers
        nttManager.setInboundShortfall(1);
        (bytes memory shortEnv,) = _buildOfficialEnvelope(
            SOLANA_CHAIN_ID, 31, amount, creatorBytes32, WormholeArkheRoyaltyGateway.NttMode.BURNING
        );
        bytes memory shortVm = wormhole.encodeMockVm(SOLANA_CHAIN_ID, TRUSTED_EMITTER, 31, shortEnv, true);
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                WormholeArkheRoyaltyGateway.TokenDeliveryFailed.selector, creator, amount, amount - 1
            )
        );
        gateway.verifyAndCompleteSettlement(shortVm, WORK_ID, PROVENANCE_HASH);
        nttManager.setInboundShortfall(0);

        // Rate-limited inbound transfer: verifyAndCompleteSettlement enqueues without reverting,
        // early completeQueuedSettlement reverts before rateLimitDuration, and succeeds after vm.warp
        nttManager.setQueueInboundTransfers(true);
        uint256 balanceBefore = token.balanceOf(creator);
        (bytes memory queuedEnv, bytes32 digest) = _buildOfficialEnvelope(
            SOLANA_CHAIN_ID, 32, amount, creatorBytes32, WormholeArkheRoyaltyGateway.NttMode.BURNING
        );
        bytes memory queuedVm = wormhole.encodeMockVm(SOLANA_CHAIN_ID, TRUSTED_EMITTER, 32, queuedEnv, true);
        bytes32 expectedVaaHash = keccak256(abi.encode(SOLANA_CHAIN_ID, TRUSTED_EMITTER, uint64(32), queuedEnv));

        vm.expectEmit(true, true, true, true, address(gateway));
        emit WormholeArkheRoyaltyGateway.WormholeRoyaltyQueued(
            expectedVaaHash, digest, WORK_ID, PROVENANCE_HASH, creator, amount, uint64(block.timestamp)
        );

        vm.prank(relayer);
        bytes32 returnedHash = gateway.verifyAndCompleteSettlement(queuedVm, WORK_ID, PROVENANCE_HASH);
        assertEq(returnedHash, expectedVaaHash);
        assertEq(token.balanceOf(creator), balanceBefore);
        assertFalse(gateway.consumedVaas(expectedVaaHash));
        assertTrue(nttManager.getInboundQueuedTransfer(digest).txTimestamp > 0);

        // Calling verifyAndCompleteSettlement again while queued reverts with TransferAlreadyQueued
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(WormholeArkheRoyaltyGateway.TransferAlreadyQueued.selector, digest));
        gateway.verifyAndCompleteSettlement(queuedVm, WORK_ID, PROVENANCE_HASH);

        // Attempting to complete before rateLimitDuration MUST revert
        vm.prank(relayer);
        vm.expectRevert(bytes("MockNttManager: inbound transfer still rate-limited"));
        gateway.completeQueuedSettlement(digest);
        assertEq(token.balanceOf(creator), balanceBefore);

        // Advance time past rateLimitDuration and release using real nttManagerMessageDigest
        vm.warp(block.timestamp + nttManager.rateLimitDuration());

        vm.expectEmit(true, true, true, true, address(gateway));
        emit WormholeArkheRoyaltyGateway.WormholeRoyaltySettled(
            expectedVaaHash, WORK_ID, PROVENANCE_HASH, SOLANA_CHAIN_ID, TRUSTED_EMITTER, 32, amount, creator, relayer
        );

        vm.prank(relayer);
        bytes32 completedHash = gateway.completeQueuedSettlement(digest);
        assertEq(completedHash, expectedVaaHash);
        assertEq(token.balanceOf(creator), balanceBefore + amount);
        assertTrue(gateway.consumedVaas(expectedVaaHash));
        assertTrue(nttManager.isMessageExecuted(digest));

        // Second completion attempt reverts with QueuedSettlementNotFound
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(WormholeArkheRoyaltyGateway.QueuedSettlementNotFound.selector, digest));
        gateway.completeQueuedSettlement(digest);

        nttManager.setQueueInboundTransfers(false);
    }

    function testHandlesPermissionlessReceiveMessageFrontRunImmediateAndQueued() public {
        vm.prank(admin);
        gateway.setNttMode(WormholeArkheRoyaltyGateway.NttMode.BURNING);
        nttManager.setMode(MockNttManager.Mode.BURNING);

        uint256 amount = 1_500_000_000;
        bytes32 creatorBytes32 = bytes32(uint256(uint160(creator)));

        // Sub-case A: Third party front-runs receiveMessage and NttManager executes immediately
        (bytes memory envImmediate, bytes32 digestImmediate) = _buildOfficialEnvelope(
            SOLANA_CHAIN_ID, 40, amount, creatorBytes32, WormholeArkheRoyaltyGateway.NttMode.BURNING
        );
        bytes memory vmImmediate = wormhole.encodeMockVm(SOLANA_CHAIN_ID, TRUSTED_EMITTER, 40, envImmediate, true);
        bytes32 expectedHashImmediate =
            keccak256(abi.encode(SOLANA_CHAIN_ID, TRUSTED_EMITTER, uint64(40), envImmediate));

        uint256 balBefore = token.balanceOf(creator);
        vm.prank(unauthorized);
        transceiver.receiveMessage(vmImmediate);
        assertEq(token.balanceOf(creator), balBefore + amount);
        assertTrue(nttManager.isMessageExecuted(digestImmediate));

        // Gateway relayer calls verifyAndCompleteSettlement after front-run: must NOT revert
        vm.expectEmit(true, true, true, true, address(gateway));
        emit WormholeArkheRoyaltyGateway.WormholeRoyaltySettled(
            expectedHashImmediate,
            WORK_ID,
            PROVENANCE_HASH,
            SOLANA_CHAIN_ID,
            TRUSTED_EMITTER,
            40,
            amount,
            creator,
            relayer
        );
        vm.prank(relayer);
        bytes32 settledHash = gateway.verifyAndCompleteSettlement(vmImmediate, WORK_ID, PROVENANCE_HASH);
        assertEq(settledHash, expectedHashImmediate);
        assertEq(token.balanceOf(creator), balBefore + amount);
        assertTrue(gateway.consumedVaas(expectedHashImmediate));

        // Replay still reverts
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(WormholeArkheRoyaltyGateway.VaaAlreadyConsumed.selector, expectedHashImmediate)
        );
        gateway.verifyAndCompleteSettlement(vmImmediate, WORK_ID, PROVENANCE_HASH);

        // Sub-case B: Third party front-runs receiveMessage while NttManager is rate-limited (queued)
        nttManager.setQueueInboundTransfers(true);
        (bytes memory envQueued, bytes32 digestQueued) = _buildOfficialEnvelope(
            SOLANA_CHAIN_ID, 41, amount, creatorBytes32, WormholeArkheRoyaltyGateway.NttMode.BURNING
        );
        bytes memory vmQueued = wormhole.encodeMockVm(SOLANA_CHAIN_ID, TRUSTED_EMITTER, 41, envQueued, true);
        bytes32 expectedHashQueued = keccak256(abi.encode(SOLANA_CHAIN_ID, TRUSTED_EMITTER, uint64(41), envQueued));

        vm.prank(unauthorized);
        transceiver.receiveMessage(vmQueued);
        assertFalse(nttManager.isMessageExecuted(digestQueued));
        assertTrue(nttManager.getInboundQueuedTransfer(digestQueued).txTimestamp > 0);

        // Gateway records pending queue without re-calling transceiver.receiveMessage
        vm.prank(relayer);
        gateway.verifyAndCompleteSettlement(vmQueued, WORK_ID, PROVENANCE_HASH);
        assertFalse(gateway.consumedVaas(expectedHashQueued));

        // Warp past rateLimitDuration and complete queued settlement
        vm.warp(block.timestamp + nttManager.rateLimitDuration());
        vm.prank(relayer);
        bytes32 completedHash = gateway.completeQueuedSettlement(digestQueued);
        assertEq(completedHash, expectedHashQueued);
        assertEq(token.balanceOf(creator), balBefore + amount * 2);
        assertTrue(gateway.consumedVaas(expectedHashQueued));
    }

    function testCanonicalBinaryPayloadV1RoundTripAndRejectsJsonPayload() public {
        bytes memory encoded = gateway.encodeNttPayload(
            WORK_ID,
            PROVENANCE_HASH,
            5_000_000_000,
            SOLANA_RECIPIENT,
            WormholeArkheRoyaltyGateway.NttMode.BURNING,
            CLIENT_NONCE
        );
        assertEq(encoded.length, 224);

        (
            bytes32 workId,
            bytes32 provHash,
            uint256 amount,
            bytes32 recipient,
            WormholeArkheRoyaltyGateway.NttMode mode,
            bytes32 clientNonce
        ) = gateway.decodeNttPayload(encoded);

        assertEq(workId, WORK_ID);
        assertEq(provHash, PROVENANCE_HASH);
        assertEq(amount, 5_000_000_000);
        assertEq(recipient, SOLANA_RECIPIENT);
        assertEq(uint8(mode), uint8(WormholeArkheRoyaltyGateway.NttMode.BURNING));
        assertEq(clientNonce, CLIENT_NONCE);

        // Legacy JSON payload must be rejected fail-closed
        bytes memory jsonPayload = bytes("{\"work_id\":\"arkhe:work:ntt-001\",\"amount_minor_units\":5000000000}");
        vm.expectRevert(
            abi.encodeWithSelector(
                WormholeArkheRoyaltyGateway.InvalidNttPayload.selector, "invalid ARKHE_NTT_PAYLOAD_V1 length"
            )
        );
        gateway.decodeNttPayload(jsonPayload);
    }

    function test_bridgeRoyaltyTokens_trimsDustAndRefundsExcessValue() public {
        // 9-decimal token trimmed to 8 decimals -> trailing digit 7 is dust and must not be transferred or locked.
        uint256 rawAmountWithDust = 1_234_567_897;
        uint256 expectedTrimmedAmount = 1_234_567_890;
        uint256 deliveryFee = 0.01 ether;
        uint256 sentValue = 0.05 ether;
        uint256 expectedRefund = sentValue - deliveryFee;

        nttManager.setDeliveryFee(deliveryFee);
        vm.deal(sender, 1 ether);

        uint256 senderTokensBefore = token.balanceOf(sender);
        uint256 senderEthBefore = sender.balance;

        vm.prank(sender);
        (bytes32 transferId, uint64 nttSequence) = gateway.bridgeRoyaltyTokens{value: sentValue}(
            WORK_ID,
            PROVENANCE_HASH,
            rawAmountWithDust,
            SOLANA_CHAIN_ID,
            SOLANA_RECIPIENT,
            false,
            keccak256("dust-and-refund-nonce")
        );

        assertEq(nttSequence, 1);
        // Dust stays with sender, gateway holds 0 tokens, NttManager receives exact trimmed amount.
        assertEq(token.balanceOf(sender), senderTokensBefore - expectedTrimmedAmount);
        assertEq(token.balanceOf(address(gateway)), 0);
        assertEq(token.balanceOf(address(nttManager)), expectedTrimmedAmount);

        // Excess ETH refunded by NttManager via gateway.receive() and forwarded back to sender.
        assertEq(address(gateway).balance, 0);
        assertEq(address(nttManager).balance, deliveryFee);
        assertEq(sender.balance, senderEthBefore - sentValue + expectedRefund);

        // Encoded ARKHE_NTT_PAYLOAD_V1 carries the trimmed effectiveAmount so destination untrim matches.
        bytes memory expectedPayload = gateway.encodeNttPayload(
            WORK_ID,
            PROVENANCE_HASH,
            expectedTrimmedAmount,
            SOLANA_RECIPIENT,
            WormholeArkheRoyaltyGateway.NttMode.LOCKING,
            keccak256("dust-and-refund-nonce")
        );
        assertEq(nttManager.lastAdditionalPayload(), expectedPayload);
        (,,,, uint256 storedAmount,,,,,) = gateway.outboundTransfers(transferId);
        assertEq(storedAmount, expectedTrimmedAmount);

        // Pure dust (< 10 for 9-decimal token) reverts with ZeroAmount.
        vm.prank(sender);
        vm.expectRevert(WormholeArkheRoyaltyGateway.ZeroAmount.selector);
        gateway.bridgeRoyaltyTokens(
            WORK_ID, PROVENANCE_HASH, 7, SOLANA_CHAIN_ID, SOLANA_RECIPIENT, false, keccak256("pure-dust-nonce")
        );
    }

    function test_verifyAndCompleteSettlement_revertsOnWrongToChainOrManager() public {
        vm.prank(admin);
        gateway.setNttMode(WormholeArkheRoyaltyGateway.NttMode.BURNING);
        nttManager.setMode(MockNttManager.Mode.BURNING);

        uint256 amount = 1_000_000_000;
        bytes32 creatorBytes32 = bytes32(uint256(uint160(creator)));
        bytes memory arkhePayload = gateway.encodeNttPayload(
            WORK_ID, PROVENANCE_HASH, amount, creatorBytes32, WormholeArkheRoyaltyGateway.NttMode.BURNING, CLIENT_NONCE
        );

        // 1. Wrong recipientNttManagerAddress must revert
        bytes memory validNtt = gateway.encodeNativeTokenTransfer(
            WormholeArkheRoyaltyGateway.NativeTokenTransfer({
                trimmedDecimals: 8,
                trimmedAmount: uint64(amount / 10),
                sourceToken: bytes32(uint256(uint160(address(token)))),
                to: creatorBytes32,
                toChain: 2,
                additionalPayload: arkhePayload
            })
        );
        bytes memory managerMsg = gateway.encodeNttManagerMessage(
            WormholeArkheRoyaltyGateway.NttManagerMessage({
                id: bytes32(uint256(101)),
                sender: TRUSTED_EMITTER,
                payload: validNtt
            })
        );
        bytes memory wrongManagerEnv = gateway.encodeTransceiverMessage(
            WormholeArkheRoyaltyGateway.TransceiverMessage({
                sourceNttManagerAddress: TRUSTED_EMITTER,
                recipientNttManagerAddress: bytes32(uint256(uint160(address(0xdead)))),
                nttManagerPayload: managerMsg,
                transceiverPayload: ""
            })
        );
        bytes memory wrongManagerVm =
            wormhole.encodeMockVm(SOLANA_CHAIN_ID, TRUSTED_EMITTER, 101, wrongManagerEnv, true);

        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                WormholeArkheRoyaltyGateway.InvalidNttPayload.selector,
                "TransceiverMessage recipientNttManagerAddress mismatch"
            )
        );
        gateway.verifyAndCompleteSettlement(wrongManagerVm, WORK_ID, PROVENANCE_HASH);

        // 2. Wrong toChain must revert
        bytes memory wrongChainNtt = gateway.encodeNativeTokenTransfer(
            WormholeArkheRoyaltyGateway.NativeTokenTransfer({
                trimmedDecimals: 8,
                trimmedAmount: uint64(amount / 10),
                sourceToken: bytes32(uint256(uint160(address(token)))),
                to: creatorBytes32,
                toChain: 30, // Base instead of local Ethereum (2)
                additionalPayload: arkhePayload
            })
        );
        bytes memory wrongChainMgr = gateway.encodeNttManagerMessage(
            WormholeArkheRoyaltyGateway.NttManagerMessage({
                id: bytes32(uint256(102)),
                sender: TRUSTED_EMITTER,
                payload: wrongChainNtt
            })
        );
        bytes memory wrongChainEnv = gateway.encodeTransceiverMessage(
            WormholeArkheRoyaltyGateway.TransceiverMessage({
                sourceNttManagerAddress: TRUSTED_EMITTER,
                recipientNttManagerAddress: bytes32(uint256(uint160(address(nttManager)))),
                nttManagerPayload: wrongChainMgr,
                transceiverPayload: ""
            })
        );
        bytes memory wrongChainVm = wormhole.encodeMockVm(SOLANA_CHAIN_ID, TRUSTED_EMITTER, 102, wrongChainEnv, true);

        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                WormholeArkheRoyaltyGateway.InvalidNttPayload.selector, "NativeTokenTransfer toChain mismatch"
            )
        );
        gateway.verifyAndCompleteSettlement(wrongChainVm, WORK_ID, PROVENANCE_HASH);

        // 3. Wrong sourceToken must revert
        bytes memory wrongTokenNtt = gateway.encodeNativeTokenTransfer(
            WormholeArkheRoyaltyGateway.NativeTokenTransfer({
                trimmedDecimals: 8,
                trimmedAmount: uint64(amount / 10),
                sourceToken: bytes32(uint256(uint160(address(0xbad1)))),
                to: creatorBytes32,
                toChain: 2,
                additionalPayload: arkhePayload
            })
        );
        bytes memory wrongTokenMgr = gateway.encodeNttManagerMessage(
            WormholeArkheRoyaltyGateway.NttManagerMessage({
                id: bytes32(uint256(103)),
                sender: TRUSTED_EMITTER,
                payload: wrongTokenNtt
            })
        );
        bytes memory wrongTokenEnv = gateway.encodeTransceiverMessage(
            WormholeArkheRoyaltyGateway.TransceiverMessage({
                sourceNttManagerAddress: TRUSTED_EMITTER,
                recipientNttManagerAddress: bytes32(uint256(uint160(address(nttManager)))),
                nttManagerPayload: wrongTokenMgr,
                transceiverPayload: ""
            })
        );
        bytes memory wrongTokenVm = wormhole.encodeMockVm(SOLANA_CHAIN_ID, TRUSTED_EMITTER, 103, wrongTokenEnv, true);

        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                WormholeArkheRoyaltyGateway.InvalidNttPayload.selector, "NativeTokenTransfer sourceToken mismatch"
            )
        );
        gateway.verifyAndCompleteSettlement(wrongTokenVm, WORK_ID, PROVENANCE_HASH);
    }
}
