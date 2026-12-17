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
        vm.stopPrank();

        token.mint(sender, 20_000_000_000);
        vm.prank(sender);
        token.approve(address(gateway), 20_000_000_000);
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
        // Outbound transceiverInstructions must match canonical 224-byte ARKHE_NTT_PAYLOAD_V1
        assertEq(nttManager.lastInstructions(), expectedPayload);
        assertEq(expectedPayload.length, 224);
    }

    function testVerifiesGuardianVaaDeliversInLockingModeEnforcesReplayAndRejectsUntrustedOrTampered() public {
        uint256 amount = 1_000_000_000;
        bytes32 creatorBytes32 = bytes32(uint256(uint160(creator)));
        bytes memory payload = gateway.encodeNttPayload(
            WORK_ID,
            PROVENANCE_HASH,
            amount,
            creatorBytes32,
            WormholeArkheRoyaltyGateway.NttMode.LOCKING,
            CLIENT_NONCE
        );
        bytes memory encodedVm = wormhole.encodeMockVm(SOLANA_CHAIN_ID, TRUSTED_EMITTER, 7, payload, true);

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
        bytes32 expectedVaaHash = keccak256(abi.encode(SOLANA_CHAIN_ID, TRUSTED_EMITTER, uint64(7), payload));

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
        bytes memory untrustedVm = wormhole.encodeMockVm(SOLANA_CHAIN_ID, untrustedEmitter, 8, payload, true);
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                WormholeArkheRoyaltyGateway.UntrustedEmitter.selector, SOLANA_CHAIN_ID, untrustedEmitter
            )
        );
        gateway.verifyAndCompleteSettlement(untrustedVm, WORK_ID, PROVENANCE_HASH);

        // Invalid guardian quorum rejected
        bytes memory invalidQuorumVm = wormhole.encodeMockVm(SOLANA_CHAIN_ID, TRUSTED_EMITTER, 9, payload, false);
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(WormholeArkheRoyaltyGateway.InvalidVaa.selector, "invalid guardian quorum")
        );
        gateway.verifyAndCompleteSettlement(invalidQuorumVm, WORK_ID, PROVENANCE_HASH);
    }

    function testMintsViaNttManagerInBurningModeAndRevertsOnFailedOrShortDelivery() public {
        vm.prank(admin);
        gateway.setNttMode(WormholeArkheRoyaltyGateway.NttMode.BURNING);
        nttManager.setMode(MockNttManager.Mode.BURNING);

        uint256 amount = 2_500_000_000;
        bytes32 creatorBytes32 = bytes32(uint256(uint160(creator)));
        bytes memory payload = gateway.encodeNttPayload(
            WORK_ID,
            PROVENANCE_HASH,
            amount,
            creatorBytes32,
            WormholeArkheRoyaltyGateway.NttMode.BURNING,
            CLIENT_NONCE
        );

        // Reverts when nttManager inbound delivery fails
        nttManager.setFailInboundDelivery(true);
        bytes memory failVm = wormhole.encodeMockVm(SOLANA_CHAIN_ID, TRUSTED_EMITTER, 30, payload, true);
        vm.prank(relayer);
        vm.expectRevert(bytes("MockNttManager: inbound delivery failed"));
        gateway.verifyAndCompleteSettlement(failVm, WORK_ID, PROVENANCE_HASH);
        nttManager.setFailInboundDelivery(false);

        // Reverts with TokenDeliveryFailed when nttManager short-delivers
        nttManager.setInboundShortfall(1);
        bytes memory shortVm = wormhole.encodeMockVm(SOLANA_CHAIN_ID, TRUSTED_EMITTER, 31, payload, true);
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                WormholeArkheRoyaltyGateway.TokenDeliveryFailed.selector, creator, amount, amount - 1
            )
        );
        gateway.verifyAndCompleteSettlement(shortVm, WORK_ID, PROVENANCE_HASH);
        nttManager.setInboundShortfall(0);

        // Succeeds via IWormholeTransceiver.receiveMessage + INttManager.completeInboundQueuedTransfer when queued
        nttManager.setQueueInboundTransfers(true);
        uint256 balanceBefore = token.balanceOf(creator);
        bytes memory okVm = wormhole.encodeMockVm(SOLANA_CHAIN_ID, TRUSTED_EMITTER, 32, payload, true);
        bytes32 expectedVaaHash = keccak256(abi.encode(SOLANA_CHAIN_ID, TRUSTED_EMITTER, uint64(32), payload));

        vm.expectEmit(true, true, true, true, address(gateway));
        emit WormholeArkheRoyaltyGateway.WormholeRoyaltySettled(
            expectedVaaHash, WORK_ID, PROVENANCE_HASH, SOLANA_CHAIN_ID, TRUSTED_EMITTER, 32, amount, creator, relayer
        );

        vm.prank(relayer);
        gateway.verifyAndCompleteSettlement(okVm, WORK_ID, PROVENANCE_HASH);
        assertEq(token.balanceOf(creator), balanceBefore + amount);
        nttManager.setQueueInboundTransfers(false);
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
        bytes memory jsonPayload = bytes('{"work_id":"arkhe:work:ntt-001","amount_minor_units":5000000000}');
        vm.expectRevert(
            abi.encodeWithSelector(
                WormholeArkheRoyaltyGateway.InvalidNttPayload.selector, "invalid ARKHE_NTT_PAYLOAD_V1 length"
            )
        );
        gateway.decodeNttPayload(jsonPayload);
    }
}
