// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ArkheRoyaltyGateway as CircleArkheRoyaltyGateway} from "../src/circle-gateway/ArkheRoyaltyGateway.sol";
import {MockERC20, MockMessageTransmitter, MockTokenMessenger} from "./mocks/BridgeMocks.sol";

contract CircleGatewayTest is Test {
    uint32 private constant SOLANA_DOMAIN = 5;
    uint32 private constant EVM_DOMAIN = 0;

    bytes32 private constant WORK_ID = keccak256("arkhe:work:001");
    bytes32 private constant PROVENANCE_HASH = keccak256("arkhe:provenance:blake3:001");
    bytes32 private constant SPLITS_HASH = keccak256("arkhe:splits:001");
    bytes32 private constant ARKHE_CCTP_HOOK_TAG = keccak256("ARKHE_CCTP_HOOK_V1");
    bytes32 private constant MINT_RECIPIENT =
        bytes32(uint256(uint160(address(0x1111111111111111111111111111111111111111))));
    bytes32 private constant DEST_CALLER =
        bytes32(uint256(uint160(address(0x2222222222222222222222222222222222222222))));
    bytes32 private constant TRUSTED_REMOTE_GATEWAY =
        bytes32(uint256(uint160(address(0x7777777777777777777777777777777777777777))));
    /// @notice Full 256-bit Circle Iris CCTP V2 nonce strictly greater than type(uint64).max.
    bytes32 private constant HIGH_256BIT_NONCE = bytes32(uint256(type(uint64).max) + 0x1_0000_0001);
    bytes32 private constant OTHER_256BIT_NONCE = keccak256("circle-iris-v2-nonce-other");
    bytes private constant ATTESTATION = bytes("circle-iris-valid-attestation-v1");
    bytes32 private constant ATTESTATION_HASH = keccak256(ATTESTATION);

    address private admin = makeAddr("admin");
    address private licensee = makeAddr("licensee");
    address private relayer = makeAddr("relayer");
    address private unauthorized = makeAddr("unauthorized");
    address private creator = makeAddr("creator");

    MockERC20 private usdc;
    MockTokenMessenger private tokenMessenger;
    MockMessageTransmitter private messageTransmitter;
    CircleArkheRoyaltyGateway private gateway;

    function setUp() public {
        usdc = new MockERC20("USD Coin", "USDC", 6);
        tokenMessenger = new MockTokenMessenger();
        messageTransmitter = new MockMessageTransmitter(address(usdc), ATTESTATION_HASH);

        gateway =
            new CircleArkheRoyaltyGateway(admin, address(usdc), address(tokenMessenger), address(messageTransmitter));

        bytes32 relayerRole = gateway.RELAYER_ROLE();
        vm.startPrank(admin);
        gateway.grantRole(relayerRole, relayer);
        gateway.setTrustedRemoteGateway(SOLANA_DOMAIN, TRUSTED_REMOTE_GATEWAY);
        vm.stopPrank();

        usdc.mint(licensee, 10_000_000);
        vm.prank(licensee);
        usdc.approve(address(gateway), 10_000_000);
    }

    function _buildCctpV2Message(
        uint32 sourceDomain,
        bytes32 nonce,
        address mintRecipientAddress,
        uint256 amount,
        bytes32 messageSender,
        bytes32 workId,
        bytes32 provenanceHash,
        bytes32 splitsHash
    ) internal pure returns (bytes memory) {
        bytes memory hookData = abi.encode(ARKHE_CCTP_HOOK_TAG, workId, provenanceHash, splitsHash);
        bytes memory burnBody = abi.encodePacked(
            uint32(1), // burn version = 1
            bytes32(0), // burnToken
            bytes32(uint256(uint160(mintRecipientAddress))), // mintRecipient
            amount, // amount
            messageSender, // messageSender (remote gateway)
            uint256(0), // maxFee
            uint256(0), // feeExecuted
            uint256(0), // expirationBlock
            hookData
        );
        return abi.encodePacked(
            uint32(1), // message version = 1
            sourceDomain,
            EVM_DOMAIN,
            nonce,
            bytes32(0), // sender (TokenMessenger)
            bytes32(0), // recipient
            bytes32(0), // destinationCaller
            uint32(2000), // minFinalityThreshold
            uint32(2000), // finalityThresholdExecuted
            burnBody
        );
    }

    function testBurnsUsdcViaCctpV2HookBindsWorkIdAndSplitsAndMintsOnCompletion() public {
        CircleArkheRoyaltyGateway.RoyaltySplit[] memory splits = new CircleArkheRoyaltyGateway.RoyaltySplit[](2);
        splits[0] = CircleArkheRoyaltyGateway.RoyaltySplit({recipient: MINT_RECIPIENT, bps: 8500});
        splits[1] = CircleArkheRoyaltyGateway.RoyaltySplit({recipient: DEST_CALLER, bps: 1500});

        bytes32 expectedSplitsHash = keccak256(abi.encode(splits));
        bytes memory expectedHookData = gateway.encodeHookData(WORK_ID, PROVENANCE_HASH, expectedSplitsHash);
        bytes32 clientNonce = keccak256("nonce-001");
        uint256 amount = 2_500_000;

        bytes32 expectedSettlementId = gateway.computeSettlementId(
            block.chainid, licensee, WORK_ID, PROVENANCE_HASH, amount, SOLANA_DOMAIN, MINT_RECIPIENT, clientNonce
        );

        vm.expectEmit(false, false, false, true, address(tokenMessenger));
        emit MockTokenMessenger.BurnDepositedWithHook(
            amount, SOLANA_DOMAIN, MINT_RECIPIENT, DEST_CALLER, 0, 2000, expectedHookData
        );

        vm.expectEmit(true, true, true, true, address(gateway));
        emit CircleArkheRoyaltyGateway.RoyaltySettledViaCCTP(
            expectedSettlementId,
            WORK_ID,
            PROVENANCE_HASH,
            licensee,
            amount,
            SOLANA_DOMAIN,
            MINT_RECIPIENT,
            DEST_CALLER,
            clientNonce,
            expectedSplitsHash
        );

        vm.prank(licensee);
        bytes32 settlementId = gateway.settleRoyaltyViaCCTP(
            WORK_ID, PROVENANCE_HASH, amount, SOLANA_DOMAIN, MINT_RECIPIENT, DEST_CALLER, splits, clientNonce
        );

        assertEq(settlementId, expectedSettlementId);
        assertEq(tokenMessenger.burnCount(), 1);
        assertEq(tokenMessenger.totalBurned(), amount);
        assertEq(tokenMessenger.lastHookData(), expectedHookData);
        assertEq(usdc.balanceOf(licensee), 7_500_000);

        // Inbound completion must accept full 256-bit Iris bytes32 nonces > type(uint64).max
        bytes memory cctpMessage = _buildCctpV2Message(
            SOLANA_DOMAIN,
            HIGH_256BIT_NONCE,
            creator,
            amount,
            TRUSTED_REMOTE_GATEWAY,
            WORK_ID,
            PROVENANCE_HASH,
            expectedSplitsHash
        );
        bytes32 sourceTxHash = keccak256("evm-tx-001");

        vm.expectEmit(true, true, true, true, address(gateway));
        emit CircleArkheRoyaltyGateway.RoyaltySettlementCompleted(
            gateway.computeReceiptId(WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, HIGH_256BIT_NONCE, sourceTxHash),
            WORK_ID,
            PROVENANCE_HASH,
            SOLANA_DOMAIN,
            HIGH_256BIT_NONCE,
            sourceTxHash,
            relayer
        );

        vm.prank(relayer);
        gateway.completeRoyaltySettlement(
            cctpMessage, ATTESTATION, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, HIGH_256BIT_NONCE, sourceTxHash
        );

        assertEq(usdc.balanceOf(creator), amount);
    }

    function testRevertsCompleteRoyaltySettlementOnCalldataMismatchOrUntrustedSender() public {
        uint256 amount = 1_500_000;
        bytes32 sourceTxHash = keccak256("tx-mismatch");
        bytes memory validMsg = _buildCctpV2Message(
            SOLANA_DOMAIN,
            HIGH_256BIT_NONCE,
            creator,
            amount,
            TRUSTED_REMOTE_GATEWAY,
            WORK_ID,
            PROVENANCE_HASH,
            SPLITS_HASH
        );

        // Mismatched workId
        bytes32 wrongWorkId = keccak256("wrong-work");
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                CircleArkheRoyaltyGateway.CctpProvenanceMismatch.selector,
                wrongWorkId,
                WORK_ID,
                PROVENANCE_HASH,
                PROVENANCE_HASH
            )
        );
        gateway.completeRoyaltySettlement(
            validMsg, ATTESTATION, wrongWorkId, PROVENANCE_HASH, SOLANA_DOMAIN, HIGH_256BIT_NONCE, sourceTxHash
        );

        // Mismatched provenanceHash
        bytes32 wrongProv = keccak256("wrong-provenance");
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                CircleArkheRoyaltyGateway.CctpProvenanceMismatch.selector, WORK_ID, WORK_ID, wrongProv, PROVENANCE_HASH
            )
        );
        gateway.completeRoyaltySettlement(
            validMsg, ATTESTATION, WORK_ID, wrongProv, SOLANA_DOMAIN, HIGH_256BIT_NONCE, sourceTxHash
        );

        // Mismatched sourceDomain
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                CircleArkheRoyaltyGateway.CctpSourceDomainMismatch.selector, uint32(6), SOLANA_DOMAIN
            )
        );
        gateway.completeRoyaltySettlement(
            validMsg, ATTESTATION, WORK_ID, PROVENANCE_HASH, 6, HIGH_256BIT_NONCE, sourceTxHash
        );

        // Mismatched bytes32 sourceNonce
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                CircleArkheRoyaltyGateway.CctpNonceMismatch.selector, OTHER_256BIT_NONCE, HIGH_256BIT_NONCE
            )
        );
        gateway.completeRoyaltySettlement(
            validMsg, ATTESTATION, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, OTHER_256BIT_NONCE, sourceTxHash
        );

        // Untrusted remote gateway sender
        bytes32 untrustedSender = bytes32(uint256(uint160(address(0x9999999999999999999999999999999999999999))));
        bytes memory untrustedMsg = _buildCctpV2Message(
            SOLANA_DOMAIN, OTHER_256BIT_NONCE, creator, amount, untrustedSender, WORK_ID, PROVENANCE_HASH, SPLITS_HASH
        );
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                CircleArkheRoyaltyGateway.UntrustedRemoteGateway.selector, SOLANA_DOMAIN, untrustedSender
            )
        );
        gateway.completeRoyaltySettlement(
            untrustedMsg, ATTESTATION, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, OTHER_256BIT_NONCE, sourceTxHash
        );

        // Truncated / malformed message
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                CircleArkheRoyaltyGateway.InvalidCctpMessage.selector,
                "message shorter than CCTP V2 BurnMessage with Arkhe hook"
            )
        );
        gateway.completeRoyaltySettlement(
            hex"1234", ATTESTATION, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, HIGH_256BIT_NONCE, sourceTxHash
        );
    }

    function testEnforcesReplayProtectionForDuplicateClientNoncesAndInboundReceipts() public {
        CircleArkheRoyaltyGateway.RoyaltySplit[] memory splits = new CircleArkheRoyaltyGateway.RoyaltySplit[](1);
        splits[0] = CircleArkheRoyaltyGateway.RoyaltySplit({recipient: MINT_RECIPIENT, bps: 10_000});
        bytes32 clientNonce = keccak256("nonce-replay");

        vm.prank(licensee);
        gateway.settleRoyaltyViaCCTP(
            WORK_ID, PROVENANCE_HASH, 1_000_000, SOLANA_DOMAIN, MINT_RECIPIENT, bytes32(0), splits, clientNonce
        );

        vm.prank(licensee);
        vm.expectRevert(
            abi.encodeWithSelector(CircleArkheRoyaltyGateway.DuplicateClientNonce.selector, licensee, clientNonce)
        );
        gateway.settleRoyaltyViaCCTP(
            WORK_ID, PROVENANCE_HASH, 1_000_000, SOLANA_DOMAIN, MINT_RECIPIENT, bytes32(0), splits, clientNonce
        );

        bytes memory cctpMessage = _buildCctpV2Message(
            SOLANA_DOMAIN,
            HIGH_256BIT_NONCE,
            creator,
            1_000_000,
            TRUSTED_REMOTE_GATEWAY,
            WORK_ID,
            PROVENANCE_HASH,
            SPLITS_HASH
        );
        bytes32 sourceTxHash = keccak256("tx-replay");

        vm.prank(relayer);
        bytes32 receiptId = gateway.completeRoyaltySettlement(
            cctpMessage, ATTESTATION, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, HIGH_256BIT_NONCE, sourceTxHash
        );

        assertEq(
            receiptId,
            gateway.computeReceiptId(WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, HIGH_256BIT_NONCE, sourceTxHash)
        );

        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(CircleArkheRoyaltyGateway.ReceiptAlreadyProcessed.selector, receiptId));
        gateway.completeRoyaltySettlement(
            cctpMessage, ATTESTATION, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, HIGH_256BIT_NONCE, sourceTxHash
        );
    }

    function testRejectsUnauthorizedCallersInvalidSplitsDisallowedDomainsAndPausedState() public {
        bytes memory cctpMessage = _buildCctpV2Message(
            SOLANA_DOMAIN,
            HIGH_256BIT_NONCE,
            creator,
            1_000_000,
            TRUSTED_REMOTE_GATEWAY,
            WORK_ID,
            PROVENANCE_HASH,
            SPLITS_HASH
        );

        vm.prank(unauthorized);
        vm.expectRevert();
        gateway.completeRoyaltySettlement(
            cctpMessage, ATTESTATION, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, HIGH_256BIT_NONCE, keccak256("tx-unauth")
        );

        CircleArkheRoyaltyGateway.RoyaltySplit[] memory badSplits = new CircleArkheRoyaltyGateway.RoyaltySplit[](1);
        badSplits[0] = CircleArkheRoyaltyGateway.RoyaltySplit({recipient: MINT_RECIPIENT, bps: 9000});

        vm.prank(licensee);
        vm.expectRevert(abi.encodeWithSelector(CircleArkheRoyaltyGateway.InvalidSplitBps.selector, uint256(9000)));
        gateway.settleRoyaltyViaCCTP(
            WORK_ID,
            PROVENANCE_HASH,
            1_000_000,
            SOLANA_DOMAIN,
            MINT_RECIPIENT,
            bytes32(0),
            badSplits,
            keccak256("bad-bps")
        );

        CircleArkheRoyaltyGateway.RoyaltySplit[] memory validSplits = new CircleArkheRoyaltyGateway.RoyaltySplit[](1);
        validSplits[0] = CircleArkheRoyaltyGateway.RoyaltySplit({recipient: MINT_RECIPIENT, bps: 10_000});

        vm.prank(licensee);
        vm.expectRevert(
            abi.encodeWithSelector(CircleArkheRoyaltyGateway.DestinationDomainNotAllowed.selector, uint32(99))
        );
        gateway.settleRoyaltyViaCCTP(
            WORK_ID, PROVENANCE_HASH, 1_000_000, 99, MINT_RECIPIENT, bytes32(0), validSplits, keccak256("bad-domain")
        );

        vm.prank(admin);
        gateway.pause();

        vm.prank(licensee);
        vm.expectRevert();
        gateway.settleRoyaltyViaCCTP(
            WORK_ID,
            PROVENANCE_HASH,
            1_000_000,
            SOLANA_DOMAIN,
            MINT_RECIPIENT,
            bytes32(0),
            validSplits,
            keccak256("paused")
        );
    }

    function test_completeRoyaltySettlement_succeedsAfterPermissionlessFrontRun() public {
        uint256 amount = 3_000_000;
        bytes32 frontRunNonce = keccak256("circle-cctp-v2-frontrun-nonce");
        bytes32 sourceTxHash = keccak256("solana-burn-frontrun-tx");
        bytes memory cctpMessage = _buildCctpV2Message(
            SOLANA_DOMAIN, frontRunNonce, creator, amount, TRUSTED_REMOTE_GATEWAY, WORK_ID, PROVENANCE_HASH, SPLITS_HASH
        );

        // Permissionless third party front-runs MessageTransmitter.receiveMessage directly.
        vm.prank(unauthorized);
        bool delivered = messageTransmitter.receiveMessage(cctpMessage, ATTESTATION);
        assertTrue(delivered);
        assertEq(usdc.balanceOf(creator), amount);

        bytes32 sourceAndNonce = keccak256(abi.encode(SOLANA_DOMAIN, frontRunNonce));
        assertEq(messageTransmitter.usedNonces(sourceAndNonce), 1);

        bytes32 expectedReceiptId =
            gateway.computeReceiptId(WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, frontRunNonce, sourceTxHash);

        // Relayer completes settlement: must NOT revert on used nonce, must NOT double-mint, and MUST record inboundReceipts.
        vm.expectEmit(true, true, true, true, address(gateway));
        emit CircleArkheRoyaltyGateway.RoyaltySettlementCompleted(
            expectedReceiptId, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, frontRunNonce, sourceTxHash, relayer
        );

        vm.prank(relayer);
        bytes32 receiptId = gateway.completeRoyaltySettlement(
            cctpMessage, ATTESTATION, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, frontRunNonce, sourceTxHash
        );

        assertEq(receiptId, expectedReceiptId);
        assertEq(usdc.balanceOf(creator), amount);
        assertTrue(gateway.processedReceipts(receiptId));

        (
            bytes32 storedReceiptId,
            bytes32 storedWorkId,
            bytes32 storedProvenanceHash,
            bytes32 storedSourceTxHash,
            uint32 storedSourceDomain,
            bytes32 storedSourceNonce,
            address storedRelayer,
            uint64 settledAt
        ) = gateway.inboundReceipts(receiptId);
        assertEq(storedReceiptId, expectedReceiptId);
        assertEq(storedWorkId, WORK_ID);
        assertEq(storedProvenanceHash, PROVENANCE_HASH);
        assertEq(storedSourceTxHash, sourceTxHash);
        assertEq(storedSourceDomain, SOLANA_DOMAIN);
        assertEq(storedSourceNonce, frontRunNonce);
        assertEq(storedRelayer, relayer);
        assertGt(settledAt, 0);

        // Replay of the same receipt still reverts idempotently.
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(CircleArkheRoyaltyGateway.ReceiptAlreadyProcessed.selector, receiptId));
        gateway.completeRoyaltySettlement(
            cctpMessage, ATTESTATION, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, frontRunNonce, sourceTxHash
        );
    }
}
