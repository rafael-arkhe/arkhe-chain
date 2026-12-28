// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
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
    uint256 private constant ATTESTER_PRIVATE_KEY = 0xA11CE;
    uint256 private constant SECOND_ATTESTER_PRIVATE_KEY = 0xB0B;
    uint256 private constant ROGUE_PRIVATE_KEY = 0xBAD;

    address private attester;
    address private secondAttester;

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
        attester = vm.addr(ATTESTER_PRIVATE_KEY);
        secondAttester = vm.addr(SECOND_ATTESTER_PRIVATE_KEY);
        usdc = new MockERC20("USD Coin", "USDC", 6);
        tokenMessenger = new MockTokenMessenger();
        messageTransmitter = new MockMessageTransmitter(address(usdc), attester);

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

    function _signAttestation(bytes memory cctpMessage) internal pure returns (bytes memory) {
        return _signWithKey(ATTESTER_PRIVATE_KEY, cctpMessage);
    }

    function _signWithKey(uint256 privateKey, bytes memory cctpMessage) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, keccak256(cctpMessage));
        return abi.encodePacked(r, s, v);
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
            expectedSplitsHash,
            0,
            2000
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
            relayer,
            amount,
            expectedSplitsHash
        );

        vm.prank(relayer);
        gateway.completeRoyaltySettlement(
            cctpMessage,
            _signAttestation(cctpMessage),
            WORK_ID,
            PROVENANCE_HASH,
            SOLANA_DOMAIN,
            HIGH_256BIT_NONCE,
            sourceTxHash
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

        bytes memory validAttestation = _signAttestation(validMsg);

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
            validMsg, validAttestation, wrongWorkId, PROVENANCE_HASH, SOLANA_DOMAIN, HIGH_256BIT_NONCE, sourceTxHash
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
            validMsg, validAttestation, WORK_ID, wrongProv, SOLANA_DOMAIN, HIGH_256BIT_NONCE, sourceTxHash
        );

        // Mismatched sourceDomain
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                CircleArkheRoyaltyGateway.CctpSourceDomainMismatch.selector, uint32(6), SOLANA_DOMAIN
            )
        );
        gateway.completeRoyaltySettlement(
            validMsg, validAttestation, WORK_ID, PROVENANCE_HASH, 6, HIGH_256BIT_NONCE, sourceTxHash
        );

        // Mismatched bytes32 sourceNonce
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                CircleArkheRoyaltyGateway.CctpNonceMismatch.selector, OTHER_256BIT_NONCE, HIGH_256BIT_NONCE
            )
        );
        gateway.completeRoyaltySettlement(
            validMsg, validAttestation, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, OTHER_256BIT_NONCE, sourceTxHash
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
            untrustedMsg,
            _signAttestation(untrustedMsg),
            WORK_ID,
            PROVENANCE_HASH,
            SOLANA_DOMAIN,
            OTHER_256BIT_NONCE,
            sourceTxHash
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
            hex"1234", validAttestation, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, HIGH_256BIT_NONCE, sourceTxHash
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

        bytes memory attestation = _signAttestation(cctpMessage);

        vm.prank(relayer);
        bytes32 receiptId = gateway.completeRoyaltySettlement(
            cctpMessage, attestation, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, HIGH_256BIT_NONCE, sourceTxHash
        );

        assertEq(
            receiptId,
            gateway.computeReceiptId(WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, HIGH_256BIT_NONCE, sourceTxHash)
        );

        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(CircleArkheRoyaltyGateway.ReceiptAlreadyProcessed.selector, receiptId));
        gateway.completeRoyaltySettlement(
            cctpMessage, attestation, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, HIGH_256BIT_NONCE, sourceTxHash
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
            cctpMessage,
            _signAttestation(cctpMessage),
            WORK_ID,
            PROVENANCE_HASH,
            SOLANA_DOMAIN,
            HIGH_256BIT_NONCE,
            keccak256("tx-unauth")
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

        bytes memory attestation = _signAttestation(cctpMessage);

        // Permissionless third party front-runs MessageTransmitter.receiveMessage directly.
        vm.prank(unauthorized);
        bool delivered = messageTransmitter.receiveMessage(cctpMessage, attestation);
        assertTrue(delivered);
        assertEq(usdc.balanceOf(creator), amount);

        bytes32 sourceAndNonce = keccak256(abi.encode(SOLANA_DOMAIN, frontRunNonce));
        assertEq(messageTransmitter.usedNonces(sourceAndNonce), 1);

        bytes32 expectedReceiptId =
            gateway.computeReceiptId(WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, frontRunNonce, sourceTxHash);

        // Relayer completes settlement: must NOT revert on used nonce, must NOT double-mint, and MUST record inboundReceipts.
        vm.expectEmit(true, true, true, true, address(gateway));
        emit CircleArkheRoyaltyGateway.RoyaltySettlementCompleted(
            expectedReceiptId,
            WORK_ID,
            PROVENANCE_HASH,
            SOLANA_DOMAIN,
            frontRunNonce,
            sourceTxHash,
            relayer,
            amount,
            SPLITS_HASH
        );

        vm.prank(relayer);
        bytes32 receiptId = gateway.completeRoyaltySettlement(
            cctpMessage, attestation, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, frontRunNonce, sourceTxHash
        );

        assertEq(receiptId, expectedReceiptId);
        assertEq(usdc.balanceOf(creator), amount);
        assertTrue(gateway.processedReceipts(receiptId));
        assertTrue(gateway.processedNonces(sourceAndNonce));

        (
            bytes32 storedReceiptId,
            bytes32 storedWorkId,
            bytes32 storedProvenanceHash,,,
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
            cctpMessage, attestation, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, frontRunNonce, sourceTxHash
        );
    }

    function test_completeRoyaltySettlement_reverts_on_forged_attestation_when_nonce_already_used() public {
        uint256 amount = 2_000_000;
        bytes32 usedNonce = keccak256("circle-cctp-v2-used-nonce");
        bytes32 sourceTxHash = keccak256("solana-burn-used-nonce-tx");
        bytes memory realMessage = _buildCctpV2Message(
            SOLANA_DOMAIN, usedNonce, creator, amount, TRUSTED_REMOTE_GATEWAY, WORK_ID, PROVENANCE_HASH, SPLITS_HASH
        );
        bytes memory realAttestation = _signAttestation(realMessage);

        // Permissionless third party delivers the real CCTP message first, marking usedNonces != 0.
        vm.prank(unauthorized);
        assertTrue(messageTransmitter.receiveMessage(realMessage, realAttestation));
        bytes32 sourceAndNonce = keccak256(abi.encode(SOLANA_DOMAIN, usedNonce));
        assertEq(messageTransmitter.usedNonces(sourceAndNonce), 1);

        // 1. Garbage / malformed attestation length must revert.
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                CircleArkheRoyaltyGateway.InvalidCctpAttestation.selector, "invalid attestation length"
            )
        );
        gateway.completeRoyaltySettlement(
            realMessage, hex"deadbeef", WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, usedNonce, sourceTxHash
        );

        // 2. Signature from an unauthorized (non-attester) key must revert.
        bytes memory rogueAttestation = _signWithKey(ROGUE_PRIVATE_KEY, realMessage);
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                CircleArkheRoyaltyGateway.InvalidCctpAttestation.selector, "signer is not an enabled attester"
            )
        );
        gateway.completeRoyaltySettlement(
            realMessage, rogueAttestation, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, usedNonce, sourceTxHash
        );

        // 3. Forged cctpMessage (different workId/provenanceHash) reusing the real attestation for the same nonce must revert.
        bytes32 forgedWorkId = keccak256("arkhe:work:forged");
        bytes32 forgedProvenance = keccak256("arkhe:provenance:forged");
        bytes memory forgedMessage = _buildCctpV2Message(
            SOLANA_DOMAIN,
            usedNonce,
            creator,
            amount,
            TRUSTED_REMOTE_GATEWAY,
            forgedWorkId,
            forgedProvenance,
            SPLITS_HASH
        );
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                CircleArkheRoyaltyGateway.InvalidCctpAttestation.selector, "signer is not an enabled attester"
            )
        );
        gateway.completeRoyaltySettlement(
            forgedMessage, realAttestation, forgedWorkId, forgedProvenance, SOLANA_DOMAIN, usedNonce, sourceTxHash
        );

        // 4. Duplicate attester signature in a 2-of-2 quorum must revert.
        messageTransmitter.setEnabledAttester(secondAttester, true);
        messageTransmitter.setSignatureThreshold(2);
        bytes memory duplicateQuorumAttestation = abi.encodePacked(realAttestation, realAttestation);
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                CircleArkheRoyaltyGateway.InvalidCctpAttestation.selector, "attesters not strictly increasing"
            )
        );
        gateway.completeRoyaltySettlement(
            realMessage, duplicateQuorumAttestation, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, usedNonce, sourceTxHash
        );

        // 5. Zero signature threshold must fail closed.
        messageTransmitter.setSignatureThreshold(0);
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(
                CircleArkheRoyaltyGateway.InvalidCctpAttestation.selector, "signature threshold is zero"
            )
        );
        gateway.completeRoyaltySettlement(
            realMessage, realAttestation, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, usedNonce, sourceTxHash
        );

        // Nonce was never recorded as processed because every forged/invalid attempt reverted.
        assertFalse(gateway.processedNonces(sourceAndNonce));
    }

    function test_completeRoyaltySettlement_rejects_duplicate_nonce_with_different_sourceTxHash() public {
        uint256 amount = 1_250_000;
        bytes32 sharedNonce = keccak256("circle-cctp-v2-single-transfer-nonce");
        bytes32 firstSourceTxHash = keccak256("solana-tx-hash-1");
        bytes32 secondSourceTxHash = keccak256("solana-tx-hash-2");
        bytes memory cctpMessage = _buildCctpV2Message(
            SOLANA_DOMAIN, sharedNonce, creator, amount, TRUSTED_REMOTE_GATEWAY, WORK_ID, PROVENANCE_HASH, SPLITS_HASH
        );
        bytes memory attestation = _signAttestation(cctpMessage);
        bytes32 sourceAndNonce = keccak256(abi.encode(SOLANA_DOMAIN, sharedNonce));

        vm.prank(relayer);
        bytes32 firstReceiptId = gateway.completeRoyaltySettlement(
            cctpMessage, attestation, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, sharedNonce, firstSourceTxHash
        );

        assertTrue(gateway.processedReceipts(firstReceiptId));
        assertTrue(gateway.processedNonces(sourceAndNonce));
        assertEq(usdc.balanceOf(creator), amount);

        // Re-submitting the exact same CCTP transfer with a different unattested sourceTxHash must revert.
        bytes32 secondReceiptId =
            gateway.computeReceiptId(WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, sharedNonce, secondSourceTxHash);
        assertTrue(secondReceiptId != firstReceiptId);

        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(CircleArkheRoyaltyGateway.NonceAlreadyProcessed.selector, sourceAndNonce)
        );
        gateway.completeRoyaltySettlement(
            cctpMessage, attestation, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, sharedNonce, secondSourceTxHash
        );

        assertFalse(gateway.processedReceipts(secondReceiptId));
        (,,,,,,,,, uint64 secondSettledAt) = gateway.inboundReceipts(secondReceiptId);
        assertEq(secondSettledAt, 0);
        assertEq(usdc.balanceOf(creator), amount);
    }

    function testRoyaltySettlementCompletedEventIncludesAmountAndSplitsHash() public {
        uint256 amount = 4_250_000;
        bytes32 customSplitsHash = keccak256("arkhe:splits:reconciliation:001");
        bytes32 reconciliationNonce = keccak256("circle-cctp-v2-reconciliation-nonce");
        bytes32 sourceTxHash = keccak256("solana-burn-reconciliation-tx");

        bytes memory cctpMessage = _buildCctpV2Message(
            SOLANA_DOMAIN,
            reconciliationNonce,
            creator,
            amount,
            TRUSTED_REMOTE_GATEWAY,
            WORK_ID,
            PROVENANCE_HASH,
            customSplitsHash
        );
        bytes memory attestation = _signAttestation(cctpMessage);

        bytes32 expectedReceiptId =
            gateway.computeReceiptId(WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, reconciliationNonce, sourceTxHash);

        vm.expectEmit(true, true, true, true, address(gateway));
        emit CircleArkheRoyaltyGateway.RoyaltySettlementCompleted(
            expectedReceiptId,
            WORK_ID,
            PROVENANCE_HASH,
            SOLANA_DOMAIN,
            reconciliationNonce,
            sourceTxHash,
            relayer,
            amount,
            customSplitsHash
        );

        vm.prank(relayer);
        bytes32 receiptId = gateway.completeRoyaltySettlement(
            cctpMessage, attestation, WORK_ID, PROVENANCE_HASH, SOLANA_DOMAIN, reconciliationNonce, sourceTxHash
        );

        assertEq(receiptId, expectedReceiptId);
        assertEq(usdc.balanceOf(creator), amount);

        (
            bytes32 storedReceiptId,
            bytes32 storedWorkId,
            bytes32 storedProvenanceHash,
            uint256 storedAmount,
            bytes32 storedSplitsHash,
            bytes32 storedSourceTxHash,
            uint32 storedSourceDomain,
            bytes32 storedSourceNonce,
            address storedRelayer,
            uint64 settledAt
        ) = gateway.inboundReceipts(receiptId);
        assertEq(storedReceiptId, expectedReceiptId);
        assertEq(storedWorkId, WORK_ID);
        assertEq(storedProvenanceHash, PROVENANCE_HASH);
        assertEq(storedAmount, amount);
        assertEq(storedSplitsHash, customSplitsHash);
        assertEq(storedSourceTxHash, sourceTxHash);
        assertEq(storedSourceDomain, SOLANA_DOMAIN);
        assertEq(storedSourceNonce, reconciliationNonce);
        assertEq(storedRelayer, relayer);
        assertGt(settledAt, 0);
    }

    function testTreasuryRoleUpdatesFeeAndFinalityWithinBounds() public {
        address treasury = makeAddr("treasury");
        bytes32 treasuryRole = gateway.TREASURY_ROLE();
        uint256 maxAllowedFee = gateway.MAX_DEFAULT_CCTP_FEE();
        uint32 minThreshold = gateway.MIN_CCTP_FINALITY_THRESHOLD();
        uint32 maxThreshold = gateway.MAX_CCTP_FINALITY_THRESHOLD();

        vm.prank(admin);
        gateway.grantRole(treasuryRole, treasury);

        // Unauthorized callers (non-TREASURY_ROLE) must revert.
        vm.prank(unauthorized);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, unauthorized, treasuryRole)
        );
        gateway.setDefaultFeePolicy(500_000, 1000);

        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, relayer, treasuryRole)
        );
        gateway.setDefaultFeePolicy(500_000, 1000);

        // Fee above immutable cap must revert.
        vm.prank(treasury);
        vm.expectRevert(
            abi.encodeWithSelector(
                CircleArkheRoyaltyGateway.MaxFeeExceedsCap.selector, maxAllowedFee + 1, maxAllowedFee
            )
        );
        gateway.setDefaultFeePolicy(maxAllowedFee + 1, 2000);

        // Finality threshold below CCTP V2 minimum (1000) must revert.
        vm.prank(treasury);
        vm.expectRevert(
            abi.encodeWithSelector(
                CircleArkheRoyaltyGateway.InvalidFinalityThreshold.selector,
                minThreshold - 1,
                minThreshold,
                maxThreshold
            )
        );
        gateway.setDefaultFeePolicy(0, minThreshold - 1);

        // Finality threshold above CCTP V2 maximum (2000) must revert.
        vm.prank(treasury);
        vm.expectRevert(
            abi.encodeWithSelector(
                CircleArkheRoyaltyGateway.InvalidFinalityThreshold.selector,
                maxThreshold + 1,
                minThreshold,
                maxThreshold
            )
        );
        gateway.setDefaultFeePolicy(0, maxThreshold + 1);

        // Valid update by TREASURY_ROLE updates state, emits event, and propagates to outbound burns.
        uint256 updatedMaxFee = 250_000;
        uint32 updatedMinFinality = 1000;
        vm.expectEmit(false, false, false, true, address(gateway));
        emit CircleArkheRoyaltyGateway.TreasuryParametersUpdated(0, updatedMaxFee, 2000, updatedMinFinality);

        vm.prank(treasury);
        gateway.setDefaultFeePolicy(updatedMaxFee, updatedMinFinality);

        assertEq(gateway.defaultMaxFee(), updatedMaxFee);
        assertEq(gateway.defaultMinFinalityThreshold(), updatedMinFinality);

        CircleArkheRoyaltyGateway.RoyaltySplit[] memory splits = new CircleArkheRoyaltyGateway.RoyaltySplit[](1);
        splits[0] = CircleArkheRoyaltyGateway.RoyaltySplit({recipient: MINT_RECIPIENT, bps: 10_000});

        vm.prank(licensee);
        gateway.settleRoyaltyViaCCTP(
            WORK_ID,
            PROVENANCE_HASH,
            5_000_000,
            SOLANA_DOMAIN,
            MINT_RECIPIENT,
            DEST_CALLER,
            splits,
            keccak256("treasury-policy-nonce")
        );

        assertEq(tokenMessenger.lastMaxFee(), updatedMaxFee);
        assertEq(tokenMessenger.lastMinFinalityThreshold(), updatedMinFinality);

        // Upper boundary values (exact cap and max finality) are accepted.
        vm.expectEmit(false, false, false, true, address(gateway));
        emit CircleArkheRoyaltyGateway.TreasuryParametersUpdated(
            updatedMaxFee, maxAllowedFee, updatedMinFinality, maxThreshold
        );

        vm.prank(treasury);
        gateway.setDefaultFeePolicy(maxAllowedFee, maxThreshold);

        assertEq(gateway.defaultMaxFee(), maxAllowedFee);
        assertEq(gateway.defaultMinFinalityThreshold(), maxThreshold);
    }

    function testInboundReceiptRecordsAmountAndSplitsHashForReconciliation() public {
        CircleArkheRoyaltyGateway.RoyaltySplit[] memory splits = new CircleArkheRoyaltyGateway.RoyaltySplit[](2);
        splits[0] = CircleArkheRoyaltyGateway.RoyaltySplit({recipient: MINT_RECIPIENT, bps: 7000});
        splits[1] = CircleArkheRoyaltyGateway.RoyaltySplit({recipient: DEST_CALLER, bps: 3000});

        uint256 settledAmount = 4_250_000;
        bytes32 clientNonce = keccak256("reconcile-nonce-001");

        vm.prank(licensee);
        bytes32 settlementId = gateway.settleRoyaltyViaCCTP(
            WORK_ID, PROVENANCE_HASH, settledAmount, SOLANA_DOMAIN, MINT_RECIPIENT, DEST_CALLER, splits, clientNonce
        );

        (
            ,
            bytes32 outboundWorkId,
            bytes32 outboundProvenanceHash,,
            uint256 outboundAmount,,,,,
            bytes32 outboundSplitsHash,,,
        ) = gateway.settlements(settlementId);

        assertEq(outboundAmount, settledAmount);
        assertEq(outboundSplitsHash, keccak256(abi.encode(splits)));

        bytes32 inboundNonce = keccak256("circle-cctp-v2-reconcile-nonce");
        bytes32 sourceTxHash = keccak256("origin-burn-tx-reconcile");
        bytes memory cctpMessage = _buildCctpV2Message(
            SOLANA_DOMAIN,
            inboundNonce,
            creator,
            outboundAmount,
            TRUSTED_REMOTE_GATEWAY,
            outboundWorkId,
            outboundProvenanceHash,
            outboundSplitsHash
        );

        vm.prank(relayer);
        bytes32 receiptId = gateway.completeRoyaltySettlement(
            cctpMessage,
            _signAttestation(cctpMessage),
            outboundWorkId,
            outboundProvenanceHash,
            SOLANA_DOMAIN,
            inboundNonce,
            sourceTxHash
        );

        (
            bytes32 storedReceiptId,
            bytes32 storedWorkId,
            bytes32 storedProvenanceHash,
            uint256 storedAmount,
            bytes32 storedSplitsHash,
            bytes32 storedSourceTxHash,
            uint32 storedSourceDomain,
            bytes32 storedSourceNonce,
            address storedRelayer,
            uint64 settledAt
        ) = gateway.inboundReceipts(receiptId);

        assertEq(storedReceiptId, receiptId);
        assertEq(storedWorkId, outboundWorkId);
        assertEq(storedProvenanceHash, outboundProvenanceHash);
        assertEq(storedAmount, outboundAmount);
        assertEq(storedSplitsHash, outboundSplitsHash);
        assertEq(storedSourceTxHash, sourceTxHash);
        assertEq(storedSourceDomain, SOLANA_DOMAIN);
        assertEq(storedSourceNonce, inboundNonce);
        assertEq(storedRelayer, relayer);
        assertGt(settledAt, 0);
    }

    function testCctpCapsEffectiveMaxFeeByBpsAndPersistsFeeSnapshot() public {
        address treasury = makeAddr("treasury");
        bytes32 treasuryRole = gateway.TREASURY_ROLE();
        uint16 bpsCap = gateway.MAX_FEE_BPS_CAP();

        vm.prank(admin);
        gateway.grantRole(treasuryRole, treasury);

        // Unauthorized caller cannot update defaultMaxFeeBps.
        vm.prank(unauthorized);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, unauthorized, treasuryRole)
        );
        gateway.setDefaultMaxFeeBps(100);

        // Updating defaultMaxFeeBps above immutable cap (500 bps = 5%) must revert.
        vm.prank(treasury);
        vm.expectRevert(
            abi.encodeWithSelector(CircleArkheRoyaltyGateway.MaxFeeBpsExceedsCap.selector, bpsCap + 1, bpsCap)
        );
        gateway.setDefaultMaxFeeBps(bpsCap + 1);

        // Configure defaultMaxFee = 10 USDC (exceeds the 5 USDC principal) and fast finality (1000).
        uint256 configuredMaxFee = 10_000_000;
        uint32 initialFinalityThreshold = 1000;
        vm.prank(treasury);
        gateway.setDefaultFeePolicy(configuredMaxFee, initialFinalityThreshold);

        CircleArkheRoyaltyGateway.RoyaltySplit[] memory splits = new CircleArkheRoyaltyGateway.RoyaltySplit[](1);
        splits[0] = CircleArkheRoyaltyGateway.RoyaltySplit({recipient: MINT_RECIPIENT, bps: 10_000});
        bytes32 expectedSplitsHash = keccak256(abi.encode(splits));
        bytes memory expectedHookData = gateway.encodeHookData(WORK_ID, PROVENANCE_HASH, expectedSplitsHash);

        uint256 amount = 5_000_000; // 5 USDC
        uint256 expectedEffectiveMaxFee = (amount * bpsCap) / gateway.TOTAL_BPS(); // 250_000 (5% of 5 USDC)
        assertLt(expectedEffectiveMaxFee, amount);

        bytes32 firstNonce = keccak256("fee-cap-snapshot-nonce-1");
        bytes32 expectedSettlementId = gateway.computeSettlementId(
            block.chainid, licensee, WORK_ID, PROVENANCE_HASH, amount, SOLANA_DOMAIN, MINT_RECIPIENT, firstNonce
        );

        vm.expectEmit(false, false, false, true, address(tokenMessenger));
        emit MockTokenMessenger.BurnDepositedWithHook(
            amount,
            SOLANA_DOMAIN,
            MINT_RECIPIENT,
            DEST_CALLER,
            expectedEffectiveMaxFee,
            initialFinalityThreshold,
            expectedHookData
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
            firstNonce,
            expectedSplitsHash,
            expectedEffectiveMaxFee,
            initialFinalityThreshold
        );

        vm.prank(licensee);
        bytes32 settlementId = gateway.settleRoyaltyViaCCTP(
            WORK_ID, PROVENANCE_HASH, amount, SOLANA_DOMAIN, MINT_RECIPIENT, DEST_CALLER, splits, firstNonce
        );

        assertEq(settlementId, expectedSettlementId);
        assertEq(tokenMessenger.lastMaxFee(), expectedEffectiveMaxFee);
        assertLt(tokenMessenger.lastMaxFee(), amount);
        assertEq(tokenMessenger.lastMinFinalityThreshold(), initialFinalityThreshold);

        // Mutate treasury fee policy and bps cap after settlement.
        vm.startPrank(treasury);
        gateway.setDefaultFeePolicy(1_000_000, 2000);
        vm.expectEmit(false, false, false, true, address(gateway));
        emit CircleArkheRoyaltyGateway.DefaultMaxFeeBpsUpdated(bpsCap, 100);
        gateway.setDefaultMaxFeeBps(100);
        vm.stopPrank();

        assertEq(gateway.defaultMaxFeeBps(), 100);

        // Historical settlement record MUST preserve the original effectiveMaxFee and minFinalityThreshold snapshot.
        (,,,,,,,,,, uint256 recordedMaxFee, uint32 recordedMinFinalityThreshold, uint64 recordedTimestamp) =
            gateway.settlements(settlementId);
        assertEq(recordedMaxFee, expectedEffectiveMaxFee);
        assertEq(recordedMinFinalityThreshold, initialFinalityThreshold);
        assertGt(recordedTimestamp, 0);

        // Subsequent settlement reflects the tighter 100 bps (1%) cap and updated finality threshold (2000).
        uint256 secondExpectedMaxFee = (amount * 100) / gateway.TOTAL_BPS(); // 50_000 (1% of 5 USDC)
        vm.prank(licensee);
        bytes32 secondSettlementId = gateway.settleRoyaltyViaCCTP(
            WORK_ID,
            PROVENANCE_HASH,
            amount,
            SOLANA_DOMAIN,
            MINT_RECIPIENT,
            DEST_CALLER,
            splits,
            keccak256("fee-cap-snapshot-nonce-2")
        );

        assertEq(tokenMessenger.lastMaxFee(), secondExpectedMaxFee);
        assertEq(tokenMessenger.lastMinFinalityThreshold(), 2000);
        (,,,,,,,,,, uint256 secondRecordedMaxFee, uint32 secondRecordedMinFinality,) =
            gateway.settlements(secondSettlementId);
        assertEq(secondRecordedMaxFee, secondExpectedMaxFee);
        assertEq(secondRecordedMinFinality, 2000);
    }
}
