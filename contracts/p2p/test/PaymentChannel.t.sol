// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ArkheZkVerifier} from "../ArkheZkVerifier.sol";
import {PaymentChannel} from "../PaymentChannel.sol";
import {ZkTestHelper} from "./ZkTestHelper.sol";

interface VmChannelExt {
    function chainId(uint256 newChainId) external;
    function etch(address target, bytes calldata newRuntimeBytecode) external;
}

contract PaymentChannelTest is ZkTestHelper {
    ArkheZkVerifier internal verifier;
    PaymentChannel internal channelContract;

    address internal governance = address(0x6001);
    address internal sender = address(0xA11CE);
    address internal worker = address(0xB0B);

    bytes32 internal settlementVKey;
    bytes32 internal senderPubkeyHash = keccak256("blake3-mldsa65-sender-pubkey");
    uint256 internal constant CHALLENGE_PERIOD = 2 hours;

    function setUp() public {
        settlementVKey = _vkey("mldsa65-streaming-settlement-v1");
        verifier = new ArkheZkVerifier(governance, _testVerifyingKey());
        channelContract = new PaymentChannel(verifier, settlementVKey, governance, CHALLENGE_PERIOD);
        vm.deal(sender, 10 ether);
    }

    function _encodeSettlementPV(bytes32 channelId, bytes32 pubkeyHash, uint256 cumulativeAmount, uint64 nonce)
        internal
        view
        returns (bytes memory)
    {
        return abi.encode(
            PaymentChannel.SettlementPublicValues({
                workloadId: channelContract.SETTLEMENT_WORKLOAD_ID(),
                abiVersion: channelContract.ZKVM_JOURNAL_ABI_VERSION(),
                chainId: block.chainid,
                verifyingContract: address(channelContract),
                channelId: channelId,
                senderPubkeyHash: pubkeyHash,
                cumulativeAmount: cumulativeAmount,
                nonce: nonce
            })
        );
    }

    function testCollisionSafeChannelIdsInSameBlock() public {
        vm.startPrank(sender);
        bytes32 id1 = channelContract.openChannel{value: 1 ether}(worker, senderPubkeyHash);
        bytes32 id2 = channelContract.openChannel{value: 1 ether}(worker, senderPubkeyHash);
        vm.stopPrank();

        require(id1 != id2, "channelIds must not collide in the same block");
    }

    function testSettleWithMlDsa65SnarkProofAndGasUnderLimit() public {
        vm.prank(sender);
        bytes32 channelId = channelContract.openChannel{value: 2 ether}(worker, senderPubkeyHash);

        bytes memory pv = _encodeSettlementPV(channelId, senderPubkeyHash, 0.75 ether, 5);
        bytes memory proof = _makeGroth16Proof(settlementVKey, pv);

        uint256 gasBefore = gasleft();
        vm.prank(worker);
        channelContract.settleWithProof(channelId, pv, proof);
        uint256 gasUsed = gasBefore - gasleft();

        require(gasUsed < 350_000, "settleWithProof gas must stay under 350k");
        (,,,, uint256 settledAmount, uint64 nonce,,,) = channelContract.channels(channelId);
        require(settledAmount == 0.75 ether, "settled amount mismatch");
        require(nonce == 5, "nonce mismatch");
    }

    function testRejectsForgedProofWrongPubkeyAndStaleNonce() public {
        vm.prank(sender);
        bytes32 channelId = channelContract.openChannel{value: 2 ether}(worker, senderPubkeyHash);

        // Wrong senderPubkeyHash
        bytes memory wrongKeyPv = _encodeSettlementPV(channelId, keccak256("other-key"), 0.5 ether, 1);
        bytes memory wrongKeyProof = _makeGroth16Proof(settlementVKey, wrongKeyPv);
        vm.expectRevert(PaymentChannel.SenderPubkeyHashMismatch.selector);
        channelContract.settleWithProof(channelId, wrongKeyPv, wrongKeyProof);

        // Forged proof
        bytes memory validPv = _encodeSettlementPV(channelId, senderPubkeyHash, 0.5 ether, 2);
        bytes memory forgedProof = _makeGroth16Proof(_vkey("forged-vkey"), validPv);
        vm.expectRevert(PaymentChannel.InvalidProof.selector);
        channelContract.settleWithProof(channelId, validPv, forgedProof);

        // Valid settlement at nonce 2
        bytes memory validProof = _makeGroth16Proof(settlementVKey, validPv);
        channelContract.settleWithProof(channelId, validPv, validProof);

        // Stale nonce 2 must revert
        vm.expectRevert(PaymentChannel.StaleNonce.selector);
        channelContract.settleWithProof(channelId, validPv, validProof);
    }

    function testTwoPhaseCloseBlocksUnilateralDrainAndPaysViaPullWithdrawals() public {
        uint256 bond = channelContract.CLOSE_BOND();
        vm.prank(sender);
        bytes32 channelId = channelContract.openChannel{value: 2 ether}(worker, senderPubkeyHash);

        // Sender tries to initiate unilateral close before worker settles
        vm.prank(sender);
        channelContract.initiateClose{value: bond}(channelId);

        // Immediate finalizeClose is blocked during challenge period
        vm.prank(sender);
        vm.expectRevert(PaymentChannel.ChallengePeriodNotElapsed.selector);
        channelContract.finalizeClose(channelId);

        // Worker disputes during challenge window by submitting valid ML-DSA-65 SNARK proof
        bytes memory disputePv = _encodeSettlementPV(channelId, senderPubkeyHash, 1.4 ether, 12);
        bytes memory disputeProof = _makeGroth16Proof(settlementVKey, disputePv);
        vm.prank(worker);
        channelContract.settleWithProof(channelId, disputePv, disputeProof);

        // Advance past challenge period and finalize
        vm.warp(block.timestamp + CHALLENGE_PERIOD);
        channelContract.finalizeClose(channelId);

        require(channelContract.pendingWithdrawals(worker) == 1.4 ether + bond, "worker pending payout");
        require(channelContract.pendingWithdrawals(sender) == 0.6 ether, "sender pending refund");

        uint256 workerBalBefore = worker.balance;
        vm.prank(worker);
        channelContract.withdraw();
        require(worker.balance == workerBalBefore + 1.4 ether + bond, "worker received payout");
        require(channelContract.pendingWithdrawals(worker) == 0, "worker balance cleared");

        uint256 senderBalBefore = sender.balance;
        vm.prank(sender);
        channelContract.withdraw();
        require(sender.balance == senderBalBefore + 0.6 ether, "sender received refund");
        require(channelContract.pendingWithdrawals(sender) == 0, "sender balance cleared");
    }

    function testCrossLanguageChannelIdParityWithRustSdk() public {
        // Vetor determinístico compartilhado com
        // `arkhe_hyperspace_sdk::payment::tests::test_channel_id_matches_payment_channel_sol_and_rejects_unknown_fields`.
        uint256 expectedChainId = 31337;
        address verifyingContract = address(0x5000);
        bytes32 expectedPubkeyHash = 0x55a8a6589ee7ac606fd26724f10c0f1f5f3d6b1d119c56f0a54a40f287713fe0;
        bytes32 expectedChannelId = 0x1b935520266a8053b4e08fc7502d71b1183732d0edde17d5465c9a4e4e7ce564;

        bytes32 directAbiHash =
            keccak256(abi.encode(expectedChainId, verifyingContract, sender, worker, expectedPubkeyHash, uint256(1)));
        require(directAbiHash == expectedChannelId, "ABI channelId diverged from Rust SDK vector");

        // Layout legado de 160 bytes não deve coincidir com o vetor canônico de 192 bytes
        bytes32 legacyVector = keccak256(abi.encode(verifyingContract, expectedChainId, sender, worker, uint256(1)));
        require(legacyVector != expectedChannelId, "legacy 160-byte layout must not match");

        VmChannelExt vmExt = VmChannelExt(address(vm));
        vmExt.chainId(expectedChainId);
        vmExt.etch(verifyingContract, address(channelContract).code);

        vm.prank(sender);
        bytes32 onChainChannelId =
            PaymentChannel(verifyingContract).openChannel{value: 1 ether}(worker, expectedPubkeyHash);
        require(onChainChannelId == expectedChannelId, "openChannel channelId diverged from Rust SDK vector");
    }

    function testUpdateChallengePeriodRejectsExcessiveLockup() public {
        uint256 maxPeriod = channelContract.MAX_CHALLENGE_PERIOD();
        uint256 minPeriod = channelContract.MIN_CHALLENGE_PERIOD();

        vm.startPrank(governance);
        vm.expectRevert(PaymentChannel.ChallengePeriodOutOfBounds.selector);
        channelContract.updateChallengePeriod(365 days);

        vm.expectRevert(PaymentChannel.ChallengePeriodOutOfBounds.selector);
        channelContract.updateChallengePeriod(maxPeriod + 1);

        vm.expectRevert(PaymentChannel.ChallengePeriodOutOfBounds.selector);
        channelContract.updateChallengePeriod(minPeriod - 1);

        vm.expectRevert(PaymentChannel.ChallengePeriodOutOfBounds.selector);
        new PaymentChannel(verifier, settlementVKey, governance, maxPeriod + 1);

        channelContract.updateChallengePeriod(maxPeriod);
        require(channelContract.challengePeriod() == maxPeriod, "challengePeriod should accept MAX_CHALLENGE_PERIOD");

        channelContract.updateChallengePeriod(minPeriod);
        require(channelContract.challengePeriod() == minPeriod, "challengePeriod should accept MIN_CHALLENGE_PERIOD");
        vm.stopPrank();
    }

    function testCooperativeCloseSettlesInstantlyWithoutChallengeWait() public {
        vm.prank(sender);
        bytes32 channelId = channelContract.openChannel{value: 2 ether}(worker, senderPubkeyHash);

        uint256 tsBefore = block.timestamp;
        vm.prank(sender);
        channelContract.cooperativeClose(channelId, 1.25 ether);

        vm.prank(worker);
        channelContract.cooperativeClose(channelId, 1.25 ether);
        require(block.timestamp == tsBefore, "cooperative close must settle without waiting");

        (,,,,,,,, bool closed) = channelContract.channels(channelId);
        require(closed, "channel must be immediately closed");
        require(channelContract.pendingWithdrawals(worker) == 1.25 ether, "worker pending payout");
        require(channelContract.pendingWithdrawals(sender) == 0.75 ether, "sender pending refund");

        uint256 workerBalBefore = worker.balance;
        vm.prank(worker);
        channelContract.withdraw();
        require(worker.balance == workerBalBefore + 1.25 ether, "worker received cooperative payout");

        uint256 senderBalBefore = sender.balance;
        vm.prank(sender);
        channelContract.withdraw();
        require(sender.balance == senderBalBefore + 0.75 ether, "sender received cooperative refund");
    }

    function testUnilateralGriefingForfeitsCloseBondToWorker() public {
        uint256 bond = channelContract.CLOSE_BOND();

        // Uncontested unilateral close refunds closeBond to sender
        vm.prank(sender);
        bytes32 uncontestedId = channelContract.openChannel{value: 1 ether}(worker, senderPubkeyHash);

        vm.prank(sender);
        vm.expectRevert(PaymentChannel.InsufficientCloseBond.selector);
        channelContract.initiateClose(uncontestedId);

        vm.prank(sender);
        channelContract.initiateClose{value: bond}(uncontestedId);

        vm.warp(block.timestamp + CHALLENGE_PERIOD);
        channelContract.finalizeClose(uncontestedId);
        require(channelContract.pendingWithdrawals(sender) == 1 ether + bond, "uncontested close must refund bond");

        vm.prank(sender);
        channelContract.withdraw();

        // Stale unilateral close contested by worker slashes closeBond to worker
        vm.prank(sender);
        bytes32 channelId = channelContract.openChannel{value: 2 ether}(worker, senderPubkeyHash);

        vm.prank(sender);
        channelContract.initiateClose{value: bond}(channelId);

        bytes memory disputePv = _encodeSettlementPV(channelId, senderPubkeyHash, 1.1 ether, 7);
        bytes memory disputeProof = _makeGroth16Proof(settlementVKey, disputePv);
        vm.prank(worker);
        channelContract.settleWithProof(channelId, disputePv, disputeProof);

        require(channelContract.pendingWithdrawals(worker) == bond, "closeBond must be slashed to worker on dispute");

        vm.warp(block.timestamp + CHALLENGE_PERIOD);
        channelContract.finalizeClose(channelId);

        require(channelContract.pendingWithdrawals(worker) == 1.1 ether + bond, "worker payout + slashed bond");
        require(channelContract.pendingWithdrawals(sender) == 0.9 ether, "sender forfeits closeBond");

        uint256 workerBalBefore = worker.balance;
        vm.prank(worker);
        channelContract.withdraw();
        require(worker.balance == workerBalBefore + 1.1 ether + bond, "worker withdrew payout + bond");

        uint256 senderBalBefore = sender.balance;
        vm.prank(sender);
        channelContract.withdraw();
        require(sender.balance == senderBalBefore + 0.9 ether, "sender withdrew remaining deposit only");
    }
}
