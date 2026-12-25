// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ArkheZkVerifier} from "../ArkheZkVerifier.sol";
import {PaymentChannel} from "../PaymentChannel.sol";
import {ZkTestHelper} from "./ZkTestHelper.sol";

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
        vm.prank(sender);
        bytes32 channelId = channelContract.openChannel{value: 2 ether}(worker, senderPubkeyHash);

        // Sender tries to initiate unilateral close before worker settles
        vm.prank(sender);
        channelContract.initiateClose(channelId);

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

        require(channelContract.pendingWithdrawals(worker) == 1.4 ether, "worker pending payout");
        require(channelContract.pendingWithdrawals(sender) == 0.6 ether, "sender pending refund");

        uint256 workerBalBefore = worker.balance;
        vm.prank(worker);
        channelContract.withdraw();
        require(worker.balance == workerBalBefore + 1.4 ether, "worker received payout");
        require(channelContract.pendingWithdrawals(worker) == 0, "worker balance cleared");

        uint256 senderBalBefore = sender.balance;
        vm.prank(sender);
        channelContract.withdraw();
        require(sender.balance == senderBalBefore + 0.6 ether, "sender received refund");
        require(channelContract.pendingWithdrawals(sender) == 0, "sender balance cleared");
    }

    function testCrossLanguageChannelIdParityWithRustSdk() public {
        // Vetor dourado compartilhado com `arkhe_hyperspace_sdk::payment::compute_evm_channel_id`
        bytes32 rustSdkChannelIdVector = 0x9b222a1d17166a0a1a20df2f51e8fdce95e8bf8979be2ed06e6b01bdc6088f0f;
        bytes32 vectorPubkeyHash = 0x1111111111111111111111111111111111111111111111111111111111111111;

        bytes32 solVector = keccak256(
            abi.encode(uint256(31337), address(0x5000), address(0xA11CE), address(0xB0B), vectorPubkeyHash, uint256(1))
        );
        require(solVector == rustSdkChannelIdVector, "cross-language channelId parity mismatch");

        // Layout legado de 160 bytes não deve coincidir com o vetor canônico de 192 bytes
        bytes32 legacyVector =
            keccak256(abi.encode(address(0x5000), uint256(31337), address(0xA11CE), address(0xB0B), uint256(1)));
        require(legacyVector != rustSdkChannelIdVector, "legacy 160-byte layout must not match");

        // Confirma que `openChannel` aplica o mesmo layout canônico de 192 bytes em cadeia
        vm.prank(sender);
        bytes32 openedChannelId = channelContract.openChannel{value: 1 ether}(worker, vectorPubkeyHash);
        bytes32 expectedOpenedId =
            keccak256(abi.encode(block.chainid, address(channelContract), sender, worker, vectorPubkeyHash, uint256(1)));
        require(openedChannelId == expectedOpenedId, "openChannel must match 192-byte ABI layout");
    }
}
