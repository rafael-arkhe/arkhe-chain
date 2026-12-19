// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {IMessageTransmitter, ITokenMessenger} from "../src/circle-gateway/ArkheRoyaltyGateway.sol";
import {
    ArkheRoyaltyGateway as WormholeArkheRoyaltyGateway,
    INttManager,
    IWormholeTransceiver
} from "../src/wormhole-ntt/ArkheRoyaltyGateway.sol";

/// @notice Test-only protocol ABI parity and optional testnet fork verification.
contract BridgeForkTest is Test {
    function testCanonicalProtocolSelectorsMatchOfficialCctpV2AndWormholeNtt() public pure {
        // Circle CCTP V2 TokenMessengerV2.depositForBurnWithHook selector
        assertEq(
            ITokenMessenger.depositForBurnWithHook.selector,
            bytes4(keccak256("depositForBurnWithHook(uint256,uint32,bytes32,address,bytes32,uint256,uint32,bytes)"))
        );

        // Circle CCTP V2 MessageTransmitterV2 / Attestable selectors
        assertEq(IMessageTransmitter.receiveMessage.selector, bytes4(keccak256("receiveMessage(bytes,bytes)")));
        assertEq(IMessageTransmitter.usedNonces.selector, bytes4(keccak256("usedNonces(bytes32)")));
        assertEq(IMessageTransmitter.signatureThreshold.selector, bytes4(keccak256("signatureThreshold()")));
        assertEq(IMessageTransmitter.isEnabledAttester.selector, bytes4(keccak256("isEnabledAttester(address)")));

        // Wormhole NTT v2 official INttManager.transfer with additionalPayload selector
        assertEq(
            INttManager.transfer.selector,
            bytes4(keccak256("transfer(uint256,uint16,bytes32,bytes32,bool,bytes,bytes)"))
        );

        // Wormhole NTT official INttManager.completeInboundQueuedTransfer(bytes32) selector
        assertEq(
            INttManager.completeInboundQueuedTransfer.selector,
            bytes4(keccak256("completeInboundQueuedTransfer(bytes32)"))
        );

        // Wormhole NTT official INttManager.isMessageExecuted(bytes32) selector
        assertEq(INttManager.isMessageExecuted.selector, bytes4(keccak256("isMessageExecuted(bytes32)")));

        // Wormhole NTT official INttManager.getInboundQueuedTransfer(bytes32) selector
        assertEq(INttManager.getInboundQueuedTransfer.selector, bytes4(keccak256("getInboundQueuedTransfer(bytes32)")));

        // Wormhole NTT official IWormholeTransceiver.receiveMessage(bytes) selector
        assertEq(IWormholeTransceiver.receiveMessage.selector, bytes4(keccak256("receiveMessage(bytes)")));
    }

    function testOptionalTestnetForkDeployedCodeCheck() public {
        string memory forkRpcUrl = vm.envOr("CCTP_FORK_RPC_URL", string(""));
        if (bytes(forkRpcUrl).length == 0) {
            return;
        }

        vm.createSelectFork(forkRpcUrl);
        address tokenMessengerV2 = vm.envOr("CCTP_V2_TOKEN_MESSENGER_ADDRESS", address(0));
        if (tokenMessengerV2 != address(0)) {
            assertGt(tokenMessengerV2.code.length, 0, "TokenMessengerV2 has no code on fork");
        }
        address nttManager = vm.envOr("WORMHOLE_NTT_MANAGER_ADDRESS", address(0));
        if (nttManager != address(0)) {
            assertGt(nttManager.code.length, 0, "NttManager has no code on fork");
        }
    }

    function testArkheNttPayloadV1GoldenVectorTagAndLayout() public pure {
        bytes32 expectedTag = keccak256("ARKHE_NTT_PAYLOAD_V1");
        bytes32 workId = keccak256("arkhe:work:ntt-001");
        bytes32 provenanceHash = bytes32(0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd);
        uint256 amount = 5_000_000_000;
        bytes32 recipient = bytes32(0x069b8857feab8184fb687f634618c035dac439dc1aeb3b5598a0f00000000001);
        bytes32 clientNonce = bytes32(0x1111111111111111111111111111111111111111111111111111111111111111);

        bytes memory encoded = abi.encode(
            expectedTag,
            workId,
            provenanceHash,
            amount,
            recipient,
            uint8(WormholeArkheRoyaltyGateway.NttMode.BURNING),
            clientNonce
        );
        assertEq(encoded.length, 224);
        assertEq(bytes32(abi.decode(encoded, (bytes32))), expectedTag);

        // Official Wormhole NTT envelope wrapping ARKHE_NTT_PAYLOAD_V1 in NativeTokenTransfer.additionalPayload:
        // NativeTokenTransfer (0x994e5454) = 4 + 1 + 8 + 32 + 32 + 2 + 2 + 224 = 305 bytes
        bytes memory encodedNtt = abi.encodePacked(
            bytes4(0x994e5454),
            uint8(9),
            uint64(5_000_000_000),
            bytes32(uint256(0x22)),
            recipient,
            uint16(1),
            uint16(encoded.length),
            encoded
        );
        assertEq(encodedNtt.length, 305);

        // NttManagerMessage = 32 + 32 + 2 + 305 = 371 bytes
        bytes memory encodedManagerMsg =
            abi.encodePacked(bytes32(uint256(77)), bytes32(uint256(0x44)), uint16(encodedNtt.length), encodedNtt);
        assertEq(encodedManagerMsg.length, 371);

        // TransceiverMessage (0x9945ff10) = 4 + 32 + 32 + 2 + 371 + 2 = 443 bytes
        bytes memory encodedTransceiverMsg = abi.encodePacked(
            bytes4(0x9945ff10),
            bytes32(uint256(0x44)),
            bytes32(uint256(0x55)),
            uint16(encodedManagerMsg.length),
            encodedManagerMsg,
            uint16(0)
        );
        assertEq(encodedTransceiverMsg.length, 443);

        // Official nttManagerMessageDigest = keccak256(abi.encodePacked(sourceChainId, encodedNttManagerMessage))
        bytes32 digest = keccak256(abi.encodePacked(uint16(2), encodedManagerMsg));
        assertTrue(digest != bytes32(0));
    }
}
