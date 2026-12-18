// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// @notice Minimal Wormhole NTT Manager v2 interface for cross-chain lock/burn transfers and inbound queue.
interface INttManager {
    struct TrimmedAmount {
        uint64 amount;
        uint8 decimals;
    }

    struct InboundQueuedTransfer {
        TrimmedAmount amount;
        address recipient;
        uint64 txTimestamp;
    }

    function transfer(
        uint256 amount,
        uint16 recipientChain,
        bytes32 recipient,
        bytes32 refundAddress,
        bool shouldQueue,
        bytes memory transceiverInstructions,
        bytes memory additionalPayload
    ) external payable returns (uint64 msgId);

    function getCurrentOutboundCapacity() external view returns (uint256);

    function isMessageExecuted(bytes32 digest) external view returns (bool);

    function getInboundQueuedTransfer(bytes32 digest) external view returns (InboundQueuedTransfer memory);

    function rateLimitDuration() external view returns (uint64);

    function completeInboundQueuedTransfer(bytes32 digest) external;
}

/// @notice Minimal Wormhole NTT Transceiver interface for canonical VAA delivery.
interface IWormholeTransceiver {
    function receiveMessage(bytes calldata encodedMessage) external;
}

/// @notice Minimal Wormhole Core Bridge interface for VAA verification.
interface IWormholeCore {
    struct VM {
        uint8 version;
        uint32 timestamp;
        uint32 nonce;
        uint16 emitterChainId;
        bytes32 emitterAddress;
        uint64 sequence;
        uint8 consistencyLevel;
        bytes payload;
        uint32 guardianSetIndex;
        bytes32 hash;
    }

    function parseAndVerifyVM(bytes calldata encodedVM)
        external
        view
        returns (VM memory vm, bool valid, string memory reason);
}

/// @title ArkheRoyaltyGateway (Wormhole NTT)
/// @notice Cross-chain native token royalty bridge binding Arkhe work IDs and provenance hashes
///         to Wormhole Native Token Transfers (NTT) and guardian-verified VAAs.
/// @dev Requires external smart-contract security audit and testnet soak before mainnet deployment.
contract ArkheRoyaltyGateway is AccessControl, Pausable, ReentrancyGuard {
    using SafeERC20 for IERC20;

    bytes32 public constant RELAYER_ROLE = keccak256("RELAYER_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    bytes32 public constant GOVERNANCE_ROLE = keccak256("GOVERNANCE_ROLE");

    /// @notice Wormhole chain ID for Solana (chain 1).
    uint16 public constant SOLANA_WORMHOLE_CHAIN_ID = 1;

    /// @notice Maximum decimal precision preserved by Wormhole NTT TrimmedAmount.
    uint8 public constant NTT_TRIMMED_DECIMALS = 8;

    /// @notice Domain-separated tag identifying the canonical binary ARKHE_NTT_PAYLOAD_V1 format.
    bytes32 public constant ARKHE_NTT_PAYLOAD_V1_TAG = keccak256("ARKHE_NTT_PAYLOAD_V1");

    /// @notice Exact byte length of an ABI-encoded ARKHE_NTT_PAYLOAD_V1 envelope (7 x 32-byte words).
    uint256 public constant ARKHE_NTT_PAYLOAD_V1_LEN = 224;

    /// @notice Official Wormhole NTT TransceiverMessage prefix (`0x9945ff10`).
    bytes4 public constant WH_TRANSCEIVER_PAYLOAD_PREFIX = 0x9945ff10;

    /// @notice Official Wormhole NTT NativeTokenTransfer payload prefix (`0x994e5454`).
    bytes4 public constant NATIVE_TOKEN_TRANSFER_PREFIX = 0x994e5454;

    enum NttMode {
        LOCKING,
        BURNING
    }

    struct TransceiverMessage {
        bytes32 sourceNttManagerAddress;
        bytes32 recipientNttManagerAddress;
        bytes nttManagerPayload;
        bytes transceiverPayload;
    }

    struct NttManagerMessage {
        bytes32 id;
        bytes32 sender;
        bytes payload;
    }

    struct NativeTokenTransfer {
        uint8 trimmedDecimals;
        uint64 trimmedAmount;
        bytes32 sourceToken;
        bytes32 to;
        uint16 toChain;
        bytes additionalPayload;
    }

    struct PendingQueuedSettlement {
        bytes32 vaaHash;
        bytes32 nttManagerMessageDigest;
        bytes32 workId;
        bytes32 provenanceHash;
        uint16 emitterChainId;
        bytes32 emitterAddress;
        uint64 sequence;
        uint256 amount;
        address recipient;
        uint64 queuedAt;
    }

    struct OutboundTransfer {
        bytes32 transferId;
        bytes32 workId;
        bytes32 provenanceHash;
        address sender;
        uint256 amount;
        uint16 recipientChain;
        bytes32 recipient;
        uint64 nttSequence;
        NttMode mode;
        uint64 timestamp;
    }

    struct InboundVaaSettlement {
        bytes32 vaaHash;
        bytes32 workId;
        bytes32 provenanceHash;
        uint16 emitterChainId;
        bytes32 emitterAddress;
        uint64 sequence;
        uint256 amount;
        address recipient;
        address relayer;
        uint64 settledAt;
    }

    IERC20 public immutable royaltyToken;
    uint8 public immutable royaltyTokenDecimals;
    INttManager public nttManager;
    IWormholeCore public wormhole;
    IWormholeTransceiver public wormholeTransceiver;
    NttMode public nttMode;
    uint16 public localWormholeChainId;

    mapping(uint16 => bool) public allowedChains;
    mapping(uint16 => bytes32) public trustedEmitters;
    mapping(uint16 => bytes32) public trustedSourceTokens;
    mapping(address => mapping(bytes32 => bool)) public usedClientNonces;
    mapping(bytes32 => OutboundTransfer) public outboundTransfers;

    mapping(bytes32 => bool) public consumedVaas;
    mapping(bytes32 => InboundVaaSettlement) public inboundSettlements;
    mapping(bytes32 => PendingQueuedSettlement) public pendingQueuedSettlements;

    error ZeroAddress();
    error ZeroAmount();
    error InvalidWorkId();
    error InvalidProvenanceHash();
    error InvalidRecipient();
    error InvalidClientNonce();
    error ChainNotAllowed(uint16 chainId);
    error DuplicateClientNonce(address sender, bytes32 clientNonce);
    error OutboundCapacityExceeded(uint256 requested, uint256 available);
    error InvalidVaa(string reason);
    error UntrustedEmitter(uint16 emitterChainId, bytes32 emitterAddress);
    error VaaAlreadyConsumed(bytes32 vaaHash);
    error ProvenanceBindingMismatch(bytes32 expectedWorkId, bytes32 expectedProvenanceHash);
    error InvalidNttPayload(string reason);
    error TokenDeliveryFailed(address recipient, uint256 expected, uint256 actual);
    error TransferAlreadyQueued(bytes32 nttManagerMessageDigest);
    error QueuedSettlementNotFound(bytes32 nttManagerMessageDigest);
    error ValueRefundFailed(address recipient, uint256 amount);
    error InvalidWormholeChainId(uint16 chainId);

    event RoyaltyTokensBridged(
        bytes32 indexed transferId,
        bytes32 indexed workId,
        bytes32 indexed provenanceHash,
        address sender,
        uint256 amount,
        uint16 recipientChain,
        bytes32 recipient,
        uint64 nttSequence,
        NttMode mode
    );

    event WormholeRoyaltySettled(
        bytes32 indexed vaaHash,
        bytes32 indexed workId,
        bytes32 indexed provenanceHash,
        uint16 emitterChainId,
        bytes32 emitterAddress,
        uint64 sequence,
        uint256 amount,
        address recipient,
        address relayer
    );

    event WormholeRoyaltyQueued(
        bytes32 indexed vaaHash,
        bytes32 indexed nttManagerMessageDigest,
        bytes32 indexed workId,
        bytes32 provenanceHash,
        address recipient,
        uint256 amount,
        uint64 queuedAt
    );

    event TrustedEmitterUpdated(uint16 indexed chainId, bytes32 emitterAddress);
    event TrustedSourceTokenUpdated(uint16 indexed chainId, bytes32 sourceToken);
    event LocalWormholeChainIdUpdated(uint16 previousChainId, uint16 newChainId);
    event ChainAllowedUpdated(uint16 indexed chainId, bool allowed);
    event NttModeUpdated(NttMode previousMode, NttMode newMode);
    event WormholeTransceiverUpdated(address indexed previousTransceiver, address indexed newTransceiver);

    /// @notice Encodes the canonical 224-byte ARKHE_NTT_PAYLOAD_V1 binary payload shared with arkhe-solana.
    function encodeNttPayload(
        bytes32 workId,
        bytes32 provenanceHash,
        uint256 amount,
        bytes32 recipient,
        NttMode mode,
        bytes32 clientNonce
    ) public pure returns (bytes memory) {
        return abi.encode(ARKHE_NTT_PAYLOAD_V1_TAG, workId, provenanceHash, amount, recipient, uint8(mode), clientNonce);
    }

    /// @notice Decodes and validates the canonical 224-byte ARKHE_NTT_PAYLOAD_V1 binary payload.
    function decodeNttPayload(bytes memory payload)
        public
        pure
        returns (
            bytes32 workId,
            bytes32 provenanceHash,
            uint256 amount,
            bytes32 recipient,
            NttMode mode,
            bytes32 clientNonce
        )
    {
        if (payload.length != ARKHE_NTT_PAYLOAD_V1_LEN) {
            revert InvalidNttPayload("invalid ARKHE_NTT_PAYLOAD_V1 length");
        }
        bytes32 tag;
        uint256 rawMode;
        (tag, workId, provenanceHash, amount, recipient, rawMode, clientNonce) =
            abi.decode(payload, (bytes32, bytes32, bytes32, uint256, bytes32, uint256, bytes32));
        if (tag != ARKHE_NTT_PAYLOAD_V1_TAG) {
            revert InvalidNttPayload("invalid ARKHE_NTT_PAYLOAD_V1 tag");
        }
        if (rawMode > uint256(NttMode.BURNING)) {
            revert InvalidNttPayload("invalid NTT mode");
        }
        mode = NttMode(uint8(rawMode));
    }

    /// @notice Computes the official Wormhole NTT manager message digest:
    ///         `keccak256(abi.encodePacked(sourceChainId, encodedNttManagerMessage))`.
    function computeNttManagerMessageDigest(uint16 sourceChainId, bytes memory encodedNttManagerMessage)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encodePacked(sourceChainId, encodedNttManagerMessage));
    }

    /// @notice Encodes an official Wormhole NTT `TransceiverMessage` (`0x9945ff10`).
    function encodeTransceiverMessage(TransceiverMessage memory message) public pure returns (bytes memory) {
        if (message.nttManagerPayload.length > type(uint16).max) {
            revert InvalidNttPayload("nttManagerPayload exceeds uint16");
        }
        if (message.transceiverPayload.length > type(uint16).max) {
            revert InvalidNttPayload("transceiverPayload exceeds uint16");
        }
        return abi.encodePacked(
            WH_TRANSCEIVER_PAYLOAD_PREFIX,
            message.sourceNttManagerAddress,
            message.recipientNttManagerAddress,
            uint16(message.nttManagerPayload.length),
            message.nttManagerPayload,
            uint16(message.transceiverPayload.length),
            message.transceiverPayload
        );
    }

    /// @notice Decodes and validates an official Wormhole NTT `TransceiverMessage` (`0x9945ff10`).
    function decodeTransceiverMessage(bytes memory encoded) public pure returns (TransceiverMessage memory message) {
        if (encoded.length < 72) {
            revert InvalidNttPayload("TransceiverMessage too short");
        }
        if (_readBytes4(encoded, 0) != WH_TRANSCEIVER_PAYLOAD_PREFIX) {
            revert InvalidNttPayload("invalid TransceiverMessage prefix");
        }
        message.sourceNttManagerAddress = _readBytes32(encoded, 4);
        message.recipientNttManagerAddress = _readBytes32(encoded, 36);
        uint16 nttManagerPayloadLen = _readUint16(encoded, 68);
        uint256 offset = 70 + uint256(nttManagerPayloadLen);
        if (encoded.length < offset + 2) {
            revert InvalidNttPayload("TransceiverMessage truncated nttManagerPayload");
        }
        message.nttManagerPayload = _sliceBytes(encoded, 70, nttManagerPayloadLen);
        uint16 transceiverPayloadLen = _readUint16(encoded, offset);
        offset += 2;
        if (encoded.length != offset + uint256(transceiverPayloadLen)) {
            revert InvalidNttPayload("TransceiverMessage length mismatch");
        }
        message.transceiverPayload = _sliceBytes(encoded, offset, transceiverPayloadLen);
    }

    /// @notice Encodes an official Wormhole NTT `NttManagerMessage`.
    function encodeNttManagerMessage(NttManagerMessage memory message) public pure returns (bytes memory) {
        if (message.payload.length > type(uint16).max) {
            revert InvalidNttPayload("NttManagerMessage payload exceeds uint16");
        }
        return abi.encodePacked(message.id, message.sender, uint16(message.payload.length), message.payload);
    }

    /// @notice Decodes and validates an official Wormhole NTT `NttManagerMessage`.
    function decodeNttManagerMessage(bytes memory encoded) public pure returns (NttManagerMessage memory message) {
        if (encoded.length < 66) {
            revert InvalidNttPayload("NttManagerMessage too short");
        }
        message.id = _readBytes32(encoded, 0);
        message.sender = _readBytes32(encoded, 32);
        uint16 payloadLen = _readUint16(encoded, 64);
        if (encoded.length != 66 + uint256(payloadLen)) {
            revert InvalidNttPayload("NttManagerMessage length mismatch");
        }
        message.payload = _sliceBytes(encoded, 66, payloadLen);
    }

    /// @notice Encodes an official Wormhole NTT v2 `NativeTokenTransfer` (`0x994e5454`) with `additionalPayload`.
    function encodeNativeTokenTransfer(NativeTokenTransfer memory ntt) public pure returns (bytes memory) {
        if (ntt.additionalPayload.length > type(uint16).max) {
            revert InvalidNttPayload("additionalPayload exceeds uint16");
        }
        return abi.encodePacked(
            NATIVE_TOKEN_TRANSFER_PREFIX,
            ntt.trimmedDecimals,
            ntt.trimmedAmount,
            ntt.sourceToken,
            ntt.to,
            ntt.toChain,
            uint16(ntt.additionalPayload.length),
            ntt.additionalPayload
        );
    }

    /// @notice Decodes and validates an official Wormhole NTT v2 `NativeTokenTransfer` (`0x994e5454`).
    function decodeNativeTokenTransfer(bytes memory encoded) public pure returns (NativeTokenTransfer memory ntt) {
        if (encoded.length < 81) {
            revert InvalidNttPayload("NativeTokenTransfer too short");
        }
        if (_readBytes4(encoded, 0) != NATIVE_TOKEN_TRANSFER_PREFIX) {
            revert InvalidNttPayload("invalid NativeTokenTransfer prefix");
        }
        ntt.trimmedDecimals = uint8(encoded[4]);
        ntt.trimmedAmount = _readUint64(encoded, 5);
        ntt.sourceToken = _readBytes32(encoded, 13);
        ntt.to = _readBytes32(encoded, 45);
        ntt.toChain = _readUint16(encoded, 77);
        uint16 additionalPayloadLen = _readUint16(encoded, 79);
        if (encoded.length != 81 + uint256(additionalPayloadLen)) {
            revert InvalidNttPayload("NativeTokenTransfer length mismatch");
        }
        ntt.additionalPayload = _sliceBytes(encoded, 81, additionalPayloadLen);
    }

    constructor(
        address admin,
        address token,
        address manager,
        address wormholeCore,
        address transceiver,
        NttMode initialMode
    ) {
        if (
            admin == address(0) || token == address(0) || manager == address(0) || wormholeCore == address(0)
                || transceiver == address(0)
        ) {
            revert ZeroAddress();
        }

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(PAUSER_ROLE, admin);
        _grantRole(GOVERNANCE_ROLE, admin);

        royaltyToken = IERC20(token);
        royaltyTokenDecimals = IERC20Metadata(token).decimals();
        nttManager = INttManager(manager);
        wormhole = IWormholeCore(wormholeCore);
        wormholeTransceiver = IWormholeTransceiver(transceiver);
        nttMode = initialMode;
        localWormholeChainId = _defaultLocalWormholeChainId();

        allowedChains[SOLANA_WORMHOLE_CHAIN_ID] = true;
        emit ChainAllowedUpdated(SOLANA_WORMHOLE_CHAIN_ID, true);
    }

    /// @notice Accepts ETH refunds returned by NttManager when msg.value exceeds the Wormhole delivery quote.
    receive() external payable {}

    /// @notice Locks or burns royalty tokens via Wormhole NTT with provenance hash binding.
    function bridgeRoyaltyTokens(
        bytes32 workId,
        bytes32 provenanceHash,
        uint256 amount,
        uint16 recipientChain,
        bytes32 recipient,
        bool shouldQueue,
        bytes32 clientNonce
    ) external payable nonReentrant whenNotPaused returns (bytes32 transferId, uint64 nttSequence) {
        if (workId == bytes32(0)) revert InvalidWorkId();
        if (provenanceHash == bytes32(0)) revert InvalidProvenanceHash();
        if (amount == 0) revert ZeroAmount();
        if (recipient == bytes32(0)) revert InvalidRecipient();
        if (clientNonce == bytes32(0)) revert InvalidClientNonce();
        if (!allowedChains[recipientChain]) revert ChainNotAllowed(recipientChain);
        if (usedClientNonces[msg.sender][clientNonce]) {
            revert DuplicateClientNonce(msg.sender, clientNonce);
        }

        uint256 effectiveAmount = _trimToNttAmount(amount);

        uint256 capacity = nttManager.getCurrentOutboundCapacity();
        if (!shouldQueue && effectiveAmount > capacity) {
            revert OutboundCapacityExceeded(effectiveAmount, capacity);
        }

        usedClientNonces[msg.sender][clientNonce] = true;

        transferId = computeTransferId(
            block.chainid, msg.sender, workId, provenanceHash, effectiveAmount, recipientChain, recipient, clientNonce
        );

        royaltyToken.safeTransferFrom(msg.sender, address(this), effectiveAmount);
        royaltyToken.forceApprove(address(nttManager), effectiveAmount);

        bytes memory transceiverInstructions = "";
        bytes memory additionalPayload =
            encodeNttPayload(workId, provenanceHash, effectiveAmount, recipient, nttMode, clientNonce);

        uint256 ethBalanceBefore = address(this).balance - msg.value;

        nttSequence = nttManager.transfer{value: msg.value}(
            effectiveAmount,
            recipientChain,
            recipient,
            bytes32(uint256(uint160(msg.sender))),
            shouldQueue,
            transceiverInstructions,
            additionalPayload
        );

        // Protected by nonReentrant; nttSequence is returned by nttManager.transfer.
        // solhint-disable-next-line reentrancy
        outboundTransfers[transferId] = OutboundTransfer({
            transferId: transferId,
            workId: workId,
            provenanceHash: provenanceHash,
            sender: msg.sender,
            amount: effectiveAmount,
            recipientChain: recipientChain,
            recipient: recipient,
            nttSequence: nttSequence,
            mode: nttMode,
            timestamp: uint64(block.timestamp)
        });

        emit RoyaltyTokensBridged(
            transferId,
            workId,
            provenanceHash,
            msg.sender,
            effectiveAmount,
            recipientChain,
            recipient,
            nttSequence,
            nttMode
        );

        uint256 ethBalanceAfter = address(this).balance;
        if (ethBalanceAfter > ethBalanceBefore) {
            uint256 refund = ethBalanceAfter - ethBalanceBefore;
            // solhint-disable-next-line avoid-call-value
            (bool refunded,) = payable(msg.sender).call{value: refund}("");
            if (!refunded) {
                revert ValueRefundFailed(msg.sender, refund);
            }
        }
    }

    /// @notice Verifies a Wormhole VAA carrying an official NTT TransceiverMessage/NativeTokenTransfer
    ///         envelope bound to workId and provenanceHash, delivers or queues via WormholeTransceiver,
    ///         and records settlement (or pending queued settlement if rate-limited).
    /// @dev Restricted to RELAYER_ROLE and protected against replay via consumedVaas[vm.hash].
    ///      Safely handles permissionless front-runs where a third party already called receiveMessage.
    function verifyAndCompleteSettlement(
        bytes calldata encodedVm,
        bytes32 expectedWorkId,
        bytes32 expectedProvenanceHash
    ) external nonReentrant whenNotPaused onlyRole(RELAYER_ROLE) returns (bytes32 vaaHash) {
        if (expectedWorkId == bytes32(0)) revert InvalidWorkId();
        if (expectedProvenanceHash == bytes32(0)) revert InvalidProvenanceHash();

        (IWormholeCore.VM memory vm, bool valid, string memory reason) = wormhole.parseAndVerifyVM(encodedVm);
        if (!valid) revert InvalidVaa(reason);

        if (trustedEmitters[vm.emitterChainId] == bytes32(0) || trustedEmitters[vm.emitterChainId] != vm.emitterAddress)
        {
            revert UntrustedEmitter(vm.emitterChainId, vm.emitterAddress);
        }

        if (consumedVaas[vm.hash]) revert VaaAlreadyConsumed(vm.hash);

        TransceiverMessage memory transceiverMsg = decodeTransceiverMessage(vm.payload);
        if (transceiverMsg.recipientNttManagerAddress != bytes32(uint256(uint160(address(nttManager))))) {
            revert InvalidNttPayload("TransceiverMessage recipientNttManagerAddress mismatch");
        }
        bytes32 digest = computeNttManagerMessageDigest(vm.emitterChainId, transceiverMsg.nttManagerPayload);
        if (pendingQueuedSettlements[digest].vaaHash != bytes32(0)) {
            revert TransferAlreadyQueued(digest);
        }

        NttManagerMessage memory managerMsg = decodeNttManagerMessage(transceiverMsg.nttManagerPayload);
        NativeTokenTransfer memory ntt = decodeNativeTokenTransfer(managerMsg.payload);
        if (ntt.toChain != localWormholeChainId) {
            revert InvalidNttPayload("NativeTokenTransfer toChain mismatch");
        }
        bytes32 expectedSourceToken = trustedSourceTokens[vm.emitterChainId];
        if (expectedSourceToken == bytes32(0) || ntt.sourceToken != expectedSourceToken) {
            revert InvalidNttPayload("NativeTokenTransfer sourceToken mismatch");
        }

        (bytes32 payloadWorkId, bytes32 payloadProvenanceHash, uint256 amount, bytes32 recipientBytes,,) =
            decodeNttPayload(ntt.additionalPayload);

        if (payloadWorkId != expectedWorkId || payloadProvenanceHash != expectedProvenanceHash) {
            revert ProvenanceBindingMismatch(expectedWorkId, expectedProvenanceHash);
        }
        if (amount == 0) revert ZeroAmount();
        if (recipientBytes == bytes32(0) || uint256(recipientBytes) >> 160 != 0) {
            revert InvalidRecipient();
        }
        if (ntt.to != recipientBytes) {
            revert InvalidNttPayload("NativeTokenTransfer recipient mismatch");
        }
        if (_untrimAmount(ntt.trimmedAmount, ntt.trimmedDecimals, royaltyTokenDecimals) != amount) {
            revert InvalidNttPayload("NativeTokenTransfer amount mismatch");
        }

        address recipient = address(uint160(uint256(recipientBytes)));
        vaaHash = vm.hash;

        // Case 1: Permissionless front-run already executed the NTT transfer in NttManager.
        if (nttManager.isMessageExecuted(digest)) {
            _recordSettled(
                vaaHash,
                payloadWorkId,
                payloadProvenanceHash,
                vm.emitterChainId,
                vm.emitterAddress,
                vm.sequence,
                amount,
                recipient
            );
            return vaaHash;
        }

        // Case 2: Permissionless front-run already queued the NTT transfer in NttManager.
        INttManager.InboundQueuedTransfer memory alreadyQueued = nttManager.getInboundQueuedTransfer(digest);
        if (alreadyQueued.txTimestamp > 0) {
            _recordQueued(
                vaaHash,
                digest,
                payloadWorkId,
                payloadProvenanceHash,
                vm.emitterChainId,
                vm.emitterAddress,
                vm.sequence,
                amount,
                recipient,
                alreadyQueued.txTimestamp
            );
            return vaaHash;
        }

        // Case 3: Normal path — deliver VAA to WormholeTransceiver and inspect outcome.
        uint256 recipientBalanceBefore = royaltyToken.balanceOf(recipient);
        wormholeTransceiver.receiveMessage(encodedVm);

        if (nttManager.isMessageExecuted(digest)) {
            uint256 recipientBalanceAfter = royaltyToken.balanceOf(recipient);
            uint256 delivered =
                recipientBalanceAfter >= recipientBalanceBefore ? recipientBalanceAfter - recipientBalanceBefore : 0;
            if (delivered < amount) {
                revert TokenDeliveryFailed(recipient, amount, delivered);
            }
            _recordSettled(
                vaaHash,
                payloadWorkId,
                payloadProvenanceHash,
                vm.emitterChainId,
                vm.emitterAddress,
                vm.sequence,
                amount,
                recipient
            );
            return vaaHash;
        }

        INttManager.InboundQueuedTransfer memory queuedAfter = nttManager.getInboundQueuedTransfer(digest);
        if (queuedAfter.txTimestamp > 0) {
            _recordQueued(
                vaaHash,
                digest,
                payloadWorkId,
                payloadProvenanceHash,
                vm.emitterChainId,
                vm.emitterAddress,
                vm.sequence,
                amount,
                recipient,
                queuedAfter.txTimestamp
            );
            return vaaHash;
        }

        uint256 balanceAfterFailed = royaltyToken.balanceOf(recipient);
        uint256 deliveredFailed =
            balanceAfterFailed >= recipientBalanceBefore ? balanceAfterFailed - recipientBalanceBefore : 0;
        revert TokenDeliveryFailed(recipient, amount, deliveredFailed);
    }

    /// @notice Completes a previously rate-limited inbound Wormhole NTT transfer after `rateLimitDuration`
    ///         has elapsed, using the real `nttManagerMessageDigest`.
    /// @dev Restricted to RELAYER_ROLE. Safely handles permissionless completion in NttManager.
    function completeQueuedSettlement(bytes32 nttManagerMessageDigest)
        external
        nonReentrant
        whenNotPaused
        onlyRole(RELAYER_ROLE)
        returns (bytes32 vaaHash)
    {
        PendingQueuedSettlement memory pending = pendingQueuedSettlements[nttManagerMessageDigest];
        if (pending.vaaHash == bytes32(0)) {
            revert QueuedSettlementNotFound(nttManagerMessageDigest);
        }
        if (consumedVaas[pending.vaaHash]) {
            revert VaaAlreadyConsumed(pending.vaaHash);
        }

        delete pendingQueuedSettlements[nttManagerMessageDigest];

        if (!nttManager.isMessageExecuted(nttManagerMessageDigest)) {
            uint256 recipientBalanceBefore = royaltyToken.balanceOf(pending.recipient);
            nttManager.completeInboundQueuedTransfer(nttManagerMessageDigest);
            uint256 recipientBalanceAfter = royaltyToken.balanceOf(pending.recipient);
            uint256 delivered =
                recipientBalanceAfter >= recipientBalanceBefore ? recipientBalanceAfter - recipientBalanceBefore : 0;
            if (delivered < pending.amount) {
                revert TokenDeliveryFailed(pending.recipient, pending.amount, delivered);
            }
        }

        _recordSettled(
            pending.vaaHash,
            pending.workId,
            pending.provenanceHash,
            pending.emitterChainId,
            pending.emitterAddress,
            pending.sequence,
            pending.amount,
            pending.recipient
        );
        return pending.vaaHash;
    }

    function _recordSettled(
        bytes32 vaaHash,
        bytes32 workId,
        bytes32 provenanceHash,
        uint16 emitterChainId,
        bytes32 emitterAddress,
        uint64 sequence,
        uint256 amount,
        address recipient
    ) internal {
        // Protected by nonReentrant on external entrypoints.
        // solhint-disable-next-line reentrancy
        consumedVaas[vaaHash] = true;
        // solhint-disable-next-line reentrancy
        inboundSettlements[vaaHash] = InboundVaaSettlement({
            vaaHash: vaaHash,
            workId: workId,
            provenanceHash: provenanceHash,
            emitterChainId: emitterChainId,
            emitterAddress: emitterAddress,
            sequence: sequence,
            amount: amount,
            recipient: recipient,
            relayer: msg.sender,
            settledAt: uint64(block.timestamp)
        });

        emit WormholeRoyaltySettled(
            vaaHash, workId, provenanceHash, emitterChainId, emitterAddress, sequence, amount, recipient, msg.sender
        );
    }

    function _recordQueued(
        bytes32 vaaHash,
        bytes32 digest,
        bytes32 workId,
        bytes32 provenanceHash,
        uint16 emitterChainId,
        bytes32 emitterAddress,
        uint64 sequence,
        uint256 amount,
        address recipient,
        uint64 queuedAt
    ) internal {
        // Protected by nonReentrant on external entrypoints.
        // solhint-disable-next-line reentrancy
        pendingQueuedSettlements[digest] = PendingQueuedSettlement({
            vaaHash: vaaHash,
            nttManagerMessageDigest: digest,
            workId: workId,
            provenanceHash: provenanceHash,
            emitterChainId: emitterChainId,
            emitterAddress: emitterAddress,
            sequence: sequence,
            amount: amount,
            recipient: recipient,
            queuedAt: queuedAt
        });

        emit WormholeRoyaltyQueued(vaaHash, digest, workId, provenanceHash, recipient, amount, queuedAt);
    }

    function _defaultLocalWormholeChainId() internal view returns (uint16) {
        if (block.chainid == 42161 || block.chainid == 421614) return 23; // Arbitrum
        if (block.chainid == 10 || block.chainid == 11155420) return 24; // Optimism
        if (block.chainid == 8453 || block.chainid == 84532) return 30; // Base
        if (block.chainid == 137 || block.chainid == 80002) return 5; // Polygon
        if (block.chainid == 43114 || block.chainid == 43113) return 6; // Avalanche
        return 2; // Ethereum / local testnets
    }

    function _trimToNttAmount(uint256 amount) internal view returns (uint256) {
        if (royaltyTokenDecimals > NTT_TRIMMED_DECIMALS) {
            uint256 scale = 10 ** (royaltyTokenDecimals - NTT_TRIMMED_DECIMALS);
            uint256 trimmed = amount / scale;
            if (trimmed == 0) revert ZeroAmount();
            if (trimmed > type(uint64).max) {
                revert InvalidNttPayload("amount exceeds uint64 trimmed limit");
            }
            return trimmed * scale;
        }
        if (amount > type(uint64).max) {
            revert InvalidNttPayload("amount exceeds uint64 trimmed limit");
        }
        return amount;
    }

    function _untrimAmount(uint64 trimmedAmount, uint8 fromDecimals, uint8 toDecimals)
        internal
        pure
        returns (uint256)
    {
        if (fromDecimals > 18 || toDecimals > 18) {
            revert InvalidNttPayload("invalid NTT decimals");
        }
        if (fromDecimals == toDecimals) {
            return uint256(trimmedAmount);
        }
        if (fromDecimals < toDecimals) {
            return uint256(trimmedAmount) * (10 ** (toDecimals - fromDecimals));
        }
        return uint256(trimmedAmount) / (10 ** (fromDecimals - toDecimals));
    }

    function _readBytes4(bytes memory data, uint256 offset) internal pure returns (bytes4 out) {
        assembly {
            out := mload(add(add(data, 32), offset))
        }
    }

    function _readBytes32(bytes memory data, uint256 offset) internal pure returns (bytes32 out) {
        assembly {
            out := mload(add(add(data, 32), offset))
        }
    }

    function _readUint16(bytes memory data, uint256 offset) internal pure returns (uint16 out) {
        out = (uint16(uint8(data[offset])) << 8) | uint16(uint8(data[offset + 1]));
    }

    function _readUint64(bytes memory data, uint256 offset) internal pure returns (uint64 out) {
        for (uint256 i = 0; i < 8; i++) {
            out = (out << 8) | uint64(uint8(data[offset + i]));
        }
    }

    function _sliceBytes(bytes memory data, uint256 offset, uint256 length) internal pure returns (bytes memory out) {
        out = new bytes(length);
        for (uint256 i = 0; i < length; i++) {
            out[i] = data[offset + i];
        }
    }

    function computeTransferId(
        uint256 chainId,
        address sender,
        bytes32 workId,
        bytes32 provenanceHash,
        uint256 amount,
        uint16 recipientChain,
        bytes32 recipient,
        bytes32 clientNonce
    ) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                "ARKHE_WORMHOLE_NTT_TRANSFER_V1",
                chainId,
                sender,
                workId,
                provenanceHash,
                amount,
                recipientChain,
                recipient,
                clientNonce
            )
        );
    }

    function setTrustedEmitter(uint16 chainId, bytes32 emitterAddress) external onlyRole(GOVERNANCE_ROLE) {
        trustedEmitters[chainId] = emitterAddress;
        emit TrustedEmitterUpdated(chainId, emitterAddress);
    }

    function setTrustedSourceToken(uint16 chainId, bytes32 sourceToken) external onlyRole(GOVERNANCE_ROLE) {
        trustedSourceTokens[chainId] = sourceToken;
        emit TrustedSourceTokenUpdated(chainId, sourceToken);
    }

    function setLocalWormholeChainId(uint16 newChainId) external onlyRole(GOVERNANCE_ROLE) {
        if (newChainId == 0) revert InvalidWormholeChainId(newChainId);
        uint16 previous = localWormholeChainId;
        localWormholeChainId = newChainId;
        emit LocalWormholeChainIdUpdated(previous, newChainId);
    }

    function setChainAllowed(uint16 chainId, bool allowed) external onlyRole(GOVERNANCE_ROLE) {
        allowedChains[chainId] = allowed;
        emit ChainAllowedUpdated(chainId, allowed);
    }

    function setNttMode(NttMode newMode) external onlyRole(GOVERNANCE_ROLE) {
        NttMode previous = nttMode;
        nttMode = newMode;
        emit NttModeUpdated(previous, newMode);
    }

    function setWormholeTransceiver(address newTransceiver) external onlyRole(GOVERNANCE_ROLE) {
        if (newTransceiver == address(0)) revert ZeroAddress();
        address previous = address(wormholeTransceiver);
        wormholeTransceiver = IWormholeTransceiver(newTransceiver);
        emit WormholeTransceiverUpdated(previous, newTransceiver);
    }

    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(PAUSER_ROLE) {
        _unpause();
    }
}
