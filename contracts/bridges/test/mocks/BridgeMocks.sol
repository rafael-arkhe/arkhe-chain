// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

/// @notice Mock ERC20 token (USDC / ARKHE) for Foundry bridge tests.
contract MockERC20 is ERC20 {
    uint8 private immutable _decimals;

    constructor(string memory name_, string memory symbol_, uint8 decimals_) ERC20(name_, symbol_) {
        _decimals = decimals_;
    }

    function decimals() public view override returns (uint8) {
        return _decimals;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function burnFrom(address from, uint256 amount) external {
        _burn(from, amount);
    }
}

/// @notice Strict mock Circle CCTP V2 TokenMessenger mirroring void depositForBurnWithHook.
contract MockTokenMessenger {
    uint64 public nextNonce = 1;
    uint256 public burnCount;
    uint256 public totalBurned;
    bytes32 public lastMintRecipient;
    bytes32 public lastDestinationCaller;
    uint32 public lastDestinationDomain;
    uint256 public lastMaxFee;
    uint32 public lastMinFinalityThreshold;
    bytes public lastHookData;

    event BurnDeposited(
        uint64 indexed nonce,
        uint256 amount,
        uint32 destinationDomain,
        bytes32 mintRecipient,
        bytes32 destinationCaller,
        bytes hookData
    );

    event BurnDepositedWithHook(
        uint256 amount,
        uint32 destinationDomain,
        bytes32 mintRecipient,
        bytes32 destinationCaller,
        uint256 maxFee,
        uint32 minFinalityThreshold,
        bytes hookData
    );

    function depositForBurn(uint256 amount, uint32 destinationDomain, bytes32 mintRecipient, address burnToken)
        external
        returns (uint64 nonce)
    {
        return _burnV1(amount, destinationDomain, mintRecipient, burnToken, bytes32(0), "");
    }

    function depositForBurnWithCaller(
        uint256 amount,
        uint32 destinationDomain,
        bytes32 mintRecipient,
        address burnToken,
        bytes32 destinationCaller
    ) external returns (uint64 nonce) {
        return _burnV1(amount, destinationDomain, mintRecipient, burnToken, destinationCaller, "");
    }

    /// @notice Official Circle CCTP V2 signature: returns void (empty returndata).
    function depositForBurnWithHook(
        uint256 amount,
        uint32 destinationDomain,
        bytes32 mintRecipient,
        address burnToken,
        bytes32 destinationCaller,
        uint256 maxFee,
        uint32 minFinalityThreshold,
        bytes calldata hookData
    ) external {
        MockERC20(burnToken).transferFrom(msg.sender, address(this), amount);
        MockERC20(burnToken).burnFrom(address(this), amount);

        burnCount += 1;
        totalBurned += amount;
        lastMintRecipient = mintRecipient;
        lastDestinationCaller = destinationCaller;
        lastDestinationDomain = destinationDomain;
        lastMaxFee = maxFee;
        lastMinFinalityThreshold = minFinalityThreshold;
        lastHookData = hookData;

        emit BurnDepositedWithHook(
            amount, destinationDomain, mintRecipient, destinationCaller, maxFee, minFinalityThreshold, hookData
        );
    }

    function _burnV1(
        uint256 amount,
        uint32 destinationDomain,
        bytes32 mintRecipient,
        address burnToken,
        bytes32 destinationCaller,
        bytes memory hookData
    ) internal returns (uint64 nonce) {
        MockERC20(burnToken).transferFrom(msg.sender, address(this), amount);
        MockERC20(burnToken).burnFrom(address(this), amount);

        nonce = nextNonce++;
        burnCount += 1;
        totalBurned += amount;
        lastMintRecipient = mintRecipient;
        lastDestinationCaller = destinationCaller;
        lastDestinationDomain = destinationDomain;
        lastHookData = hookData;

        emit BurnDeposited(nonce, amount, destinationDomain, mintRecipient, destinationCaller, hookData);
    }
}

/// @notice Strict mock Circle CCTP V2 MessageTransmitter supporting full 256-bit bytes32 nonces
///         and Circle Attestable ECDSA quorum verification over keccak256(message).
contract MockMessageTransmitter {
    MockERC20 public immutable usdc;
    uint256 public signatureThreshold;
    mapping(address => bool) public isEnabledAttester;
    mapping(bytes32 => uint256) public usedNonces;

    event MessageReceived(
        bytes32 indexed messageHash, bytes32 indexed sourceNonce, address indexed recipient, uint256 amount
    );

    constructor(address usdcToken, address initialAttester) {
        usdc = MockERC20(usdcToken);
        if (initialAttester != address(0)) {
            isEnabledAttester[initialAttester] = true;
            signatureThreshold = 1;
        }
    }

    function setSignatureThreshold(uint256 newThreshold) external {
        signatureThreshold = newThreshold;
    }

    function setEnabledAttester(address attester, bool enabled) external {
        isEnabledAttester[attester] = enabled;
    }

    function receiveMessage(bytes calldata message, bytes calldata attestation) external returns (bool success) {
        if (!_verifyAttestation(message, attestation)) {
            return false;
        }
        require(message.length >= 248, "short CCTP V2 message");

        uint32 sourceDomain = uint32(bytes4(message[4:8]));
        bytes32 sourceNonce = bytes32(message[12:44]);
        bytes32 nonceKey = keccak256(abi.encode(sourceDomain, sourceNonce));
        if (usedNonces[nonceKey] != 0) {
            return false;
        }
        usedNonces[nonceKey] = 1;

        // Parse mintRecipient (bytes 184..216) and amount (bytes 216..248) from CCTP V2 BurnMessage.
        bytes32 mintRecipient = bytes32(message[184:216]);
        uint256 amount = uint256(bytes32(message[216:248]));
        address recipient = address(uint160(uint256(mintRecipient)));
        usdc.mint(recipient, amount);
        emit MessageReceived(keccak256(message), sourceNonce, recipient, amount);
        return true;
    }

    function _verifyAttestation(bytes calldata message, bytes calldata attestation) internal view returns (bool) {
        uint256 threshold = signatureThreshold;
        if (threshold == 0 || attestation.length != threshold * 65) {
            return false;
        }
        bytes32 digest = keccak256(message);
        address latestAttester = address(0);
        for (uint256 i = 0; i < threshold; ++i) {
            uint256 offset = i * 65;
            bytes32 r = bytes32(attestation[offset:offset + 32]);
            bytes32 s = bytes32(attestation[offset + 32:offset + 64]);
            uint8 v = uint8(attestation[offset + 64]);
            (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, v, r, s);
            if (err != ECDSA.RecoverError.NoError || recovered <= latestAttester || !isEnabledAttester[recovered]) {
                return false;
            }
            latestAttester = recovered;
        }
        return true;
    }
}

/// @notice Strict mock Wormhole Core Bridge simulating VAA parsing & signature verification.
contract MockWormholeCore {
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

    function encodeMockVm(
        uint16 emitterChainId,
        bytes32 emitterAddress,
        uint64 sequence,
        bytes calldata payload,
        bool valid
    ) external pure returns (bytes memory) {
        return abi.encode(emitterChainId, emitterAddress, sequence, payload, valid);
    }

    function parseAndVerifyVM(bytes calldata encodedVM)
        external
        view
        returns (VM memory vm, bool valid, string memory reason)
    {
        (uint16 emitterChainId, bytes32 emitterAddress, uint64 sequence, bytes memory payload, bool isValid) =
            abi.decode(encodedVM, (uint16, bytes32, uint64, bytes, bool));

        vm = VM({
            version: 1,
            timestamp: uint32(block.timestamp),
            nonce: 0,
            emitterChainId: emitterChainId,
            emitterAddress: emitterAddress,
            sequence: sequence,
            consistencyLevel: 15,
            payload: payload,
            guardianSetIndex: 4,
            hash: keccak256(abi.encode(emitterChainId, emitterAddress, sequence, payload))
        });

        if (!isValid) {
            return (vm, false, "invalid guardian quorum");
        }
        return (vm, true, "");
    }
}

/// @notice Strict mock Wormhole NTT Manager enforcing real LOCKING custody, NTT v2 transfer with
///         additionalPayload, strict TransceiverInstruction[] validation, and rateLimitDuration inbound queue.
/// @dev Deliberately omits non-existent `completeInboundTransfer`.
contract MockNttManager {
    enum Mode {
        LOCKING,
        BURNING
    }

    struct TrimmedAmount {
        uint64 amount;
        uint8 decimals;
    }

    struct InboundQueuedTransfer {
        TrimmedAmount amount;
        address recipient;
        uint64 txTimestamp;
    }

    MockERC20 public immutable token;
    Mode public mode;
    address public transceiver;
    uint64 public nextSequence = 1;
    uint256 public outboundCapacity;
    uint64 public rateLimitDuration = 1 days;
    uint256 public deliveryPrice;
    uint256 public lastTransferAmount;
    bytes public lastInstructions;
    bytes public lastAdditionalPayload;
    bool public failInboundDelivery;
    bool public queueInboundTransfers;
    uint256 public inboundShortfall;

    mapping(bytes32 => InboundQueuedTransfer) private _inboundQueue;
    mapping(bytes32 => uint256) private _queuedUntrimmedAmount;
    mapping(bytes32 => bool) public executedDigests;

    event NttTransferInitiated(
        uint64 indexed sequence, uint256 amount, uint16 recipientChain, bytes32 recipient, bool shouldQueue
    );

    event NttInboundQueued(bytes32 indexed digest, address indexed recipient, uint256 amount, uint64 txTimestamp);
    event NttInboundDelivered(bytes32 indexed digest, address indexed recipient, uint256 amount, Mode mode);

    constructor(address token_, uint256 initialCapacity, Mode initialMode) {
        token = MockERC20(token_);
        outboundCapacity = initialCapacity;
        mode = initialMode;
    }

    function setTransceiver(address transceiver_) external {
        transceiver = transceiver_;
    }

    function setMode(Mode mode_) external {
        mode = mode_;
    }

    function setOutboundCapacity(uint256 cap) external {
        outboundCapacity = cap;
    }

    function setRateLimitDuration(uint64 duration_) external {
        rateLimitDuration = duration_;
    }

    function setDeliveryPrice(uint256 price_) external {
        deliveryPrice = price_;
    }

    function setFailInboundDelivery(bool fail_) external {
        failInboundDelivery = fail_;
    }

    function setQueueInboundTransfers(bool queue_) external {
        queueInboundTransfers = queue_;
    }

    function setInboundShortfall(uint256 shortfall_) external {
        inboundShortfall = shortfall_;
    }

    function getCurrentOutboundCapacity() external view returns (uint256) {
        return outboundCapacity;
    }

    function isMessageExecuted(bytes32 digest) external view returns (bool) {
        return executedDigests[digest];
    }

    function getInboundQueuedTransfer(bytes32 digest) external view returns (InboundQueuedTransfer memory) {
        return _inboundQueue[digest];
    }

    /// @notice Official Wormhole NTT v2 transfer accepting TransceiverInstruction[] and additionalPayload.
    function transfer(
        uint256 amount,
        uint16 recipientChain,
        bytes32 recipient,
        bytes32,
        bool shouldQueue,
        bytes memory transceiverInstructions,
        bytes memory additionalPayload
    ) external payable returns (uint64 msgId) {
        _validateTransceiverInstructions(transceiverInstructions);
        require(msg.value >= deliveryPrice, "MockNttManager: insufficient delivery fee");

        token.transferFrom(msg.sender, address(this), amount);
        if (mode == Mode.BURNING) {
            token.burnFrom(address(this), amount);
        }
        if (outboundCapacity >= amount) {
            outboundCapacity -= amount;
        }
        lastTransferAmount = amount;
        lastInstructions = transceiverInstructions;
        lastAdditionalPayload = additionalPayload;
        msgId = nextSequence++;
        emit NttTransferInitiated(msgId, amount, recipientChain, recipient, shouldQueue);

        uint256 excess = msg.value - deliveryPrice;
        if (excess > 0) {
            (bool refunded,) = payable(msg.sender).call{value: excess}("");
            require(refunded, "MockNttManager: excess msg.value refund failed");
        }
    }

    /// @notice Called exclusively by the configured Wormhole transceiver on inbound attestation.
    function attestationReceived(bytes32 digest, address recipient, uint256 amount, uint64 trimmedAmt, uint8 trimmedDec)
        external
    {
        require(msg.sender == transceiver, "MockNttManager: caller is not transceiver");
        require(!executedDigests[digest], "MockNttManager: digest already executed");
        require(_inboundQueue[digest].txTimestamp == 0, "MockNttManager: digest already queued");
        if (failInboundDelivery) {
            revert("MockNttManager: inbound delivery failed");
        }
        if (queueInboundTransfers) {
            uint64 ts = uint64(block.timestamp);
            _inboundQueue[digest] = InboundQueuedTransfer({
                amount: TrimmedAmount({amount: trimmedAmt, decimals: trimmedDec}), recipient: recipient, txTimestamp: ts
            });
            _queuedUntrimmedAmount[digest] = amount;
            emit NttInboundQueued(digest, recipient, amount, ts);
            return;
        }
        _deliver(digest, recipient, amount);
    }

    /// @notice Official INttManager.completeInboundQueuedTransfer(bytes32 digest) enforcing rateLimitDuration.
    function completeInboundQueuedTransfer(bytes32 digest) external {
        InboundQueuedTransfer memory queued = _inboundQueue[digest];
        require(queued.txTimestamp > 0, "MockNttManager: queued transfer not found");
        require(
            block.timestamp >= uint256(queued.txTimestamp) + uint256(rateLimitDuration),
            "MockNttManager: inbound transfer still rate-limited"
        );
        uint256 amount = _queuedUntrimmedAmount[digest];
        delete _inboundQueue[digest];
        delete _queuedUntrimmedAmount[digest];
        _deliver(digest, queued.recipient, amount);
    }

    function _deliver(bytes32 digest, address recipient, uint256 amount) internal {
        executedDigests[digest] = true;
        uint256 toDeliver = amount > inboundShortfall ? amount - inboundShortfall : 0;
        if (mode == Mode.LOCKING) {
            require(token.balanceOf(address(this)) >= toDeliver, "MockNttManager: insufficient locked custody");
            if (toDeliver > 0) {
                require(token.transfer(recipient, toDeliver), "MockNttManager: custody transfer failed");
            }
        } else {
            if (toDeliver > 0) {
                token.mint(recipient, toDeliver);
            }
        }
        emit NttInboundDelivered(digest, recipient, toDeliver, mode);
    }

    /// @dev Strictly validates official Wormhole NTT `TransceiverInstruction[]` wire encoding:
    ///      empty `""` OR `[uint8 count, (uint8 index, uint8 payloadLen, bytes payload)...]` with exact length.
    function _validateTransceiverInstructions(bytes memory encoded) internal pure {
        if (encoded.length == 0) {
            return;
        }
        uint8 count = uint8(encoded[0]);
        uint256 offset = 1;
        for (uint256 i = 0; i < count; i++) {
            require(offset + 2 <= encoded.length, "MockNttManager: malformed transceiverInstructions");
            uint8 payloadLen = uint8(encoded[offset + 1]);
            offset += 2 + uint256(payloadLen);
            require(offset <= encoded.length, "MockNttManager: truncated transceiverInstruction payload");
        }
        require(offset == encoded.length, "MockNttManager: trailing bytes in transceiverInstructions");
    }
}

/// @notice Strict mock Wormhole NTT Transceiver implementing IWormholeTransceiver.receiveMessage
///         and validating the official TransceiverMessage (0x9945ff10) -> NttManagerMessage ->
///         NativeTokenTransfer (0x994e5454) envelope and real nttManagerMessageDigest.
contract MockWormholeTransceiver {
    bytes4 public constant WH_TRANSCEIVER_PAYLOAD_PREFIX = 0x9945ff10;
    bytes4 public constant NATIVE_TOKEN_TRANSFER_PREFIX = 0x994e5454;

    MockWormholeCore public immutable wormhole;
    MockNttManager public immutable nttManager;

    mapping(bytes32 => bool) public consumedVmHashes;

    constructor(address wormhole_, address nttManager_) {
        wormhole = MockWormholeCore(wormhole_);
        nttManager = MockNttManager(nttManager_);
    }

    function receiveMessage(bytes calldata encodedMessage) external {
        (MockWormholeCore.VM memory vm, bool valid, string memory reason) = wormhole.parseAndVerifyVM(encodedMessage);
        require(valid, reason);
        require(!consumedVmHashes[vm.hash], "MockWormholeTransceiver: VAA already delivered");
        consumedVmHashes[vm.hash] = true;

        bytes memory payload = vm.payload;
        require(payload.length >= 72, "MockWormholeTransceiver: TransceiverMessage too short");
        require(_readBytes4(payload, 0) == WH_TRANSCEIVER_PAYLOAD_PREFIX, "MockWormholeTransceiver: invalid prefix");

        uint16 nttManagerPayloadLen = _readUint16(payload, 68);
        uint256 offset = 70 + uint256(nttManagerPayloadLen);
        require(payload.length >= offset + 2, "MockWormholeTransceiver: truncated nttManagerPayload");
        bytes memory encodedNttManagerMsg = _sliceBytes(payload, 70, nttManagerPayloadLen);
        uint16 transceiverPayloadLen = _readUint16(payload, offset);
        require(
            payload.length == offset + 2 + uint256(transceiverPayloadLen),
            "MockWormholeTransceiver: TransceiverMessage length mismatch"
        );

        // Derive official nttManagerMessageDigest = keccak256(abi.encodePacked(sourceChainId, encodedNttManagerMessage))
        bytes32 digest = keccak256(abi.encodePacked(vm.emitterChainId, encodedNttManagerMsg));

        // Parse NttManagerMessage -> NativeTokenTransfer (0x994e5454)
        require(encodedNttManagerMsg.length >= 66, "MockWormholeTransceiver: NttManagerMessage too short");
        uint16 nttPayloadLen = _readUint16(encodedNttManagerMsg, 64);
        require(
            encodedNttManagerMsg.length == 66 + uint256(nttPayloadLen),
            "MockWormholeTransceiver: NttManagerMessage length mismatch"
        );
        bytes memory encodedNtt = _sliceBytes(encodedNttManagerMsg, 66, nttPayloadLen);

        require(encodedNtt.length >= 81, "MockWormholeTransceiver: NativeTokenTransfer too short");
        require(
            _readBytes4(encodedNtt, 0) == NATIVE_TOKEN_TRANSFER_PREFIX,
            "MockWormholeTransceiver: invalid NativeTokenTransfer prefix"
        );

        uint8 trimmedDecimals = uint8(encodedNtt[4]);
        uint64 trimmedAmount = _readUint64(encodedNtt, 5);
        bytes32 recipientBytes = _readBytes32(encodedNtt, 45);
        uint16 additionalPayloadLen = _readUint16(encodedNtt, 79);
        require(
            encodedNtt.length == 81 + uint256(additionalPayloadLen),
            "MockWormholeTransceiver: NativeTokenTransfer length mismatch"
        );
        require(uint256(recipientBytes) >> 160 == 0, "MockWormholeTransceiver: non-EVM recipient");
        address recipient = address(uint160(uint256(recipientBytes)));

        uint8 tokenDecimals = nttManager.token().decimals();
        uint256 untrimmedAmount;
        if (trimmedDecimals == tokenDecimals) {
            untrimmedAmount = uint256(trimmedAmount);
        } else if (trimmedDecimals < tokenDecimals) {
            untrimmedAmount = uint256(trimmedAmount) * (10 ** (tokenDecimals - trimmedDecimals));
        } else {
            untrimmedAmount = uint256(trimmedAmount) / (10 ** (trimmedDecimals - tokenDecimals));
        }

        nttManager.attestationReceived(digest, recipient, untrimmedAmount, trimmedAmount, trimmedDecimals);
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
}
