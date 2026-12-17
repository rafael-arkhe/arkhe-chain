// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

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

/// @notice Strict mock Circle CCTP V2 MessageTransmitter supporting full 256-bit bytes32 nonces.
contract MockMessageTransmitter {
    MockERC20 public immutable usdc;
    bytes32 public requiredAttestationHash;
    mapping(bytes32 => bool) public usedNonces;

    event MessageReceived(
        bytes32 indexed messageHash, bytes32 indexed sourceNonce, address indexed recipient, uint256 amount
    );

    constructor(address usdcToken, bytes32 expectedAttestationHash) {
        usdc = MockERC20(usdcToken);
        requiredAttestationHash = expectedAttestationHash;
    }

    function receiveMessage(bytes calldata message, bytes calldata attestation) external returns (bool success) {
        if (keccak256(attestation) != requiredAttestationHash) {
            return false;
        }
        require(message.length >= 248, "short CCTP V2 message");

        uint32 sourceDomain = uint32(bytes4(message[4:8]));
        bytes32 sourceNonce = bytes32(message[12:44]);
        bytes32 nonceKey = keccak256(abi.encode(sourceDomain, sourceNonce));
        if (usedNonces[nonceKey]) {
            return false;
        }
        usedNonces[nonceKey] = true;

        // Parse mintRecipient (bytes 184..216) and amount (bytes 216..248) from CCTP V2 BurnMessage.
        bytes32 mintRecipient = bytes32(message[184:216]);
        uint256 amount = uint256(bytes32(message[216:248]));
        address recipient = address(uint160(uint256(mintRecipient)));
        usdc.mint(recipient, amount);
        emit MessageReceived(keccak256(message), sourceNonce, recipient, amount);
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

/// @notice Strict mock Wormhole NTT Manager enforcing real LOCKING custody and official INttManager surface.
/// @dev Deliberately omits non-existent `completeInboundTransfer`.
contract MockNttManager {
    enum Mode {
        LOCKING,
        BURNING
    }

    struct QueuedTransfer {
        address recipient;
        uint256 amount;
        bool exists;
    }

    MockERC20 public immutable token;
    Mode public mode;
    address public transceiver;
    uint64 public nextSequence = 1;
    uint256 public outboundCapacity;
    bytes public lastInstructions;
    bool public failInboundDelivery;
    bool public queueInboundTransfers;
    uint256 public inboundShortfall;

    mapping(bytes32 => QueuedTransfer) public inboundQueue;
    mapping(bytes32 => bool) public executedDigests;

    event NttTransferInitiated(
        uint64 indexed sequence, uint256 amount, uint16 recipientChain, bytes32 recipient, bool shouldQueue
    );

    event NttInboundQueued(bytes32 indexed digest, address indexed recipient, uint256 amount);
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

    function transfer(
        uint256 amount,
        uint16 recipientChain,
        bytes32 recipient,
        bytes32,
        bool shouldQueue,
        bytes memory transceiverInstructions
    ) external payable returns (uint64 msgId) {
        token.transferFrom(msg.sender, address(this), amount);
        if (mode == Mode.BURNING) {
            token.burnFrom(address(this), amount);
        }
        if (outboundCapacity >= amount) {
            outboundCapacity -= amount;
        }
        lastInstructions = transceiverInstructions;
        msgId = nextSequence++;
        emit NttTransferInitiated(msgId, amount, recipientChain, recipient, shouldQueue);
    }

    /// @notice Called exclusively by the configured Wormhole transceiver on inbound attestation.
    function attestationReceived(bytes32 digest, address recipient, uint256 amount) external {
        require(msg.sender == transceiver, "MockNttManager: caller is not transceiver");
        require(!executedDigests[digest], "MockNttManager: digest already executed");
        if (failInboundDelivery) {
            revert("MockNttManager: inbound delivery failed");
        }
        if (queueInboundTransfers) {
            inboundQueue[digest] = QueuedTransfer({recipient: recipient, amount: amount, exists: true});
            emit NttInboundQueued(digest, recipient, amount);
            return;
        }
        _deliver(digest, recipient, amount);
    }

    /// @notice Official INttManager.completeInboundQueuedTransfer(bytes32 digest).
    function completeInboundQueuedTransfer(bytes32 digest) external {
        QueuedTransfer memory queued = inboundQueue[digest];
        require(queued.exists, "MockNttManager: queued transfer not found");
        delete inboundQueue[digest];
        _deliver(digest, queued.recipient, queued.amount);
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
}

/// @notice Strict mock Wormhole NTT Transceiver implementing IWormholeTransceiver.receiveMessage.
contract MockWormholeTransceiver {
    bytes32 public constant ARKHE_NTT_PAYLOAD_V1_TAG = keccak256("ARKHE_NTT_PAYLOAD_V1");
    uint256 public constant ARKHE_NTT_PAYLOAD_V1_LEN = 224;

    MockWormholeCore public immutable wormhole;
    MockNttManager public immutable nttManager;

    constructor(address wormhole_, address nttManager_) {
        wormhole = MockWormholeCore(wormhole_);
        nttManager = MockNttManager(nttManager_);
    }

    function receiveMessage(bytes calldata encodedMessage) external {
        (MockWormholeCore.VM memory vm, bool valid, string memory reason) = wormhole.parseAndVerifyVM(encodedMessage);
        require(valid, reason);
        require(vm.payload.length == ARKHE_NTT_PAYLOAD_V1_LEN, "MockWormholeTransceiver: invalid payload length");
        (bytes32 tag,,, uint256 amount, bytes32 recipientBytes,,) =
            abi.decode(vm.payload, (bytes32, bytes32, bytes32, uint256, bytes32, uint256, bytes32));
        require(tag == ARKHE_NTT_PAYLOAD_V1_TAG, "MockWormholeTransceiver: invalid payload tag");
        require(uint256(recipientBytes) >> 160 == 0, "MockWormholeTransceiver: non-EVM recipient");
        address recipient = address(uint160(uint256(recipientBytes)));
        nttManager.attestationReceived(vm.hash, recipient, amount);
    }
}
