// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

/// @notice Minimal Circle CCTP TokenMessenger interface for USDC burn-and-mint transfers (V1 + V2 hooks).
interface ITokenMessenger {
    function depositForBurn(uint256 amount, uint32 destinationDomain, bytes32 mintRecipient, address burnToken)
        external
        returns (uint64 nonce);

    function depositForBurnWithCaller(
        uint256 amount,
        uint32 destinationDomain,
        bytes32 mintRecipient,
        address burnToken,
        bytes32 destinationCaller
    ) external returns (uint64 nonce);

    function depositForBurnWithHook(
        uint256 amount,
        uint32 destinationDomain,
        bytes32 mintRecipient,
        address burnToken,
        bytes32 destinationCaller,
        uint256 maxFee,
        uint32 minFinalityThreshold,
        bytes calldata hookData
    ) external;
}

/// @notice Minimal Circle CCTP MessageTransmitter interface for attestation-verified minting.
interface IMessageTransmitter {
    function receiveMessage(bytes calldata message, bytes calldata attestation) external returns (bool success);

    function usedNonces(bytes32 sourceAndNonce) external view returns (uint256);

    function signatureThreshold() external view returns (uint256);

    function isEnabledAttester(address attester) external view returns (bool);
}

/// @title ArkheRoyaltyGateway (Circle CCTP)
/// @notice Cross-chain USDC royalty settlement gateway binding Arkhe work IDs,
///         provenance hashes, and split metadata to Circle CCTP burn/mint flows.
/// @dev Requires external smart-contract security audit and testnet soak before mainnet deployment.
contract ArkheRoyaltyGateway is AccessControl, Pausable, ReentrancyGuard {
    using SafeERC20 for IERC20;

    bytes32 public constant RELAYER_ROLE = keccak256("RELAYER_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    bytes32 public constant TREASURY_ROLE = keccak256("TREASURY_ROLE");

    uint16 public constant TOTAL_BPS = 10_000;
    uint256 public constant MAX_SPLITS = 16;

    /// @notice Circle CCTP Solana destination domain identifier (domain 5).
    uint32 public constant SOLANA_CCTP_DOMAIN = 5;

    /// @notice Domain-separated tag identifying Arkhe provenance hook payloads inside CCTP V2 BurnMessage.
    bytes32 public constant ARKHE_CCTP_HOOK_TAG = keccak256("ARKHE_CCTP_HOOK_V1");

    /// @notice Circle CCTP V2 message header & BurnMessageV2 fixed byte offsets.
    uint32 public constant CCTP_V2_VERSION = 1;
    uint256 private constant CCTP_V2_HEADER_LEN = 148;
    uint256 private constant CCTP_V2_BURN_BODY_FIXED_LEN = 228;
    uint256 private constant CCTP_V2_HOOK_OFFSET = CCTP_V2_HEADER_LEN + CCTP_V2_BURN_BODY_FIXED_LEN;
    uint256 private constant ARKHE_HOOK_DATA_LEN = 128;

    /// @notice Upper bound for defaultMaxFee (100 USDC in 6-decimal base units).
    uint256 public constant MAX_DEFAULT_CCTP_FEE = 100_000_000;

    /// @notice Hard upper bound for defaultMaxFeeBps (500 bps = 5% of principal).
    uint16 public constant MAX_FEE_BPS_CAP = 500;

    /// @notice Supported Circle CCTP V2 finality threshold bounds (1000 = fast/confirmed, 2000 = finalized).
    uint32 public constant MIN_CCTP_FINALITY_THRESHOLD = 1000;
    uint32 public constant MAX_CCTP_FINALITY_THRESHOLD = 2000;

    /// @notice Default CCTP V2 finality threshold (2000 = finalized).
    uint32 public defaultMinFinalityThreshold = 2000;
    uint256 public defaultMaxFee = 0;

    /// @notice Default proportional CCTP V2 maxFee cap in basis points of principal (500 bps = 5%).
    uint16 public defaultMaxFeeBps = MAX_FEE_BPS_CAP;

    struct RoyaltySplit {
        bytes32 recipient;
        uint16 bps;
    }

    struct SettlementRecord {
        bytes32 settlementId;
        bytes32 workId;
        bytes32 provenanceHash;
        address payer;
        uint256 amount;
        uint32 destinationDomain;
        bytes32 mintRecipient;
        bytes32 destinationCaller;
        bytes32 clientNonce;
        bytes32 splitsHash;
        uint256 maxFee;
        uint32 minFinalityThreshold;
        uint64 timestamp;
    }

    struct InboundReceipt {
        bytes32 receiptId;
        bytes32 workId;
        bytes32 provenanceHash;
        uint256 amount;
        bytes32 splitsHash;
        bytes32 sourceTxHash;
        uint32 sourceDomain;
        bytes32 sourceNonce;
        address relayer;
        uint64 settledAt;
    }

    IERC20 public immutable usdc;
    ITokenMessenger public tokenMessenger;
    IMessageTransmitter public messageTransmitter;

    mapping(uint32 => bool) public allowedDestinationDomains;
    mapping(uint32 => bytes32) public trustedRemoteGateways;
    mapping(bytes32 => bool) public processedSettlements;
    mapping(address => mapping(bytes32 => bool)) public usedClientNonces;
    mapping(bytes32 => SettlementRecord) public settlements;

    mapping(bytes32 => bool) public processedReceipts;
    mapping(bytes32 => bool) public processedNonces;
    mapping(bytes32 => InboundReceipt) public inboundReceipts;

    error ZeroAddress();
    error ZeroAmount();
    error InvalidWorkId();
    error InvalidProvenanceHash();
    error InvalidMintRecipient();
    error InvalidClientNonce();
    error DestinationDomainNotAllowed(uint32 domain);
    error DuplicateClientNonce(address payer, bytes32 clientNonce);
    error SettlementAlreadyProcessed(bytes32 settlementId);
    error ReceiptAlreadyProcessed(bytes32 receiptId);
    error NonceAlreadyProcessed(bytes32 sourceAndNonce);
    error InvalidSplitsLength(uint256 length);
    error InvalidSplitRecipient(uint256 index);
    error InvalidSplitBps(uint256 totalBps);
    error CctpMessageReceiveFailed();
    error InvalidCctpAttestation(string reason);
    error InvalidCctpMessage(string reason);
    error CctpSourceDomainMismatch(uint32 expected, uint32 actual);
    error CctpNonceMismatch(bytes32 expected, bytes32 actual);
    error CctpProvenanceMismatch(
        bytes32 expectedWorkId, bytes32 actualWorkId, bytes32 expectedProvenanceHash, bytes32 actualProvenanceHash
    );
    error UntrustedRemoteGateway(uint32 sourceDomain, bytes32 messageSender);
    error MaxFeeExceedsCap(uint256 maxFee, uint256 cap);
    error MaxFeeBpsExceedsCap(uint16 maxFeeBps, uint16 cap);
    error FeeExceedsPrincipal(uint256 amount, uint256 maxFee);
    error InvalidFinalityThreshold(uint32 threshold, uint32 minThreshold, uint32 maxThreshold);

    event RoyaltySettledViaCCTP(
        bytes32 indexed settlementId,
        bytes32 indexed workId,
        bytes32 indexed provenanceHash,
        address payer,
        uint256 amount,
        uint32 destinationDomain,
        bytes32 mintRecipient,
        bytes32 destinationCaller,
        bytes32 clientNonce,
        bytes32 splitsHash,
        uint256 maxFee,
        uint32 minFinalityThreshold
    );

    event RoyaltySettlementCompleted(
        bytes32 indexed receiptId,
        bytes32 indexed workId,
        bytes32 indexed provenanceHash,
        uint32 sourceDomain,
        bytes32 sourceNonce,
        bytes32 sourceTxHash,
        address relayer,
        uint256 amount,
        bytes32 splitsHash
    );

    event DestinationDomainUpdated(uint32 indexed domain, bool allowed);
    event TrustedRemoteGatewayUpdated(uint32 indexed domain, bytes32 remoteGateway);
    event TokenMessengerUpdated(address indexed previousMessenger, address indexed newMessenger);
    event MessageTransmitterUpdated(address indexed previousTransmitter, address indexed newTransmitter);
    event TreasuryParametersUpdated(
        uint256 previousMaxFee, uint256 newMaxFee, uint32 previousMinFinalityThreshold, uint32 newMinFinalityThreshold
    );
    event DefaultMaxFeeBpsUpdated(uint16 previousMaxFeeBps, uint16 newMaxFeeBps);

    constructor(address admin, address usdcToken, address cctpTokenMessenger, address cctpMessageTransmitter) {
        if (
            admin == address(0) || usdcToken == address(0) || cctpTokenMessenger == address(0)
                || cctpMessageTransmitter == address(0)
        ) {
            revert ZeroAddress();
        }

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(PAUSER_ROLE, admin);
        _grantRole(TREASURY_ROLE, admin);

        usdc = IERC20(usdcToken);
        tokenMessenger = ITokenMessenger(cctpTokenMessenger);
        messageTransmitter = IMessageTransmitter(cctpMessageTransmitter);

        allowedDestinationDomains[SOLANA_CCTP_DOMAIN] = true;
        emit DestinationDomainUpdated(SOLANA_CCTP_DOMAIN, true);
    }

    /// @notice Burns USDC via Circle CCTP bound to an Arkhe work ID, provenance hash, and split metadata.
    function settleRoyaltyViaCCTP(
        bytes32 workId,
        bytes32 provenanceHash,
        uint256 amount,
        uint32 destinationDomain,
        bytes32 mintRecipient,
        bytes32 destinationCaller,
        RoyaltySplit[] calldata splits,
        bytes32 clientNonce
    ) external nonReentrant whenNotPaused returns (bytes32 settlementId) {
        if (workId == bytes32(0)) revert InvalidWorkId();
        if (provenanceHash == bytes32(0)) revert InvalidProvenanceHash();
        if (amount == 0) revert ZeroAmount();
        if (mintRecipient == bytes32(0)) revert InvalidMintRecipient();
        if (clientNonce == bytes32(0)) revert InvalidClientNonce();
        if (!allowedDestinationDomains[destinationDomain]) {
            revert DestinationDomainNotAllowed(destinationDomain);
        }
        if (usedClientNonces[msg.sender][clientNonce]) {
            revert DuplicateClientNonce(msg.sender, clientNonce);
        }

        bytes32 splitsHash = _validateAndHashSplits(splits);

        uint256 effectiveMaxFee = Math.min(defaultMaxFee, Math.mulDiv(amount, defaultMaxFeeBps, TOTAL_BPS));
        if (amount <= effectiveMaxFee) {
            revert FeeExceedsPrincipal(amount, effectiveMaxFee);
        }
        uint32 minFinalityThreshold = defaultMinFinalityThreshold;

        settlementId = computeSettlementId(
            block.chainid, msg.sender, workId, provenanceHash, amount, destinationDomain, mintRecipient, clientNonce
        );
        if (processedSettlements[settlementId]) {
            revert SettlementAlreadyProcessed(settlementId);
        }

        usedClientNonces[msg.sender][clientNonce] = true;
        processedSettlements[settlementId] = true;

        usdc.safeTransferFrom(msg.sender, address(this), amount);
        usdc.forceApprove(address(tokenMessenger), amount);

        bytes memory hookData = encodeHookData(workId, provenanceHash, splitsHash);

        tokenMessenger.depositForBurnWithHook(
            amount,
            destinationDomain,
            mintRecipient,
            address(usdc),
            destinationCaller,
            effectiveMaxFee,
            minFinalityThreshold,
            hookData
        );

        settlements[settlementId] = SettlementRecord({
            settlementId: settlementId,
            workId: workId,
            provenanceHash: provenanceHash,
            payer: msg.sender,
            amount: amount,
            destinationDomain: destinationDomain,
            mintRecipient: mintRecipient,
            destinationCaller: destinationCaller,
            clientNonce: clientNonce,
            splitsHash: splitsHash,
            maxFee: effectiveMaxFee,
            minFinalityThreshold: minFinalityThreshold,
            timestamp: uint64(block.timestamp)
        });

        emit RoyaltySettledViaCCTP(
            settlementId,
            workId,
            provenanceHash,
            msg.sender,
            amount,
            destinationDomain,
            mintRecipient,
            destinationCaller,
            clientNonce,
            splitsHash,
            effectiveMaxFee,
            minFinalityThreshold
        );
    }

    /// @notice Completes an inbound Circle CCTP royalty settlement after Circle attestation verification.
    /// @dev Restricted to RELAYER_ROLE and idempotently protected by deterministic receiptId.
    ///      Parses and verifies sourceDomain, sourceNonce, workId, and provenanceHash directly
    ///      from the attested CCTP V2 message and its Arkhe hook data.
    function completeRoyaltySettlement(
        bytes calldata cctpMessage,
        bytes calldata attestation,
        bytes32 workId,
        bytes32 provenanceHash,
        uint32 sourceDomain,
        bytes32 sourceNonce,
        bytes32 sourceTxHash
    ) external nonReentrant whenNotPaused onlyRole(RELAYER_ROLE) returns (bytes32 receiptId) {
        if (workId == bytes32(0)) revert InvalidWorkId();
        if (provenanceHash == bytes32(0)) revert InvalidProvenanceHash();

        (uint256 amount, bytes32 splitsHash) =
            _verifyCctpV2Message(cctpMessage, workId, provenanceHash, sourceDomain, sourceNonce);

        bytes32 sourceAndNonce = keccak256(abi.encode(sourceDomain, sourceNonce));
        receiptId = computeReceiptId(workId, provenanceHash, sourceDomain, sourceNonce, sourceTxHash);
        if (processedReceipts[receiptId]) {
            revert ReceiptAlreadyProcessed(receiptId);
        }
        if (processedNonces[sourceAndNonce]) {
            revert NonceAlreadyProcessed(sourceAndNonce);
        }

        processedReceipts[receiptId] = true;
        processedNonces[sourceAndNonce] = true;

        if (messageTransmitter.usedNonces(sourceAndNonce) == 0) {
            bool ok = messageTransmitter.receiveMessage(cctpMessage, attestation);
            if (!ok) revert CctpMessageReceiveFailed();
        } else {
            // Even if a permissionless third party already delivered this CCTP V2 message on-chain,
            // never skip cryptographic verification of Circle's attestation quorum over cctpMessage.
            _verifyCircleAttestation(cctpMessage, attestation);
        }

        inboundReceipts[receiptId] = InboundReceipt({
            receiptId: receiptId,
            workId: workId,
            provenanceHash: provenanceHash,
            amount: amount,
            splitsHash: splitsHash,
            sourceTxHash: sourceTxHash,
            sourceDomain: sourceDomain,
            sourceNonce: sourceNonce,
            relayer: msg.sender,
            settledAt: uint64(block.timestamp)
        });

        emit RoyaltySettlementCompleted(
            receiptId, workId, provenanceHash, sourceDomain, sourceNonce, sourceTxHash, msg.sender, amount, splitsHash
        );
    }

    /// @notice Encodes Arkhe provenance hook data embedded in Circle CCTP V2 BurnMessage hookData.
    function encodeHookData(bytes32 workId, bytes32 provenanceHash, bytes32 splitsHash)
        public
        pure
        returns (bytes memory)
    {
        return abi.encode(ARKHE_CCTP_HOOK_TAG, workId, provenanceHash, splitsHash);
    }

    function _verifyCctpV2Message(
        bytes calldata cctpMessage,
        bytes32 expectedWorkId,
        bytes32 expectedProvenanceHash,
        uint32 expectedSourceDomain,
        bytes32 expectedSourceNonce
    ) internal view returns (uint256 amount, bytes32 splitsHash) {
        if (cctpMessage.length < CCTP_V2_HOOK_OFFSET + ARKHE_HOOK_DATA_LEN) {
            revert InvalidCctpMessage("message shorter than CCTP V2 BurnMessage with Arkhe hook");
        }

        if (uint32(bytes4(cctpMessage[0:4])) != CCTP_V2_VERSION) {
            revert InvalidCctpMessage("unsupported CCTP message version");
        }

        uint32 msgSourceDomain = uint32(bytes4(cctpMessage[4:8]));
        if (msgSourceDomain != expectedSourceDomain) {
            revert CctpSourceDomainMismatch(expectedSourceDomain, msgSourceDomain);
        }

        bytes32 msgNonce = bytes32(cctpMessage[12:44]);
        if (msgNonce != expectedSourceNonce) {
            revert CctpNonceMismatch(expectedSourceNonce, msgNonce);
        }

        if (uint32(bytes4(cctpMessage[CCTP_V2_HEADER_LEN:CCTP_V2_HEADER_LEN + 4])) != CCTP_V2_VERSION) {
            revert InvalidCctpMessage("unsupported CCTP BurnMessage version");
        }

        // BurnMessageV2.amount is at offset 68..100 within messageBody (216..248 overall).
        amount = uint256(bytes32(cctpMessage[CCTP_V2_HEADER_LEN + 68:CCTP_V2_HEADER_LEN + 100]));
        if (amount == 0) {
            revert InvalidCctpMessage("zero amount in CCTP BurnMessage");
        }

        // BurnMessageV2.messageSender is at offset 100..132 within messageBody (248..280 overall).
        bytes32 msgSender = bytes32(cctpMessage[CCTP_V2_HEADER_LEN + 100:CCTP_V2_HEADER_LEN + 132]);
        bytes32 trustedRemote = trustedRemoteGateways[msgSourceDomain];
        if (trustedRemote == bytes32(0) || trustedRemote != msgSender) {
            revert UntrustedRemoteGateway(msgSourceDomain, msgSender);
        }

        bytes calldata hookData = cctpMessage[CCTP_V2_HOOK_OFFSET:];
        if (hookData.length != ARKHE_HOOK_DATA_LEN) {
            revert InvalidCctpMessage("invalid Arkhe hook data length");
        }

        (bytes32 hookTag, bytes32 hookWorkId, bytes32 hookProvenanceHash, bytes32 hookSplitsHash) =
            abi.decode(hookData, (bytes32, bytes32, bytes32, bytes32));
        if (hookTag != ARKHE_CCTP_HOOK_TAG) {
            revert InvalidCctpMessage("invalid Arkhe hook tag");
        }
        if (hookWorkId == bytes32(0) || hookProvenanceHash == bytes32(0) || hookSplitsHash == bytes32(0)) {
            revert InvalidCctpMessage("empty provenance fields in Arkhe hook");
        }
        if (hookWorkId != expectedWorkId || hookProvenanceHash != expectedProvenanceHash) {
            revert CctpProvenanceMismatch(expectedWorkId, hookWorkId, expectedProvenanceHash, hookProvenanceHash);
        }

        splitsHash = hookSplitsHash;
    }

    function _verifyCircleAttestation(bytes calldata cctpMessage, bytes calldata attestation) internal view {
        uint256 threshold = messageTransmitter.signatureThreshold();
        if (threshold == 0) {
            revert InvalidCctpAttestation("signature threshold is zero");
        }
        if (attestation.length != threshold * 65) {
            revert InvalidCctpAttestation("invalid attestation length");
        }

        bytes32 digest = keccak256(cctpMessage);
        address latestAttester = address(0);

        for (uint256 i = 0; i < threshold; ++i) {
            uint256 offset = i * 65;
            bytes32 r = bytes32(attestation[offset:offset + 32]);
            bytes32 s = bytes32(attestation[offset + 32:offset + 64]);
            uint8 v = uint8(attestation[offset + 64]);

            (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, v, r, s);
            if (err != ECDSA.RecoverError.NoError || recovered == address(0)) {
                revert InvalidCctpAttestation("invalid attestation signature");
            }
            if (recovered <= latestAttester) {
                revert InvalidCctpAttestation("attesters not strictly increasing");
            }
            if (!messageTransmitter.isEnabledAttester(recovered)) {
                revert InvalidCctpAttestation("signer is not an enabled attester");
            }
            latestAttester = recovered;
        }
    }

    function computeSettlementId(
        uint256 chainId,
        address payer,
        bytes32 workId,
        bytes32 provenanceHash,
        uint256 amount,
        uint32 destinationDomain,
        bytes32 mintRecipient,
        bytes32 clientNonce
    ) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                "ARKHE_CCTP_SETTLEMENT_V1",
                chainId,
                payer,
                workId,
                provenanceHash,
                amount,
                destinationDomain,
                mintRecipient,
                clientNonce
            )
        );
    }

    function computeReceiptId(
        bytes32 workId,
        bytes32 provenanceHash,
        uint32 sourceDomain,
        bytes32 sourceNonce,
        bytes32 sourceTxHash
    ) public pure returns (bytes32) {
        return keccak256(
            abi.encode("ARKHE_CCTP_RECEIPT_V1", workId, provenanceHash, sourceDomain, sourceNonce, sourceTxHash)
        );
    }

    function setDestinationDomainAllowed(uint32 domain, bool allowed) external onlyRole(DEFAULT_ADMIN_ROLE) {
        allowedDestinationDomains[domain] = allowed;
        emit DestinationDomainUpdated(domain, allowed);
    }

    function setTrustedRemoteGateway(uint32 domain, bytes32 remoteGateway) external onlyRole(DEFAULT_ADMIN_ROLE) {
        trustedRemoteGateways[domain] = remoteGateway;
        emit TrustedRemoteGatewayUpdated(domain, remoteGateway);
    }

    function updateTokenMessenger(address newMessenger) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (newMessenger == address(0)) revert ZeroAddress();
        address previous = address(tokenMessenger);
        tokenMessenger = ITokenMessenger(newMessenger);
        emit TokenMessengerUpdated(previous, newMessenger);
    }

    function updateMessageTransmitter(address newTransmitter) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (newTransmitter == address(0)) revert ZeroAddress();
        address previous = address(messageTransmitter);
        messageTransmitter = IMessageTransmitter(newTransmitter);
        emit MessageTransmitterUpdated(previous, newTransmitter);
    }

    function setDefaultFeePolicy(uint256 maxFee, uint32 minFinalityThreshold) external onlyRole(TREASURY_ROLE) {
        if (maxFee > MAX_DEFAULT_CCTP_FEE) {
            revert MaxFeeExceedsCap(maxFee, MAX_DEFAULT_CCTP_FEE);
        }
        if (minFinalityThreshold < MIN_CCTP_FINALITY_THRESHOLD || minFinalityThreshold > MAX_CCTP_FINALITY_THRESHOLD) {
            revert InvalidFinalityThreshold(
                minFinalityThreshold, MIN_CCTP_FINALITY_THRESHOLD, MAX_CCTP_FINALITY_THRESHOLD
            );
        }

        uint256 previousMaxFee = defaultMaxFee;
        uint32 previousMinFinalityThreshold = defaultMinFinalityThreshold;
        defaultMaxFee = maxFee;
        defaultMinFinalityThreshold = minFinalityThreshold;

        emit TreasuryParametersUpdated(previousMaxFee, maxFee, previousMinFinalityThreshold, minFinalityThreshold);
    }

    function setDefaultMaxFeeBps(uint16 maxFeeBps) external onlyRole(TREASURY_ROLE) {
        if (maxFeeBps > MAX_FEE_BPS_CAP) {
            revert MaxFeeBpsExceedsCap(maxFeeBps, MAX_FEE_BPS_CAP);
        }

        uint16 previousMaxFeeBps = defaultMaxFeeBps;
        defaultMaxFeeBps = maxFeeBps;

        emit DefaultMaxFeeBpsUpdated(previousMaxFeeBps, maxFeeBps);
    }

    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(PAUSER_ROLE) {
        _unpause();
    }

    function _validateAndHashSplits(RoyaltySplit[] calldata splits) internal pure returns (bytes32) {
        uint256 len = splits.length;
        if (len == 0 || len > MAX_SPLITS) revert InvalidSplitsLength(len);

        uint256 totalBps = 0;
        for (uint256 i = 0; i < len; ++i) {
            if (splits[i].recipient == bytes32(0)) revert InvalidSplitRecipient(i);
            if (splits[i].bps == 0) revert InvalidSplitBps(0);
            totalBps += splits[i].bps;
        }
        if (totalBps != TOTAL_BPS) revert InvalidSplitBps(totalBps);

        return keccak256(abi.encode(splits));
    }
}
