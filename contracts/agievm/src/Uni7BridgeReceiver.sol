// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IModelVersionPromotionTarget} from "./IModelVersionPromotionTarget.sol";
import {ISignatureVerifier} from "./ISignatureVerifier.sol";
import {ModelRegistry} from "./ModelRegistry.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title Uni7BridgeReceiver
/// @notice Receptor EVM de mensagens cross-chain emitidas pelo contrato CosmWasm `MetacognitiveGate`
///         na testnet Juno `uni-7`.
/// @dev Exige vinculação estrita a `sourceChainId == keccak256("uni-7")`, `targetChainId == block.chainid`,
///      `targetBridgeReceiver == address(this)`, mandato duplo DAODAO + Agents DAO ativo e não expirado,
///      proteção anti-replay por hash/proposta/nonce e verificação criptográfica via `ISignatureVerifier`.
///      Em aprovação, executa atomicamente o registro em `ModelRegistry.sol` e a promoção em
///      `ModelVersionRegistry.sol`.
contract Uni7BridgeReceiver {
    error ZeroAddress();
    error Unauthorized();
    error InvalidSourceChain();
    error InvalidSourceContract();
    error InvalidTargetChain();
    error InvalidTargetReceiver();
    error BridgeReplayDetected();
    error InvalidBridgeSignature();
    error InvalidPromotionPayload();

    bytes32 public constant PILOT_SOURCE_CHAIN_ID = keccak256("uni-7");
    bytes32 public constant BRIDGE_DOMAIN_TAG = keccak256("ARKHE_UNI7_MODEL_PROMOTION_BRIDGE_V1");

    struct PromotionPayload {
        bytes32 sourceChainId;
        bytes32 sourceContractHash;
        uint256 targetChainId;
        address targetBridgeReceiver;
        uint64 bridgeNonce;
        bytes32 proposalId;
        string modelName;
        string modelVersion;
        address newModelAddress;
        bytes32 modelHashBefore;
        bytes32 modelHashAfter;
        bytes32 proofHash;
        uint64 mandateExpiresAt;
        bool daodaoMandateActive;
        bool agentsDaoMandateActive;
        bool pinVersion;
    }

    struct RelayResult {
        bool promoted;
        bytes32 reasonCode;
        bytes32 modelId;
        bytes32 messageHash;
    }

    event RelayerUpdated(bytes32 indexed relayerKey, bool authorized);
    event CrossChainPromotionExecuted(
        uint64 indexed bridgeNonce,
        bytes32 indexed proposalId,
        bytes32 indexed modelId,
        string modelName,
        string modelVersion,
        address newModelAddress,
        bytes32 modelHashAfter,
        bytes32 messageHash
    );
    event CrossChainPromotionRejected(
        uint64 indexed bridgeNonce,
        bytes32 indexed proposalId,
        bytes32 reasonCode,
        bytes32 messageHash
    );

    address public immutable deployer;
    ModelRegistry public immutable modelRegistry;
    IModelVersionPromotionTarget public immutable modelVersionRegistry;
    ISignatureVerifier public immutable signatureVerifier;
    bytes32 public immutable expectedSourceGateHash;

    uint64 public lastBridgeNonce;
    mapping(bytes32 => bool) public authorizedRelayers;
    mapping(bytes32 => bool) public consumedMessageHashes;
    mapping(bytes32 => bool) public consumedProposalIds;

    constructor(
        ModelRegistry modelRegistry_,
        IModelVersionPromotionTarget modelVersionRegistry_,
        ISignatureVerifier signatureVerifier_,
        bytes32 expectedSourceGateHash_
    ) {
        if (
            address(modelRegistry_) == address(0) || address(modelVersionRegistry_) == address(0)
                || address(signatureVerifier_) == address(0)
        ) {
            revert ZeroAddress();
        }
        if (expectedSourceGateHash_ == bytes32(0)) {
            revert InvalidSourceContract();
        }
        deployer = msg.sender;
        modelRegistry = modelRegistry_;
        modelVersionRegistry = modelVersionRegistry_;
        signatureVerifier = signatureVerifier_;
        expectedSourceGateHash = expectedSourceGateHash_;
    }

    modifier onlyDeployer() {
        if (msg.sender != deployer) revert Unauthorized();
        _;
    }

    /// @notice Autoriza ou revoga uma chave de relayer/validador da ponte `uni-7`.
    function setAuthorizedRelayer(
        bytes32 signatureScheme,
        bytes calldata pubkey,
        bool authorized
    ) external onlyDeployer {
        bytes32 relayerKey = keccak256(abi.encodePacked(signatureScheme, pubkey));
        authorizedRelayers[relayerKey] = authorized;
        emit RelayerUpdated(relayerKey, authorized);
    }

    /// @notice Calcula o digest canônico vinculado à cadeia de origem (`uni-7`), cadeia EVM de destino
    ///         (`block.chainid`), endereço deste receptor e `bridgeNonce`.
    function computeMessageHash(PromotionPayload calldata payload) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                BRIDGE_DOMAIN_TAG,
                payload.sourceChainId,
                payload.sourceContractHash,
                payload.targetChainId,
                payload.targetBridgeReceiver,
                payload.bridgeNonce,
                payload.proposalId,
                keccak256(bytes(payload.modelName)),
                keccak256(bytes(payload.modelVersion)),
                payload.newModelAddress,
                payload.modelHashBefore,
                payload.modelHashAfter,
                payload.proofHash,
                payload.mandateExpiresAt,
                payload.daodaoMandateActive,
                payload.agentsDaoMandateActive,
                payload.pinVersion
            )
        );
    }

    /// @notice Valida a prova cross-chain da `uni-7` e executa atomicamente o registro em
    ///         `ModelRegistry.sol` e a promoção em `ModelVersionRegistry.sol`.
    function relayPromotion(
        PromotionPayload calldata payload,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme
    ) external returns (RelayResult memory result) {
        // 1. Vinculação estrita de cadeia piloto (`uni-7`), contrato de origem e cadeia EVM de destino.
        if (payload.sourceChainId != PILOT_SOURCE_CHAIN_ID) revert InvalidSourceChain();
        if (payload.sourceContractHash != expectedSourceGateHash) revert InvalidSourceContract();
        if (payload.targetChainId != block.chainid) revert InvalidTargetChain();
        if (payload.targetBridgeReceiver != address(this)) revert InvalidTargetReceiver();

        if (
            payload.proposalId == bytes32(0) || bytes(payload.modelName).length == 0
                || bytes(payload.modelVersion).length == 0 || payload.newModelAddress == address(0)
                || payload.modelHashAfter == bytes32(0) || payload.proofHash == bytes32(0)
        ) {
            revert InvalidPromotionPayload();
        }

        bytes32 messageHash = computeMessageHash(payload);

        // 2. Proteção anti-replay estrita (hash da mensagem, proposalId e nonce monotônico).
        if (
            consumedMessageHashes[messageHash] || consumedProposalIds[payload.proposalId]
                || payload.bridgeNonce <= lastBridgeNonce
        ) {
            revert BridgeReplayDetected();
        }

        // 3. Autenticação criptográfica do relayer/validador autorizado da ponte.
        bytes32 relayerKey = keccak256(abi.encodePacked(signatureScheme, pubkey));
        if (!authorizedRelayers[relayerKey]) {
            revert InvalidBridgeSignature();
        }
        (bool validSig, bytes32 sigReason) =
            signatureVerifier.verify(messageHash, signature, pubkey, signatureScheme);
        if (!validSig || sigReason != ReasonCodes.APPROVED) {
            revert InvalidBridgeSignature();
        }

        // 4. Mandato duplo DAODAO + Agents DAO ativo e não expirado; caso ausente/expirado,
        //    retorna `REJECTED_NO_MANDATE` sem mutar estado de registro ou anti-replay.
        if (
            !payload.daodaoMandateActive || !payload.agentsDaoMandateActive
                || payload.mandateExpiresAt <= block.timestamp
        ) {
            emit CrossChainPromotionRejected(
                payload.bridgeNonce, payload.proposalId, ReasonCodes.REJECTED_NO_MANDATE, messageHash
            );
            return RelayResult({
                promoted: false,
                reasonCode: ReasonCodes.REJECTED_NO_MANDATE,
                modelId: bytes32(0),
                messageHash: messageHash
            });
        }

        // 5. Atualiza estado anti-replay e executa atomicamente registro + promoção.
        consumedMessageHashes[messageHash] = true;
        consumedProposalIds[payload.proposalId] = true;
        lastBridgeNonce = payload.bridgeNonce;

        bytes32 modelId =
            modelVersionRegistry.computeModelId(payload.modelName, payload.modelVersion);
        modelRegistry.registerModel(modelId, payload.newModelAddress);
        modelVersionRegistry.recordAndPromoteFromBridge(
            payload.modelName, payload.modelVersion, payload.newModelAddress, payload.pinVersion
        );

        // forge-lint: disable-next-line(reentrancy-events)
        emit CrossChainPromotionExecuted(
            payload.bridgeNonce,
            payload.proposalId,
            modelId,
            payload.modelName,
            payload.modelVersion,
            payload.newModelAddress,
            payload.modelHashAfter,
            messageHash
        );

        return RelayResult({
            promoted: true,
            reasonCode: ReasonCodes.AUTHORIZED_FOR_INTEGRATION,
            modelId: modelId,
            messageHash: messageHash
        });
    }
}
