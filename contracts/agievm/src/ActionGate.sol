// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IChatModel} from "./IChatModel.sol";
import {ISignatureVerifier} from "./ISignatureVerifier.sol";
import {ModelRegistry} from "./ModelRegistry.sol";
import {ReasonCodes} from "./ReasonCodes.sol";
import {SafetyPlaneStub} from "./SafetyPlaneStub.sol";
import {WormGraphReceiptAnchor} from "./WormGraphReceiptAnchor.sol";

/// @title ActionGate
/// @notice Portão de execução on-chain do AGIEVM (Stage 0 / Stage 1).
/// @dev Delega verificação criptográfica a ISignatureVerifier e impõe a ordem estrita:
///      SafetyPlaneStub.isActionAllowed -> ISignatureVerifier.verify -> nonce monotônico
///      -> ModelRegistry.resolve(modelId) -> IChatModel.chat(bytes) -> WormGraphReceiptAnchor.
contract ActionGate {
    error ZeroAddress();
    error Unauthorized();
    error ReceiptAnchorAlreadySet();

    struct GateResult {
        bool approved;
        bytes32 reasonCode;
        bytes32 receiptHash;
        bytes32 chatSeed;
        bytes32 replyHash;
        bytes reply;
    }

    event ReceiptAnchorBound(address indexed receiptAnchor);

    event ReceiptAnchored(
        bytes32 indexed receiptHash,
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        bytes32 chatSeed,
        bytes32 replyHash,
        bytes32 gateVersion,
        bytes32 policyId,
        bytes32 signatureScheme
    );

    address public immutable deployer;
    SafetyPlaneStub public immutable safetyPlane;
    ISignatureVerifier public immutable signatureVerifier;
    ModelRegistry public immutable modelRegistry;
    bytes32 public immutable gateVersion;
    bytes32 public immutable policyId;
    WormGraphReceiptAnchor public receiptAnchor;

    mapping(bytes32 => uint256) public lastNonce;

    constructor(
        SafetyPlaneStub safetyPlane_,
        ISignatureVerifier signatureVerifier_,
        ModelRegistry modelRegistry_,
        bytes32 gateVersion_,
        bytes32 policyId_
    ) {
        if (
            address(safetyPlane_) == address(0) || address(signatureVerifier_) == address(0)
                || address(modelRegistry_) == address(0)
        ) {
            revert ZeroAddress();
        }
        deployer = msg.sender;
        safetyPlane = safetyPlane_;
        signatureVerifier = signatureVerifier_;
        modelRegistry = modelRegistry_;
        gateVersion = gateVersion_;
        policyId = policyId_;
    }

    /// @notice Vincula o contrato `WormGraphReceiptAnchor` uma única vez; restrito ao deployer.
    function setReceiptAnchor(WormGraphReceiptAnchor receiptAnchor_) external {
        if (msg.sender != deployer) revert Unauthorized();
        if (address(receiptAnchor_) == address(0)) revert ZeroAddress();
        if (address(receiptAnchor) != address(0)) revert ReceiptAnchorAlreadySet();

        receiptAnchor = receiptAnchor_;
        emit ReceiptAnchorBound(address(receiptAnchor_));
    }

    /// @notice Calcula o digest canônico separado por domínio para assinatura da ação.
    function computeMessageHash(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes calldata prompt
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                block.chainid,
                address(this),
                gateVersion,
                policyId,
                proposalHash,
                modelId,
                nonce,
                keccak256(prompt)
            )
        );
    }

    /// @notice Executa uma ação condicionada à aprovação integral do pipeline do Stage 0.
    /// @dev Qualquer rejeição (REJECTED_*) retorna imediatamente sem invocar IChatModel.chat().
    function executeAction(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes calldata prompt,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme
    ) external returns (GateResult memory result) {
        // 1. Verificação do plano de segurança (SafetyPlaneStub)
        {
            (bool allowed, bytes32 safetyReason) = safetyPlane.isActionAllowed(proposalHash, modelId);
            if (!allowed) {
                return _rejected(safetyReason);
            }
        }

        // 2. Verificação de assinatura via ISignatureVerifier (nunca ecrecover direto)
        {
            bytes32 messageHash = computeMessageHash(proposalHash, modelId, nonce, prompt);
            (bool validSig, bytes32 verifyReason) =
                signatureVerifier.verify(messageHash, signature, pubkey, signatureScheme);
            if (!validSig) {
                return _rejected(verifyReason);
            }
        }

        // 3. Verificação monotônica de nonce por signatário + esquema
        bytes32 signerKey = keccak256(abi.encodePacked(signatureScheme, pubkey));
        if (nonce <= lastNonce[signerKey]) {
            return _rejected(ReasonCodes.REJECTED_REPLAY_NONCE);
        }

        // 4. Resolução do modelo via ModelRegistry
        address modelAddr = modelRegistry.resolve(modelId);
        if (modelAddr == address(0)) {
            return _rejected(ReasonCodes.REJECTED_UNKNOWN_MODEL);
        }

        // 5. Registro do nonce monotônico e invocação de IChatModel.chat(bytes)
        lastNonce[signerKey] = nonce;
        IChatModel.Answer memory answer = IChatModel(modelAddr).chat(prompt);

        // 6. Ancoragem do recibo (ReceiptAnchored)
        bytes32 replyHash = keccak256(answer.reply);
        bytes32 receiptHash = keccak256(
            abi.encode(
                proposalHash,
                modelId,
                nonce,
                answer.seed,
                replyHash,
                gateVersion,
                policyId,
                signatureScheme
            )
        );

        emit ReceiptAnchored(
            receiptHash,
            proposalHash,
            modelId,
            answer.seed,
            replyHash,
            gateVersion,
            policyId,
            signatureScheme
        );

        if (address(receiptAnchor) != address(0)) {
            (uint64 anchoredSeq, bytes32 parentHash, bytes32 newMmrRoot) =
                receiptAnchor.anchorReceipt(receiptHash, modelId, answer.seed);
            assert(anchoredSeq > 0 && newMmrRoot != bytes32(0) && (anchoredSeq == 1 || parentHash != bytes32(0)));
        }

        return GateResult({
            approved: true,
            reasonCode: ReasonCodes.APPROVED,
            receiptHash: receiptHash,
            chatSeed: answer.seed,
            replyHash: replyHash,
            reply: answer.reply
        });
    }

    function _rejected(bytes32 reasonCode) private pure returns (GateResult memory) {
        return GateResult({
            approved: false,
            reasonCode: reasonCode,
            receiptHash: bytes32(0),
            chatSeed: bytes32(0),
            replyHash: bytes32(0),
            reply: ""
        });
    }
}
