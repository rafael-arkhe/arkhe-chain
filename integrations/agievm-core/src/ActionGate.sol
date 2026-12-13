// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IChatModel} from "./IChatModel.sol";
import {IModelRegistry} from "./IModelRegistry.sol";
import {ISafetyPlane} from "./ISafetyPlane.sol";
import {IVerifier} from "./IVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title ActionGate
/// @notice Portão de execução on-chain do AGIEVM Stage 0.
/// @dev Mantém referências imutáveis para ISafetyPlane, IVerifier e IModelRegistry e impõe a ordem estrita:
///      plano de segurança (ISafetyPlane) -> gate criptográfico (IVerifier + nonce + IModelRegistry)
///      -> execução (IChatModel.chat). Qualquer resultado REJECTED_* retorna antes de IChatModel.chat() (costura S2)
///      e apenas execuções aprovadas emitem o recibo S3 (ReceiptAnchored) contendo chatSeed e modelId.
contract ActionGate {
    error ZeroAddress();

    struct GateResult {
        bool approved;
        bytes32 reasonCode;
        bytes32 receiptHash;
        bytes32 chatSeed;
        bytes32 replyHash;
        bytes reply;
    }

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

    ISafetyPlane public immutable safetyPlane;
    IVerifier public immutable verifier;
    IModelRegistry public immutable modelRegistry;
    bytes32 public immutable gateVersion;
    bytes32 public immutable policyId;

    mapping(bytes32 => uint256) public lastNonce;

    constructor(
        ISafetyPlane safetyPlane_,
        IVerifier verifier_,
        IModelRegistry modelRegistry_,
        bytes32 gateVersion_,
        bytes32 policyId_
    ) {
        if (
            address(safetyPlane_) == address(0) || address(verifier_) == address(0)
                || address(modelRegistry_) == address(0)
        ) {
            revert ZeroAddress();
        }
        safetyPlane = safetyPlane_;
        verifier = verifier_;
        modelRegistry = modelRegistry_;
        gateVersion = gateVersion_;
        policyId = policyId_;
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
        // 1. Plano de segurança (ISafetyPlane)
        {
            (bool allowed, bytes32 safetyReason) = safetyPlane.isActionAllowed(proposalHash, modelId);
            if (!allowed) {
                return _rejected(safetyReason);
            }
        }

        // 2. Gate criptográfico via IVerifier (nunca ecrecover direto)
        {
            bytes32 messageHash = computeMessageHash(proposalHash, modelId, nonce, prompt);
            (bool validSig, bytes32 verifyReason) =
                verifier.verify(messageHash, signature, pubkey, signatureScheme);
            if (!validSig) {
                return _rejected(verifyReason);
            }
        }

        // 3. Verificação monotônica de nonce por signatário + esquema
        bytes32 signerKey = keccak256(abi.encodePacked(signatureScheme, pubkey));
        if (nonce <= lastNonce[signerKey]) {
            return _rejected(ReasonCodes.REJECTED_REPLAY_NONCE);
        }

        // 4. Resolução imutável do modelo via IModelRegistry
        address modelAddr = modelRegistry.resolve(modelId);
        if (modelAddr == address(0)) {
            return _rejected(ReasonCodes.REJECTED_UNKNOWN_MODEL);
        }

        // 5. Registro do nonce monotônico e execução via IChatModel.chat(bytes)
        lastNonce[signerKey] = nonce;
        IChatModel.Answer memory answer = IChatModel(modelAddr).chat(prompt);

        // 6. Emissão do recibo S3 (ReceiptAnchored) contendo chatSeed e modelId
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
