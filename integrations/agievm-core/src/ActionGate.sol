// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ECDSAVerifier} from "./ECDSAVerifier.sol";
import {IChatModel} from "./IChatModel.sol";
import {ModelRegistry} from "./ModelRegistry.sol";
import {ReasonCodes} from "./ReasonCodes.sol";
import {ISafetyPlane} from "./SafetyPlaneStub.sol";

/// @title ActionGate
/// @notice Portão monolítico mínimo do AGIEVM Stage 0 com registro imutável e verificador ECDSA embutidos.
/// @dev Exige apenas dois deploys no Stage 0 (SafetyPlaneStub e ActionGate) e impõe a ordem estrita:
///      SafetyPlane.isActionAllowed -> ECDSAVerifier.verify -> nonce monotônico
///      -> ModelRegistry._resolveModel -> IChatModel.chat(bytes) -> recibo S3 (ReceiptAnchored).
contract ActionGate is ModelRegistry {
    error ZeroAddress();

    struct GateResult {
        bool approved;
        bytes32 reasonCode;
        bytes32 receiptHash;
        bytes32 chatSeed;
        bytes32 replyHash;
        bytes reply;
    }

    /// @notice Recibo S3 ancorado on-chain contendo chatSeed e modelId para verificação de replay.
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
    bytes32 public immutable gateVersion;
    bytes32 public immutable policyId;

    mapping(bytes32 => uint256) public lastNonce;

    constructor(
        ISafetyPlane safetyPlane_,
        bytes32 gateVersion_,
        bytes32 policyId_,
        bytes32[] memory modelIds_,
        address[] memory modelAddresses_
    ) ModelRegistry(modelIds_, modelAddresses_) {
        if (address(safetyPlane_) == address(0)) {
            revert ZeroAddress();
        }
        safetyPlane = safetyPlane_;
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
    /// @dev Qualquer resultado REJECTED_* retorna imediatamente com zero chamadas a IChatModel.chat().
    function executeAction(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes calldata prompt,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme
    ) external returns (GateResult memory result) {
        // 1. Plano de segurança (executado antes da verificação criptográfica e do modelo)
        {
            (bool allowed, bytes32 safetyReason) = safetyPlane.isActionAllowed(proposalHash, modelId);
            if (!allowed) {
                return _rejected(
                    safetyReason == bytes32(0) ? ReasonCodes.REJECTED_SAFETY_PLANE : safetyReason
                );
            }
        }

        // 2. Verificação interna de assinatura via ECDSAVerifier (OpenZeppelin ECDSA, sem ecrecover direto)
        {
            bytes32 messageHash = computeMessageHash(proposalHash, modelId, nonce, prompt);
            (bool validSig, bytes32 verifyReason) =
                ECDSAVerifier.verify(messageHash, signature, pubkey, signatureScheme);
            if (!validSig) {
                return _rejected(verifyReason);
            }
        }

        // 3. Verificação monotônica de nonce por signatário + esquema
        bytes32 signerKey = keccak256(abi.encodePacked(signatureScheme, pubkey));
        if (nonce <= lastNonce[signerKey]) {
            return _rejected(ReasonCodes.REJECTED_REPLAY_NONCE);
        }

        // 4. Resolução imutável do modelo no ModelRegistry embutido
        address modelAddr = _resolveModel(modelId);
        if (modelAddr == address(0)) {
            return _rejected(ReasonCodes.REJECTED_UNKNOWN_MODEL);
        }

        // 5. Registro do nonce monotônico e execução de IChatModel.chat(bytes)
        lastNonce[signerKey] = nonce;
        IChatModel.Answer memory answer = IChatModel(modelAddr).chat(prompt);

        // 6. Emissão do recibo S3 (ReceiptAnchored) com chatSeed e modelId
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
