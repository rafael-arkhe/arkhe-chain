// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ISignatureVerifier} from "@agievm/ISignatureVerifier.sol";
import {ModelRegistry} from "@agievm/ModelRegistry.sol";
import {ReasonCodes} from "./ReasonCodes.sol";
import {ISafetyPlaneGate} from "./SafetyPlane.sol";

/// @title ActionGate
/// @notice Portão de execução fail-closed do AGI-N1 (Stage 0).
/// @dev Reutiliza `ISignatureVerifier` e `ModelRegistry` de `contracts/agievm/src/` sem duplicar Solidity.
///      Impõe estritamente a sequência:
///      - G1: Plano de segurança (`ISafetyPlaneGate.isActionAllowed`)
///      - G2: Verificação criptográfica de assinatura (`ISignatureVerifier.verify`)
///      - G3: Nonce monotônico por signatário + esquema de assinatura
///      - G4: Resolução de modelo registrado (`ModelRegistry.resolve`)
///      Qualquer reversão ou indisponibilidade de dependência externa em G1, G2 ou G4 retorna
///      `REJECTED_INDETERMINATE` (modo estritamente fail-closed).
contract ActionGate {
    error ZeroAddress();

    struct GateResult {
        bool approved;
        bytes32 reasonCode;
        bytes32 receiptHash;
        address resolvedModel;
        uint256 nonce;
    }

    event ActionEvaluated(
        bytes32 indexed receiptHash,
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        bool approved,
        bytes32 reasonCode,
        address resolvedModel,
        uint256 nonce,
        bytes32 gateVersion,
        bytes32 policyId,
        bytes32 signatureScheme
    );

    ISafetyPlaneGate public immutable safetyPlane;
    ISignatureVerifier public immutable signatureVerifier;
    ModelRegistry public immutable modelRegistry;
    bytes32 public immutable gateVersion;
    bytes32 public immutable policyId;

    mapping(bytes32 => uint256) public lastNonce;

    constructor(
        ISafetyPlaneGate safetyPlane_,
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
        safetyPlane = safetyPlane_;
        signatureVerifier = signatureVerifier_;
        modelRegistry = modelRegistry_;
        gateVersion = gateVersion_;
        policyId = policyId_;
    }

    /// @notice Calcula o digest canônico separado por domínio para assinatura da proposta.
    function computeMessageHash(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes calldata payload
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
                keccak256(payload)
            )
        );
    }

    /// @notice Avalia uma proposta seguindo rigorosamente G1 -> G2 -> G3 -> G4 em modo fail-closed.
    function evaluateAction(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes calldata payload,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme
    ) external returns (GateResult memory result) {
        // ---------------------------------------------------------------------
        // G1: Plano de segurança (SafetyPlane)
        // ---------------------------------------------------------------------
        if (address(safetyPlane).code.length == 0) {
            return _finalize(
                proposalHash,
                modelId,
                nonce,
                signatureScheme,
                false,
                ReasonCodes.REJECTED_INDETERMINATE,
                address(0)
            );
        }

        try safetyPlane.isActionAllowed(proposalHash, modelId) returns (
            bool allowed, bytes32 safetyReason
        ) {
            if (!allowed || safetyReason != ReasonCodes.APPROVED) {
                bytes32 code = (safetyReason == bytes32(0) || safetyReason == ReasonCodes.APPROVED)
                    ? ReasonCodes.REJECTED_SAFETY_PLANE
                    : safetyReason;
                return _finalize(
                    proposalHash, modelId, nonce, signatureScheme, false, code, address(0)
                );
            }
        } catch {
            return _finalize(
                proposalHash,
                modelId,
                nonce,
                signatureScheme,
                false,
                ReasonCodes.REJECTED_INDETERMINATE,
                address(0)
            );
        }

        // ---------------------------------------------------------------------
        // G2: Verificação criptográfica de assinatura (ISignatureVerifier)
        // ---------------------------------------------------------------------
        if (address(signatureVerifier).code.length == 0) {
            return _finalize(
                proposalHash,
                modelId,
                nonce,
                signatureScheme,
                false,
                ReasonCodes.REJECTED_INDETERMINATE,
                address(0)
            );
        }

        bytes32 messageHash = computeMessageHash(proposalHash, modelId, nonce, payload);
        try signatureVerifier.verify(messageHash, signature, pubkey, signatureScheme) returns (
            bool validSig, bytes32 verifyReason
        ) {
            if (!validSig || verifyReason != ReasonCodes.APPROVED) {
                bytes32 code = (verifyReason == bytes32(0) || verifyReason == ReasonCodes.APPROVED)
                    ? ReasonCodes.REJECTED_INVALID_SIGNATURE
                    : verifyReason;
                return _finalize(
                    proposalHash, modelId, nonce, signatureScheme, false, code, address(0)
                );
            }
        } catch {
            return _finalize(
                proposalHash,
                modelId,
                nonce,
                signatureScheme,
                false,
                ReasonCodes.REJECTED_INDETERMINATE,
                address(0)
            );
        }

        // ---------------------------------------------------------------------
        // G3: Nonce monotônico por signatário + esquema de assinatura
        // ---------------------------------------------------------------------
        bytes32 signerKey = keccak256(abi.encodePacked(signatureScheme, pubkey));
        if (nonce <= lastNonce[signerKey]) {
            return _finalize(
                proposalHash,
                modelId,
                nonce,
                signatureScheme,
                false,
                ReasonCodes.REJECTED_REPLAY_NONCE,
                address(0)
            );
        }

        // ---------------------------------------------------------------------
        // G4: Resolução de modelo via ModelRegistry
        // ---------------------------------------------------------------------
        if (address(modelRegistry).code.length == 0) {
            return _finalize(
                proposalHash,
                modelId,
                nonce,
                signatureScheme,
                false,
                ReasonCodes.REJECTED_INDETERMINATE,
                address(0)
            );
        }

        address modelAddr = address(0);
        try modelRegistry.resolve(modelId) returns (address resolved) {
            modelAddr = resolved;
        } catch {
            return _finalize(
                proposalHash,
                modelId,
                nonce,
                signatureScheme,
                false,
                ReasonCodes.REJECTED_INDETERMINATE,
                address(0)
            );
        }

        if (modelAddr == address(0)) {
            return _finalize(
                proposalHash,
                modelId,
                nonce,
                signatureScheme,
                false,
                ReasonCodes.REJECTED_UNKNOWN_MODEL,
                address(0)
            );
        }

        // ---------------------------------------------------------------------
        // Aprovado: registra nonce monotônico e emite recibo determinístico
        // ---------------------------------------------------------------------
        lastNonce[signerKey] = nonce;
        return _finalize(
            proposalHash, modelId, nonce, signatureScheme, true, ReasonCodes.APPROVED, modelAddr
        );
    }

    function _finalize(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes32 signatureScheme,
        bool approved,
        bytes32 reasonCode,
        address resolvedModel
    ) private returns (GateResult memory result) {
        bytes32 receiptHash = keccak256(
            abi.encode(
                block.chainid,
                address(this),
                gateVersion,
                policyId,
                proposalHash,
                modelId,
                nonce,
                signatureScheme,
                approved,
                reasonCode,
                resolvedModel
            )
        );

        // Todas as chamadas externas anteriores são somente-leitura (view) e lastNonce já foi
        // atualizado antes da emissão do evento ActionEvaluated.
        // forge-lint: disable-next-line(reentrancy-events)
        emit ActionEvaluated(
            receiptHash,
            proposalHash,
            modelId,
            approved,
            reasonCode,
            resolvedModel,
            nonce,
            gateVersion,
            policyId,
            signatureScheme
        );

        return GateResult({
            approved: approved,
            reasonCode: reasonCode,
            receiptHash: receiptHash,
            resolvedModel: resolvedModel,
            nonce: nonce
        });
    }
}
