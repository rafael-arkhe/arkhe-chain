// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IBitLlmReceiptValidator} from "./IBitLlmReceiptValidator.sol";
import {ModelRegistry} from "./ModelRegistry.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title BitLlmReceiptValidator
/// @notice Validador fail-closed de recibos de inferência BitLLM (Fase 0) para a camada G4 do Arkhe.
/// @dev Valida:
///      1) Integridade estrutural e digest `SHA-256(responseBytes) == responseSha256`;
///      2) Fórmula canônica de contabilização de tokens `promptTokens / 4 + completionTokens == accountedTokens`;
///      3) Assinaturas ECDSA secp256k1 do cliente pseudônimo (`clientSig`) e do servidor (`serverSig`)
///         com checagem explícita de tamanho 65, `v in {27, 28}`, `low-s` (`0 < s <= SECP256K1_HALF_N`) e
///         OpenZeppelin `ECDSA.tryRecover`;
///      4) Comparação do campo `weights` anunciado pelo peer BitLLM — tratado explicitamente como
///         declaração não provada (*claim, not a proof*) — contra `ModelRegistry.modelWeightsHash(modelId)`.
contract BitLlmReceiptValidator is IBitLlmReceiptValidator {
    bytes32 public constant BITLLM_RECEIPT_DOMAIN = keccak256("ARKHE_BITLLM_INFERENCE_RECEIPT_V0");

    /// @dev Metade da ordem do subgrupo secp256k1 (EIP-2) para checagem explícita de low-s.
    uint256 internal constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @inheritdoc IBitLlmReceiptValidator
    function computeAccountedTokens(uint64 promptTokens, uint64 completionTokens)
        public
        pure
        override
        returns (uint256)
    {
        return (uint256(promptTokens) / 4) + uint256(completionTokens);
    }

    /// @inheritdoc IBitLlmReceiptValidator
    function computeReceiptDigest(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 weights,
        bytes32 responseSha256,
        uint64 promptTokens,
        uint64 completionTokens,
        uint64 accountedTokens,
        address clientSigner,
        address serverSigner,
        bytes32 teeQuoteHash,
        bytes32 microkernelPolicyHash
    ) public pure override returns (bytes32) {
        return keccak256(
            abi.encode(
                BITLLM_RECEIPT_DOMAIN,
                proposalHash,
                modelId,
                weights,
                responseSha256,
                promptTokens,
                completionTokens,
                accountedTokens,
                clientSigner,
                serverSigner,
                teeQuoteHash,
                microkernelPolicyHash
            )
        );
    }

    /// @inheritdoc IBitLlmReceiptValidator
    function validateInferenceReceipt(
        ModelRegistry modelRegistry,
        bytes32 proposalHash,
        bytes32 modelId,
        BitLlmInferenceReceipt calldata receipt
    ) external view override returns (bool valid, bytes32 reasonCode, bytes32 receiptDigest) {
        // 1. Checagens estruturais, atestação TEE, política zero-trust de microkernel e integridade SHA-256(responseBytes)
        if (
            proposalHash == bytes32(0) || modelId == bytes32(0) || receipt.responseBytes.length == 0
                || receipt.responseSha256 == bytes32(0)
        ) {
            return (false, ReasonCodes.REJECTED_INVALID_INFERENCE_RECEIPT, bytes32(0));
        }

        if (receipt.teeQuoteHash == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION, bytes32(0));
        }

        if (receipt.microkernelPolicyHash == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_POLICY_VIOLATION, bytes32(0));
        }

        if (sha256(receipt.responseBytes) != receipt.responseSha256) {
            return (false, ReasonCodes.REJECTED_INVALID_INFERENCE_RECEIPT, bytes32(0));
        }

        // 2. Contabilização canônica de tokens: prompt_tokens / 4 + completion_tokens
        if (receipt.promptTokens == 0 && receipt.completionTokens == 0) {
            return (false, ReasonCodes.REJECTED_INVALID_INFERENCE_RECEIPT, bytes32(0));
        }
        uint256 expectedTokens = computeAccountedTokens(receipt.promptTokens, receipt.completionTokens);
        if (uint256(receipt.accountedTokens) != expectedTokens) {
            return (false, ReasonCodes.REJECTED_INVALID_INFERENCE_RECEIPT, bytes32(0));
        }

        // 3. Assinaturas ECDSA fail-closed (low-s, v in {27, 28}) do cliente pseudônimo e do servidor
        if (
            receipt.clientSigner == address(0) || receipt.serverSigner == address(0)
                || receipt.clientSigner == receipt.serverSigner
        ) {
            return (false, ReasonCodes.REJECTED_INVALID_INFERENCE_RECEIPT, bytes32(0));
        }

        bytes32 digest = computeReceiptDigest(
            proposalHash,
            modelId,
            receipt.weights,
            receipt.responseSha256,
            receipt.promptTokens,
            receipt.completionTokens,
            receipt.accountedTokens,
            receipt.clientSigner,
            receipt.serverSigner,
            receipt.teeQuoteHash,
            receipt.microkernelPolicyHash
        );

        if (!_verifyLowSEcdsa(digest, receipt.clientSig, receipt.clientSigner)) {
            return (false, ReasonCodes.REJECTED_INVALID_INFERENCE_RECEIPT, bytes32(0));
        }
        if (!_verifyLowSEcdsa(digest, receipt.serverSig, receipt.serverSigner)) {
            return (false, ReasonCodes.REJECTED_INVALID_INFERENCE_RECEIPT, bytes32(0));
        }

        // 4. Comparação de `weights` (*claim, not a proof*) contra o ModelRegistry canônico
        if (address(modelRegistry) == address(0) || address(modelRegistry).code.length == 0) {
            return (false, ReasonCodes.REJECTED_INDETERMINATE, bytes32(0));
        }

        bytes32 registeredWeights;
        try modelRegistry.modelWeightsHash(modelId) returns (bytes32 w) {
            registeredWeights = w;
        } catch {
            return (false, ReasonCodes.REJECTED_INDETERMINATE, bytes32(0));
        }

        if (registeredWeights == bytes32(0) || receipt.weights == bytes32(0) || receipt.weights != registeredWeights) {
            return (false, ReasonCodes.REJECTED_MODEL_WEIGHTS_MISMATCH, bytes32(0));
        }

        return (true, ReasonCodes.APPROVED, digest);
    }

    function _verifyLowSEcdsa(bytes32 digest, bytes calldata signature, address expectedSigner)
        private
        pure
        returns (bool)
    {
        if (signature.length != 65) {
            return false;
        }

        uint8 v = uint8(signature[64]);
        if (v != 27 && v != 28) {
            return false;
        }

        bytes32 s;
        // Leitura direta dos bytes [32..64] de `signature` (tamanho 65 validado acima) para checagem explícita low-s.
        assembly {
            s := calldataload(add(signature.offset, 32))
        }
        if (uint256(s) == 0 || uint256(s) > SECP256K1_HALF_N) {
            return false;
        }

        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, signature);
        return err == ECDSA.RecoverError.NoError && recovered == expectedSigner;
    }
}
