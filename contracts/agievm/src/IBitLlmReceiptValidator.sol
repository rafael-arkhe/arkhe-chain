// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ModelRegistry} from "./ModelRegistry.sol";

/// @title IBitLlmReceiptValidator
/// @notice Interface canônica da Fase 0 para validação fail-closed de recibos de inferência BitLLM na camada G4.
/// @dev Define o contrato de evidência de inferência BitLLM consumido por `AgiN1GateFacade` e `ActionGate`.
///      IMPORTANTE: O campo `weights` anunciado pelo peer BitLLM é uma declaração não provada
///      (*claim, not a proof*). A verificação on-chain compara o hash declarado contra o hash registrado no
///      `ModelRegistry` canônico, sem provar criptograficamente a execução dos pesos no hardware remoto.
interface IBitLlmReceiptValidator {
    /// @notice Ancoragem probatória atestada obrigatória para efeitos executáveis de modelos open-weight.
    /// @param receiptHash Hash canônico do recibo ancorado pelo `ActionGate`.
    /// @param modelWeightsHash Hash dos pesos do modelo open-weight vinculado no `ModelRegistry`.
    /// @param teeQuoteHash Digest criptográfico da quote TEE verificada que atesta o ambiente de execução.
    /// @param microkernelPolicyHash Digest da política zero-trust de mediação de microkernel aplicada.
    /// @param anchoredSeq Sequência monotônica atribuída no `WormGraphReceiptAnchor`.
    /// @param mmrRoot Raiz MMR resultante após a ancoragem no `WormGraphReceiptAnchor`.
    struct AttestedEvidentiaryAnchoring {
        bytes32 receiptHash;
        bytes32 modelWeightsHash;
        bytes32 teeQuoteHash;
        bytes32 microkernelPolicyHash;
        uint64 anchoredSeq;
        bytes32 mmrRoot;
    }

    /// @notice Recibo de inferência BitLLM submetido como evidência na camada G4.
    /// @param weights Hash de pesos anunciado pelo peer BitLLM (*claim, not a proof* — declaração não provada).
    /// @param responseBytes Bytes brutos da resposta de inferência verificados contra `responseSha256`.
    /// @param responseSha256 Digest `SHA-256(responseBytes)` comprometido no recibo BitLLM.
    /// @param promptTokens Quantidade de tokens de prompt contabilizados pelo BitLLM.
    /// @param completionTokens Quantidade de tokens de conclusão contabilizados pelo BitLLM.
    /// @param accountedTokens Total de tokens contabilizados segundo `promptTokens / 4 + completionTokens`.
    /// @param clientSigner Endereço pseudônimo do cliente correspondente à assinatura `clientSig`.
    /// @param serverSigner Endereço do servidor BitLLM correspondente à assinatura `serverSig`.
    /// @param clientSig Assinatura ECDSA secp256k1 (65 bytes, low-s, `v in {27, 28}`) do cliente pseudônimo.
    /// @param serverSig Assinatura ECDSA secp256k1 (65 bytes, low-s, `v in {27, 28}`) do servidor BitLLM.
    /// @param teeQuoteHash Digest criptográfico da quote TEE vinculada ao recibo de inferência.
    /// @param microkernelPolicyHash Digest da política zero-trust de microkernel vinculada ao recibo.
    struct BitLlmInferenceReceipt {
        bytes32 weights;
        bytes responseBytes;
        bytes32 responseSha256;
        uint64 promptTokens;
        uint64 completionTokens;
        uint64 accountedTokens;
        address clientSigner;
        address serverSigner;
        bytes clientSig;
        bytes serverSig;
        bytes32 teeQuoteHash;
        bytes32 microkernelPolicyHash;
    }

    /// @notice Calcula a contabilização canônica de tokens do BitLLM (`promptTokens / 4 + completionTokens`).
    function computeAccountedTokens(uint64 promptTokens, uint64 completionTokens) external pure returns (uint256);

    /// @notice Calcula o digest canônico separado por domínio assinado por cliente e servidor no recibo BitLLM.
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
    ) external pure returns (bytes32);

    /// @notice Valida em modo fail-closed um recibo de inferência BitLLM contra o `ModelRegistry` canônico.
    /// @dev Rejeita recibo malformado, com `clientSig` ou `serverSig` inválida (incluindo high-s ou `v` fora de
    ///      `{27, 28}`), `SHA-256(responseBytes)` divergente ou contabilização de tokens inconsistente com
    ///      `ReasonCodes.REJECTED_INVALID_INFERENCE_RECEIPT`.
    ///      Rejeita divergência ou ausência de `weights` (*claim, not a proof*) no `ModelRegistry` com
    ///      `ReasonCodes.REJECTED_MODEL_WEIGHTS_MISMATCH`.
    ///      Rejeita indisponibilidade do `ModelRegistry` com `ReasonCodes.REJECTED_INDETERMINATE`.
    /// @return valid Verdadeiro apenas quando todas as checagens fail-closed passam.
    /// @return reasonCode `ReasonCodes.APPROVED` ou código canônico `REJECTED_*`.
    /// @return receiptDigest Digest canônico do recibo validado (ou `bytes32(0)` quando rejeitado).
    function validateInferenceReceipt(
        ModelRegistry modelRegistry,
        bytes32 proposalHash,
        bytes32 modelId,
        BitLlmInferenceReceipt calldata receipt
    ) external view returns (bool valid, bytes32 reasonCode, bytes32 receiptDigest);
}
