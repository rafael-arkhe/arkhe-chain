// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

// Quantidade mínima de seeds pareadas (`coupled` vs `lesioned`) exigida pelo protocolo ACAL.
uint16 constant MIN_SEEDS = 20;

// Limite superior exclusivo em ponto fixo (escala 1e6) para o p-valor do teste t de Welch (`p < 0.05`).
uint32 constant MAX_P_VALUE_FP = 50_000;

/// @title IAcalAblationAttestor
/// @notice Contrato de interface para atestação fail-closed de evidências de ablação funcional ACAL
///         (`coupled` vs `lesioned`) antes da promoção de modelos no `ModelRegistry`.
/// @dev Disciplina epistêmica (tau): todos os campos medem exclusivamente degradação funcional
///      observada sob ablação controlada e calibração em ponto fixo (`1e6`), sem alegações fenomenais.
interface IAcalAblationAttestor {
    /// @notice Evidência pareada de ablação ACAL em ponto fixo (escala 1e6).
    /// @param benchmarkId Identificador canônico do benchmark/caso de ablação (`keccak256(case_id)`).
    /// @param baselineAnchor Compromisso criptográfico da execução acoplada (baseline sem lesão).
    /// @param lesionedAnchor Compromisso criptográfico da execução lesionada (`lesion_metacognition` ou `lesion_broadcast`).
    /// @param seedCount Quantidade de seeds pareadas avaliadas (deve ser `>= MIN_SEEDS`).
    /// @param pValueFp Cota superior do p-valor do teste t de Welch em ponto fixo `1e6` (deve ser `< MAX_P_VALUE_FP`).
    /// @param effectSizeFp Tamanho de efeito funcional assinalado em ponto fixo `1e6` (acoplado vs lesionado).
    /// @param lesionDegraded Verdadeiro apenas quando a lesão produziu degradação funcional mensurável (não no-op).
    struct AblationEvidence {
        bytes32 benchmarkId;
        bytes32 baselineAnchor;
        bytes32 lesionedAnchor;
        uint16 seedCount;
        uint32 pValueFp;
        int32 effectSizeFp;
        bool lesionDegraded;
    }

    /// @notice Calcula o digest canônico separado por domínio de uma evidência de ablação ACAL.
    /// @param evidence Evidência pareada de ablação ACAL.
    /// @return Digest `keccak256` canônico da evidência.
    function computeAblationDigest(AblationEvidence calldata evidence) external pure returns (bytes32);

    /// @notice Valida em modo fail-closed um recibo assinado de ablação ACAL.
    /// @param evidence Evidência pareada de ablação ACAL.
    /// @param ablationDigest Digest canônico esperado correspondente a `evidence`.
    /// @param signature Assinatura Ed25519 (64 bytes) sobre `ablationDigest`.
    /// @param pubkey Chave pública Ed25519 (32 bytes) do atestador autorizado.
    /// @return valid Verdadeiro somente quando autenticidade e separação estatística ACAL passam.
    /// @return reasonCode Código canônico `ReasonCodes.AUTHORIZED_FOR_INTEGRATION` ou `REJECTED_*`.
    function verifyAblationReceipt(
        AblationEvidence calldata evidence,
        bytes32 ablationDigest,
        bytes calldata signature,
        bytes calldata pubkey
    ) external view returns (bool valid, bytes32 reasonCode);
}
