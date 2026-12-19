// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title IHTNStepVerifier
/// @notice Interface canônica da extensão on-chain de verificação passo-a-passo de planos HTN (AGIEVM Stage 1/3).
/// @dev O planejador HTN (`hierarchy.py`) executa a decomposição off-chain; esta extensão valida
///      exclusivamente a ordem monotônica dos passos e o encadeamento causal de `parentReceiptHash`
///      ancorado no `WormGraphReceiptAnchor`.
interface IHTNStepVerifier {
    /// @notice Estado do último passo HTN executado e ancorado para um `planId`.
    struct PlanProgress {
        uint256 lastStepIndex;
        bytes32 lastReceiptHash;
        bool initialized;
    }

    /// @notice Emitido quando um passo HTN aprovado e ancorado é registrado on-chain.
    event HtnStepRecorded(bytes32 indexed planId, uint256 indexed stepIndex, bytes32 indexed receiptHash);

    /// @notice Valida somente leitura se `(planId, stepIndex, parentReceiptHash)` respeita
    ///         a sequência monotônica e o encadeamento causal ancorado em `WormGraphReceiptAnchor`.
    /// @param planId Identificador canônico do plano HTN.
    /// @param stepIndex Índice 1-based monotônico do passo no plano (`1, 2, 3, ...`).
    /// @param parentReceiptHash Hash do recibo causal anterior ancorado (`bytes32(0)` permitido no passo 1).
    /// @return valid Verdadeiro se o passo HTN for válido para execução.
    /// @return reasonCode Código canônico `APPROVED` ou `REJECTED_HTN_*`.
    function verifyStep(bytes32 planId, uint256 stepIndex, bytes32 parentReceiptHash)
        external
        view
        returns (bool valid, bytes32 reasonCode);

    /// @notice Registra a conclusão de um passo HTN após execução e ancoragem pelo `ActionGate`.
    /// @param planId Identificador canônico do plano HTN.
    /// @param stepIndex Índice 1-based do passo recém-executado.
    /// @param receiptHash Hash do recibo ancorado correspondente a este passo.
    function recordStep(bytes32 planId, uint256 stepIndex, bytes32 receiptHash) external;

    /// @notice Retorna o progresso atual de execução on-chain para um `planId`.
    function getPlanProgress(bytes32 planId) external view returns (PlanProgress memory);
}
