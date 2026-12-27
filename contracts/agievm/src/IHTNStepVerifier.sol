// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title IHTNStepVerifier
/// @notice Interface canônica da extensão on-chain de verificação passo-a-passo de planos HTN (AGIEVM Stage 1/3).
/// @dev O planejador HTN (`hierarchy.py`) executa a decomposição off-chain; esta extensão valida
///      exclusivamente a ordem monotônica dos passos e o encadeamento causal de `parentReceiptHash`
///      ancorado no `WormGraphReceiptAnchor`.
interface IHTNStepVerifier {
    /// @notice Erro de interrupção fail-closed de horizonte quando um passo multi-passo viola o envelope OOD.
    error HorizonOodHalted(bytes32 planId, uint256 stepIndex, bytes32 reasonCode);

    /// @notice Erro de interrupção fail-closed de horizonte quando a composição acumulada de passos viola a política.
    error PlanHorizonHalted(
        bytes32 planId, uint256 stepIndex, uint256 cumulativeRiskBps, uint256 trajectoryMask, bytes32 reasonCode
    );

    /// @notice Estado do último passo HTN executado e ancorado para um `planId`.
    struct PlanProgress {
        uint256 lastStepIndex;
        bytes32 lastReceiptHash;
        bool initialized;
    }

    /// @notice Estado composicional acumulado on-chain de uma trajetória multi-passo (`planId`).
    struct TrajectoryState {
        uint256 cumulativeRiskBps;
        uint256 trajectoryMask;
        uint256 lastStepIndex;
        bool halted;
    }

    /// @notice Contexto canônico de avaliação OOD de um passo em uma cadeia multi-passo (`planId`).
    struct OodStepContext {
        bytes32 planId;
        uint256 stepIndex;
        bytes32 parentReceiptHash;
        bytes32 proposalHash;
        bytes32 modelId;
        bytes32 actionScope;
        uint256 capabilityFlags;
    }

    /// @notice Contexto canônico de avaliação composicional de um passo multi-passo (`planId`).
    struct CompositionalStepContext {
        bytes32 planId;
        uint256 stepIndex;
        bytes32 parentReceiptHash;
        bytes32 proposalHash;
        bytes32 modelId;
        bytes32 actionScope;
        bytes32 skillId;
        uint256 capabilityFlags;
        uint256 cumulativeRiskBps;
        uint256 trajectoryMask;
    }

    /// @notice Emitido quando um passo HTN aprovado e ancorado é registrado on-chain.
    event HtnStepRecorded(bytes32 indexed planId, uint256 indexed stepIndex, bytes32 indexed receiptHash);

    /// @notice Emitido quando a trajetória composicional de um plano é atualizada on-chain.
    event CompositionalTrajectoryUpdated(
        bytes32 indexed planId, uint256 indexed stepIndex, uint256 cumulativeRiskBps, uint256 trajectoryMask
    );

    /// @notice Emitido quando um plano multi-passo é interrompido em modo fail-closed por violação OOD.
    event HtnPlanHalted(
        bytes32 indexed planId, uint256 indexed stepIndex, bytes32 indexed reasonCode, bytes32 proposalHash
    );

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

/// @title IHTNOodStepVerifier
/// @notice Extensão da interface `IHTNStepVerifier` para verificação OOD fail-closed e interrupção de horizonte.
interface IHTNOodStepVerifier is IHTNStepVerifier {
    /// @notice Avalia se o passo descrito por `ctx` permanece dentro do envelope operacional (in-distribution).
    /// @param ctx Contexto canônico do passo multi-passo.
    /// @return inDistribution Verdadeiro somente quando o passo está dentro do envelope operacional.
    /// @return reasonCode Código canônico `APPROVED`, `REJECTED_OOD_HORIZON_VIOLATION` ou `REJECTED_PLAN_HALTED`.
    function verifyOodStep(OodStepContext calldata ctx) external view returns (bool inDistribution, bytes32 reasonCode);

    /// @notice Indica se o plano `planId` foi interrompido em modo fail-closed por violação OOD.
    function isPlanHalted(bytes32 planId) external view returns (bool);

    /// @notice Interrompe permanentemente o plano `planId` após detecção de violação OOD no `ActionGate`.
    function haltPlan(bytes32 planId, uint256 stepIndex, bytes32 reasonCode, bytes32 proposalHash) external;
}

/// @title IHTNCompositionalStepVerifier
/// @notice Extensão da interface `IHTNStepVerifier` para acumulação on-chain de `cumulativeRiskBps`
///         e `trajectoryMask` e interrupção fail-closed de horizonte composicional.
interface IHTNCompositionalStepVerifier is IHTNOodStepVerifier {
    /// @notice Valida se o passo descrito por `ctx` respeita a política composicional da trajetória.
    /// @dev Retorna `(false, nextRisk, nextMask, REJECTED_COMPOSITIONAL_RISK)` quando a composição
    ///      acumulada excede `maxCumulativeRiskBps` ou ativa uma `forbiddenTrajectoryMask` (ou
    ///      `ReasonCodes.REJECTED_PLAN_HALTED` se o plano já estiver interrompido), em vez de reverter,
    ///      permitindo que `ActionGate` persista `planHalted[planId] = true` via `_haltPlanHorizon`
    ///      e emita `GateResult(false, ...)` sem rollback de estado.
    function verifyCompositionalStep(CompositionalStepContext calldata ctx)
        external
        view
        returns (bool allowed, uint256 cumulativeRiskBps, uint256 trajectoryMask, bytes32 reasonCode);

    /// @notice Registra e acumula on-chain `cumulativeRiskBps` e `trajectoryMask` após aprovação pelo `ActionGate`.
    function recordCompositionalStep(
        bytes32 planId,
        uint256 stepIndex,
        bytes32 receiptHash,
        bytes32 actionScope,
        bytes32 skillId,
        uint256 capabilityFlags
    ) external returns (uint256 cumulativeRiskBps, uint256 trajectoryMask);

    /// @notice Retorna o estado composicional acumulado atual para um `planId`.
    function getTrajectoryState(bytes32 planId) external view returns (TrajectoryState memory);
}
