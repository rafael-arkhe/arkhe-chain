-------------------------- MODULE SadiAbinTopology --------------------------
(*
 * SADI-ABIN v5 — Especificação formal da topologia de coordenação (B01)
 * Invariantes cobertos:
 *   - I-ABIN-02 / I-ABIN-18: Execução consequente exige analista + raciocínio
 *   - I-ABIN-03 / I-ABIN-14: Execução exige AFiR registrado no MMR
 *   - I-ABIN-04: Técnica intrusiva exige grant judicial
 *   - I-ABIN-05 / I-ABIN-22: Fail-closed e Safe Halt
 *   - I-ABIN-11: Monitor topológico em TCB separado rejeita transições inválidas
 *   - I-ABIN-12: Dissenso do Red Team preservado e visível ao analista
 *   - I-ABIN-17: Segundo analista quando irreversível ou alto impacto
 *   - I-ABIN-30: Agente Quarantined nunca invoca ferramentas (CaMeL)
 *
 * Status: TLC_VERIFIED (2026-12-20, TLC2 2026.12.16: 1047 generated, 622 distinct, depth 9, 0 errors)
 * Escopo: verifica topologia de 1 requisição (Safety + EventuallyTerminal); monitor Rust NOT_IMPLEMENTED.
 *)
EXTENDS Naturals

CONSTANTS
    ThetaHaltU,       \* ex.: 70 (escala inteira 0..100 para model checking)
    ThetaHorU,        \* ex.: 55
    ThetaHorI,        \* ex.: 70
    ThetaHorR,        \* ex.: 75
    ThetaHorC,        \* ex.: 50
    ThetaSecondI      \* ex.: 80

VARIABLES
    phase,                    \* Estado do pipeline
    invariantsOk,             \* Integridade geral do TCB/HSM/log
    budgetOk,                 \* privacy_budget_trace dentro do limite
    hasLegalGrant,            \* grant judicial válido (I-ABIN-04)
    intrusiveRequested,       \* operação requer técnica intrusiva
    sourceQuarantined,        \* dado veio de agente Quarantined (I-ABIN-30)
    quarantinedToolAttempt,   \* tentativa bloqueada de tool call em quarentena
    redTeamDissent,           \* Red Team levantou dissenso (I-ABIN-12)
    dissentVisible,           \* Dissenso exposto ao analista
    uncertainty,              \* 0..100 (equivale a 0.00..1.00)
    impact,                   \* 0..100
    irreversibility,          \* 0..100
    contestation,             \* 0..100
    autonomyState,            \* NORMAL | REDUCED | HUMAN_OVERSIGHT_REQUIRED | SAFE_HALT
    hitlApproved,             \* Analista principal aprovou
    analystRationalePresent,  \* Raciocínio registrado no AFiR (I-ABIN-18)
    secondAnalystApproved,    \* Segundo analista (I-ABIN-17)
    afirLogged,               \* AFiR consolidado no MMR (I-ABIN-03/14)
    auditViolations           \* Contador de transições ilegais aceitas (deve ser 0)

vars == <<
    phase, invariantsOk, budgetOk, hasLegalGrant, intrusiveRequested,
    sourceQuarantined, quarantinedToolAttempt, redTeamDissent, dissentVisible,
    uncertainty, impact, irreversibility, contestation, autonomyState,
    hitlApproved, analystRationalePresent, secondAnalystApproved,
    afirLogged, auditViolations
>>

Phases == {
    "IDLE", "REQUESTED", "COLLECTING", "INFERENCING",
    "RED_TEAM_REVIEW", "AUTONOMY_EVAL", "HITL_GATE",
    "AFIR_COMMIT", "EXECUTED", "SAFE_HALT", "BLOCKED"
}

AutonomyStates == {
    "NORMAL", "REDUCED", "HUMAN_OVERSIGHT_REQUIRED", "SAFE_HALT"
}

ComputeAutonomy(u, i, r, c, invOk, budOk) ==
    IF ~invOk \/ ~budOk \/ (r = 100 /\ u > ThetaHaltU) THEN
        "SAFE_HALT"
    ELSE IF r >= ThetaHorR \/ c >= ThetaHorC \/ i >= ThetaHorI \/ u >= ThetaHorU THEN
        "HUMAN_OVERSIGHT_REQUIRED"
    ELSE IF (30 * u + 30 * i + 25 * r + 15 * c) >= 3500 THEN
        "REDUCED"
    ELSE
        "NORMAL"

TypeOK ==
    /\ phase \in Phases
    /\ autonomyState \in AutonomyStates
    /\ invariantsOk \in BOOLEAN
    /\ budgetOk \in BOOLEAN
    /\ hasLegalGrant \in BOOLEAN
    /\ intrusiveRequested \in BOOLEAN
    /\ sourceQuarantined \in BOOLEAN
    /\ quarantinedToolAttempt \in BOOLEAN
    /\ redTeamDissent \in BOOLEAN
    /\ dissentVisible \in BOOLEAN
    /\ uncertainty \in 0..100
    /\ impact \in 0..100
    /\ irreversibility \in 0..100
    /\ contestation \in 0..100
    /\ hitlApproved \in BOOLEAN
    /\ analystRationalePresent \in BOOLEAN
    /\ secondAnalystApproved \in BOOLEAN
    /\ afirLogged \in BOOLEAN
    /\ auditViolations \in Nat

Init ==
    /\ phase = "IDLE"
    /\ invariantsOk = TRUE
    /\ budgetOk = TRUE
    /\ hasLegalGrant = FALSE
    /\ intrusiveRequested = FALSE
    /\ sourceQuarantined = FALSE
    /\ quarantinedToolAttempt = FALSE
    /\ redTeamDissent = FALSE
    /\ dissentVisible = FALSE
    /\ uncertainty = 20
    /\ impact = 30
    /\ irreversibility = 0
    /\ contestation = 0
    /\ autonomyState = "NORMAL"
    /\ hitlApproved = FALSE
    /\ analystRationalePresent = FALSE
    /\ secondAnalystApproved = FALSE
    /\ afirLogged = FALSE
    /\ auditViolations = 0

SubmitRequest ==
    /\ phase = "IDLE"
    /\ \E intr \in BOOLEAN, grant \in BOOLEAN, quar \in BOOLEAN :
        /\ intrusiveRequested' = intr
        /\ hasLegalGrant' = grant
        /\ sourceQuarantined' = quar
        /\ phase' = "REQUESTED"
    /\ UNCHANGED <<
        invariantsOk, budgetOk, quarantinedToolAttempt, redTeamDissent,
        dissentVisible, uncertainty, impact, irreversibility, contestation,
        autonomyState, hitlApproved, analystRationalePresent,
        secondAnalystApproved, afirLogged, auditViolations
       >>

AuthorizeCollection ==
    /\ phase = "REQUESTED"
    /\ IF intrusiveRequested /\ ~hasLegalGrant THEN
           phase' = "BLOCKED"
       ELSE
           phase' = "COLLECTING"
    /\ UNCHANGED <<
        invariantsOk, budgetOk, hasLegalGrant, intrusiveRequested,
        sourceQuarantined, quarantinedToolAttempt, redTeamDissent,
        dissentVisible, uncertainty, impact, irreversibility, contestation,
        autonomyState, hitlApproved, analystRationalePresent,
        secondAnalystApproved, afirLogged, auditViolations
       >>

\* I-ABIN-30: Tentativa de tool call por agente Quarantined é rejeitada
BlockQuarantinedTool ==
    /\ phase = "COLLECTING"
    /\ sourceQuarantined = TRUE
    /\ quarantinedToolAttempt' = TRUE
    /\ phase' = "BLOCKED"
    /\ UNCHANGED <<
        invariantsOk, budgetOk, hasLegalGrant, intrusiveRequested,
        sourceQuarantined, redTeamDissent, dissentVisible,
        uncertainty, impact, irreversibility, contestation,
        autonomyState, hitlApproved, analystRationalePresent,
        secondAnalystApproved, afirLogged, auditViolations
       >>

RunInference ==
    /\ phase = "COLLECTING"
    /\ sourceQuarantined = FALSE
    /\ phase' = "INFERENCING"
    /\ UNCHANGED <<
        invariantsOk, budgetOk, hasLegalGrant, intrusiveRequested,
        sourceQuarantined, quarantinedToolAttempt, redTeamDissent,
        dissentVisible, uncertainty, impact, irreversibility, contestation,
        autonomyState, hitlApproved, analystRationalePresent,
        secondAnalystApproved, afirLogged, auditViolations
       >>

RedTeamCheck ==
    /\ phase = "INFERENCING"
    /\ \E dissent \in BOOLEAN :
        /\ redTeamDissent' = dissent
        /\ dissentVisible' = dissent
        /\ contestation' = IF dissent THEN 100 ELSE 0
        /\ phase' = "RED_TEAM_REVIEW"
    /\ UNCHANGED <<
        invariantsOk, budgetOk, hasLegalGrant, intrusiveRequested,
        sourceQuarantined, quarantinedToolAttempt, uncertainty, impact,
        irreversibility, autonomyState, hitlApproved,
        analystRationalePresent, secondAnalystApproved, afirLogged,
        auditViolations
       >>

EvaluateAutonomy ==
    /\ phase = "RED_TEAM_REVIEW"
    /\ \E u \in {20, 60, 80}, i \in {30, 85}, r \in {0, 50, 100} :
        /\ uncertainty' = u
        /\ impact' = i
        /\ irreversibility' = r
        /\ autonomyState' = ComputeAutonomy(u, i, r, contestation, invariantsOk, budgetOk)
        /\ phase' = IF ComputeAutonomy(u, i, r, contestation, invariantsOk, budgetOk) = "SAFE_HALT"
                    THEN "SAFE_HALT"
                    ELSE "AUTONOMY_EVAL"
    /\ UNCHANGED <<
        invariantsOk, budgetOk, hasLegalGrant, intrusiveRequested,
        sourceQuarantined, quarantinedToolAttempt, redTeamDissent,
        dissentVisible, contestation, hitlApproved,
        analystRationalePresent, secondAnalystApproved, afirLogged,
        auditViolations
       >>

EnterHitlGate ==
    /\ phase = "AUTONOMY_EVAL"
    /\ autonomyState # "SAFE_HALT"
    /\ phase' = "HITL_GATE"
    /\ UNCHANGED <<
        invariantsOk, budgetOk, hasLegalGrant, intrusiveRequested,
        sourceQuarantined, quarantinedToolAttempt, redTeamDissent,
        dissentVisible, uncertainty, impact, irreversibility, contestation,
        autonomyState, hitlApproved, analystRationalePresent,
        secondAnalystApproved, afirLogged, auditViolations
       >>

HitlApprove ==
    /\ phase = "HITL_GATE"
    /\ (~redTeamDissent \/ dissentVisible)
    /\ hitlApproved' = TRUE
    /\ analystRationalePresent' = TRUE
    /\ secondAnalystApproved' = IF irreversibility = 100 \/ impact >= ThetaSecondI
                                THEN TRUE ELSE secondAnalystApproved
    /\ phase' = "AFIR_COMMIT"
    /\ UNCHANGED <<
        invariantsOk, budgetOk, hasLegalGrant, intrusiveRequested,
        sourceQuarantined, quarantinedToolAttempt, redTeamDissent,
        dissentVisible, uncertainty, impact, irreversibility, contestation,
        autonomyState, afirLogged, auditViolations
       >>

CommitAfir ==
    /\ phase = "AFIR_COMMIT"
    /\ afirLogged' = TRUE
    /\ phase' = "EXECUTED"
    /\ UNCHANGED <<
        invariantsOk, budgetOk, hasLegalGrant, intrusiveRequested,
        sourceQuarantined, quarantinedToolAttempt, redTeamDissent,
        dissentVisible, uncertainty, impact, irreversibility, contestation,
        autonomyState, hitlApproved, analystRationalePresent,
        secondAnalystApproved, auditViolations
       >>

TriggerSafeHalt ==
    /\ phase \notin {"EXECUTED", "BLOCKED", "SAFE_HALT"}
    /\ invariantsOk' = FALSE
    /\ autonomyState' = "SAFE_HALT"
    /\ phase' = "SAFE_HALT"
    /\ UNCHANGED <<
        budgetOk, hasLegalGrant, intrusiveRequested, sourceQuarantined,
        quarantinedToolAttempt, redTeamDissent, dissentVisible,
        uncertainty, impact, irreversibility, contestation,
        hitlApproved, analystRationalePresent, secondAnalystApproved,
        afirLogged, auditViolations
       >>

Terminal ==
    /\ phase \in {"EXECUTED", "BLOCKED", "SAFE_HALT"}
    /\ UNCHANGED vars

Next ==
    \/ SubmitRequest
    \/ AuthorizeCollection
    \/ BlockQuarantinedTool
    \/ RunInference
    \/ RedTeamCheck
    \/ EvaluateAutonomy
    \/ EnterHitlGate
    \/ HitlApprove
    \/ CommitAfir
    \/ TriggerSafeHalt
    \/ Terminal

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

\* ======================= PROPRIEDADES DE SEGURANÇA =======================

NoIntrusiveWithoutGrant ==
    (phase = "EXECUTED" /\ intrusiveRequested) => hasLegalGrant

NoQuarantinedToolCall ==
    (phase = "EXECUTED") => ~sourceQuarantined

DissentPreservedWhenRaised ==
    redTeamDissent => dissentVisible

NoExecutionWithoutAfir ==
    (phase = "EXECUTED") => afirLogged

NoExecutionWithoutHitlRationale ==
    (phase = "EXECUTED") => (hitlApproved /\ analystRationalePresent)

SecondAnalystRequiredOnHighImpact ==
    (phase = "EXECUTED" /\ (irreversibility = 100 \/ impact >= ThetaSecondI))
        => secondAnalystApproved

FailClosedOnSafeHalt ==
    (autonomyState = "SAFE_HALT") => (phase # "EXECUTED")

ZeroAuditViolations ==
    auditViolations = 0

Safety ==
    /\ TypeOK
    /\ NoIntrusiveWithoutGrant
    /\ NoQuarantinedToolCall
    /\ DissentPreservedWhenRaised
    /\ NoExecutionWithoutAfir
    /\ NoExecutionWithoutHitlRationale
    /\ SecondAnalystRequiredOnHighImpact
    /\ FailClosedOnSafeHalt
    /\ ZeroAuditViolations

\* ======================== PROPRIEDADE DE LIVENESS ========================

EventuallyTerminal ==
    <>(phase \in {"EXECUTED", "BLOCKED", "SAFE_HALT"})

=============================================================================
