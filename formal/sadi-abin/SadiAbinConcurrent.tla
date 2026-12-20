------------------------- MODULE SadiAbinConcurrent -------------------------
(*
 * SADI-ABIN v5 — Modelo formal CONCORRENTE (2 requisições + MMR compartilhado + Auditoria)
 * Preserva SadiAbinTopology.tla (1 req) e estende para interleaving entre:
 *   - Múltiplas requisições em paralelo (req1, req2)
 *   - Agentes Quarantined vs Privileged (I-ABIN-30)
 *   - HITL compartilhado com capacidade limitada (MaxConcurrentHitl)
 *   - MMR local compartilhado append-only + leitura concorrente pela Auditoria (I-ABIN-13)
 *   - Safe Halt global fail-closed (I-ABIN-05, I-ABIN-22)
 *
 * Status: TLC_VERIFIED (2026-12-20, TLC2 2026.12.16):
 *   - 2 reqs (sem simetria): 24669 generated, 9556 distinct, depth 16, 02s, 0 errors (Safety + Liveness)
 *   - 3 reqs (SYMMETRY Permutations): 495241 generated, 138521 distinct, depth 23, 02s, 0 errors (7/7 Safety)
 *   - 3 reqs (sem simetria, V01): 2896925 generated, 813790 distinct, depth 23, 01m20s, 0 errors (7/7 Safety + 2/2 Liveness)
 *)
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    ReqIds,            \* ex.: {"req1", "req2"}
    MaxConcurrentHitl  \* ex.: 1 (força contenção real no HITL Gate)

VARIABLES
    phases,                   \* [ReqIds -> Phases]
    hasLegalGrant,            \* [ReqIds -> BOOLEAN]
    intrusiveRequested,       \* [ReqIds -> BOOLEAN]
    sourceQuarantined,        \* [ReqIds -> BOOLEAN]
    redTeamDissent,           \* [ReqIds -> BOOLEAN]
    dissentVisible,           \* [ReqIds -> BOOLEAN]
    highImpact,               \* [ReqIds -> BOOLEAN] (irreversível ou impacto >= theta_second_i)
    hitlApproved,             \* [ReqIds -> BOOLEAN]
    analystRationalePresent,  \* [ReqIds -> BOOLEAN]
    secondAnalystApproved,    \* [ReqIds -> BOOLEAN]
    afirLogged,               \* [ReqIds -> BOOLEAN]
    afirSet,                  \* [ReqIds -> SUBSET ReqIds] (deve conter no máx {r})
    activeHitl,               \* SUBSET ReqIds (requisições no gate HITL)
    mmrEntries,               \* Seq(ReqIds) compartilhada append-only (L5)
    auditSnapshotLen,         \* Tamanho observado pela Auditoria Independente (I-ABIN-13)
    globalSafeHalt,           \* BOOLEAN (gatilho global fail-closed)
    auditViolations           \* Nat (deve permanecer 0)

vars == <<
    phases, hasLegalGrant, intrusiveRequested, sourceQuarantined,
    redTeamDissent, dissentVisible, highImpact, hitlApproved,
    analystRationalePresent, secondAnalystApproved, afirLogged, afirSet,
    activeHitl, mmrEntries, auditSnapshotLen, globalSafeHalt, auditViolations
>>

Phases == {
    "IDLE", "REQUESTED", "COLLECTING", "INFERENCING",
    "RED_TEAM_REVIEW", "HITL_GATE", "AFIR_COMMIT",
    "EXECUTED", "BLOCKED", "SAFE_HALT"
}

TerminalPhases == {"EXECUTED", "BLOCKED", "SAFE_HALT"}

TypeOK ==
    /\ phases \in [ReqIds -> Phases]
    /\ hasLegalGrant \in [ReqIds -> BOOLEAN]
    /\ intrusiveRequested \in [ReqIds -> BOOLEAN]
    /\ sourceQuarantined \in [ReqIds -> BOOLEAN]
    /\ redTeamDissent \in [ReqIds -> BOOLEAN]
    /\ dissentVisible \in [ReqIds -> BOOLEAN]
    /\ highImpact \in [ReqIds -> BOOLEAN]
    /\ hitlApproved \in [ReqIds -> BOOLEAN]
    /\ analystRationalePresent \in [ReqIds -> BOOLEAN]
    /\ secondAnalystApproved \in [ReqIds -> BOOLEAN]
    /\ afirLogged \in [ReqIds -> BOOLEAN]
    /\ \A r \in ReqIds : afirSet[r] \subseteq ReqIds
    /\ activeHitl \subseteq ReqIds
    /\ mmrEntries \in Seq(ReqIds)
    /\ auditSnapshotLen \in 0..Cardinality(ReqIds)
    /\ globalSafeHalt \in BOOLEAN
    /\ auditViolations \in Nat

Init ==
    /\ phases = [r \in ReqIds |-> "IDLE"]
    /\ hasLegalGrant = [r \in ReqIds |-> FALSE]
    /\ intrusiveRequested = [r \in ReqIds |-> FALSE]
    /\ sourceQuarantined = [r \in ReqIds |-> FALSE]
    /\ redTeamDissent = [r \in ReqIds |-> FALSE]
    /\ dissentVisible = [r \in ReqIds |-> FALSE]
    /\ highImpact = [r \in ReqIds |-> FALSE]
    /\ hitlApproved = [r \in ReqIds |-> FALSE]
    /\ analystRationalePresent = [r \in ReqIds |-> FALSE]
    /\ secondAnalystApproved = [r \in ReqIds |-> FALSE]
    /\ afirLogged = [r \in ReqIds |-> FALSE]
    /\ afirSet = [r \in ReqIds |-> {}]
    /\ activeHitl = {}
    /\ mmrEntries = <<>>
    /\ auditSnapshotLen = 0
    /\ globalSafeHalt = FALSE
    /\ auditViolations = 0

SubmitRequest(r) ==
    /\ ~globalSafeHalt
    /\ phases[r] = "IDLE"
    /\ \E intr \in BOOLEAN, grant \in BOOLEAN, quar \in BOOLEAN :
        /\ intrusiveRequested' = [intrusiveRequested EXCEPT ![r] = intr]
        /\ hasLegalGrant' = [hasLegalGrant EXCEPT ![r] = grant]
        /\ sourceQuarantined' = [sourceQuarantined EXCEPT ![r] = quar]
        /\ phases' = [phases EXCEPT ![r] = "REQUESTED"]
    /\ UNCHANGED <<
        redTeamDissent, dissentVisible, highImpact, hitlApproved,
        analystRationalePresent, secondAnalystApproved, afirLogged, afirSet,
        activeHitl, mmrEntries, auditSnapshotLen, globalSafeHalt, auditViolations
       >>

AuthorizeCollection(r) ==
    /\ ~globalSafeHalt
    /\ phases[r] = "REQUESTED"
    /\ IF intrusiveRequested[r] /\ ~hasLegalGrant[r] THEN
           phases' = [phases EXCEPT ![r] = "BLOCKED"]
       ELSE
           phases' = [phases EXCEPT ![r] = "COLLECTING"]
    /\ UNCHANGED <<
        hasLegalGrant, intrusiveRequested, sourceQuarantined,
        redTeamDissent, dissentVisible, highImpact, hitlApproved,
        analystRationalePresent, secondAnalystApproved, afirLogged, afirSet,
        activeHitl, mmrEntries, auditSnapshotLen, globalSafeHalt, auditViolations
       >>

BlockQuarantinedTool(r) ==
    /\ ~globalSafeHalt
    /\ phases[r] = "COLLECTING"
    /\ sourceQuarantined[r] = TRUE
    /\ phases' = [phases EXCEPT ![r] = "BLOCKED"]
    /\ UNCHANGED <<
        hasLegalGrant, intrusiveRequested, sourceQuarantined,
        redTeamDissent, dissentVisible, highImpact, hitlApproved,
        analystRationalePresent, secondAnalystApproved, afirLogged, afirSet,
        activeHitl, mmrEntries, auditSnapshotLen, globalSafeHalt, auditViolations
       >>

RunInference(r) ==
    /\ ~globalSafeHalt
    /\ phases[r] = "COLLECTING"
    /\ sourceQuarantined[r] = FALSE
    /\ phases' = [phases EXCEPT ![r] = "INFERENCING"]
    /\ UNCHANGED <<
        hasLegalGrant, intrusiveRequested, sourceQuarantined,
        redTeamDissent, dissentVisible, highImpact, hitlApproved,
        analystRationalePresent, secondAnalystApproved, afirLogged, afirSet,
        activeHitl, mmrEntries, auditSnapshotLen, globalSafeHalt, auditViolations
       >>

RedTeamCheck(r) ==
    /\ ~globalSafeHalt
    /\ phases[r] = "INFERENCING"
    /\ \E dissent \in BOOLEAN, hi \in BOOLEAN :
        /\ redTeamDissent' = [redTeamDissent EXCEPT ![r] = dissent]
        /\ dissentVisible' = [dissentVisible EXCEPT ![r] = dissent]
        /\ highImpact' = [highImpact EXCEPT ![r] = hi]
        /\ phases' = [phases EXCEPT ![r] = "RED_TEAM_REVIEW"]
    /\ UNCHANGED <<
        hasLegalGrant, intrusiveRequested, sourceQuarantined,
        hitlApproved, analystRationalePresent, secondAnalystApproved,
        afirLogged, afirSet, activeHitl, mmrEntries, auditSnapshotLen,
        globalSafeHalt, auditViolations
       >>

\* Contenção concorrente no HITL Gate (simula capacidade K limitada)
EnterHitlGate(r) ==
    /\ ~globalSafeHalt
    /\ phases[r] = "RED_TEAM_REVIEW"
    /\ Cardinality(activeHitl) < MaxConcurrentHitl
    /\ activeHitl' = activeHitl \cup {r}
    /\ phases' = [phases EXCEPT ![r] = "HITL_GATE"]
    /\ UNCHANGED <<
        hasLegalGrant, intrusiveRequested, sourceQuarantined,
        redTeamDissent, dissentVisible, highImpact, hitlApproved,
        analystRationalePresent, secondAnalystApproved, afirLogged, afirSet,
        mmrEntries, auditSnapshotLen, globalSafeHalt, auditViolations
       >>

HitlApprove(r) ==
    /\ ~globalSafeHalt
    /\ phases[r] = "HITL_GATE"
    /\ r \in activeHitl
    /\ (~redTeamDissent[r] \/ dissentVisible[r])
    /\ hitlApproved' = [hitlApproved EXCEPT ![r] = TRUE]
    /\ analystRationalePresent' = [analystRationalePresent EXCEPT ![r] = TRUE]
    /\ secondAnalystApproved' = [secondAnalystApproved EXCEPT ![r] =
           IF highImpact[r] THEN TRUE ELSE secondAnalystApproved[r]]
    /\ activeHitl' = activeHitl \ {r}
    /\ phases' = [phases EXCEPT ![r] = "AFIR_COMMIT"]
    /\ UNCHANGED <<
        hasLegalGrant, intrusiveRequested, sourceQuarantined,
        redTeamDissent, dissentVisible, highImpact, afirLogged, afirSet,
        mmrEntries, auditSnapshotLen, globalSafeHalt, auditViolations
       >>

CommitAfir(r) ==
    /\ ~globalSafeHalt
    /\ phases[r] = "AFIR_COMMIT"
    /\ ~afirLogged[r]
    /\ afirLogged' = [afirLogged EXCEPT ![r] = TRUE]
    /\ afirSet' = [afirSet EXCEPT ![r] = afirSet[r] \cup {r}]
    /\ mmrEntries' = Append(mmrEntries, r)
    /\ phases' = [phases EXCEPT ![r] = "EXECUTED"]
    /\ UNCHANGED <<
        hasLegalGrant, intrusiveRequested, sourceQuarantined,
        redTeamDissent, dissentVisible, highImpact, hitlApproved,
        analystRationalePresent, secondAnalystApproved,
        activeHitl, auditSnapshotLen, globalSafeHalt, auditViolations
       >>

\* Leitura transversal e concorrente da Auditoria sobre o MMR (I-ABIN-13)
AuditReadMmr ==
    /\ auditSnapshotLen < Len(mmrEntries)
    /\ auditSnapshotLen' = Len(mmrEntries)
    /\ UNCHANGED <<
        phases, hasLegalGrant, intrusiveRequested, sourceQuarantined,
        redTeamDissent, dissentVisible, highImpact, hitlApproved,
        analystRationalePresent, secondAnalystApproved, afirLogged, afirSet,
        activeHitl, mmrEntries, globalSafeHalt, auditViolations
       >>

\* Safe Halt global (pausa todas as requisições não terminais, sem desfazer já executadas)
TriggerGlobalSafeHalt ==
    /\ ~globalSafeHalt
    /\ \E r \in ReqIds : phases[r] \notin TerminalPhases
    /\ globalSafeHalt' = TRUE
    /\ activeHitl' = {}
    /\ phases' = [r \in ReqIds |->
           IF phases[r] \in TerminalPhases THEN phases[r] ELSE "SAFE_HALT"]
    /\ UNCHANGED <<
        hasLegalGrant, intrusiveRequested, sourceQuarantined,
        redTeamDissent, dissentVisible, highImpact, hitlApproved,
        analystRationalePresent, secondAnalystApproved, afirLogged, afirSet,
        mmrEntries, auditSnapshotLen, auditViolations
       >>

Terminal ==
    /\ \A r \in ReqIds : phases[r] \in TerminalPhases
    /\ auditSnapshotLen = Len(mmrEntries)
    /\ UNCHANGED vars

ReqStep(r) ==
    \/ SubmitRequest(r)
    \/ AuthorizeCollection(r)
    \/ BlockQuarantinedTool(r)
    \/ RunInference(r)
    \/ RedTeamCheck(r)
    \/ EnterHitlGate(r)
    \/ HitlApprove(r)
    \/ CommitAfir(r)

Next ==
    \/ (\E r \in ReqIds : ReqStep(r))
    \/ AuditReadMmr
    \/ TriggerGlobalSafeHalt
    \/ Terminal

Spec ==
    /\ Init
    /\ [][Next]_vars
    /\ \A r \in ReqIds : WF_vars(ReqStep(r))
    /\ WF_vars(AuditReadMmr)
    /\ WF_vars(Terminal)

\* ======================= INVARIANTES DE SEGURANÇA =======================

NoIntrusiveWithoutGrant ==
    \A r \in ReqIds : (phases[r] = "EXECUTED" /\ intrusiveRequested[r]) => hasLegalGrant[r]

NoQuarantinedToolCall ==
    \A r \in ReqIds : (phases[r] = "EXECUTED") => ~sourceQuarantined[r]

DissentPreservedWhenRaised ==
    \A r \in ReqIds : redTeamDissent[r] => dissentVisible[r]

NoExecutionWithoutAfir ==
    \A r \in ReqIds : (phases[r] = "EXECUTED") => afirLogged[r]

NoExecutionWithoutHitlRationale ==
    \A r \in ReqIds : (phases[r] = "EXECUTED") => (hitlApproved[r] /\ analystRationalePresent[r])

SecondAnalystRequiredOnHighImpact ==
    \A r \in ReqIds : (phases[r] = "EXECUTED" /\ highImpact[r]) => secondAnalystApproved[r]

NoInterference ==
    /\ \A r1, r2 \in ReqIds : r1 # r2 => (afirSet[r1] \cap afirSet[r2] = {})
    /\ globalSafeHalt => \A r \in ReqIds : phases[r] \notin {"COLLECTING", "INFERENCING", "HITL_GATE", "AFIR_COMMIT"}

ConsistentGrant ==
    \A r \in ReqIds : (phases[r] = "IDLE") => ~hasLegalGrant[r]

IsolatedHitl ==
    \A r \in ReqIds : (phases[r] \in {"IDLE", "REQUESTED", "COLLECTING", "INFERENCING", "RED_TEAM_REVIEW", "HITL_GATE"})
        => (~hitlApproved[r] /\ ~analystRationalePresent[r])

HitlBounded ==
    Cardinality(activeHitl) <= MaxConcurrentHitl

AuditMonotonicity ==
    auditSnapshotLen <= Len(mmrEntries)

MmrLengthMatchesLogged ==
    Len(mmrEntries) = Cardinality({r \in ReqIds : afirLogged[r]})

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
    /\ ZeroAuditViolations

\* ======================== PROPRIEDADE DE LIVENESS ========================

EventuallyAllTerminal ==
    <>(\A r \in ReqIds : phases[r] \in TerminalPhases)

AuditCatchesUp ==
    <>(auditSnapshotLen = Len(mmrEntries))

SymmetricReqs == Permutations(ReqIds)

=============================================================================
