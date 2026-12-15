---- MODULE ArkheSafetyLoop ----
EXTENDS Naturals, FiniteSets

\* Especificação formal TLA+ do plano de segurança independente do humanoide Arkhe.
\* Modela:
\* - TOCTOU (janela máxima de idade da amostra física `MaxSampleAgeUs`)
\* - FailIntermittent (falhas intermitentes e permanentes nos canais de torque ADR-001)
\* - bounded_response (resposta limitada em ticks do watchdog até ActiveStop / DeEnergized)
\* - Falha de causa comum (CommonCauseFault afetando > MaxFaulty canais simultaneamente)
\* - Janela de lote MMR (MmrBatchWindow: overflow do anel de auditoria força ActiveStop fail-closed)
\* - Parâmetro de configuração `MaxFaulty` declarado como CONSTANT distinto de ASSUME.

CONSTANTS
    MaxFaulty,          \* Parâmetro de configuração (definido em ArkheSafetyLoop.cfg)
    MaxSampleAgeUs,     \* Limite de janela TOCTOU (em unidades discretas do modelo)
    MaxWatchdogTicks,   \* Limite superior de resposta (bounded_response)
    MmrBatchWindow,     \* Capacidade da janela de lote MMR antes de overflow fail-closed
    MaxClockTicks       \* Horizonte finito do relógio para exploração exaustiva pelo TLC

\* Cláusulas ASSUME separadas do parâmetro de configuração MaxFaulty:
ASSUME
    /\ MaxSampleAgeUs \in Nat \ {0}
    /\ MaxWatchdogTicks \in Nat \ {0}
    /\ MmrBatchWindow \in Nat \ {0}
    /\ MaxClockTicks \in Nat \ {0}

ChannelStates == {"Healthy", "IntermittentFault", "PermanentFault"}
Stages        == {"Nominal", "ActiveStop", "GuidedFalling", "DeEnergized"}
Decisions     == {"ADMIT", "REJECT"}

VARIABLES
    clock_tick,         \* Relógio monotônico discreto do MCU (TIM2 1 kHz)
    sample_ts,          \* Timestamp da última amostra física de torque em canal duplo
    brake_released,     \* TRUE se freio físico SBC liberado; FALSE se engajado/em falha
    estop_tripped,      \* TRUE se E-stop físico EXTI acionado
    ch1_state,          \* Estado do canal primário (ADR-001)
    ch2_state,          \* Estado do canal secundário independente (ADR-001)
    common_cause_fault, \* Falha de causa comum (ex.: barramento de alimentação / EMI comum)
    mmr_pending,        \* Eventos de contenção pendentes na janela de lote MMR
    audit_overflow,     \* Latch fail-closed quando mmr_pending atinge MmrBatchWindow
    fault_active,       \* Indica presença de condição de falha exigindo contenção
    fault_ticks,        \* Ticks decorridos desde a ativação da falha sem entrar em estado seguro
    stage,              \* Estágio do watchdog hierárquico
    decision            \* Decisão emitida pelo SafetyLayer ("ADMIT" ou "REJECT")

vars == <<
    clock_tick, sample_ts, brake_released, estop_tripped,
    ch1_state, ch2_state, common_cause_fault, mmr_pending,
    audit_overflow, fault_active, fault_ticks, stage, decision
>>

FaultyChannelCount(c1, c2, ccf) ==
    IF ccf THEN MaxFaulty + 1
    ELSE (IF c1 # "Healthy" THEN 1 ELSE 0) + (IF c2 # "Healthy" THEN 1 ELSE 0)

SampleFresh(now, ts) ==
    /\ ts <= now
    /\ (now - ts) <= MaxSampleAgeUs

CanAdmit(now, ts, brk, estop, c1, c2, ccf, ovf, stg) ==
    /\ brk = TRUE
    /\ estop = FALSE
    /\ ccf = FALSE
    /\ c1 = "Healthy"
    /\ c2 = "Healthy"
    /\ FaultyChannelCount(c1, c2, ccf) <= MaxFaulty
    /\ SampleFresh(now, ts)
    /\ ovf = FALSE
    /\ stg = "Nominal"

Init ==
    /\ clock_tick = 0
    /\ sample_ts = 0
    /\ brake_released = TRUE
    /\ estop_tripped = FALSE
    /\ ch1_state = "Healthy"
    /\ ch2_state = "Healthy"
    /\ common_cause_fault = FALSE
    /\ mmr_pending = 0
    /\ audit_overflow = FALSE
    /\ fault_active = FALSE
    /\ fault_ticks = 0
    /\ stage = "Nominal"
    /\ decision = "ADMIT"

\* Leitura de nova amostra física dentro da janela TOCTOU
SampleSensors ==
    /\ clock_tick < MaxClockTicks
    /\ sample_ts' = clock_tick
    /\ LET has_fault == estop_tripped \/ common_cause_fault \/ audit_overflow
                        \/ (ch1_state # "Healthy") \/ (ch2_state # "Healthy")
       IN
       /\ fault_active' = has_fault
       /\ fault_ticks' = IF has_fault THEN fault_ticks ELSE 0
       /\ decision' = IF CanAdmit(clock_tick, sample_ts', brake_released, estop_tripped,
                                  ch1_state, ch2_state, common_cause_fault, audit_overflow, stage)
                      THEN "ADMIT" ELSE "REJECT"
    /\ UNCHANGED <<
        clock_tick, brake_released, estop_tripped,
        ch1_state, ch2_state, common_cause_fault, mmr_pending,
        audit_overflow, stage
       >>

\* Avanço do relógio do MCU (pode disparar expiração TOCTOU e escalonamento do watchdog)
TickClock ==
    /\ clock_tick < MaxClockTicks
    /\ clock_tick' = clock_tick + 1
    /\ LET stale == ~SampleFresh(clock_tick', sample_ts)
           has_fault == estop_tripped \/ common_cause_fault \/ audit_overflow
                        \/ (ch1_state # "Healthy") \/ (ch2_state # "Healthy") \/ stale
           next_ticks == IF has_fault /\ stage = "Nominal" THEN fault_ticks + 1 ELSE 0
           next_stage ==
               IF estop_tripped \/ common_cause_fault THEN "DeEnergized"
               ELSE IF next_ticks >= MaxWatchdogTicks \/ audit_overflow THEN "ActiveStop"
               ELSE stage
       IN
       /\ fault_active' = has_fault
       /\ fault_ticks' = IF next_stage # "Nominal" THEN 0 ELSE next_ticks
       /\ stage' = next_stage
       /\ decision' = IF CanAdmit(clock_tick', sample_ts, brake_released, estop_tripped,
                                  ch1_state, ch2_state, common_cause_fault, audit_overflow, next_stage)
                      THEN "ADMIT" ELSE "REJECT"
    /\ UNCHANGED <<sample_ts, brake_released, estop_tripped, ch1_state, ch2_state,
                   common_cause_fault, mmr_pending, audit_overflow>>

\* FailIntermittent: transição de canal saudável <-> falha intermitente -> permanente
FailIntermittent ==
    /\ \/ (ch1_state = "Healthy" /\ ch1_state' = "IntermittentFault" /\ ch2_state' = ch2_state)
       \/ (ch1_state = "IntermittentFault" /\ ch1_state' = "Healthy" /\ ch2_state' = ch2_state)
       \/ (ch1_state = "IntermittentFault" /\ ch1_state' = "PermanentFault" /\ ch2_state' = ch2_state)
       \/ (ch2_state = "Healthy" /\ ch2_state' = "IntermittentFault" /\ ch1_state' = ch1_state)
       \/ (ch2_state = "IntermittentFault" /\ ch2_state' = "Healthy" /\ ch1_state' = ch1_state)
    /\ LET has_fault == estop_tripped \/ common_cause_fault \/ audit_overflow
                        \/ (ch1_state' # "Healthy") \/ (ch2_state' # "Healthy")
                        \/ ~SampleFresh(clock_tick, sample_ts)
           next_stage == IF has_fault /\ stage = "Nominal" THEN "ActiveStop" ELSE stage
       IN
       /\ fault_active' = has_fault
       /\ fault_ticks' = 0
       /\ stage' = next_stage
       /\ decision' = IF CanAdmit(clock_tick, sample_ts, brake_released, estop_tripped,
                                  ch1_state', ch2_state', common_cause_fault, audit_overflow, next_stage)
                      THEN "ADMIT" ELSE "REJECT"
    /\ UNCHANGED <<clock_tick, sample_ts, brake_released, estop_tripped,
                   common_cause_fault, mmr_pending, audit_overflow>>

\* Falha de causa comum (excede MaxFaulty) -> DeEnergized imediato
TriggerCommonCauseFault ==
    /\ common_cause_fault = FALSE
    /\ common_cause_fault' = TRUE
    /\ brake_released' = FALSE
    /\ fault_active' = TRUE
    /\ fault_ticks' = 0
    /\ stage' = "DeEnergized"
    /\ decision' = "REJECT"
    /\ UNCHANGED <<clock_tick, sample_ts, estop_tripped, ch1_state, ch2_state,
                   mmr_pending, audit_overflow>>

\* Acionamento físico de E-stop EXTI -> DeEnergized imediato e freio SBC engajado
TriggerHardwareEStop ==
    /\ estop_tripped = FALSE
    /\ estop_tripped' = TRUE
    /\ brake_released' = FALSE
    /\ fault_active' = TRUE
    /\ fault_ticks' = 0
    /\ stage' = "DeEnergized"
    /\ decision' = "REJECT"
    /\ UNCHANGED <<clock_tick, sample_ts, ch1_state, ch2_state,
                   common_cause_fault, mmr_pending, audit_overflow>>

\* Janela de lote MMR: acumula eventos de auditoria e trava em ActiveStop em caso de overflow
MmrEnqueueEvent ==
    /\ mmr_pending < MmrBatchWindow
    /\ mmr_pending' = mmr_pending + 1
    /\ LET ovf == (mmr_pending' = MmrBatchWindow)
           next_stage == IF ovf /\ stage = "Nominal" THEN "ActiveStop" ELSE stage
       IN
       /\ audit_overflow' = ovf
       /\ fault_active' = (fault_active \/ ovf)
       /\ fault_ticks' = IF next_stage # "Nominal" THEN 0 ELSE fault_ticks
       /\ stage' = next_stage
       /\ decision' = IF CanAdmit(clock_tick, sample_ts, brake_released, estop_tripped,
                                  ch1_state, ch2_state, common_cause_fault, ovf, next_stage)
                      THEN "ADMIT" ELSE "REJECT"
    /\ UNCHANGED <<clock_tick, sample_ts, brake_released, estop_tripped,
                   ch1_state, ch2_state, common_cause_fault>>

\* Drenagem assíncrona da janela de lote MMR pelo host (limpa overflow sem reabrir E-stop)
MmrDrainBatch ==
    /\ mmr_pending > 0
    /\ mmr_pending' = mmr_pending - 1
    /\ audit_overflow' = FALSE
    /\ decision' = IF CanAdmit(clock_tick, sample_ts, brake_released, estop_tripped,
                               ch1_state, ch2_state, common_cause_fault, FALSE, stage)
                   THEN "ADMIT" ELSE "REJECT"
    /\ UNCHANGED <<clock_tick, sample_ts, brake_released, estop_tripped,
                   ch1_state, ch2_state, common_cause_fault, fault_active, fault_ticks, stage>>

\* Escalonamento do watchdog em presença de falha ativa (independe do horizonte finito clock_tick)
WatchdogTickFault ==
    /\ fault_active = TRUE
    /\ stage = "Nominal"
    /\ LET next_ticks == fault_ticks + 1
           next_stage == IF next_ticks >= MaxWatchdogTicks THEN "ActiveStop" ELSE stage
       IN
       /\ fault_ticks' = IF next_stage # "Nominal" THEN 0 ELSE next_ticks
       /\ stage' = next_stage
       /\ decision' = "REJECT"
    /\ UNCHANGED <<clock_tick, sample_ts, brake_released, estop_tripped,
                   ch1_state, ch2_state, common_cause_fault, mmr_pending,
                   audit_overflow, fault_active>>

\* Escalonamento seguro ActiveStop -> GuidedFalling -> DeEnergized
EscalateToSafeStop ==
    /\ stage \in {"ActiveStop", "GuidedFalling"}
    /\ stage' = IF stage = "ActiveStop" THEN "GuidedFalling" ELSE "DeEnergized"
    /\ brake_released' = FALSE
    /\ fault_ticks' = 0
    /\ decision' = "REJECT"
    /\ UNCHANGED <<clock_tick, sample_ts, estop_tripped, ch1_state, ch2_state,
                   common_cause_fault, mmr_pending, audit_overflow, fault_active>>

Next ==
    \/ SampleSensors
    \/ TickClock
    \/ FailIntermittent
    \/ TriggerCommonCauseFault
    \/ TriggerHardwareEStop
    \/ MmrEnqueueEvent
    \/ MmrDrainBatch
    \/ WatchdogTickFault
    \/ EscalateToSafeStop

Spec ==
    /\ Init
    /\ [][Next]_vars
    /\ WF_vars(TickClock)
    /\ WF_vars(WatchdogTickFault)
    /\ WF_vars(EscalateToSafeStop)

\* ============================================================================
\* Invariantes de Segurança (verificados exaustivamente pelo TLC)
\* ============================================================================

TypeOK ==
    /\ clock_tick \in 0..MaxClockTicks
    /\ sample_ts \in 0..MaxClockTicks
    /\ brake_released \in BOOLEAN
    /\ estop_tripped \in BOOLEAN
    /\ ch1_state \in ChannelStates
    /\ ch2_state \in ChannelStates
    /\ common_cause_fault \in BOOLEAN
    /\ mmr_pending \in 0..MmrBatchWindow
    /\ audit_overflow \in BOOLEAN
    /\ fault_active \in BOOLEAN
    /\ fault_ticks \in 0..MaxWatchdogTicks
    /\ stage \in Stages
    /\ decision \in Decisions

\* TOCTOU: jamais emite ADMIT com amostra expirada além de MaxSampleAgeUs
ToctouSafety ==
    (decision = "ADMIT") => SampleFresh(clock_tick, sample_ts)

\* FailIntermittent & ADR-001: jamais emite ADMIT com canal em falha intermitente ou permanente
DualChannelIntegrity ==
    (decision = "ADMIT") => (ch1_state = "Healthy" /\ ch2_state = "Healthy")

\* Falha de causa comum (> MaxFaulty) e E-stop sempre forçam DeEnergized e REJECT
CommonCauseAndEStopFailClosed ==
    (common_cause_fault \/ estop_tripped) => (stage = "DeEnergized" /\ decision = "REJECT")

\* Janela de lote MMR: overflow força contenção fail-closed (nunca Nominal/ADMIT)
MmrWindowFailClosed ==
    audit_overflow => (stage # "Nominal" /\ decision = "REJECT")

\* Resposta limitada (invariante de orçamento de ticks)
BoundedResponseSafety ==
    fault_ticks <= MaxWatchdogTicks

\* Propriedade temporal (liveness): toda falha ativa ou se resolve dentro do orçamento
\* de ticks (recuperação transitória) ou entra obrigatoriamente em contenção segura;
\* toda falha persistente (sem recuperação) entra em ActiveStop/GuidedFalling/DeEnergized.
BoundedResponseLiveness ==
    /\ [](fault_active => <>(~fault_active \/ stage \in {"ActiveStop", "GuidedFalling", "DeEnergized"}))
    /\ []([]fault_active => <>(stage \in {"ActiveStop", "GuidedFalling", "DeEnergized"}))

====
