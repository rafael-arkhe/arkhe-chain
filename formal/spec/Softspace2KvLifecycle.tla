---- MODULE Softspace2KvLifecycle ----
EXTENDS Naturals, FiniteSets

\* Especificação formal TLC da máquina de estados finita do ciclo de vida de
\* blocos KV do Softspace² (M1, M1b e M2 — SS-I2, SS-I5, SS-I6, SS-I19, SS-I20, TM-02).
\*
\* Modela:
\*   1. Máquina de estados finita de blocos KV (HOT, WARM_PAGED, EVICTED, ZEROIZED)
\*   2. Orçamento decimal exato em décimos de GB (piso 13,5 GB para 27b-4bit — SS-I2)
\*   3. Isolamento estrito por época e tenant (SS-I5 / SS-I6)
\*   4. Zeragem obrigatória na troca de tenant e na liberação de blocos evictados (TM-02)

CONSTANTS
    Tenants,
    Blocks,
    MaxEpoch,
    TotalBudgetUnits,
    WeightsBudgetUnits,
    HotCapUnits,
    WarmCapUnits,
    BlockSizeUnits

NullTenant == "NONE"

ASSUME
    /\ Tenants # {}
    /\ NullTenant \notin Tenants
    /\ Blocks # {}
    /\ MaxEpoch \in Nat
    /\ MaxEpoch >= 2
    /\ TotalBudgetUnits \in Nat
    /\ TotalBudgetUnits >= 135 \* Piso obrigatório de 13,5 GB decimais (em décimos de GB) para 27b-4bit (SS-I2)
    /\ WeightsBudgetUnits \in Nat
    /\ HotCapUnits \in Nat
    /\ WarmCapUnits \in Nat
    /\ BlockSizeUnits \in Nat
    /\ BlockSizeUnits >= 1
    /\ HotCapUnits >= BlockSizeUnits
    /\ WarmCapUnits >= BlockSizeUnits
    /\ WeightsBudgetUnits + HotCapUnits + WarmCapUnits <= TotalBudgetUnits

KvTiers == {"HOT", "WARM_PAGED", "EVICTED", "ZEROIZED"}

VARIABLES
    active_tenant,
    active_epoch,
    block_tier,
    block_tenant,
    block_epoch,
    block_buffer_dirty

vars == <<
    active_tenant,
    active_epoch,
    block_tier,
    block_tenant,
    block_epoch,
    block_buffer_dirty
>>

HotBytes ==
    Cardinality({b \in Blocks : block_tier[b] = "HOT"}) * BlockSizeUnits

WarmBytes ==
    Cardinality({b \in Blocks : block_tier[b] = "WARM_PAGED"}) * BlockSizeUnits

Init ==
    /\ active_tenant \in Tenants
    /\ active_epoch = 1
    /\ block_tier = [b \in Blocks |-> "ZEROIZED"]
    /\ block_tenant = [b \in Blocks |-> NullTenant]
    /\ block_epoch = [b \in Blocks |-> 0]
    /\ block_buffer_dirty = [b \in Blocks |-> FALSE]

\* 1. Aloca um bloco previamente ZEROIZED e limpo no tier HOT respeitando o teto decimal (SS-I2).
AllocateHot(b) ==
    /\ b \in Blocks
    /\ block_tier[b] = "ZEROIZED"
    /\ ~block_buffer_dirty[b]
    /\ HotBytes + BlockSizeUnits <= HotCapUnits
    /\ block_tier' = [block_tier EXCEPT ![b] = "HOT"]
    /\ block_tenant' = [block_tenant EXCEPT ![b] = active_tenant]
    /\ block_epoch' = [block_epoch EXCEPT ![b] = active_epoch]
    /\ block_buffer_dirty' = [block_buffer_dirty EXCEPT ![b] = TRUE]
    /\ UNCHANGED <<active_tenant, active_epoch>>

\* 2. Move um bloco HOT para WARM_PAGED respeitando o teto decimal do tier WARM (SS-I2).
PageOutToWarm(b) ==
    /\ b \in Blocks
    /\ block_tier[b] = "HOT"
    /\ block_tenant[b] = active_tenant
    /\ block_epoch[b] = active_epoch
    /\ WarmBytes + BlockSizeUnits <= WarmCapUnits
    /\ block_tier' = [block_tier EXCEPT ![b] = "WARM_PAGED"]
    /\ UNCHANGED <<active_tenant, active_epoch, block_tenant, block_epoch, block_buffer_dirty>>

\* 3. Promove um bloco WARM_PAGED da época/tenant ativos de volta para HOT respeitando o teto HOT (SS-I2, SS-I5, SS-I6).
PromoteToHot(b) ==
    /\ b \in Blocks
    /\ block_tier[b] = "WARM_PAGED"
    /\ block_tenant[b] = active_tenant
    /\ block_epoch[b] = active_epoch
    /\ HotBytes + BlockSizeUnits <= HotCapUnits
    /\ block_tier' = [block_tier EXCEPT ![b] = "HOT"]
    /\ UNCHANGED <<active_tenant, active_epoch, block_tenant, block_epoch, block_buffer_dirty>>

\* 4. Evicta um bloco ativo (HOT ou WARM_PAGED) para EVICTED; o buffer permanece sujo até a zeragem explícita.
EvictBlock(b) ==
    /\ b \in Blocks
    /\ block_tier[b] \in {"HOT", "WARM_PAGED"}
    /\ block_tier' = [block_tier EXCEPT ![b] = "EVICTED"]
    /\ UNCHANGED <<active_tenant, active_epoch, block_tenant, block_epoch, block_buffer_dirty>>

\* 5. Executa zeragem explícita (0x00) de um bloco EVICTED, liberando-o para reuso futuro (TM-02).
ZeroizeEvictedBlock(b) ==
    /\ b \in Blocks
    /\ block_tier[b] = "EVICTED"
    /\ block_tier' = [block_tier EXCEPT ![b] = "ZEROIZED"]
    /\ block_tenant' = [block_tenant EXCEPT ![b] = NullTenant]
    /\ block_epoch' = [block_epoch EXCEPT ![b] = 0]
    /\ block_buffer_dirty' = [block_buffer_dirty EXCEPT ![b] = FALSE]
    /\ UNCHANGED <<active_tenant, active_epoch>>

\* 6. Troca de tenant com incremento monotônico de época e zeragem obrigatória de todo o pool KV (SS-I5, SS-I6, TM-02).
SwitchTenant(next_t) ==
    /\ next_t \in Tenants
    /\ next_t # active_tenant
    /\ active_epoch < MaxEpoch
    /\ active_tenant' = next_t
    /\ active_epoch' = active_epoch + 1
    /\ block_tier' = [b \in Blocks |-> "ZEROIZED"]
    /\ block_tenant' = [b \in Blocks |-> NullTenant]
    /\ block_epoch' = [b \in Blocks |-> 0]
    /\ block_buffer_dirty' = [b \in Blocks |-> FALSE]

Next ==
    \/ \E b \in Blocks : AllocateHot(b)
    \/ \E b \in Blocks : PageOutToWarm(b)
    \/ \E b \in Blocks : PromoteToHot(b)
    \/ \E b \in Blocks : EvictBlock(b)
    \/ \E b \in Blocks : ZeroizeEvictedBlock(b)
    \/ \E next_t \in Tenants : SwitchTenant(next_t)

Spec ==
    /\ Init
    /\ [][Next]_vars
    /\ \A b \in Blocks : WF_vars(ZeroizeEvictedBlock(b))

\* --- Invariantes de Segurança (SS-I2, SS-I5, SS-I6, TM-02) ---

TypeOK ==
    /\ active_tenant \in Tenants
    /\ active_epoch \in 1..MaxEpoch
    /\ block_tier \in [Blocks -> KvTiers]
    /\ block_tenant \in [Blocks -> (Tenants \cup {NullTenant})]
    /\ block_epoch \in [Blocks -> 0..MaxEpoch]
    /\ block_buffer_dirty \in [Blocks -> BOOLEAN]

\* SS-I2: orçamento decimal exato (piso 13,5 GB decimais para 27b-4bit e tetos HOT/WARM).
DecimalBudgetInvariant ==
    /\ TotalBudgetUnits >= 135
    /\ WeightsBudgetUnits + HotCapUnits + WarmCapUnits <= TotalBudgetUnits
    /\ HotBytes <= HotCapUnits
    /\ WarmBytes <= WarmCapUnits
    /\ HotBytes + WarmBytes <= HotCapUnits + WarmCapUnits

\* SS-I5 / SS-I6: todo bloco ativo (HOT ou WARM_PAGED) pertence exclusivamente ao tenant e à época ativos.
TenantEpochIsolation ==
    \A b \in Blocks :
        (block_tier[b] \in {"HOT", "WARM_PAGED"}) =>
            /\ block_tenant[b] = active_tenant
            /\ block_epoch[b] = active_epoch

\* SS-I5 / SS-I6 / TM-02: nenhum buffer com dados residuais (sujo) pode pertencer a outro tenant ou época obsoleta.
NoCrossTenantLeakage ==
    \A b \in Blocks :
        block_buffer_dirty[b] =>
            /\ block_tenant[b] = active_tenant
            /\ block_epoch[b] = active_epoch

\* TM-02: todo bloco em ZEROIZED possui buffer limpo (0x00) e sem vínculo residual de tenant/época.
ZeroizedCleanInvariant ==
    \A b \in Blocks :
        (block_tier[b] = "ZEROIZED") =>
            /\ ~block_buffer_dirty[b]
            /\ block_tenant[b] = NullTenant
            /\ block_epoch[b] = 0

\* SS-I6: nenhuma época obsoleta permanece associada a blocos do pool.
NoStaleEpochActive ==
    \A b \in Blocks :
        (block_epoch[b] > 0) => (block_epoch[b] = active_epoch)

\* --- Propriedade de Vivacidade (TM-02) ---

\* Todo bloco evictado é eventualmente zerado (via ZeroizeEvictedBlock ou SwitchTenant).
EvictedEventuallyZeroized ==
    \A b \in Blocks :
        []((block_tier[b] = "EVICTED") => <>(block_tier[b] = "ZEROIZED"))

====
