---- MODULE Softspace2KvLifecycle ----
EXTENDS Naturals, FiniteSets

\* Especificação formal TLC da máquina de estados finita do ciclo de vida de
\* blocos KV do Softspace² (M1, M1b e M2 — SS-I2, SS-I5, SS-I6, SS-I19, SS-I20, TM-02).
\*
\* Commit 1 (interface): declara domínios, variáveis de estado, condição inicial
\* e invariantes de segurança antes da implementação completa das transições.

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

\* Transições serão completadas no Commit 2.
Next == UNCHANGED vars

Spec ==
    /\ Init
    /\ [][Next]_vars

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

====
