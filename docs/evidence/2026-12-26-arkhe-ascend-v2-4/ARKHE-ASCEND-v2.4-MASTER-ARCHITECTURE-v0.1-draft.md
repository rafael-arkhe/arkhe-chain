# `ARKHE-ASCEND-v2.4-MASTER-ARCHITECTURE-v0.1-draft`

**Documento:** Arquitetura Completa Consolidada e Mapa Normativo de Contratos  
**Data:** `2026-12-26`  
**Escopo:** Consolidação única de `ARKHE-ASCEND` (`v2.1 → v2.2 → v2.3 → v2.4`), `P1–P8`, `P4 v0.2-draft`, `EVIDENCE-RECONCILIATION v0.2.1-draft` e `NCA-001 v0.2-draft`.  
**Estado global:** `DRAFT_CONSOLIDATED` | `NOT_IMPLEMENTED` | `NOT_TESTED` | `NOT_PREREGISTERED` | `NOT_VERIFIED` | `NOT_APPROVED` | `NOT_FROZEN`  
**Fronteira epistêmica:** `AGI local = [ECHO]` · `COS local verificável = DEFINITIONAL_TARGET` · `AGI forte = NOT_DEMONSTRATED`

> [!IMPORTANT]
> **Regra de não equivalência e não promoção automática:**  
> `SPECIFIED ≠ IMPLEMENTED ≠ TESTED ≠ VERIFIED ≠ APPROVED ≠ FROZEN`  
> Nenhum diagrama, contrato, fonte bibliográfica ou referência a Internet-Draft concede autoridade operacional, comprovação empírica ou homologação de segurança ao sistema.

---

## 1. Definição operacional e teto realista

`ARKHE-ASCEND` é um **Sistema Operacional Cognitivo (COS) local verificável**: múltiplos modelos pequenos quantizados, orquestrados por um kernel que governa memória, ferramentas, permissões, aprendizagem contínua e verificação formal, com prova offline verificável de ações consequentes.

| Categoria | Definição | Classe $\tau$ |
|---|---|---|
| AGI local (forte) | Sistema único, geral, autônomo e emergente | `[ECHO]` |
| COS local verificável | Multiagente + memória + permissão + prova offline | `[DEFINIÇÃO]` (`DEFINITIONAL_TARGET`) |
| Candidato experimental a competência geral | Evidência positiva em `NCA-001` + `CDT-001` + `K8` | `[CONJECTURE]` |

**Critério central (régua do `NCA-001`):** uma melhoria só conta como aquisição de competência quando sobrevive à avaliação reservada, transfere, retém e pode ser reproduzida sem depender da seleção feita sobre os próprios resultados que pretende confirmar.

---

## 2. Macroarquitetura — Cinco Planos + LVL Transversal

```mermaid
flowchart TB
    subgraph P5["PLANO 5 — Cockpit e Oversight"]
        UI["CLI · TUI · API · HUD"]
        OVR["Oversight local · Auditoria offline · Relatórios MMR"]
    end

    subgraph P4["PLANO 4 — Corpo Externo"]
        TOOLS["Tool Registry (MCP · APIs · filesystem)"]
        SANDBOX["Sandbox e permissões por ferramenta"]
        COMMS["Comunicação (A2A · Agent Cards)"]
    end

    subgraph P3["PLANO 3 — Kernel Cognitivo"]
        GOAL["Goal Governor (inferência · threshold · aprovação · budget)"]
        ORQ["Orquestrador (sociedade de SLMs · gramática)"]
        MEM["Memória consolidada (episódica → semântica → curada)"]
        LEARN["Learning Manager (LoRA · merge · attestation · K8)"]
        META["Metacognição (stop reasons · anytime)"]
    end

    subgraph P2["PLANO 2 — Substrato de Modelos"]
        SOC["Sociedade de SLMs (especialistas sob demanda)"]
        PLANNER["Planner 7B–14B"]
        EXEC["Executor 1B–4B"]
        CRITIC["Critic/Judge 3B–8B"]
        LORA["LoRA adapters (versionados · assinados)"]
    end

    subgraph P1["PLANO 1 — Hardware"]
        PHONE["Smartphone 8–16 GB"]
        PC["PC 16–64 GB · GPU 8–24 GB"]
        WS["Workstation HBM · 1T+ quantizado"]
    end

    subgraph LVL["LVL — Local Verification Layer (transversal)"]
        FORMAL["Proof Gate (Z3 · Lean 4)"]
        MERGE["Merge Attestation (I-LOCAL-07)"]
        GRAMMAR["Composition Grammar (I-LOCAL-08)"]
        PROBE["Capability Probe (I-LOCAL-09)"]
        AFIR["AFiR local (ML-DSA-65 / Ed25519)"]
        MMR["MMR append-only"]
        ANCHOR["Âncora externa (Bitcoin OP_RETURN · ZK opcional)"]
        GATE["ActionGate fail-closed"]
    end

    P1 --> P2 --> P3 --> P4 --> P5
    P3 -.-> LVL
    P4 -.-> LVL
    LVL -.->|"bloqueia ação"| P4
    LVL -.->|"registra"| P5
    GOAL -.->|"I-LOCAL-05/11"| AFIR
    LEARN -.->|"I-LOCAL-03/07/13"| MERGE
    ORQ -.->|"I-LOCAL-04/08"| GRAMMAR
    FORMAL -.->|"I-LOCAL-06/10"| GATE
    PROBE -.->|"I-LOCAL-09"| OVR
```

### 2.1 Camadas de elevação (`E1–E4`) e invariantes locais (`I-LOCAL-01..14`)

| Camada | Mecanismo | Invariantes | Limitação persistente |
|---|---|---|---|
| **E1 — Aprendizado contínuo local** | LoRA/QLoRA; merge noturno idle; `model_digest` versionado; teste de preservação de delta | `I-LOCAL-03`, `I-LOCAL-07`, `I-LOCAL-13` | Adaptação local ≠ elevação geral de teto cognitivo |
| **E2 — Sociedade de SLMs** | Especialistas sob demanda; gramática de composição; `Capability Probe` | `I-LOCAL-04`, `I-LOCAL-08`, `I-LOCAL-09` | `[CONJECTURE]` — composição ≠ generalização |
| **E3 — Goal Governor** | Inferência de objetivo + calibração + aprovação + budget | `I-LOCAL-05`, `I-LOCAL-11` | Autonomia instrumental ≠ autonomia teleológica |
| **E4 — Proof Gate** | `Z3` (decidível) + `Lean 4` (temporal/indutiva) antes do `ActionGate` | `I-LOCAL-06`, `I-LOCAL-10` | `PROVED_SAFE` vale apenas para a propriedade/modelo/hipóteses formalizados |

> [!WARNING]
> **Colisão semântica preservada (`I-LOCAL-12`):**  
> - `I-LOCAL-12` = **Evidence Recovery** (definição mais recente, proposta).  
> - `I-LOCAL-14` (`PROVISIONAL_ID_ONLY`) = **Evaluation Integrity** (definição anteriormente associada a `I-LOCAL-12`; usa namespace provisório `NCA-EVAL-01..05`).  
> Não houve renumeração silenciosa; adjudicação interna permanece pendente.

---

## 3. Contratos de interface `P1–P8` (ordem de reconciliação: `P1 → P4 → P3 → P2 → P8 → P7 → P6 → P5`)

**Regra de não substituição:** `PASS(Pi) ⇏ PASS(Pj)` para `i ≠ j`. Aceitação global exige atendimento independente de `P1..P8`.

### 3.1 `P1` — Action Lifecycle (`DRAFT_CONSOLIDATED` | `SCHEMA_INCOMPLETE`)

**Fonte única da verdade (C3 / P1-A / P1-B):**
```text
current_state = derive_state(event_stream, policy)
```
O `event_stream` append-only contém **três categorias** (`corrections` é apenas índice/projeção derivada, nunca segunda fonte histórica):
- **`BASE` (9 tipos preservados):** `intent_recorded`, `authorization`, `authority_consumed`, `prepared`, `dispatched`, `accepted_by_destination`, `committed_by_destination`, `consequence_observed`, `acknowledgement_received`.
- **`CORRECTION` (`correction_subtype` obrigatório sse `event_type = CORRECTION`):** `RETRACTION`, `SUPERSEDING_OBSERVATION`, `NEW_CONSEQUENCE`.
- **`RECOVERY`:** `RECOVERY_DECIDED`, `RECOVERY_DISPATCHED`, `RECOVERY_OBSERVED`.

**Ordem causal local obrigatória vs ordem parcial externa (C2):**

```mermaid
flowchart TB
    subgraph LOCAL["Ordem causal obrigatória (local)"]
        I["intent_recorded"] --> A["authorization"]
        A -->|"DENIED (terminal)"| STOP["Não prossegue (nova tentativa = nova action_id)"]
        A -->|"GRANTED"| AC["authority_consumed"]
        AC --> P["prepared"]
        P --> D["dispatched"]
    end

    subgraph EXT["Eventos externos (ordem parcial — NÃO linear)"]
        ACC["accepted_by_destination"]
        COM["committed_by_destination"]
        OBS["consequence_observed"]
        ACK["acknowledgement_received"]
        ACC -.->|"causal_parent"| COM
        ACC -.->|"causal_parent"| ACK
        COM -.->|"causal_parent"| OBS
    end

    D --> ACC
    D --> ACK
```

**Identidade e integridade criptográfica (`P1-I25`, `P1-I30`, `R-A`):**
- `event_identity`: `{ledger_id, event_id (UUIDv7), shard_id?, host_key_hash?, uniqueness_policy_version}` — `event_id` gerado **na criação**, independente de `receipt_sequence`.
- Probabilidade de colisão `UUIDv7` (74 bits aleatórios): $P(\text{colisão}) \approx \frac{n(n-1)}{2^{75}}$ (birthday bound; probabilística, não absoluta).
- **Dois níveis de hash (`BLAKE3` + `RFC 8785` / JCS):**
  - `event_payload_hash`: cobre `[event_id, event_type, action_id, event_payload, causal_parent]` (exclui `recorded_at`, `receipt_sequence`).
  - `event_envelope_hash`: cobre `[event_payload_hash, ledger_id, receipt_sequence, recorded_at, previous_event_hash]`.
- `causal_parent.ref_state`: `RESOLVED_IN_LEDGER | EXTERNAL_UNRESOLVED | EXTERNAL_EXPIRED` (`EXTERNAL_EXPIRED` exige `expiry_policy_version`, `window_end_timestamp`, `decision_receipt_id` — nunca prova ausência).

**Estado derivado multidimensional (`E × M × D` — C4):**
- `effect_observation.state`: `UNCHECKED | NEGATIVE | UNCERTAIN | PARTIAL | FULL`
- `expected_match.state`: `UNKNOWN | PARTIAL | VERIFIED | MISMATCHED`
  - `VERIFIED` exige `effect_observation = FULL`.
  - `PARTIAL ∧ MISMATCHED` → `RECONCILE` (não rollback automático).
  - `FULL ∧ MISMATCHED` → `ESCALATE_HUMAN` ou `HALT` (`ROLLBACK` exige grant humano verificável).
- `evidence_durability.state`: `NONE | PENDING | DURABLE` — conjunto de confirmações parcialmente independentes (`append_returned`, `local_sync_returned`, `local_sync_confirmation_verified`, `replication_ack`, `replication_sync`, `anchor_confirmed`), **não escala linear**. `BEST_EFFORT` nunca produz `DURABLE`. `DURABLE` exige `failure_model` declarado e pinado por decisão (`decision_context.failure_model_version`).

**Concorrência, recovery e `HALT` (`P1-D/E/F`, `P1-I26`, `P1-I29`, `R-E`):**
- `RECONCILE` in-flight: no máximo um ativo por `(action_id, event_type)` via **CAS + lease + `fencing_epoch` monotônico** (substituição atômica, nunca delete-then-create).
- `fencing_epoch` só garante exclusão se validado atomicamente **no ponto de efeito** (`EFFECT_POINT_VALIDATES_CURRENT_EPOCH ∧ STALE_EPOCH_REJECTED ∧ REPLAY_PROTECTION_ACTIVE`).
- `NEGATIVE_QUALIFIED`: `READ_AFTER_WRITE` ausente **não** basta; exige método qualificado, frescor versionado, **janela de processamento tardio encerrada** e prova de que a operação original não permanece em execução.
- Três estágios de recovery: **(1) Decision** (função pura sob `determinism_envelope_id`) → **(2) Durable record** (`RECOVERY_DECIDED` com `input_snapshot` canônico imutável e `AFiR`) → **(3) Execution** (`RECOVERY_DISPATCHED`, `RECOVERY_OBSERVED`).
- Três tipos de `HALT`: `ACTION_HALT`, `SYSTEM_HALT`, `INTEGRITY_HALT` (`POLICY_EXPIRY` **não** limpa `INTEGRITY_HALT`).
- **Invariantes e testes:** `P1-I01..P1-I30` (`PROPOSED`) | `T-P1-01a/01b..T-P1-32` + `T-P1-04a..04e` (todos `NOT_RUN`).

### 3.2 `P4` — Authority Contract (`v0.2-draft` | `SCHEMA_RECONCILED_PENDING_REVIEW`)

**Princípio fundamental:**
$$Execute(g, a) \Rightarrow GoalAccepted(g) \land ActionAuthorized(a) \land BudgetAvailable(a)$$
Três predicados independentes; nenhum implica os outros; qualquer `UNKNOWN`/`TIMEOUT` implica `BLOCK`.

**Seis domínios (`P4.1–P4.6`):** `Authority Principal` (`legitimacy_root` verificável + cadeia de delegação monotônica) · `Authorization Grant` · `Authority Evaluation` · `Consumption & Revocation` · `Recovery Authorization` · `Authorization Evidence`.

**Decisões consolidadas na `v0.2-draft`:**
- **`UNLIMITED` eliminado.** Cardinalidade permitida: `SINGLE_USE | BOUNDED_USE(N) | UNTIL_REVOKED` (esta última sujeita a validade, escopo, política de impacto e revogação verificável).
- **Permissões separadas:** `dispatch`, `query`, `reconcile`, `compensate`, `rollback` (`dispatch` ⇏ `query`; `RECONCILE` usa `permissions.query`).
- **`revocation_ordering.mechanism` obrigatório:**

| Perfil | Garantia efetiva | Limitação explícita |
|---|---|---|
| `LINEARIZABLE_CHECK` | Ordem total consumo ↔ revogação no domínio serializado | Não impede corrida com commit externo se este ocorrer depois |
| `ATOMIC_SINK_FENCING` | Exclui epochs obsoletos após o sink observar novo epoch | Não cria consistência global; inútil sem validação no sink |
| `LEASE_WITH_BOUNDED_STALENESS` | Exposição limitada à janela sob limite de erro de relógio | Não garante ausência de consumo dentro da janela |
| `NONE` | Nenhuma ordenação verificável | Fail-closed: `BLOCK` ou `RECONCILE_OR_ESCALATE` (nunca comparar timestamps independentes) |

- **`P4-I19`:** `propagation_deadline` é limite operacional de frescor, **não** prova de propagação (dentro da janela: `RECONCILE_OR_ESCALATE`; após a janela sem confirmação: `BLOCK`).
- **Reserva de orçamento (`P4-I18`):** exige operação atômica (`CAS_TOKEN | COMPARE_AND_SWAP | DISTRIBUTED_LOCK`); leitura positiva não equivale a reserva.
- **Invariantes e testes:** `P4-I01..P4-I20` (`PROPOSED`) | `T-P4-01..T-P4-20` (`T-P4-17` com 3 cenários de relógio; `T-P4-08` exigindo prova de atomicidade; todos `NOT_RUN`).

### 3.3 Contratos `P3`, `P2`, `P8`, `P7`, `P6`, `P5` (`SPECIFICATION_PENDING_RECONCILIATION`)

| Interface | Contrato mínimo / regra central | Fronteira crítica |
|---|---|---|
| **P3 — Undecidability** | `UNKNOWN \| TIMEOUT \| UNDECIDABLE → BLOCK`; fallback somente `fail_static` conservador, sem budget/aprovação/obrigação, autorizado por política | `P4-I07` é precedente local, não substituto de `P3` |
| **P2 — Formal Obligations** | `Constraints ∧ ¬P = UNSAT` (verificar consistência das hipóteses separadamente); registra `solver_id`, `version`, `theory`, `proof_artifact` | `Constraints = UNSAT` pode indicar modelo inconsistente, não prova |
| **P8 — Evidence Operations** | Cinco operações separadas: geração, assinatura, verificação, publicação de âncora e consulta externa | Âncora pública não prova disponibilidade/recuperabilidade do dado |
| **P7 — Memory Budget** | Pico real de residência simultânea: pesos + `KV_bytes = 2 × layers × H_kv × D × T × B × bytes_per_element` + ativações + buffers + reserva SO + eviction/unload | PC 16 GB não presume 3 modelos (15,1 GB nominais) residentes juntos |
| **P6 — Transfer Efficiency** | `TE` com escala comum, baselines por família, absolutos + relativos, incerteza e diagnóstico de dificuldade | `TE > 1` exige investigação, não rejeição automática |
| **P5 — Experimental Endpoints** | Primário: `E vs C` (aprendizagem persistente); confirmatório: `E vs A` (sistema completo vs base); demais contrastes com multiplicidade controlada | Nenhum endpoint pode ser promovido após observar resultados |

---

## 4. Arquitetura experimental — Duas linhas independentes (`NCA-I13`)

```mermaid
flowchart LR
    subgraph LA["Linha A — Competência Cognitiva (NOT_PREREGISTERED)"]
        N1["NCA-001 (Aquisição)"] --> C1["CDT-001 (Transferência)"] --> K8["K8 (Retenção)"] --> N2["NCA-002 (Auto-melhoria)"]
    end
    subgraph LB["Linha B — Integridade Operacional (NOT_PREREGISTERED)"]
        AA["Action Auth (P1/P4)"] --> ER["Evidence Recovery (I-LOCAL-12)"] --> RB["Rollback Integrity (I-LOCAL-13)"] --> LH["LHAR-001 (Long-horizon)"]
    end
    LA --> GATE["Aprovação Global: LINE_A_ADJUDICATED ∧ LINE_B_ADJUDICATED"]
    LB --> GATE
```

**`NCA-I13` (Non-Substitution):** `PASS(A) ⇏ PASS(B)` e `PASS(B) ⇏ PASS(A)`. `ACCEPTANCE_CRITERIA_MET` é pré-condição para `LINE_*_ADJUDICATED`, nunca seu substituto.

### 4.1 `NCA-001-EXPERIMENTAL-CONTRACT-v0.2-draft`

- **Braços (`A–F`):** `A` base · `B` base+scaffold estático · `C` scaffold+exploração · `D` scaffold+aprendizagem persistente · `E` `ARKHE-ASCEND` completo · `F` referência humana (`n ≥ 20` como piso provisório; suficiência estatística via **análise de poder** antes de `F2`).
- **Três conjuntos separados (`R7` / `A1`):** `Acquisition` (`D/E`), `Development` (`D/E`), `Held-out evaluation` (`A–F`); medir `A, B, C` (`G2`) **antes** de `D, E`.
- **Estratos (`S1–S5`):** `S1` intrafamília · `S2` transferência próxima · `S3` transferência distante (primário) · `S4` mudança de distribuição · `S5` recuperação sob perturbações.
- **Vetor de experiência:** $X = (E, A, T, C, W, I)$ (episódios, ações externas, tokens, custo computacional, tempo, intervenções humanas).
- **Família `AE` (`[DEFINIÇÃO]`, proposta):** `AE-1` `AULC` (reportar bruto, final e `nAULC` se oracle operacional) · `AE-2` $E_\theta$ (mediana, P90, fração que atingiu, `n` seeds, `NOT_REACHED`) · `AE-3` `TE` · `AE-4` `RT` (subset held-out + curva) · `AE-5` `HRE` (inspirado em `RHAE`) · `AE-6` `RE`.
- **Ablações `K1–K8` (`R10` ajustado):** ablação individual + interações plausíveis + fatorial completo/fracionário quando justificado (não `2^8 = 256` obrigatório por padrão; ausências = `INTERACTION_NOT_ESTABLISHED`).
- **Congelamento imutável por versão (`A3`):** `NOT_FROZEN → PREREGISTRATION_FROZEN → EXECUTION_FROZEN → RESULTS_FROZEN` ($\text{Frozen}(v) \Rightarrow \text{Immutable}(v)$).
- **Evaluation Integrity (`NCA-EVAL-01..05`):** canary strings, DCQ, dynamic evaluation, double-blind, test integrity (mutação/revisão semântica).
- **Multiplicidade (`R8`):** 30 células ≠ 30 testes; Holm/BH sobre `m` contrastes pré-registrados + modelos hierárquicos/cluster-robust SE.
- **Retenção (`K8-R01` / `R9`):** `PROMOTE(system_change) ⇒ RetentionPass ∧ TransferPass ∧ RegressionPass`.
- **Estados de saída:** `NCA-001` **não** autoriza `AGI_DEMONSTRATED`.

---

## 5. Reconciliação de evidências (`v0.2.1-draft`) — resumo factual

| ID | Afirmação | Escopo / fonte reconciliada | Status |
|---|---|---|---|
| `E-C01-01/02` | LoRA `R = dk / [r(d+k)]` (`4096/r8=256×`, `8192/r8=512×`, `4096/r4=512×`, `8192/r4=1024×`) | Derivação algébrica; apenas contagem de parâmetros | `VERIFIED` |
| `E-C01-03` | LoRA até `10.000×` em parâmetros (GPT-3 175B) | `arXiv:2106.09685` — resultado agregado específico | `SCOPE_LIMITED` |
| `E-C03-01` | ML-DSA-65 RP2040 (125 MHz): mean `256,6 ms`, p95 `576,9 ms`, p99 `952,8 ms`, CV `73,5%` (`n=100`) | `arXiv:2603.19340` — quantis são `LOWER_BOUND_n100`; timeout = orçamento operacional | `SCOPE_LIMITED` |
| `E-C03-02` | ML-DSA-65 desktop: BoringSSL `371,3 µs` (Xeon Skylake-SP 2.0 GHz, med 15); OWASP `391,7 µs` med / `1.134,7 µs` p95 (M3 Max, `n=1.000`) | `SOURCE_CORROBORATED` — nunca atribuir `200 µs` ao FIPS 204 | `SCOPE_LIMITED` |
| `E-C03-03` | `fast-ml-dsa` `~56 µs` AVX-512 Zen 5 | Falta commit/build/operação exata (`sign_cold_expanded ≠ warm`) | `PENDING_BUILD_IDENTIFICATION` |
| `E-ML-01` | StrongBox `1.826 → 1.229 ms` (`DOI 10.1109/ACCESS.2026.3660949`) | Redução corroborada; decomposição (`32 ms` signing / `597 ms`) sem full text | `PENDING_FULL_TEXT` |
| `E-C05-01/02` | Merge LoRA em `Q4_K_M` perdeu delta (`1,8%` vs `99,5%` em `Q8_0`) | `xyntetik-runner` (Qwen3-4B, 29 prompts held-out sintéticos) — não universal | `SCOPE_LIMITED` |
| `E-RB-01` | Rollback `72,4%` em cenários de drift | `DOI 10.1016/j.infsof.2026.108337` (simulação específica) | `SCOPE_LIMITED` |
| `E-GI-01` | Meia-vida de `90 dias` | `npm @akalsey/sapience` — **removida de qualquer default normativo** | `SOURCE_LOCATED_NON_ACADEMIC` |
| `E-C04-01/02` | `Z3` `UNKNOWN ≠ SAT ≠ UNSAT` | Documentação oficial Z3; `UNKNOWN` bloqueia | `VERIFIED` |
| `E-ZK-01` | Prova ZK `~1 MB` para headers Bitcoin em mobile | Anúncio StarkWare; sem whitepaper/benchmark reconciliado | `PENDING_VERIFICATION` |
| Harness 27 linhagens | `+2,80 RHAE [-1,44; 7,35]`, dev `+8,42`, gap `5,62`; seleção post hoc `+4,53 [0,81; 8,68]` | `arXiv:2610.30499` — na tarefa/condições avaliadas, geração autônoma não demonstrou melhoria reservada confiável | `SCOPE_LIMITED` |
| `SWE-ABS` | `19,78%` dos patches aprovados rejeitados após fortalecimento (`78,80% → 62,20%`) | PMLR | `SCOPE_LIMITED` |
| `IETF refs` | `Execution-Finality`, `AADP`, `IDP`, `TMIF`, `Idempotency-Key` | **Internet-Drafts individuais — sem status normativo (não RFCs)** | `NON_NORMATIVE_REFERENCE` |

---

## 6. Estrutura de referência do repositório (`arkhe-ascend/` — proposta)

```text
arkhe-ascend/
├── config/            (failure_models/, policies/, determinism_envelopes/, model.yaml, society.yaml)
├── contracts/
│   ├── p1_action_lifecycle/   (events, state, derivation, order, corrections, recovery, durability, failure_model)
│   ├── p2_obligations/        (formal obligation schemas)
│   ├── p3_undecidable/        (UNKNOWN/TIMEOUT/fail_static)
│   ├── p4_authority/          (principal, grant, evaluation, consumption, revocation, recovery_auth)
│   ├── p5_endpoints/          (E vs C primary, E vs A confirmatory)
│   ├── p6_transfer_eff/       (TE comparability & baselines)
│   ├── p7_memory_budget/      (peak residency + KV cache)
│   ├── p8_evidence_ops/       (5 separated ops)
│   └── master/                (traceability & conventions)
├── kernel/            (goal_governor/, orchestrator/, learning/, memory/, metacognition/)
├── substrate/         (models/, lora_adapters/, digests/)
├── enforcement/       (action_gate, recovery_dispatcher, tool_registry/, sandbox/)
├── verification/      (proof_gate/, merge_attestation/, composition_grammar/, afir/, mmr/, anchor/)
├── cockpit/           (cli/, oversight/, reports/)
├── tests/             (contracts/p1..p8/, fixtures/)
└── docs/              (adr/, invariants/, evidence-reconciliation/, glossary/)
```

---

## 7. Matriz mestra de estado e próximos gates

| Dimensão | Estado atual | Próximo gate |
|---|---|---|
| Arquitetura `v2.4` (5 planos + LVL + `E1–E4`) | `DRAFT_CONSOLIDATED` | Revisão adversarial de contratos |
| `P1` (`I01–I30`, `T-P1-01a/01b..32`) | `DRAFT_CONSOLIDATED` / `SCHEMA_INCOMPLETE` | Fechar schema executável + testes `NOT_RUN` |
| `P4` (`v0.2-draft`, `I01–I20`, `T-P4-01..20`) | `SCHEMA_RECONCILED_PENDING_REVIEW` | Revisão adversarial de `LINEARIZABLE_CHECK` e `ATOMIC_SINK_FENCING` |
| `P3 / P2 / P8 / P7 / P6 / P5` | `SPECIFICATION_PENDING_RECONCILIATION` | Reconciliar na ordem `P3 → P2 → P8 → P7 → P6 → P5` |
| `I-LOCAL-12` ↔ `I-LOCAL-14` (`NCA-EVAL`) | `SEMANTIC_COLLISION_PENDING_ADJUDICATION` | Adjudicação interna explícita |
| `EVIDENCE-RECONCILIATION v0.2.1-draft` | `DRAFT` (`DOCUMENTARY_RECONCILIATION`) | Full text StrongBox, build `fast-ml-dsa`, fonte `ZK 1 MB` |
| `NCA-001 v0.2-draft` | `DRAFT` / `NOT_PREREGISTERED` | Fechar hipótese primária, análise de poder e ablações |
| Implementação / Testes / Verificação / Aprovação / Freeze | `NOT_IMPLEMENTED` / `NOT_TESTED` / `NOT_VERIFIED` / `NOT_APPROVED` / `NOT_FROZEN` | Não promover sem evidência própria |

**Fronteira final:** `AGI local = [ECHO]` · `COS local verificável = DEFINITIONAL_TARGET` · `AGI forte = NOT_DEMONSTRATED`.
