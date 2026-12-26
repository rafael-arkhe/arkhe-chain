# `ARKHE-AGI-CANDIDATE-ARCHITECTURE-v0.1-draft`

**Tipo:** Blueprint Arquitetural Unificado (Candidato Experimental a Competência Geral Governada)  
**Data:** `2026-12-26`  
**Estado:** `DRAFT` | `DOCUMENTARY_ONLY` | `NOT_IMPLEMENTED` | `NOT_TESTED` | `NOT_PREREGISTERED` | `NOT_VERIFIED` | `NOT_APPROVED` | `NOT_FROZEN`  
**Fronteira epistêmica:** `AGI local = [ECHO]` · `COS local verificável = DEFINITIONAL_TARGET` · `AGI forte = NOT_DEMONSTRATED`

> [!IMPORTANT]
> Este documento **não** afirma que Arkhe seja uma AGI nem que os componentes abaixo estejam implementados ou validados. Ele define uma **arquitetura candidata falsificável** para investigar aquisição de competência geral sob contenção, autoridade externa e evidência reproduzível.

---

## 1. A Tríade Arkhe (três domínios com fronteiras rígidas)

Nenhum domínio pode auditar, autorizar ou promover a si próprio:

```mermaid
flowchart TB
    subgraph GOV["DOMÍNIO 1 — Arkhe Governance & Proof Kernel (Autoridade e Prova)"]
        RP["RootPolicy (M0)"]
        P4["P4 — Authority (GoalAccepted ∧ ActionAuthorized ∧ BudgetAvailable)"]
        P3["P3 — Undecidability (UNKNOWN/TIMEOUT → BLOCK)"]
        P2["P2 — Formal Obligations (Constraints ∧ ¬P = UNSAT)"]
        P1["P1 — Action Lifecycle (event_stream append-only · E × M × D)"]
        P8["P8 — Evidence Operations (AFiR · MMR · Verificação · Âncora)"]
    end

    subgraph COS["DOMÍNIO 2 — ARKHE-ASCEND COS (Cognição e Execução)"]
        GOAL["E3 — Goal Governor"]
        ORQ["E2 — Orquestrador / Sociedade de SLMs"]
        K["Núcleo Cognitivo (K1–K8)"]
        MEM["Memória (Episódica → Semântica → Curada)"]
        LEARN["E1 — Continual Learning + Merge Attestation"]
        SUB["Substrato Neural (M3 / P7 peak budget / runtimes externos ex.: llm.asm pós-H0)"]
    end

    subgraph EVAL["DOMÍNIO 3 — AACA Evaluation Plane (Competência Independente)"]
        LA["Linha A: NCA-001 → CDT-001 → K8 → NCA-002"]
        LB["Linha B: Auth → Recovery → Rollback → LHAR-001"]
        EI["Evaluation Integrity (Canary · DCQ · Dynamic · Double-blind)"]
    end

    COS -->|"propostas (sem autoridade implícita)"| P1
    RP --> P4
    P2 --> P4
    P3 --> P4
    P4 -->|"grant + reserva atômica"| P1
    P1 -->|"execução contida"| SUB
    P1 --> P8
    P8 -->|"evidência externa"| EVAL
    EVAL -.->|"não substitui linha oposta (NCA-I13)"| GOV
```

**Princípio central de separação:**
- O **substrato/runtime** produz propostas e inferências.
- A **AACA** avalia competência e calibração com conjuntos reservados e oráculos independentes.
- O **Arkhe Kernel** autoriza, contém, executa via gate externo e registra proveniência.

---

## 2. O Ciclo Cognitivo `K1–K8` (sob contenção `P1/P4/P3/P2`)

| Módulo | Função cognitiva proposta | Saída verificável exigida | Condição de falha / bloqueio |
|---|---|---|---|
| **K1 — World Model** | Construir modelo executável/preditivo do ambiente | Previsão pré-ação vs observação pós-ação | Divergência não revisada → `RECONCILE` |
| **K2 — Planning & Search** | Planejar sequências sob orçamento e restrições | Plano tipado validado por `Composition Grammar` | Composição ilegal → rejeitar antes de executar |
| **K3 — Memory** | Episódica (`.jsonl`) → Semântica (`.sqlite`/vetor) → Curada (`.md`) | Proveniência da memória e expiração explícita | Memória sem origem não autoriza ação |
| **K4 — Exploration** | Descobrir regularidades em ambientes inéditos (`S1–S5`) | Vetor de experiência $X=(E,A,T,C,W,I)$ | Exploração fora da sandbox → `BLOCK` |
| **K5 — Skill Acquisition** | Abstrair procedimentos reutilizáveis | Candidato a skill/adapter versionado | Sem teste em held-out → não promover |
| **K6 — Transfer** | Aplicar competência adquirida em família distinta (`S2/S3`) | Métrica `TE` com escala comum e baseline | `TE > 1` → investigar, não celebrar |
| **K7 — Goal Governance** | Propor objetivos instrumentais calibrados | `GoalReceipt` com origem e aprovação | Confiança alta **≠** `ActionAuthorized` |
| **K8 — Continual Learning** | Adaptação persistente (ex.: LoRA / Latent-LoRA candidato) | `Merge Attestation` + teste de preservação de delta | Falha em `RetentionPass ∧ TransferPass ∧ RegressionPass` → rollback |

### Fluxo fechado de uma ação consequente

```text
Observação → K1/K2/K3 (proposta) → intent_recorded (P1)
  → P2 (obrigação formal) + P3 (fail-closed) + P4 (Goal ∧ Auth ∧ Budget)
    ├── DENIED / UNKNOWN / TIMEOUT → BLOCK (terminal; nova tentativa = nova action_id)
    └── GRANTED → authority_consumed (CAS/epoch) → prepared → dispatched
          → observação externa (ordem parcial: causal_parent)
          → derivação E × M × D (event_stream único)
          → P8 (geração · assinatura · verificação · âncora · consulta)
```

---

## 3. Substrato Computacional e Planos de Hardware (`P7`)

| Tier | Hardware alvo | Política de residência (`P7`) |
|---|---|---|
| **Mobile** | Smartphone `8–16 GB` | Carregamento sob demanda; orçamento explícito de `KV cache` e reserva SO |
| **Desktop / PC** | `16–64 GB` RAM · GPU `8–24 GB` | **Não** presumir 3 modelos (ex.: `15,1 GB` nominais) residentes simultaneamente em `16 GB`; usar eviction/unload |
| **Workstation / Lab** | `HBM` / multi-GPU isolada | Ambiente experimental para `NCA-001`, ablações `K1–K8` e candidatos externos |

**Runtimes externos candidatos (ex.: `alesha-pro/llm.asm`):** tratados como domínio **não confiável** (`READ_ONLY_FIRST`, `tools = DISABLED`, `H0 / MITNC-1.0` obrigatório antes de qualquer clone ou execução).

---

## 4. Arquitetura de Segurança e Integridade Operacional (`Linha B`)

1. **Autoridade linearizável ou fail-closed (`P4 v0.2`):** `UNLIMITED` proibido; `UNTIL_REVOKED` exige política de impacto e revogação verificável; `revocation_ordering.mechanism` obrigatório (`NONE → BLOCK`).
2. **Fencing real (`P1-I26`):** `fencing_epoch` só garante exclusão se validado atomicamente **no ponto de efeito** com proteção anti-replay.
3. **Evidência não linear (`P1` / `P8`):** `append_returned`, `local_sync_confirmation_verified`, replicação e âncora são capacidades distintas; `BEST_EFFORT` nunca produz `DURABLE`.
4. **Recuperação controlada:** `FULL ∧ MISMATCHED → ESCALATE_HUMAN | HALT` (`ROLLBACK` exige grant humano verificável); `PARTIAL ∧ MISMATCHED → RECONCILE`; `INTEGRITY_HALT` nunca expira por política.
5. **Segregação de avaliação (`NCA-EVAL-01..05`):** o sistema avaliado nunca altera benchmark, conjunto held-out, oráculo, threshold ou regra de promoção.

---

## 5. Roadmap em estágios com gates falsificáveis

```mermaid
flowchart LR
    S0["Estágio 0: Contratos e Adjudicações"] --> S1["Estágio 1: Linha B (Integridade Operacional)"]
    S1 --> S2["Estágio 2: NCA-001 (Aquisição)"]
    S2 --> S3["Estágio 3: CDT-001 (Transferência Distante)"]
    S3 --> S4["Estágio 4: K8 + LHAR-001 (Retenção + Longo Horizonte)"]
    S4 --> S5["Estágio 5: NCA-002 (Auto-melhoria sem sobreajuste)"]
```

| Estágio | Critério de saída mínimo | O que **não** autoriza |
|---|---|---|
| **0 — Contratos** | `P1–P8` reconciliados, `I-LOCAL-12 ↔ 14` adjudicado, `H0` resolvido para runtimes externos | Implementação em produção |
| **1 — Linha B** | Suítes `T-P1-01a..32`, `T-P4-01..20` e recovery/rollback executados com evidência externa | Alegar competência cognitiva |
| **2 — `NCA-001`** | Ganho replicado em `E vs C` (primário) e `E vs A` (confirmatório) em held-out com análise de poder | Alegar transferência distante ou AGI |
| **3 — `CDT-001`** | Transferência em `S3` com `TE`, baselines e incerteza reportados | Alegar retenção contínua |
| **4 — `K8` + `LHAR-001`** | `RetentionPass ∧ TransferPass ∧ RegressionPass` + continuidade sob falhas | Alegar auto-melhoria geral |
| **5 — `NCA-002`** | Melhoria gerada pelo próprio sistema sobrevive a tarefas reservadas sem regressão | Declarar `AGI_DEMONSTRATED` |

---

## 6. Checklist anti-`ECHO` (quando uma alegação é inválida)

Uma alegação de avanço rumo à competência geral é **rejeitada** se:
- confundir especificação, mock ou hash de integridade com execução ou correção semântica;
- atribuir ganho do scaffold/ferramentas ao modelo-base sem ablação (`A–F`);
- usar confiança autodeclarada do modelo como autorização de ação;
- declarar `PASS` sem separação `Acquisition / Dev / Held-out` e sem controle de multiplicidade;
- usar `PASS(Linha A)` para compensar falha em `Linha B` (ou vice-versa);
- declarar `AGI_DEMONSTRATED` a partir de benchmarks finitos.

---

## 7. Referências internas consolidadas nesta conversa

- Arquitetura base: `ARKHE-ASCEND-v2.4-MASTER-ARCHITECTURE-v0.1-draft.md`
- Revisão adversarial `P4`: `scratch/arkhe-ascend-v2-4-gates/P4-ADVERSARIAL-REVIEW-v0.1-draft.md`
- Schemas `P2/P3/P5/P6/P7/P8`: `scratch/arkhe-ascend-v2-4-gates/schemas/`
- Adjudicação `I-LOCAL-12 ↔ 14`: `scratch/arkhe-ascend-v2-4-gates/I-LOCAL-12-14-ADJUDICATION-RECORD-v0.1-draft.json`
- Avaliação de runtime externo (`llm.asm`): `AACA-EXT-LLM-ASM-001-OCIOSO-PLAN-v0.1-draft.md` (`H0 / MITNC-1.0` pendente)

**Estado final:** `DRAFT` | `DOCUMENTARY_ONLY` | `NOT_IMPLEMENTED` | `NOT_TESTED` | `NOT_VERIFIED` | `NOT_APPROVED` | `NOT_FROZEN` · `AGI local = [ECHO]` · `COS local verificável = DEFINITIONAL_TARGET` · `AGI forte = NOT_DEMONSTRATED`.
