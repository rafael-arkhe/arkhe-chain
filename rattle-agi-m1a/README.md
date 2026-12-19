# Rattle-AGI M1-A — Pacote Isolado de Homologação v1.3-draft (`rattle-agi-m1a/`)

> **Versão Normativa:** `M1-A BeliefState Core Contract v2.4.0-draft` / `Architecture & Trust Boundary Contract v0.2-draft` / `M1-A HOMOLOGATION MASTER MATRIX v1.3-draft`
> **Escopo Atual (HOLD de Fase 0):** Estritamente Fases 0–1 pré-freeze (documentação `-draft`, fechamentos `P0-10`..`P0-16` e `P1-19`..`P1-25`, matriz `T-001..T-164` + `T-CRASH-01..09`, workspace Cargo isolado e DAG fechado de 9 crates **sem implementação de domínio das Fases 2–5**).
> **Decisão de Auditoria:** `v1.2-draft` -> `REVISION REQUIRED` -> alvo `v1.3-draft` (HOLD ativo antes das Fases 2–5).

## Disciplina de Status (`P0-10`) e Estado Epistêmico dos Portões

Este pacote segue disciplina epistêmica estrita (`P0-10`), separando explicitamente três níveis que **jamais** podem ser confundidos:
- `SPECIFICATION_REVIEWED`: revisão documental/contratual em Fase 0–1 (sem execução de código de domínio).
- `VERIFIED`: **somente** quando houver evidência executável reproduzida de teste/build; **proibido** enquanto `Execution Status = NOT_RUN`.
- `INDEPENDENTLY_REPRODUCED`: reprodução independente externa fora do ambiente de autoria (Portão 8.3).

| Item / Portão | Execution Status | Status Normativo | Regra `P0-10` |
| --- | --- | --- | --- |
| `P0-2` (Linearização e substituição atômica) | `NOT_RUN` | `SPECIFICATION_REVIEWED` | Proibido declarar `VERIFIED` enquanto `NOT_RUN` |
| `P0-3` (Recuperação integral `1..=N`) | `NOT_RUN` | `SPECIFICATION_REVIEWED` | Proibido declarar `VERIFIED` enquanto `NOT_RUN` |
| `Portão 7` (Hardening / Crash / Adversariais) | `NOT_RUN` | `SPECIFICATION_REVIEWED` | Proibido declarar `VERIFIED` enquanto `NOT_RUN` |
| `P0-CRYPTO-01` (Vetores criptográficos pós-freeze) | `NOT_RUN` | `SPECIFICATION_REVIEWED` | Proibido declarar `VERIFIED` enquanto `NOT_RUN` |

| Portão / Veredito | Estado Atual | Observação |
| --- | --- | --- |
| Congelamento de Especificação | `NOT_FROZEN` | Contratos pré-freeze em `v2.4.0-draft` / `v0.2-draft` / `v1.3-draft` sob HOLD de Fase 0 |
| Implementação de Domínio (Fases 2–6) | `NOT_IMPLEMENTED` | Apenas interfaces iniciais e teste integrador de conformidade DAG/spec |
| Vetores Criptográficos Pós-Congelamento | `POST_FREEZE_VECTOR_PENDING` | Pré-imagens definidas em `docs/HASH_PREIMAGES.md`; vetores congelados pendentes |
| Validação RATTLE / AnTT | `RATTLE / AnTT NOT_RUN` | Nenhuma execução RATTLE ou AnTT foi realizada nesta fase |
| Portões Posteriores (`M1-B / M5`) | `M1-B / M5: CLOSED` | Fechados até homologação integral e congelamento de M1-A |
| Reivindicação de AGI Empírica | `EMPIRICAL AGI: NOT_DEMONSTRATED` | Nenhuma evidência empírica de AGI reivindicada neste escopo |
| Portão 8.3 (Reprodução Independente) | `Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION` | Jamais autoassinado pelo autor ou por automação interna (`INDEPENDENTLY_REPRODUCED` pendente) |

## Estrutura do Pacote

- `docs/` — 11 documentos normativos e arquiteturais obrigatórios das Fases 0–1:
  - `SPECIFICATION.md`, `ARCHITECTURE.md`, `TRUST_BOUNDARIES.md`, `THREAT_MODEL.md`, `INVARIANTS.md`, `COMMIT_PROTOCOL.md`, `RECOVERY_PROTOCOL.md`, `WAL_SPEC.md`, `ACJP_SPEC.md`, `HASH_PREIMAGES.md`, `TEST_MATRIX.md`.
- `Cargo.toml` — Workspace Cargo isolado (`resolver = "2"`), excluído do workspace raiz de `arkhe-chain` para isolamento sem duplicação.
- `crates/` — DAG fechado e acíclico de 9 crates:
  1. `m1a-types`
  2. `m1a-crypto`
  3. `m0-root-policy`
  4. `m1a-projection` (pura, zero I/O, `ARC-03`)
  5. `m1a-validation`
  6. `m1a-store`
  7. `m1a-tx`
  8. `m1a-checkpoint`
  9. `m1a-log`

## Verificação Local (Fases 0–1)

```bash
cargo test --manifest-path rattle-agi-m1a/Cargo.toml
```
