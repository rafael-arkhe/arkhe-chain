# Rattle-AGI M1-A — Pacote Isolado de Homologação (`rattle-agi-m1a/`)

> **Versão Normativa:** `M1-A BeliefState Core Contract v2.4.0-draft` / `Architecture & Trust Boundary Contract v0.2-draft`
> **Escopo Atual:** Fases 0–1 (Especificação Normativa, Contratos, Matriz `T-001..T-164`, Workspace Cargo Isolado e DAG Fechado de 9 Crates).

## Estado Epistêmico dos Portões (Declaração Honesta Obrigatória)

Este pacote segue disciplina epistêmica estrita. Nenhum portão pode ser promovido ou autoassinado sem evidência reproduzível independente:

| Portão / Veredito | Estado Atual | Observação |
| --- | --- | --- |
| Congelamento de Especificação | `NOT_FROZEN` | Contratos em `v2.4.0-draft` / `v0.2-draft` aguardando revisão das Fases 0–1 |
| Implementação de Domínio (Fases 2–6) | `NOT_IMPLEMENTED` | Apenas interfaces iniciais e teste integrador de conformidade DAG/spec |
| Vetores Criptográficos Pós-Congelamento | `POST_FREEZE_VECTOR_PENDING` | Pré-imagens definidas em `docs/HASH_PREIMAGES.md`; vetores congelados pendentes |
| Validação RATTLE / AnTT | `RATTLE / AnTT NOT_RUN` | Nenhuma execução RATTLE ou AnTT foi realizada nesta fase |
| Portões Posteriores (`M1-B / M5`) | `M1-B / M5: CLOSED` | Fechados até homologação integral e congelamento de M1-A |
| Reivindicação de AGI Empírica | `EMPIRICAL AGI: NOT_DEMONSTRATED` | Nenhuma evidência empírica de AGI reivindicada neste escopo |
| Portão 8.3 (Reprodução Independente) | `Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION` | Jamais autoassinado pelo autor ou por automação interna |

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
