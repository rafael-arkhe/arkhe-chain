# Architecture & Trust Boundary Contract v0.2-draft

- **Documento:** `ARCHITECTURE.md`
- **Versão:** `v0.2-draft`
- **Especificação Pareada:** `M1-A BeliefState Core Contract v2.4.0-draft` / `M1-A HOMOLOGATION MASTER MATRIX v1.3-draft`
- **Status do Contrato:** `NOT_FROZEN` (`SPECIFICATION_REVIEWED`)
- **Status da Implementação:** `NOT_IMPLEMENTED`
- **Portões:** `POST_FREEZE_VECTOR_PENDING` | `RATTLE / AnTT NOT_RUN` | `M1-B / M5: CLOSED` | `EMPIRICAL AGI: NOT_DEMONSTRATED` | `Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION`

---

## 1. Isolamento Arquitetural em `rafael-arkhe/arkhe-chain`

O módulo de homologação `rattle-agi-m1a/` reside em um workspace Cargo independente (`rattle-agi-m1a/Cargo.toml`), explicitamente excluído do workspace raiz de `arkhe-chain` (`workspace.exclude`), registrado em `architecture-registry.toml` e coberto por workflow dedicado. Esse isolamento garante:

1. Zero acoplamento acidental com crates legados ou de runtime geral de `arkhe-chain`.
2. Auditoria mecânica e fechada do grafo de dependências dos 9 crates.
3. Reprodutibilidade mínima de TCB (Trusted Computing Base) para homologação independente (Portão 8.3).

### 1.1 Disciplina Estrita de Status (`P0-10`)

Em conformidade com `M1-A HOMOLOGATION MASTER MATRIX v1.3-draft`, ficam estritamente separados os três níveis de status:
- `SPECIFICATION_REVIEWED`: revisão documental/arquitetural em Fase 0–1 (sem execução de domínio).
- `VERIFIED`: **exclusivo** para evidência executável com saída verificada; **proibido** enquanto `Execution Status = NOT_RUN`.
- `INDEPENDENTLY_REPRODUCED`: reprodução independente externa (Portão 8.3).

| Item / Portão | Execution Status | Status Normativo | Restrição `P0-10` |
| --- | --- | --- | --- |
| `P0-2` | `NOT_RUN` | `SPECIFICATION_REVIEWED` | Nunca marcar como `VERIFIED` enquanto `Execution Status = NOT_RUN` |
| `P0-3` | `NOT_RUN` | `SPECIFICATION_REVIEWED` | Nunca marcar como `VERIFIED` enquanto `Execution Status = NOT_RUN` |
| `Portão 7` | `NOT_RUN` | `SPECIFICATION_REVIEWED` | Nunca marcar como `VERIFIED` enquanto `Execution Status = NOT_RUN` |
| `P0-CRYPTO-01` | `NOT_RUN` | `SPECIFICATION_REVIEWED` | Nunca marcar como `VERIFIED` enquanto `Execution Status = NOT_RUN` |

---

## 2. DAG Fechado e Acíclico dos 9 Crates (`ARC-01` a `ARC-10`)

O workspace `rattle-agi-m1a/Cargo.toml` contém **exatamente 9 crates**, organizados em 5 camadas topológicas estritas. Nenhuma dependência interna fora da tabela abaixo é permitida, e nenhuma aresta reversa ou ciclo pode existir.

| Camada | Crate | Responsabilidade Única | Dependências Internas Permitidas | Dependências de I/O |
| --- | --- | --- | --- | --- |
| L0 | `m1a-types` | Tipos canônicos, IDs, enums de estado, erros e contratos ACJP | *(nenhuma)* | Proibidas |
| L1 | `m1a-crypto` | Pré-imagens SHA-256 com separação de domínio, canonicalização ACJP e tags de frame | `m1a-types` | Proibidas |
| L1 | `m0-root-policy` | Política raiz `M0`, verificação de origem e limites normativos | `m1a-types`, `m1a-crypto` | Proibidas |
| L1 | `m1a-projection` | Função de projeção pura `(BeliefState, LogEntry) -> Result<BeliefState, M1aError>` | `m1a-types`, `m1a-crypto` | **ESTRITAMENTE PROIBIDAS (`ARC-03`)** |
| L2 | `m1a-validation` | Validação de pré-condições, invariantes `M1A-I1..I8`, política `M0` e simulação pura | `m1a-types`, `m1a-crypto`, `m0-root-policy`, `m1a-projection` | Proibidas |
| L2 | `m1a-store` | Abstração segura de armazenamento, `exclusive_write_lock`, anti-symlink/TOCTOU, escrita atômica + `fsync` | `m1a-types`, `m1a-crypto` | Permitidas (encapsuladas) |
| L3 | `m1a-tx` | Framing de WAL (`wal_seq`, `prev_frame_tag`, `used_release_ids`), `CannotReleaseCommittedTx` e ciclo TX | `m1a-types`, `m1a-crypto`, `m1a-store` | Via `m1a-store` |
| L3 | `m1a-checkpoint` | Criação e verificação de checkpoints vinculados à âncora e ao `state_root` | `m1a-types`, `m1a-crypto`, `m1a-projection`, `m1a-store` | Via `m1a-store` |
| L4 | `m1a-log` | Orquestrador do log canônico, protocolo de commit atômico, recuperação integral `1..=N` e `TrustedAnchorCursor` | `m1a-types`, `m1a-crypto`, `m0-root-policy`, `m1a-projection`, `m1a-validation`, `m1a-store`, `m1a-tx`, `m1a-checkpoint` | Via `m1a-store` / `m1a-tx` |

### Diagrama do DAG Fechado

```text
                    ┌─────────────┐
                    │  m1a-types  │  (L0)
                    └──────┬──────┘
                           │
                    ┌──────▼──────┐
                    │ m1a-crypto  │  (L1)
                    └──┬───┬───┬──┘
           ┌───────────┘   │   └───────────┐
           ▼               ▼               ▼
   ┌──────────────┐ ┌──────────────┐ ┌───────────┐
   │m0-root-policy│ │m1a-projection│ │ m1a-store │
   └──────┬───────┘ │ (PURE, 0 I/O)│ └──┬─────┬──┘
          │         └──┬────────┬──┘    │     │
          ▼            ▼        │       │     ▼
        ┌────────────────┐      │       │  ┌────────┐
        │ m1a-validation │      │       │  │ m1a-tx │ (L3)
        └───────┬────────┘      ▼       ▼  └───┬────┘
                │           ┌──────────────┐   │
                │           │m1a-checkpoint│   │ (L3)
                │           └──────┬───────┘   │
                └──────────────┬───┴───────────┘
                               ▼
                         ┌───────────┐
                         │  m1a-log  │  (L4)
                         └───────────┘
```

---

## 3. Fluxo de Dados e Controle

### 3.1 Caminho de Escrita (Commit Atômico)
1. O chamador submete uma intenção de mutação (`Proposal`) a `m1a-log`.
2. `m1a-log` adquire `exclusive_write_lock` em `m1a-store`.
3. `m1a-log` valida origem, esquema, limites e simulação pura em `m1a-validation` (que consulta `m0-root-policy` e `m1a-projection`).
4. `m1a-log` abre transação em `m1a-tx`, grava frame `Prepare` no WAL com `wal_seq` e `prev_frame_tag` e executa `fsync`.
5. `m1a-log` calcula o novo `BeliefState` e `state_root` via `m1a-projection` (pura).
6. `m1a-log` grava o frame `Commit` no WAL + `fsync`, persiste a entrada em `events.log` (`EVENT_SYNCED`), executa o ponto de linearização único via `m1a-store` (`write temp -> fsync(temp) -> rename(temp, commit.anchor) -> fsync(dir)`) e materializa `anchor_history.log` pós-linearização.
7. Somente após a confirmação durável em `commit.anchor`, `TrustedAnchorCursor` (`last_committed_seq`) avança em memória e o lock é liberado.

### 3.2 Caminho de Recuperação Pós-Crash
1. `m1a-log` adquire `exclusive_write_lock`.
2. Lê `commit.anchor` e `events.log` via `m1a-store`, cobrindo ambos os estados pré-`fsync(dir)` (Estado A / Estado B) e reconstruindo `anchor_history.log` pós-linearização se atrasado.
3. Verifica integralmente cada entrada `1..=N` até `last_committed_seq` (hashes, encadeamento, política `M0` e projeção pura em `m1a-projection`), proibindo promoção implícita de eventos órfãos (`last_valid_frame_seq > last_committed_seq`).
4. Reconcilia frames pendentes do WAL via `m1a-tx`, garantindo `used_release_ids` e `CannotReleaseCommittedTx`.
5. Emite `TrustedAnchorCursor` somente se 100% da verificação integral `1..=N` for aprovada; caso contrário entra em `HaltedFailClosed`.

---

## 4. Arestas Explicitamente Proibidas

- `m1a-projection` **nunca** pode depender de `m1a-store`, `m1a-tx`, `m1a-checkpoint`, `m1a-log`, `m1a-validation`, `m0-root-policy` ou qualquer crate/API de I/O (`std::fs`, `std::net`, `std::process`, `tokio`, `tempfile`, etc.).
- `m1a-validation` **nunca** pode depender de `m1a-store`, `m1a-tx`, `m1a-checkpoint` ou `m1a-log`.
- `m1a-store` **nunca** pode depender de `m1a-projection`, `m1a-validation`, `m0-root-policy`, `m1a-tx`, `m1a-checkpoint` ou `m1a-log`.
- `m1a-types` **nunca** pode depender de nenhum outro crate do workspace.
- Qualquer ciclo direto ou indireto entre os 9 crates viola `ARC-01` e falha o teste integrador de homologação.
