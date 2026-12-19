# Trust Boundaries Contract v0.2-draft

- **Documento:** `TRUST_BOUNDARIES.md`
- **Versão:** `v0.2-draft`
- **Especificação Pareada:** `M1-A BeliefState Core Contract v2.4.0-draft`
- **Status:** `NOT_FROZEN` | `NOT_IMPLEMENTED` | `Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION`

---

## 1. Princípio de Confiança Mínima (Fail-Closed)

Toda entrada vinda de fora de uma fronteira de confiança é tratada como **não confiável** até ser autenticada, normalizada em ACJP e verificada contra os invariantes normativos. Nenhuma fronteira pode assumir que artefatos em disco, checkpoints ou solicitações de chamadores estejam íntegros.

---

## 2. Mapa das Fronteiras de Confiança

| Fronteira | Crate Responsável | Entradas Não Confiáveis | Garantia na Saída | Modo de Falha |
| --- | --- | --- | --- | --- |
| **TB-01: M0 Root Policy** | `m0-root-policy` | Metadados de origem, payloads de política, solicitações de ação | Decisão binária `Allow` / `Deny` vinculada ao `policy_root` imutável | Fail-closed (`PolicyViolation`) |
| **TB-02: Log Orchestrator** | `m1a-log` | Propostas externas, estado em disco pós-crash | `TrustedAnchorCursor` após verificação integral `1..=N` e commit atômico | `HaltedFailClosed` |
| **TB-03: Pure Projection** | `m1a-projection` | `BeliefState` + `LogEntry` validada | Novo `BeliefState` determinístico e `state_root` sem qualquer I/O (`ARC-03`) | Erro puro sem mutação |
| **TB-04: Validation Gate** | `m1a-validation` | Propostas brutas e contexto de política `M0` | Prova estrutural de conformidade `M1A-I1..I8` antes de tocar o WAL | Rejeição sem escrita |
| **TB-05: Physical Store** | `m1a-store` | Caminhos do SO, arquivos em disco, concorrência de processos | Leitura/escrita confinada à raiz canônica (sem symlinks/TOCTOU), `exclusive_write_lock` e substituição atômica | `StorageIntegrityError` / `SymlinkRejected` |
| **TB-06: TX & WAL Engine** | `m1a-tx` | Frames de WAL em disco, `ReleaseId`, solicitações de `Commit`/`Abort`/`Release` | Cadeia íntegra (`wal_seq`, `prev_frame_tag`), `used_release_ids` sem replay e proteção `CannotReleaseCommittedTx` | `WalCorruption` / `CannotReleaseCommittedTx` |
| **TB-07: Checkpoint Verifier** | `m1a-checkpoint` | Arquivos de checkpoint em disco | Checkpoint aceito **apenas** quando `checkpoint_digest`, `anchor_seq`, `log_head_digest` e `state_root` batem com o log verificado | Rejeição e recomputação/falha fechada |

---

## 3. Regras de Travessia entre Fronteiras

1. **Disco -> Memória (`m1a-store` -> `m1a-log` / `m1a-tx` / `m1a-checkpoint`):** bytes lidos do sistema de arquivos jamais são confiáveis por padrão; exigem verificação de hash SHA-256 com domínio separado e parsing estrito ACJP.
2. **Externo -> Validação -> Projeção (`m1a-log` -> `m1a-validation` -> `m1a-projection`):** nenhuma entrada não validada por `m0-root-policy` e `m1a-validation` pode ser aplicada ao `BeliefState` confirmado.
3. **Projeção -> Persistência (`m1a-projection` -> `m1a-log` -> `m1a-store`):** `m1a-projection` não possui capacidades de I/O; apenas `m1a-log` converte resultados puros em operações de `m1a-tx` e `m1a-store`.
4. **Checkpoint como Otimização Não-Autoritativa:** um checkpoint jamais substitui a verificação integral `1..=N` do log na recuperação (`RECOVERY_PROTOCOL.md`). Qualquer discrepância entre checkpoint e log causa rejeição imediata.
5. **Isolamento de Lock:** `exclusive_write_lock` é detido exclusivamente na camada `m1a-store` sob controle de `m1a-log`; nenhuma biblioteca de camada inferior pode contorná-lo.
