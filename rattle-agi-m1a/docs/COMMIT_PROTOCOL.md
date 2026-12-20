# M1-A Atomic Commit Protocol v2.4.0-draft

- **Documento:** `COMMIT_PROTOCOL.md`
- **Versão:** `v2.4.0-draft`
- **Especificação Pareada:** `M1-A BeliefState Core Contract v2.4.0-draft` / `M1-A HOMOLOGATION MASTER MATRIX v1.3-draft`
- **Status:** `NOT_FROZEN` | `SPECIFICATION_REVIEWED` | `NOT_IMPLEMENTED` | `Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION`

---

## 1. Objetivo e Ponto de Linearização Único (`P0-14`)

Definir a sequência atômica obrigatória para confirmar uma transação sobre `BeliefState`, garantindo exclusividade de escrita (`exclusive_write_lock`), quórum autenticado via `M0` (`P0-11`, `P0-12`), não-equivocação (`P0-13`) e **ponto de linearização único** (`P0-14`):

```text
write temp -> fsync(temp) -> rename(temp, commit.anchor) -> fsync(dir)
```

- **`commit.anchor`** é o único artefato de linearização do commit.
- **`anchor_history.log`** é tratado **estritamente como materialização recuperável pós-linearização** (`P0-14`, `P1-20`): nunca atua como ponto de linearização independente nem sobrescreve `commit.anchor`.
- **`events.log`** armazena frames encadeados (`EVENT_SYNCED`), porém um evento em `events.log` sem âncora durável em `commit.anchor` é **órfão** e **jamais** pode ser promovido implicitamente (`P0-15`).

---

## 2. Pré-Condições

1. A instância de `m1a-log` está no estado `Ready` com um `TrustedAnchorCursor` válido (`last_committed_seq == N`).
2. O diretório de dados passou pela validação anti-symlink/TOCTOU de `m1a-store`.
3. Nenhuma transação anterior permanece aberta ou pendente.
4. O quórum de witnesses para `anchor_authority_epoch` foi derivado autenticamente de `M0` histórico cobrindo as 6 dimensões obrigatórias (`P0-11`: identidade, organização, operador administrativo, infraestrutura, autoridade de emissão de chave, domínio de controle) e nenhum witness encontra-se revogado no `anchor_authority_epoch` (`P0-12`, **nunca** usando `sig.timestamp`).

---

## 3. Passos Normativos do Commit Atômico

| Passo | Camada | Operação Obrigatória | Barreira de Durabilidade | Efeito de Crash neste Ponto |
| --- | --- | --- | --- | --- |
| **1** | `m1a-store` | Adquirir `exclusive_write_lock` (bloqueio exclusivo de arquivo no diretório raiz) | Lock de SO ativo | Nenhum dado alterado; próximo processo recupera `last_committed_seq = N`. |
| **2** | `m1a-validation` | Validar proposta contra `m0-root-policy` (6 dimensões `P0-11`, revogação via `anchor_authority_epoch` `P0-12`, não-equivocação `P0-13`), ACJP, limites de tamanho e revisão esperada | Somente memória | Nenhum dado alterado; estado permanece `N`. |
| **3** | `m1a-projection` | Computar `next_state` e `next_state_root` de forma pura (zero I/O, `ARC-03`) | Somente memória | Nenhum dado alterado; estado permanece `N`. |
| **4** | `m1a-tx` | Gravar frame WAL `Prepare(tx_id, wal_seq, prev_frame_tag, entry_digest)` | `fsync(wal_fd)` | Na recuperação, `Prepare` sem âncora `commit.anchor` é descartado/abortado (`N`). |
| **5** | `m1a-store` | Anexar entrada canônica `N + 1` em `events.log` (`EVENT_SYNCED`) e verificar encadeamento | `fsync(events_fd)` | **Evento órfão (`P0-15`):** `last_valid_frame_seq = N + 1`, `last_committed_seq = N`; recuperação **proíbe promoção implícita** e mantém estado `N`. |
| **6** | `m1a-tx` | Gravar frame WAL `Commit(tx_id, wal_seq + 1, prev_frame_tag, anchor_digest)` | `fsync(wal_fd)` | Sem `rename(temp, commit.anchor)`, o ponto de linearização ainda não foi atingido; `CannotReleaseCommittedTx` impede `Release`, mas nenhum órfão é promovido implicitamente sem `commit.anchor`. |
| **7** | `m1a-store` | **Ponto de linearização único (`P0-14`):** `write(commit.anchor.tmp)` -> `fsync(commit.anchor.tmp)` -> `rename(commit.anchor.tmp, commit.anchor)` -> `fsync(dir)` | `fsync(tmp)` + `rename` + `fsync(dir)` | Crash pré-`fsync(dir)` admite exatamente dois estados recuperáveis: Estado A (`rename` não persistido -> `N`) ou Estado B (`rename` persistido -> `N + 1` + `fsync(dir)` + materialização de `anchor_history.log`). |
| **8** | `m1a-store` | **Materialização pós-linearização (`P0-14`, `P1-20`):** anexar cópia da âncora confirmada em `anchor_history.log` + `fsync(history_fd)` | Pós-linearização recuperável | Crash aqui não compromete a linearização: `commit.anchor` já é `N + 1`, e a recuperação reconstrói `anchor_history.log`. |
| **9** | `m1a-log` | Atualizar `TrustedAnchorCursor` em memória (`last_committed_seq = N + 1`) e liberar `exclusive_write_lock` | Memória + unlock | Estado `N + 1` confirmado e visível para leituras subsequentes. |

---

## 4. Não-Equivocação, Resolução de Fork e Regras de Abort (`P0-13`, `P0-15`)

1. **Não-equivocação de witnesses (`P0-13`):** nenhum witness pode assinar duas âncoras com digests distintos para o mesmo `seq`. A detecção de par conflitante produz evidência `WitnessEquivocation`, invalida o witness e impede admissão silenciosa.
2. **Resolução determinística de fork (`P0-13`):** diante de âncoras conflitantes no mesmo `seq`, o motor aplica estritamente validação `M0` (`anchor_authority_epoch`, 6 dimensões de independência, não-revogação) e verificação integral `1..=N`. Se restar exatamente uma âncora válida, apenas ela é admissível; se restarem duas ou mais âncoras conflitantes válidas, o motor entra imediatamente em `HaltedFailClosed` (`ForkDetected`) sem desempate por ordem de chegada ou `sig.timestamp`.
3. **Proibição de promoção implícita de órfãos (`P0-15`):** `EVENT_SYNCED` em `events.log` sem `commit.anchor` correspondente nunca avança `last_committed_seq`.
4. **Abort e Liberação:** falhas nos passos 2–4 gravam `Abort` + `fsync` se houve `Prepare`; após `Commit` durável, `release(tx_id, release_id)` retorna `M1aError::CannotReleaseCommittedTx` (`WAL-I5`, `TX-I5`). Qualquer erro de I/O nos passos 5–7 transiciona para `HaltedFailClosed`.
