# M1-A Atomic Commit Protocol v2.4.0-draft

- **Documento:** `COMMIT_PROTOCOL.md`
- **Versão:** `v2.4.0-draft`
- **Especificação Pareada:** `M1-A BeliefState Core Contract v2.4.0-draft`
- **Status:** `NOT_FROZEN` | `NOT_IMPLEMENTED` | `Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION`

---

## 1. Objetivo

Definir a sequência atômica obrigatória para confirmar uma transação sobre `BeliefState`, garantindo durabilidade, exclusividade de escrita (`exclusive_write_lock`) e substituição atômica da âncora sem janelas de corrupção silenciosa.

---

## 2. Pré-Condições

1. A instância de `m1a-log` está no estado `Ready` com um `TrustedAnchorCursor` válido.
2. O diretório de dados passou pela validação anti-symlink/TOCTOU de `m1a-store`.
3. Nenhuma transação anterior permanece aberta ou pendente.

---

## 3. Passos Normativos do Commit Atômico

| Passo | Camada | Operação Obrigatória | Barreira de Durabilidade | Efeito de Crash neste Ponto |
| --- | --- | --- | --- | --- |
| **1** | `m1a-store` | Adquirir `exclusive_write_lock` (bloqueio exclusivo de arquivo no diretório raiz) | Lock de SO ativo | Nenhum dado alterado; próximo processo recupera estado `N`. |
| **2** | `m1a-validation` | Validar proposta contra `m0-root-policy`, ACJP, limites de tamanho e revisão esperada | Somente memória | Nenhum dado alterado; estado permanece `N`. |
| **3** | `m1a-projection` | Computar `next_state` e `next_state_root` de forma pura (zero I/O, `ARC-03`) | Somente memória | Nenhum dado alterado; estado permanece `N`. |
| **4** | `m1a-tx` | Gravar frame WAL `Prepare(tx_id, wal_seq, prev_frame_tag, entry_digest)` | `fsync(wal_fd)` | Na recuperação, `Prepare` sem `Commit` é abortado deterministicamente (`N`). |
| **5** | `m1a-store` | Anexar entrada canônica `N + 1` ao log e verificar encadeamento | `fsync(log_fd)` | Sem `Commit` no WAL e sem âncora `N + 1`, recuperação reconcilia para `N`. |
| **6** | `m1a-tx` | Gravar frame WAL `Commit(tx_id, wal_seq + 1, prev_frame_tag, anchor_digest)` | `fsync(wal_fd)` | Ponto de não retorno (`CannotReleaseCommittedTx`); recuperação completa a âncora para `N + 1`. |
| **7** | `m1a-store` | **Substituição atômica da âncora:** escrever `anchor.json.tmp` no mesmo diretório, `write_all`, `sync_all`, `rename("anchor.json.tmp", "anchor.json")` e `fsync(root_dir_fd)` | `fsync(tmp)` + `rename` + `fsync(dir)` | Âncora em disco aponta atomicamente para `N` (antes do rename) ou `N + 1` (após rename). |
| **8** | `m1a-log` | Atualizar `TrustedAnchorCursor` em memória para `N + 1` e liberar `exclusive_write_lock` | Memória + unlock | Estado `N + 1` confirmado e visível para leituras subsequentes. |

---

## 4. Regras de Abort e Liberação

1. Se qualquer falha ocorrer nos passos 2, 3 ou 4, nenhuma âncora é modificada; caso um frame `Prepare` tenha sido gravado, `m1a-tx` grava um frame `Abort` com `fsync` antes de liberar o lock.
2. Após o passo 6 (`Commit` com `fsync`), qualquer tentativa de chamar `release(tx_id, release_id)` sobre essa transação **deve** falhar com `M1aError::CannotReleaseCommittedTx` (`WAL-I5`, `TX-I5`).
3. Em erro de I/O durante os passos 5, 6 ou 7, a instância transiciona imediatamente para `HaltedFailClosed` e exige recuperação determinística completa (`RECOVERY_PROTOCOL.md`).
