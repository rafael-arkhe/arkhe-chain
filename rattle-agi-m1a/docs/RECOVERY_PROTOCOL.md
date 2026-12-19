# M1-A Deterministic Recovery Protocol v2.4.0-draft

- **Documento:** `RECOVERY_PROTOCOL.md`
- **Versão:** `v2.4.0-draft`
- **Especificação Pareada:** `M1-A BeliefState Core Contract v2.4.0-draft`
- **Status:** `NOT_FROZEN` | `NOT_IMPLEMENTED` | `Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION`

---

## 1. Princípio da Verificação Integral `1..=N`

Após qualquer inicialização ou reinício pós-crash, o motor `m1a-log` **nunca** confia cegamente em um arquivo de checkpoint ou em um resumo em cache. A recuperação reconstrói a confiança desde o estado vazio (`LogSeq(0)`) até a sequência `N`, verificando criptograficamente cada entrada `1..=N` antes de emitir um `TrustedAnchorCursor`.

---

## 2. Sequência Determinística de Recuperação

1. **Bloqueio e Saneamento de Caminho (`m1a-store`):**
   - Adquirir `exclusive_write_lock`.
   - Validar que o diretório raiz e todos os arquivos críticos (`anchor.json`, `wal.log`, `entries.log`, `checkpoints/*`) não são symlinks e não escapam da raiz canônica (`ARC-07`).
   - Remover arquivos temporários órfãos (`anchor.json.tmp`) deixados antes do `rename` atômico.
2. **Carregamento e Validação do WAL (`m1a-tx`):**
   - Ler sequencialmente os frames do WAL verificando `wal_seq` (`1..=M`), `prev_frame_tag`, `schema_version`, limites de tamanho e digests SHA-256 (`WAL-I1..WAL-I8`).
   - Reconstruir `used_release_ids` e o conjunto de `committed_tx_ids`.
   - Qualquer violação de `CannotReleaseCommittedTx` ou reuso de `ReleaseId` no histórico do WAL força `HaltedFailClosed`.
   - Cauda rasgada (bytes incompletos estritamente no final do arquivo após o último frame íntegro) é tratada somente se corresponder a frame não confirmado; qualquer corrupção no meio da cadeia força `HaltedFailClosed`.
3. **Leitura da Âncora (`m1a-store`):**
   - Decodificar `anchor.json` em ACJP estrito e verificar `anchor_digest` e `policy_root`.
   - Verificar que `anchor.anchor_seq` não representa rollback em relação ao maior `Commit` íntegro do WAL (`M1A-I2`).
4. **Verificação Integral do Log `1..=N` (`m1a-log` + `m0-root-policy` + `m1a-projection`):**
   - Iniciar `BeliefState::empty()`.
   - Para cada `seq` de `1` até `N`:
     - Verificar sequência contígua `seq`, `prev_entry_digest`, `policy_root` e conformidade `M0` (`M0-I1..M0-I6`).
     - Aplicar projeção pura em `m1a-projection` (`ARC-03`).
   - Confirmar que o `log_head_digest` e o `state_root` recalculados são idênticos aos registrados em `anchor.json` (ou ao `Commit` pendente de substituição atômica de âncora no passo 7 de `COMMIT_PROTOCOL.md`).
5. **Reconciliação de Transações Pendentes:**
   - Transação com `Prepare` sem `Commit`: descartada (se necessário, grava `Abort` + `fsync`).
   - Transação com `Commit` durável no WAL e entrada `N + 1` íntegra no log, mas crash antes do `rename` da âncora: concluir a substituição atômica da âncora para `N + 1`.
   - Transação com `Commit` no WAL mas entrada `N + 1` ausente ou corrompida no log: **fail-closed** (`HaltedFailClosed`).
6. **Validação Opcional de Checkpoint (`m1a-checkpoint`):**
   - Se houver checkpoint presente para `N`, verificar que `checkpoint_digest`, `anchor_seq`, `log_head_digest`, `state_root` e `policy_root` coincidem exatamente com o estado verificado em `1..=N`. Divergência força falha fechada (`M1A-I6`).
7. **Emissão de `TrustedAnchorCursor`:**
   - Somente após todos os passos anteriores terem êxito, `m1a-log` constrói `TrustedAnchorCursor { anchor_seq: N, wal_seq: M, log_head_digest, state_root, policy_root }` e transiciona de `Recovering` para `Ready`.

---

## 3. Garantias de Idempotência

Executar o protocolo de recuperação múltiplas vezes consecutivas após crashes simulados em qualquer fronteira de `fsync` deve convergir para exatamente o mesmo `TrustedAnchorCursor` e o mesmo `state_root` bit a bit.
