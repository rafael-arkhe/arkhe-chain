# M1-A Deterministic Recovery Protocol v2.4.0-draft

- **Documento:** `RECOVERY_PROTOCOL.md`
- **Versão:** `v2.4.0-draft`
- **Especificação Pareada:** `M1-A BeliefState Core Contract v2.4.0-draft` / `M1-A HOMOLOGATION MASTER MATRIX v1.3-draft`
- **Status:** `NOT_FROZEN` | `SPECIFICATION_REVIEWED` | `NOT_IMPLEMENTED` | `Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION`

---

## 1. Princípio da Verificação Integral `1..=N` e Distinção de Cursores (`P0-15`)

Após qualquer inicialização ou reinício pós-crash, o motor `m1a-log` **nunca** confia cegamente em checkpoints, em `anchor_history.log` ou em resumos em cache. A recuperação reconstrói a confiança desde `LogSeq(0)` até `N = last_committed_seq`, verificando criptograficamente cada entrada `1..=N` antes de emitir `TrustedAnchorCursor`.

A recuperação distingue formalmente dois cursores (`P0-15`, `P1-21`):
- **`last_committed_seq` (último evento comprometido):** maior `seq` respaldado pelo ponto de linearização único (`commit.anchor` íntegro e autenticado por `M0`).
- **`last_valid_frame_seq` (último frame válido):** maior frame sintática e criptograficamente íntegro presente em `events.log` (`EVENT_SYNCED`).
- **Proibição de promoção implícita de órfãos (`P0-15`):** se `last_valid_frame_seq > last_committed_seq` (evento `EVENT_SYNCED` em `events.log` sem âncora durável em `commit.anchor`), a recuperação **proíbe estritamente** promover o evento órfão a comprometido; o estado recuperado permanece ancorado em `last_committed_seq`, e o órfão é isolado/truncado de forma determinística ou reportado conforme política fail-closed.

---

## 2. Máquina de Recuperação Pós-Crash Pré-`fsync(dir)` (`P0-14`)

O ponto de linearização único é `write temp -> fsync(temp) -> rename(temp, commit.anchor) -> fsync(dir)`. Quando ocorre um crash entre `rename(temp, commit.anchor)` e `fsync(dir)` (crash pré-`fsync(dir)`), o sistema de arquivos pode apresentar exatamente **dois estados possíveis**, ambos cobertos deterministicamente:

| Estado Pós-Crash Pré-`fsync(dir)` | Estado em Disco Observado | Transição Determinística de Recuperação | Resultado em `anchor_history.log` e Cursores |
| --- | --- | --- | --- |
| **Estado A (`rename` não persistido)** | `commit.anchor` ainda aponta para `N`; `commit.anchor.tmp` órfão pode existir; `events.log` pode conter frame `N + 1` (`EVENT_SYNCED` sem âncora). | 1. Remover `commit.anchor.tmp` órfão + `fsync(dir)`. 2. Verificar `events.log` `1..=N` contra `commit.anchor(N)`. 3. **Não promover** frame órfão `N + 1` (`P0-15`). | `last_committed_seq = N`; `last_valid_frame_seq` registrado como `N + 1` (órfão não promovido); `anchor_history.log` reconciliado até `N`. |
| **Estado B (`rename` persistido)** | `commit.anchor` já aponta para `N + 1`; `events.log` contém `1..=N+1`; `anchor_history.log` pode ainda estar em `N` ou truncado. | 1. Executar `fsync(dir)` para selar a durabilidade do diretório. 2. Verificar integralmente `1..=N+1`, quórum `M0` (`P0-11`, `P0-12`) e ausência de fork (`P0-13`). 3. Reconstruir/anexar entrada `N + 1` em `anchor_history.log` + `fsync(history_fd)`. | `last_committed_seq = N + 1`; `last_valid_frame_seq = N + 1`; `anchor_history.log` materializado até `N + 1`. |

---

## 3. Sequência Determinística de Recuperação

1. **Bloqueio e Saneamento de Caminho (`m1a-store`):**
   - Adquirir `exclusive_write_lock`.
   - Validar que o diretório raiz e todos os arquivos críticos (`commit.anchor`, `wal.log`, `events.log`, `anchor_history.log`, `checkpoints/*`) não são symlinks e não escapam da raiz canônica (`ARC-07`).
   - Remover arquivos temporários órfãos (`commit.anchor.tmp`) e executar `fsync(dir)`.
2. **Carregamento e Validação do WAL (`m1a-tx`):**
   - Ler sequencialmente os frames do WAL verificando `wal_seq` (`1..=M`), `prev_frame_tag`, `schema_version`, limites de tamanho e digests SHA-256 (`WAL-I1..WAL-I8`).
   - Reconstruir `used_release_ids` e `committed_tx_ids`.
   - Qualquer violação de `CannotReleaseCommittedTx` ou reuso de `ReleaseId` força `HaltedFailClosed`.
   - Cauda rasgada no final do WAL é tratada apenas para frame não confirmado; corrupção intermediária força `HaltedFailClosed`.
3. **Leitura e Autenticação da Âncora (`m1a-store` + `m0-root-policy`):**
   - Decodificar `commit.anchor` em ACJP estrito e verificar `anchor_digest`, `policy_root` e `anchor_authority_epoch`.
   - Verificar independência de quórum derivada autenticamente de `M0` no `anchor_authority_epoch` cobrindo as 6 dimensões obrigatórias (`P0-11`: identidade, organização, operador administrativo, infraestrutura, autoridade de emissão de chave, domínio de controle).
   - Verificar revogação de witnesses exclusivamente via `anchor_authority_epoch` resolvido em `M0` histórico (`P0-12`), **nunca** `sig.timestamp`.
   - Verificar não-equivocação (`WitnessEquivocation`) e ausência de âncoras conflitantes no mesmo `seq` (`P0-13`): se houver equivocação ou fork não resolvível com duas âncoras válidas no mesmo `seq`, transicionar imediatamente para `HaltedFailClosed` (`ForkDetected`).
4. **Verificação Integral de `events.log` `1..=N` (`m1a-log` + `m0-root-policy` + `m1a-projection`):**
   - Iniciar `BeliefState::empty()` e verificar contiguamente `1..=N` onde `N = commit.anchor.anchor_seq` (`last_committed_seq`).
   - Aplicar projeção pura em `m1a-projection` (`ARC-03`) e confirmar igualdade exata de `log_head_digest` e `state_root` contra `commit.anchor`.
   - Se `events.log` possuir frame válido além de `N` (`last_valid_frame_seq > last_committed_seq`, `EVENT_SYNCED` sem âncora), **proibir promoção implícita** (`P0-15`).
   - Se `events.log` possuir menos de `N` entradas íntegras (truncamento abaixo de `commit.anchor`), entrar em `HaltedFailClosed`.
5. **Reconciliação de `anchor_history.log` Pós-Linearização (`P0-14`, `P1-20`):**
   - Validar que `anchor_history.log` é prefixo consistente de `commit.anchor`; se estiver atrasado (crash no passo 8) ou com cauda rasgada, reconstruí-lo deterministicamente a partir de `commit.anchor` + `events.log` verificado e executar `fsync`.
   - Se `anchor_history.log` contiver âncora conflitante válida para o mesmo `seq` (fork/equivocação), acionar `HaltedFailClosed` (`P0-13`).
6. **Validação Opcional de Checkpoint (`m1a-checkpoint`):**
   - Se houver checkpoint para `N`, verificar `checkpoint_digest`, `anchor_seq`, `log_head_digest`, `state_root` e `policy_root` contra o estado verificado em `1..=N`. Divergência força `HaltedFailClosed` (`M1A-I6`).
7. **Emissão de `TrustedAnchorCursor`:**
   - Somente após todos os passos anteriores terem êxito, `m1a-log` constrói `TrustedAnchorCursor { anchor_seq: N, wal_seq: M, log_head_digest, state_root, policy_root }` (com `last_committed_seq = N`) e transiciona de `Recovering` para `Ready`.

---

## 4. Garantias de Idempotência

Executar o protocolo de recuperação múltiplas vezes consecutivas após crashes simulados em qualquer fronteira de `fsync` (`T-CRASH-01`..`T-CRASH-09`) deve convergir para exatamente o mesmo `TrustedAnchorCursor`, o mesmo `last_committed_seq` e o mesmo `state_root` bit a bit.
