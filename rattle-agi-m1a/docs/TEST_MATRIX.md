# M1-A Homologation Test Matrix (T-001..T-164) v2.4.0-draft

- **Documento:** `TEST_MATRIX.md`
- **Versão:** `v2.4.0-draft`
- **Matriz de Referência:** `M1-A HOMOLOGATION MASTER MATRIX v1.3-draft`
- **Status do Contrato:** `NOT_FROZEN` (`SPECIFICATION_REVIEWED`)
- **Status da Implementação de Domínio:** `NOT_IMPLEMENTED`
- **Vetores Criptográficos:** `POST_FREEZE_VECTOR_PENDING`
- **RATTLE / AnTT:** `RATTLE / AnTT NOT_RUN`
- **Portões Subsequentes:** `M1-B / M5: CLOSED`
- **Alegação Empírica:** `EMPIRICAL AGI: NOT_DEMONSTRATED`
- **Reprodução Independente:** `Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION`

---

## 0. Disciplina de Status (`P0-10`) — Separação Obrigatória

- `SPECIFICATION_REVIEWED`: revisão contratual/documental pré-freeze (sem execução).
- `VERIFIED`: **exclusivo** para itens com evidência executável reproduzida; **nunca** atribuído quando `Execution Status = NOT_RUN`.
- `INDEPENDENTLY_REPRODUCED`: reprodução externa independente (Portão 8.3).

| Item / Portão | Execution Status | Status Normativo | Observação `P0-10` |
| --- | --- | --- | --- |
| `P0-2` | `NOT_RUN` | `SPECIFICATION_REVIEWED` | Proibido declarar `VERIFIED` enquanto `NOT_RUN` |
| `P0-3` | `NOT_RUN` | `SPECIFICATION_REVIEWED` | Proibido declarar `VERIFIED` enquanto `NOT_RUN` |
| `Portão 7` | `NOT_RUN` | `SPECIFICATION_REVIEWED` | Proibido declarar `VERIFIED` enquanto `NOT_RUN` |
| `P0-CRYPTO-01` | `NOT_RUN` | `SPECIFICATION_REVIEWED` | Proibido declarar `VERIFIED` enquanto `NOT_RUN` |

---

## 1. Cobertura Contínua `T-001` a `T-164`

Cada linha mapeia um identificador único (`T-001` até `T-164`, sem lacunas) para seu invariante normativo, crate alvo e critério de falha falsificável.

| ID | Invariante | Crate Alvo | Critério de Falha | Fase / Status |
| --- | --- | --- | --- | --- |
| `T-001` | `ARC-10` | `m1a-log` | Ausência ou arquivo vazio em `docs/SPECIFICATION.md` ou cabeçalho sem `v2.4.0-draft` | Fase 0-1: ATIVO |
| `T-002` | `ARC-10` | `m1a-log` | Ausência ou arquivo vazio em `docs/ARCHITECTURE.md` ou cabeçalho sem `v0.2-draft` | Fase 0-1: ATIVO |
| `T-003` | `ARC-10` | `m1a-log` | Ausência ou arquivo vazio em `docs/TRUST_BOUNDARIES.md` ou cabeçalho sem `v0.2-draft` | Fase 0-1: ATIVO |
| `T-004` | `ARC-10` | `m1a-log` | Ausência ou arquivo vazio em `docs/THREAT_MODEL.md` ou cabeçalho sem `v2.4.0-draft` | Fase 0-1: ATIVO |
| `T-005` | `ARC-10` | `m1a-log` | Ausência ou arquivo vazio em `docs/INVARIANTS.md` ou cabeçalho sem `v2.4.0-draft` | Fase 0-1: ATIVO |
| `T-006` | `ARC-10` | `m1a-log` | Ausência ou arquivo vazio em `docs/COMMIT_PROTOCOL.md` ou cabeçalho sem `v2.4.0-draft` | Fase 0-1: ATIVO |
| `T-007` | `ARC-10` | `m1a-log` | Ausência ou arquivo vazio em `docs/RECOVERY_PROTOCOL.md` ou cabeçalho sem `v2.4.0-draft` | Fase 0-1: ATIVO |
| `T-008` | `ARC-10` | `m1a-log` | Ausência ou arquivo vazio em `docs/WAL_SPEC.md` ou cabeçalho sem `v2.4.0-draft` | Fase 0-1: ATIVO |
| `T-009` | `ARC-10` | `m1a-log` | Ausência ou arquivo vazio em `docs/ACJP_SPEC.md` ou cabeçalho sem `v2.4.0-draft` | Fase 0-1: ATIVO |
| `T-010` | `ARC-10` | `m1a-log` | Ausência ou arquivo vazio em `docs/HASH_PREIMAGES.md` ou ausência de `POST_FREEZE_VECTOR_PENDING` | Fase 0-1: ATIVO |
| `T-011` | `ARC-10` | `m1a-log` | Ausência ou lacuna na sequência contínua `T-001..T-164` em `docs/TEST_MATRIX.md` | Fase 0-1: ATIVO |
| `T-012` | `ARC-10` | `m1a-log` | Ausência de qualquer um dos 7 vereditos epistêmicos honestos (`NOT_FROZEN`, `NOT_IMPLEMENTED`, `POST_FREEZE_VECTOR_PENDING`, `RATTLE / AnTT NOT_RUN`, `M1-B / M5: CLOSED`, `EMPIRICAL AGI: NOT_DEMONSTRATED`, `Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION`) | Fase 0-1: ATIVO |
| `T-013` | `ARC-01` | `m1a-log` | `rattle-agi-m1a/Cargo.toml` não declarar exatamente os 9 crates do DAG fechado | Fase 0-1: ATIVO |
| `T-014` | `ARC-01` | `m1a-log` | Presença de ciclo direto ou indireto no grafo de dependências dos 9 crates | Fase 0-1: ATIVO |
| `T-015` | `ARC-02` | `m1a-log` | Ausência de `"rattle-agi-m1a"` em `workspace.exclude` do `Cargo.toml` raiz | Fase 0-1: ATIVO |
| `T-016` | `ARC-03` | `m1a-projection` | Qualquer dependência externa ou interna de I/O em `m1a-projection/Cargo.toml` | Fase 0-1: ATIVO |
| `T-017` | `ARC-03` | `m1a-projection` | Uso de `std::fs`, `std::net`, `std::process` ou `SystemTime` no código-fonte de `m1a-projection` | Fase 0-1: ATIVO |
| `T-018` | `ARC-04` | `m1a-crypto` | `m1a-crypto` depender de crates fora de `{m1a-types}` | Fase 0-1: ATIVO |
| `T-019` | `ARC-05` | `m1a-validation` | `m1a-validation` depender de `m1a-store`, `m1a-tx`, `m1a-checkpoint` ou `m1a-log` | Fase 0-1: ATIVO |
| `T-020` | `ARC-06` | `m1a-types` | `m1a-types` declarar dependência sobre qualquer outro crate do workspace | Fase 0-1: ATIVO |
| `T-021` | `ARC-07` | `m1a-store` | `m1a-store` depender de `m0-root-policy`, `m1a-projection`, `m1a-validation`, `m1a-tx`, `m1a-checkpoint` ou `m1a-log` | Fase 0-1: ATIVO |
| `T-022` | `ARC-08` | `m1a-tx` | `m1a-tx` depender de crates fora de `{m1a-types, m1a-crypto, m1a-store}` | Fase 0-1: ATIVO |
| `T-023` | `ARC-09` | `m1a-checkpoint` | `m1a-checkpoint` depender de crates fora de `{m1a-types, m1a-crypto, m1a-projection, m1a-store}` | Fase 0-1: ATIVO |
| `T-024` | `ARC-01` | `m0-root-policy` | `m0-root-policy` depender de crates fora de `{m1a-types, m1a-crypto}` | Fase 0-1: ATIVO |
| `T-025` | `M1A-I3` | `m1a-crypto` | Encoder ACJP emitir BOM UTF-8 no início da saída | Fase 2: NOT_IMPLEMENTED |
| `T-026` | `M1A-I3` | `m1a-crypto` | Parser ACJP aceitar bytes UTF-8 inválidos sem erro fail-closed | Fase 2: NOT_IMPLEMENTED |
| `T-027` | `M1A-I3` | `m1a-crypto` | Parser ACJP aceitar string não normalizada em Unicode NFC | Fase 2: NOT_IMPLEMENTED |
| `T-028` | `M1A-I3` | `m1a-crypto` | Parser ACJP aceitar objeto JSON com chaves fora de ordem lexicográfica | Fase 2: NOT_IMPLEMENTED |
| `T-029` | `M1A-I3` | `m1a-crypto` | Parser ACJP aceitar objeto JSON com chaves duplicadas | Fase 2: NOT_IMPLEMENTED |
| `T-030` | `M1A-I3` | `m1a-crypto` | Parser ACJP aceitar número em ponto flutuante (ex.: `1.5`, `1e3`) | Fase 2: NOT_IMPLEMENTED |
| `T-031` | `M1A-I3` | `m1a-crypto` | Parser ACJP aceitar literal `-0` ou `NaN`/`Infinity` | Fase 2: NOT_IMPLEMENTED |
| `T-032` | `M1A-I3` | `m1a-crypto` | Parser ACJP aceitar espaços em branco insignificantes fora de strings | Fase 2: NOT_IMPLEMENTED |
| `T-033` | `M1A-I3` | `m1a-crypto` | Parser ACJP aceitar escape redundante ou `\uXXXX` com hex maiúsculo | Fase 2: NOT_IMPLEMENTED |
| `T-034` | `M1A-I3` | `m1a-crypto` | Parser ACJP aceitar digest com tamanho != 64 ou caracteres maiúsculos | Fase 2: NOT_IMPLEMENTED |
| `T-035` | `M1A-I7` | `m1a-crypto` | Parser ACJP aceitar aninhamento acima de `MAX_ACJP_DEPTH = 32` | Fase 2: NOT_IMPLEMENTED |
| `T-036` | `M1A-I7` | `m1a-crypto` | Parser ACJP aceitar payload acima de `MAX_ACJP_BYTES = 262_144` | Fase 2: NOT_IMPLEMENTED |
| `T-037` | `M1A-I3` | `m1a-crypto` | Parser ACJP aceitar campo desconhecido em registro normativo | Fase 2: NOT_IMPLEMENTED |
| `T-038` | `M1A-I3` | `m1a-crypto` | Round-trip `acjp_encode(acjp_decode_strict(b))` divergir de `b` | Fase 2: NOT_IMPLEMENTED |
| `T-039` | `ARC-04` | `m1a-crypto` | Pré-imagens de domínios distintos (`wal_frame` vs `log_entry`) colidirem ou omitirem prefixo `ARKHE-M1A-v2.4:` | Fase 2: NOT_IMPLEMENTED |
| `T-040` | `ARC-04` | `m1a-crypto` | Campos de pré-imagem não prefixados por `u64_be(len)` permitindo extensão de concatenação | Fase 2: NOT_IMPLEMENTED |
| `T-041` | `M1A-I2` | `m1a-types` | `LogSeq::next()` permitir salto diferente de `+1` ou overflow silencioso | Fase 2: NOT_IMPLEMENTED |
| `T-042` | `M1A-I2` | `m1a-types` | `WalSeq::next()` permitir salto diferente de `+1` ou overflow silencioso | Fase 2: NOT_IMPLEMENTED |
| `T-043` | `M1A-I2` | `m1a-types` | `BeliefRevision::next()` permitir regressão ou repetição de revisão | Fase 2: NOT_IMPLEMENTED |
| `T-044` | `M1A-I7` | `m1a-types` | `BeliefId` aceitar string vazia ou maior que 256 bytes | Fase 2: NOT_IMPLEMENTED |
| `T-045` | `M1A-I7` | `m1a-types` | `ReleaseId` aceitar string vazia, não-ASCII ou maior que 128 bytes | Fase 2: NOT_IMPLEMENTED |
| `T-046` | `M1A-I3` | `m1a-types` | `Digest32` aceitar string hexadecimal inválida ou alterar ordem de bytes | Fase 2: NOT_IMPLEMENTED |
| `T-047` | `M1A-I3` | `m1a-types` | `AnchorRecord` aceitar `schema_version` diferente de `"m1a.v2.4"` | Fase 2: NOT_IMPLEMENTED |
| `T-048` | `M1A-I8` | `m1a-types` | `M1aError` perder distinção entre erro recuperável e `HaltedFailClosed` | Fase 2: NOT_IMPLEMENTED |
| `T-049` | `M1A-I1` | `m1a-types` | Transição ilegal na máquina de estados (ex.: `Init -> Committed`) ser aceita | Fase 2: NOT_IMPLEMENTED |
| `T-050` | `M1A-I1` | `m1a-types` | Transição a partir de `HaltedFailClosed` para `Ready` sem recuperação completa ser aceita | Fase 2: NOT_IMPLEMENTED |
| `T-051` | `M1A-I2` | `m1a-log` | Regressão de `anchor_seq` entre âncora anterior e nova não retornar `RollbackDetected` | Fase 2: NOT_IMPLEMENTED |
| `T-052` | `M1A-I8` | `m1a-log` | Qualquer erro fatal ser silenciado em vez de acionar `HaltedFailClosed` | Fase 2: NOT_IMPLEMENTED |
| `T-053` | `M0-I1` | `m0-root-policy` | `PolicyRoot` permitir mutação em memória após congelamento do `policy_digest` | Fase 2: NOT_IMPLEMENTED |
| `T-054` | `M0-I1` | `m0-root-policy` | Divergência entre `policy_digest` declarado e SHA-256 canônico de `PolicyRoot` ser aceita | Fase 2: NOT_IMPLEMENTED |
| `T-055` | `M0-I2` | `m0-root-policy` | Origem ausente da lista de origens autorizadas ser admitida | Fase 2: NOT_IMPLEMENTED |
| `T-056` | `M0-I2` | `m0-root-policy` | Origem com identificador forjado ou vazio ser admitida | Fase 2: NOT_IMPLEMENTED |
| `T-057` | `M0-I3` | `m0-root-policy` | Operação ou namespace fora da política explícita retornar `Allow` em vez de `Deny` | Fase 2: NOT_IMPLEMENTED |
| `T-058` | `M0-I3` | `m0-root-policy` | Política vazia sem regras explícitas permitir qualquer proposta | Fase 2: NOT_IMPLEMENTED |
| `T-059` | `M0-I4` | `m0-root-policy` | Entrada de log sem `policy_root` correspondente ao ativo ser aceita | Fase 2: NOT_IMPLEMENTED |
| `T-060` | `M0-I5` | `m0-root-policy` | Proposta excedendo cota máxima de bytes de payload definida em `M0` ser aceita | Fase 2: NOT_IMPLEMENTED |
| `T-061` | `M0-I5` | `m0-root-policy` | Transação excedendo número máximo de operações definido em `M0` ser aceita | Fase 2: NOT_IMPLEMENTED |
| `T-062` | `M0-I6` | `m0-root-policy` | Recuperação de log aceitar entrada com `policy_root` divergente do `PolicyRoot` fixado | Fase 2: NOT_IMPLEMENTED |
| `T-063` | `M0-I6` | `m0-root-policy` | Checkpoint com `policy_root` divergente ser aceito pela validação M0 | Fase 2: NOT_IMPLEMENTED |
| `T-064` | `M0-I1` | `m0-root-policy` | Serialização de `PolicyRoot` produzir hashes diferentes em execuções repetidas | Fase 2: NOT_IMPLEMENTED |
| `T-065` | `TX-I1` | `m1a-store` | Segunda instância conseguir adquirir `exclusive_write_lock` simultaneamente | Fase 3: NOT_IMPLEMENTED |
| `T-066` | `TX-I1` | `m1a-store` | Escrita em disco ocorrer sem `exclusive_write_lock` ativo | Fase 3: NOT_IMPLEMENTED |
| `T-067` | `ARC-08` | `m1a-store` | Liberação de `exclusive_write_lock` não ocorrer em caso de erro de validação | Fase 3: NOT_IMPLEMENTED |
| `T-068` | `ARC-07` | `m1a-store` | Abertura de `commit.anchor` como symlink ser aceita em vez de `SymlinkRejected` | Fase 3: NOT_IMPLEMENTED |
| `T-069` | `ARC-07` | `m1a-store` | Abertura de `wal.log` como symlink ser aceita em vez de `SymlinkRejected` | Fase 3: NOT_IMPLEMENTED |
| `T-070` | `ARC-07` | `m1a-store` | Abertura de `events.log` como symlink ser aceita em vez de `SymlinkRejected` | Fase 3: NOT_IMPLEMENTED |
| `T-071` | `ARC-07` | `m1a-store` | Diretório raiz ser symlink ou conter componente intermediário symlink e ser aceito | Fase 3: NOT_IMPLEMENTED |
| `T-072` | `M1A-I7` | `m1a-store` | Caminho relativo contendo `..` escapar da raiz canônica do store | Fase 3: NOT_IMPLEMENTED |
| `T-073` | `ARC-07` | `m1a-store` | Troca TOCTOU de arquivo sob a raiz entre checagem e abertura não ser bloqueada | Fase 3: NOT_IMPLEMENTED |
| `T-074` | `M1A-I4` | `m1a-store` | Substituição da âncora sobrescrever `commit.anchor` in-place sem arquivo `.tmp` + `rename` | Fase 3: NOT_IMPLEMENTED |
| `T-075` | `M1A-I4` | `m1a-store` | Falha simulada durante escrita de `commit.anchor.tmp` corromper a âncora anterior | Fase 3: NOT_IMPLEMENTED |
| `T-076` | `M1A-I4` | `m1a-store` | Substituição da âncora omitir `sync_all()` no arquivo temporário ou `fsync` no diretório pai | Fase 3: NOT_IMPLEMENTED |
| `T-077` | `M1A-I4` | `m1a-store` | Arquivo órfão `commit.anchor.tmp` impedir inicialização limpa na recuperação | Fase 3: NOT_IMPLEMENTED |
| `T-078` | `M1A-I7` | `m1a-store` | Leitura de arquivo acima do teto máximo de bytes provocar alocação ilimitada | Fase 3: NOT_IMPLEMENTED |
| `T-079` | `WAL-I1` | `m1a-tx` | Primeiro frame WAL iniciar com `wal_seq != 1` | Fase 3: NOT_IMPLEMENTED |
| `T-080` | `WAL-I1` | `m1a-tx` | Frame WAL subsequente aceitar salto de `wal_seq` (ex.: `1 -> 3`) | Fase 3: NOT_IMPLEMENTED |
| `T-081` | `WAL-I1` | `m1a-tx` | Frame WAL aceitar `wal_seq` repetido ou regressivo | Fase 3: NOT_IMPLEMENTED |
| `T-082` | `WAL-I2` | `m1a-tx` | Primeiro frame WAL não referenciar `GENESIS_WAL_TAG` em `prev_frame_tag` | Fase 3: NOT_IMPLEMENTED |
| `T-083` | `WAL-I2` | `m1a-tx` | Frame `k > 1` aceitar `prev_frame_tag` divergente do `frame_tag` do frame `k - 1` | Fase 3: NOT_IMPLEMENTED |
| `T-084` | `WAL-I3` | `m1a-tx` | Bit flip em `payload_acjp` de frame intermediário não falhar com `WalCorruption` | Fase 3: NOT_IMPLEMENTED |
| `T-085` | `WAL-I3` | `m1a-tx` | Bit flip em `frame_tag` de frame intermediário não falhar com `WalCorruption` | Fase 3: NOT_IMPLEMENTED |
| `T-086` | `WAL-I3` | `m1a-tx` | Frame truncado no meio da cadeia (seguido por outros bytes) ser tratado como cauda rasgada benigna | Fase 3: NOT_IMPLEMENTED |
| `T-087` | `WAL-I3` | `m1a-tx` | Cauda rasgada em frame `Prepare` não confirmado impedir diagnóstico determinístico | Fase 3: NOT_IMPLEMENTED |
| `T-088` | `WAL-I4` | `m1a-tx` | Reuso imediato do mesmo `ReleaseId` não retornar `DuplicateReleaseId` | Fase 3: NOT_IMPLEMENTED |
| `T-089` | `WAL-I4` | `m1a-tx` | Reuso de `ReleaseId` após reinício/recuperação não ser bloqueado por `used_release_ids` | Fase 3: NOT_IMPLEMENTED |
| `T-090` | `WAL-I4` | `m1a-tx` | Frame `Release` sem campo `release_id` válido ser aceito | Fase 3: NOT_IMPLEMENTED |
| `T-091` | `WAL-I5` | `m1a-tx` | Chamada `release(tx_id, release_id)` sobre TX já confirmada (`Commit`) não retornar `CannotReleaseCommittedTx` | Fase 3: NOT_IMPLEMENTED |
| `T-092` | `WAL-I5` | `m1a-tx` | Chamada `abort(tx_id)` sobre TX já confirmada (`Commit`) ser aceita em vez de `CannotReleaseCommittedTx` | Fase 3: NOT_IMPLEMENTED |
| `T-093` | `WAL-I5` | `m1a-tx` | WAL contendo frame `Release` após `Commit` para o mesmo `tx_id` não acionar `HaltedFailClosed` na recuperação | Fase 3: NOT_IMPLEMENTED |
| `T-094` | `WAL-I6` | `m1a-tx` | Frame WAL de comprimento `0` ser aceito | Fase 3: NOT_IMPLEMENTED |
| `T-095` | `WAL-I6` | `m1a-tx` | Frame WAL excedendo `MAX_FRAME_BYTES` (1 MiB) ser aceito | Fase 3: NOT_IMPLEMENTED |
| `T-096` | `WAL-I7` | `m1a-tx` | Frame WAL com `schema_version` desconhecida ser aceito | Fase 3: NOT_IMPLEMENTED |
| `T-097` | `WAL-I8` | `m1a-tx` | `Prepare` ou `Commit` retornar sucesso quando `fsync` falha | Fase 3: NOT_IMPLEMENTED |
| `T-098` | `TX-I2` | `m1a-tx` | `Commit` sem `Prepare` correspondente para o mesmo `tx_id` ser aceito | Fase 3: NOT_IMPLEMENTED |
| `T-099` | `M1A-I1` | `m1a-validation` | Proposta com `BeliefId` inválido passar pelo portão de validação | Fase 4: NOT_IMPLEMENTED |
| `T-100` | `M1A-I3` | `m1a-validation` | Proposta com payload fora do perfil ACJP passar pelo portão de validação | Fase 4: NOT_IMPLEMENTED |
| `T-101` | `M0-I2` | `m1a-validation` | Proposta com origem não autorizada em `M0` passar pelo portão de validação | Fase 4: NOT_IMPLEMENTED |
| `T-102` | `M0-I5` | `m1a-validation` | Proposta acima dos limites `M0` passar pelo portão de validação | Fase 4: NOT_IMPLEMENTED |
| `T-103` | `M1A-I5` | `m1a-validation` | `Assert` sobre `BeliefId` já existente ser aceito em vez de conflito | Fase 4: NOT_IMPLEMENTED |
| `T-104` | `M1A-I5` | `m1a-validation` | `Revise` sobre `BeliefId` inexistente ser aceito | Fase 4: NOT_IMPLEMENTED |
| `T-105` | `M1A-I5` | `m1a-validation` | `Revise` com `expected_revision` divergente da revisão atual ser aceito | Fase 4: NOT_IMPLEMENTED |
| `T-106` | `M1A-I5` | `m1a-validation` | `Retract` sobre `BeliefId` inexistente ou já retraído ser aceito | Fase 4: NOT_IMPLEMENTED |
| `T-107` | `M1A-I5` | `m1a-validation` | `Retract` com `expected_revision` divergente ser aceito | Fase 4: NOT_IMPLEMENTED |
| `T-108` | `TX-I3` | `m1a-validation` | Validação rejeitada mutar o `BeliefState` de entrada | Fase 4: NOT_IMPLEMENTED |
| `T-109` | `TX-I2` | `m1a-validation` | Lote multi-operação com falha na última operação aprovar parcialmente as anteriores | Fase 4: NOT_IMPLEMENTED |
| `T-110` | `ARC-05` | `m1a-validation` | Validação exigir acesso a disco ou estado mutável externo | Fase 4: NOT_IMPLEMENTED |
| `T-111` | `M1A-I7` | `m1a-validation` | Lote vazio (0 operações) ser aceito como transação válida | Fase 4: NOT_IMPLEMENTED |
| `T-112` | `M1A-I8` | `m1a-validation` | Erro de validação retornar erro genérico ocultando causa normativa | Fase 4: NOT_IMPLEMENTED |
| `T-113` | `M1A-I5` | `m1a-projection` | `Assert` não criar registro com `revision = 1` e atualizar `state_root` | Fase 4: NOT_IMPLEMENTED |
| `T-114` | `M1A-I5` | `m1a-projection` | `Revise` não incrementar `revision` em `+1` e recalcular `belief_entry_hash` | Fase 4: NOT_IMPLEMENTED |
| `T-115` | `M1A-I5` | `m1a-projection` | `Retract` não remover/marcar entrada de forma canônica e atualizar `state_root` | Fase 4: NOT_IMPLEMENTED |
| `T-116` | `M1A-I5` | `m1a-projection` | Ordem de inserção de chaves distintas alterar o `state_root` final (violação `BTreeMap`) | Fase 4: NOT_IMPLEMENTED |
| `T-117` | `M1A-I5` | `m1a-projection` | Reaplicar sequência `1..=N` produzir `state_root` diferente em duas execuções independentes | Fase 4: NOT_IMPLEMENTED |
| `T-118` | `M1A-I3` | `m1a-projection` | Estado vazio `BeliefState::empty()` produzir `state_root` inconsistente com `HASH_PREIMAGES.md` | Fase 4: NOT_IMPLEMENTED |
| `T-119` | `M1A-I5` | `m1a-projection` | Projeção avançar `last_log_seq` em passo diferente de `+1` | Fase 4: NOT_IMPLEMENTED |
| `T-120` | `ARC-03` | `m1a-projection` | Projeção depender de relógio de parede (`SystemTime`) ou RNG | Fase 4: NOT_IMPLEMENTED |
| `T-121` | `M1A-I5` | `m1a-projection` | Erro no meio da projeção deixar `BeliefState` parcialmente mutado | Fase 4: NOT_IMPLEMENTED |
| `T-122` | `M1A-I3` | `m1a-projection` | `belief_entry_hash` omitir `belief_id`, `revision` ou `payload_acjp` | Fase 4: NOT_IMPLEMENTED |
| `T-123` | `M1A-I3` | `m1a-projection` | `belief_state_root` omitir `last_log_seq` ou `entry_count` | Fase 4: NOT_IMPLEMENTED |
| `T-124` | `M1A-I5` | `m1a-projection` | Reversão de `BeliefState` após `Retract` + novo `Assert` reiniciar revisão incorretamente | Fase 4: NOT_IMPLEMENTED |
| `T-125` | `TX-I4` | `m1a-log` | Commit atualizar âncora antes de `fsync` do frame `Commit` no WAL | Fase 5: NOT_IMPLEMENTED |
| `T-126` | `TX-I6` | `m1a-log` | Leitura concorrente observar mutação em estado `TxPrepared` antes do commit da âncora | Fase 5: NOT_IMPLEMENTED |
| `T-127` | `M1A-I4` | `m1a-log` | Crash após `Prepare` (antes de `Commit`) não recuperar exatamente para o estado `N` | Fase 5: NOT_IMPLEMENTED |
| `T-128` | `M1A-I4` | `m1a-log` | Crash após `events.log` (`EVENT_SYNCED`, antes de `commit.anchor`) promover implicitamente órfão em vez de manter `last_committed_seq = N` (`P0-15`) | Fase 5: NOT_IMPLEMENTED |
| `T-129` | `M1A-I4` | `m1a-log` | Crash pré-`fsync(dir)` em `rename(temp, commit.anchor)` não recuperar deterministicamente Estado A (`N`) ou Estado B (`N + 1` + `fsync(dir)` + `anchor_history.log`) (`P0-14`) | Fase 5: NOT_IMPLEMENTED |
| `T-130` | `M1A-I1` | `m1a-log` | Crash com `commit.anchor` em `N` mas `events.log` truncado/corrompido abaixo de `N` não acionar `HaltedFailClosed` | Fase 5: NOT_IMPLEMENTED |
| `T-131` | `M1A-I6` | `m1a-log` | Recuperação pular qualquer entrada em `1..=N` ao construir `TrustedAnchorCursor` | Fase 5: NOT_IMPLEMENTED |
| `T-132` | `M1A-I6` | `m1a-log` | Adulteração na entrada `1` (ou qualquer `k < N`) não ser detectada na recuperação integral `1..=N` | Fase 5: NOT_IMPLEMENTED |
| `T-133` | `M1A-I6` | `m1a-log` | `TrustedAnchorCursor` ser construído fora da rota de verificação integral `1..=N` | Fase 5: NOT_IMPLEMENTED |
| `T-134` | `M1A-I2` | `m1a-log` | Substituir `commit.anchor` por âncora antiga `N - 1` ou âncora conflitante no mesmo `seq` não ser detectado como rollback/fork | Fase 5: NOT_IMPLEMENTED |
| `T-135` | `M1A-I6` | `m1a-log` | Recuperação executada repetidamente não ser idempotente no `TrustedAnchorCursor` e `state_root` | Fase 5: NOT_IMPLEMENTED |
| `T-136` | `M1A-I1` | `m1a-log` | Instância em `HaltedFailClosed` aceitar nova chamada `append`/`commit` | Fase 5: NOT_IMPLEMENTED |
| `T-137` | `ARC-09` | `m1a-checkpoint` | Checkpoint criado sem vínculo explícito a `anchor_seq`, `log_head_digest`, `state_root` e `policy_root` | Fase 5: NOT_IMPLEMENTED |
| `T-138` | `M1A-I3` | `m1a-checkpoint` | `checkpoint_digest` divergir da pré-imagem canônica em `HASH_PREIMAGES.md` | Fase 5: NOT_IMPLEMENTED |
| `T-139` | `M1A-I6` | `m1a-checkpoint` | Checkpoint com `state_root` adulterado ser aceito | Fase 5: NOT_IMPLEMENTED |
| `T-140` | `M1A-I6` | `m1a-checkpoint` | Checkpoint com `log_head_digest` adulterado ser aceito | Fase 5: NOT_IMPLEMENTED |
| `T-141` | `M1A-I6` | `m1a-checkpoint` | Checkpoint com `anchor_seq` divergente do log verificado ser aceito | Fase 5: NOT_IMPLEMENTED |
| `T-142` | `M0-I6` | `m1a-checkpoint` | Checkpoint com `policy_root` divergente ser aceito | Fase 5: NOT_IMPLEMENTED |
| `T-143` | `M1A-I3` | `m1a-checkpoint` | Checkpoint com `canonical_state_acjp` inválido em ACJP ser aceito | Fase 5: NOT_IMPLEMENTED |
| `T-144` | `M1A-I6` | `m1a-checkpoint` | Estado decodificado do checkpoint recalcular `state_root` diferente do cabeçalho do checkpoint | Fase 5: NOT_IMPLEMENTED |
| `T-145` | `ARC-07` | `m1a-checkpoint` | Checkpoint gravado via symlink ou fora da raiz canônica ser aceito | Fase 5: NOT_IMPLEMENTED |
| `T-146` | `M1A-I4` | `m1a-checkpoint` | Escrita de checkpoint não ser atômica (`temp -> fsync -> rename -> dir fsync`) | Fase 5: NOT_IMPLEMENTED |
| `T-147` | `ARC-09` | `m1a-checkpoint` | Recuperação confiar em checkpoint sem verificar o log `1..=N` | Fase 5: NOT_IMPLEMENTED |
| `T-148` | `M1A-I5` | `m1a-checkpoint` | Dois checkpoints gerados para o mesmo `BeliefState` produzirem bytes diferentes | Fase 5: NOT_IMPLEMENTED |
| `T-149` | `M1A-I1` | `m1a-log` | Ataque combinado symlink + rollback de âncora não falhar fechado | Fase 6: NOT_IMPLEMENTED |
| `T-150` | `WAL-I4` | `m1a-tx` | Ataque combinado replay de frame WAL + reuso de `ReleaseId` após crash não falhar fechado | Fase 6: NOT_IMPLEMENTED |
| `T-151` | `WAL-I5` | `m1a-tx` | Tentativa adversarial de `Release` após `Commit` seguido de reinício não falhar fechado | Fase 6: NOT_IMPLEMENTED |
| `T-152` | `M0-I2` | `m0-root-policy` | Tentativa adversarial de escalação de origem em lote multi-operação não falhar fechado | Fase 6: NOT_IMPLEMENTED |
| `T-153` | `M1A-I3` | `m1a-crypto` | Fuzz/property test de ACJP encontrar duas entradas distintas com mesmo valor lógico aceitas | Fase 6: NOT_IMPLEMENTED |
| `T-154` | `WAL-I3` | `m1a-tx` | Fuzz de truncamento/corrupção em cada offset de byte do WAL produzir pânico ou aceitação silenciosa | Fase 6: NOT_IMPLEMENTED |
| `T-155` | `M1A-I4` | `m1a-log` | Matriz completa de injeção de falha em todos os pontos de `fsync` divergir do estado esperado | Fase 6: NOT_IMPLEMENTED |
| `T-156` | `TX-I1` | `m1a-store` | Contenção multi-processo de `exclusive_write_lock` corromper WAL ou âncora | Fase 6: NOT_IMPLEMENTED |
| `T-157` | `M1A-I5` | `m1a-projection` | Replay de 1.000 transações determinísticas divergir entre duas execuções limpas | Fase 6: NOT_IMPLEMENTED |
| `T-158` | `M1A-I6` | `m1a-log` | Recuperação integral `1..=1000` com checkpoints intermediários divergir de replay sem checkpoints | Fase 6: NOT_IMPLEMENTED |
| `T-159` | `M1A-I7` | `m1a-log` | Entradas no limite exato (`MAX_FRAME_BYTES`, `MAX_ACJP_BYTES`) falharem ou entradas `+1` byte serem aceitas | Fase 6: NOT_IMPLEMENTED |
| `T-160` | `ARC-04` | `m1a-crypto` | Verificação pós-congelamento contra vetores SHA-256 canônicos (`POST_FREEZE_VECTOR_PENDING`) | Fase 6: NOT_IMPLEMENTED |
| `T-161` | `ARC-10` | `m1a-log` | Execução de suíte RATTLE / AnTT (`RATTLE / AnTT NOT_RUN` nesta fase) | Fase 6: NOT_IMPLEMENTED |
| `T-162` | `ARC-10` | `m1a-log` | Relatório final omitir estado fechado de `M1-B / M5: CLOSED` ou `EMPIRICAL AGI: NOT_DEMONSTRATED` | Fase 6: NOT_IMPLEMENTED |
| `T-163` | `ARC-10` | `m1a-log` | Artefato de homologação tentar autoassinar `Portão 8.3` sem reproduzibilidade externa | Fase 6: NOT_IMPLEMENTED |
| `T-164` | `ARC-10` | `m1a-log` | Reprodução independente externa (`Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION`) falhar na verificação limpa | Fase 6: NOT_IMPLEMENTED |

---

## 2. Subsuíte de Injeção de Crash (`T-CRASH-01` a `T-CRASH-09`) Integrada ao Inventário `T-001..T-164` (`P0-14`, `P0-15`, `P0-16`, `P1-23`)

Cada cenário `T-CRASH-01`..`T-CRASH-09` mapeia deterministicamente um ponto de falha de crash/energia no protocolo de commit e recuperação (`COMMIT_PROTOCOL.md`, `RECOVERY_PROTOCOL.md`) e vincula-se ao inventário `T-001..T-164`.

| Crash ID | Vínculo `T-001..T-164` | Invariante | Ponto de Crash Injetado | Estado Esperado na Recuperação | Execution Status / Status Normativo |
| --- | --- | --- | --- | --- | --- |
| `T-CRASH-01` | `T-127`, `T-155` | `WAL-I3`, `TX-I3` | Crash após `WAL Prepare` + `fsync(wal)` antes de escrever em `events.log` | `Prepare` sem âncora é abortado; `last_committed_seq = N`; zero mutação em `BeliefState` | `NOT_RUN` / `SPECIFICATION_REVIEWED` |
| `T-CRASH-02` | `T-128`, `T-155` | `M1A-I6`, `P0-15` | Crash após `events.log` (`EVENT_SYNCED` para `N+1`) antes de `commit.anchor` | **Proibida promoção implícita de órfão (`P0-15`)**: `last_committed_seq = N`, `last_valid_frame_seq = N+1` não promovido | `NOT_RUN` / `SPECIFICATION_REVIEWED` |
| `T-CRASH-03` | `T-128`, `T-130` | `M1A-I6`, `P0-15` | Crash após `WAL Commit` + `events.log` (`EVENT_SYNCED`), antes de `rename(temp, commit.anchor)` | Sem ponto de linearização em `commit.anchor`, órfão `N+1` não é promovido implicitamente; `commit.anchor.tmp` é limpo | `NOT_RUN` / `SPECIFICATION_REVIEWED` |
| `T-CRASH-04` | `T-075`, `T-155` | `M1A-I4`, `P0-14` | Crash durante escrita ou antes de `fsync(commit.anchor.tmp)` | `commit.anchor` original (`N`) permanece intacto; `.tmp` parcial removido na recuperação | `NOT_RUN` / `SPECIFICATION_REVIEWED` |
| `T-CRASH-05` | `T-076`, `T-129`, `T-155` | `M1A-I4`, `P0-14` | Crash pré-`fsync(dir)` — **Estado A** (`rename(temp, commit.anchor)` não persistido pelo FS) | Recuperação remove `.tmp` + `fsync(dir)`, mantém `last_committed_seq = N` e não promove órfão em `events.log` | `NOT_RUN` / `SPECIFICATION_REVIEWED` |
| `T-CRASH-06` | `T-076`, `T-129`, `T-155` | `M1A-I4`, `P0-14` | Crash pré-`fsync(dir)` — **Estado B** (`rename(temp, commit.anchor)` persistido pelo FS) | Recuperação executa `fsync(dir)`, verifica `1..=N+1` + `M0`, e reconstrói `anchor_history.log` para `N+1` | `NOT_RUN` / `SPECIFICATION_REVIEWED` |
| `T-CRASH-07` | `T-135`, `T-155` | `M1A-I4`, `P1-20` | Crash após `fsync(dir)` durante atualização de `anchor_history.log` (cauda rasgada ou atrasada) | `commit.anchor` (`N+1`) é autoritativo; `anchor_history.log` é reconstruído deterministicamente pós-linearização | `NOT_RUN` / `SPECIFICATION_REVIEWED` |
| `T-CRASH-08` | `T-135`, `T-158` | `M1A-I6` | Crashes repetidos durante a própria rotina de recuperação (idempotência multi-crash) | Convergência bit a bit para o mesmo `TrustedAnchorCursor`, `last_committed_seq` e `state_root` | `NOT_RUN` / `SPECIFICATION_REVIEWED` |
| `T-CRASH-09` | `T-134`, `T-149` | `M0-I9`, `P0-13` | Detecção pós-crash de âncoras conflitantes válidas no mesmo `seq` ou `WitnessEquivocation` em `anchor_history.log`/`commit.anchor` | Transição determinística fail-closed para `HaltedFailClosed` (`ForkDetected`) sem desempate heurístico | `NOT_RUN` / `SPECIFICATION_REVIEWED` |

---

## 3. Matriz Completa (`P0-16`, `P1-22`): `Invariante × Evento × Pré-condição × Transição × Pós-condição × Teste+ × Teste- × Falha × Recovery`

| Invariante | Evento | Pré-condição | Transição | Pós-condição | Teste+ | Teste- | Falha | Recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `ARC-01` | Verificação de DAG fechado | 9 crates em `rattle-agi-m1a/Cargo.toml` | Ordenação topológica de Kahn | Grafo acíclico fechado (`9/9`) | `T-013` | `T-014` | Ciclo ou aresta proibida | Corrigir dependências no manifesto |
| `ARC-03` | Projeção pura de crenças | `m1a-projection` `#![no_std]` zero I/O | `(BeliefState, LogEntry) -> Result<BeliefState, M1aError>` | Novo `state_root` determinístico sem I/O | `T-016`, `T-113` | `T-017`, `T-120` | I/O ou relógio em `m1a-projection` | Remover dependência de I/O |
| `ARC-10` | Checagem de disciplina de status (`P0-10`) | Artefatos pré-freeze com `-draft` | Verificar `SPECIFICATION_REVIEWED` vs `VERIFIED` vs `INDEPENDENTLY_REPRODUCED` | Zero itens `NOT_RUN` marcados `VERIFIED` | `T-001`, `T-012` | `T-163` | `P0-2`/`P0-3`/`Portão 7`/`P0-CRYPTO-01` marcado `VERIFIED` com `NOT_RUN` | Reverter para `SPECIFICATION_REVIEWED` |
| `M0-I7` | Verificação de independência de quórum (`P0-11`) | Snapshot `M0` autenticado no epoch normativo | Validar 6 dimensões (identidade, organização, operador administrativo, infraestrutura, autoridade de emissão de chave, domínio de controle) | Quórum autenticado sem ambiguidade | `T-053`, `T-055` | `T-056`, `T-152` | Dimensão ausente ou ambígua | Rejeição fail-closed (`PolicyViolation`) |
| `M0-I8` | Verificação de revogação (`P0-12`) | `anchor_authority_epoch` presente em `commit.anchor` | Resolver revogação via `M0` histórico (sem `sig.timestamp`) | Assinatura válida apenas para witness não revogado na época | `T-054`, `T-059` | `T-062`, `T-152` | Revogação via `sig.timestamp` ou witness revogado | Rejeição fail-closed (`PolicyViolation`) |
| `M0-I9` | Resolução de não-equivocação e fork (`P0-13`) | Âncoras candidatas no mesmo `seq` | Verificar `WitnessEquivocation` + validação `M0` + `1..=N` | Única âncora válida ou `HaltedFailClosed` (`ForkDetected`) | `T-134` | `T-149`, `T-CRASH-09` | Equivocação ou duas âncoras válidas no mesmo `seq` | `HaltedFailClosed` com evidência auditável |
| `M1A-I4` | Linearização de commit (`P0-14`) | `exclusive_write_lock` + `events.log` gravado | `write temp -> fsync(temp) -> rename(temp, commit.anchor) -> fsync(dir)` + materializar `anchor_history.log` | Âncora atômica em `N` ou `N+1` | `T-074`, `T-076`, `T-CRASH-05`, `T-CRASH-06` | `T-075`, `T-CRASH-04`, `T-CRASH-07` | Crash pré-`fsync(dir)` ou `anchor_history.log` atrasado | Estado A (`N`, limpa `.tmp`) ou Estado B (`N+1` + `fsync(dir)` + reconstruir `anchor_history.log`) |
| `M1A-I6` | Recuperação com evento órfão (`P0-15`) | `commit.anchor` em `N` e `events.log` com `N+1` (`EVENT_SYNCED`) | Separar `last_committed_seq = N` de `last_valid_frame_seq = N+1` | Órfão não promovido; `TrustedAnchorCursor` em `N` | `T-127`, `T-128`, `T-CRASH-02` | `T-130`, `T-132`, `T-CRASH-03` | Promoção implícita de órfão ou log `< N` | Permanecer em `N` (ou `HaltedFailClosed` se truncado `< N`) |
| `WAL-I5` | Proteção `CannotReleaseCommittedTx` | `tx_id` confirmado no WAL | Bloquear `Release`/`Abort` sobre `tx_id` comprometido | Estado comprometido preservado | `T-098` | `T-091`, `T-092`, `T-093`, `T-151` | Tentativa de liberar TX confirmada | Retornar `CannotReleaseCommittedTx`; no WAL -> `HaltedFailClosed` |
