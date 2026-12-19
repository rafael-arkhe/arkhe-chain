# M1-A BeliefState Core Contract v2.4.0-draft

- **Documento:** `SPECIFICATION.md`
- **Versão:** `v2.4.0-draft`
- **Matriz de Homologação:** `M1-A HOMOLOGATION MASTER MATRIX v1.3-draft`
- **Fase Atual (HOLD):** Fase 0/1 pré-freeze (`Auditoria v1.2-draft` -> `REVISION REQUIRED` -> alvo `v1.3-draft`; HOLD obrigatório antes das Fases 2–5)
- **Status do Contrato:** `NOT_FROZEN` (`SPECIFICATION_REVIEWED`)
- **Status da Implementação:** `NOT_IMPLEMENTED`
- **Vetores Criptográficos:** `POST_FREEZE_VECTOR_PENDING`
- **RATTLE / AnTT:** `RATTLE / AnTT NOT_RUN`
- **Portões Subsequentes:** `M1-B / M5: CLOSED`
- **Alegação Empírica:** `EMPIRICAL AGI: NOT_DEMONSTRATED`
- **Reprodução Independente:** `Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION`

---

## 1. Propósito e Escopo Normativo

Este documento especifica o núcleo determinístico `M1-A BeliefState` do pacote isolado `rattle-agi-m1a/`. Seu objetivo é definir, com semântica **fail-closed**, a máquina de estados de crenças auditáveis, os tipos canônicos, as garantias de atomicidade e durabilidade, a política raiz `M0` e a resolução completa dos bloqueadores críticos (`P0-01`..`P0-07` e os 7 fechamentos de auditoria `P0-10`..`P0-16`) e requisitos estruturais (`P1-01`..`P1-25`) exigidos para a homologação `v1.3-draft`.

Nenhuma implementação de domínio é declarada concluída nas Fases 0–1 (`NOT_IMPLEMENTED`, **HOLD obrigatório antes das Fases 2–5**).

### 1.1 Disciplina Epistêmica de Status (`P0-10`)

Ficam estritamente separados os três rótulos de validação:
1. `SPECIFICATION_REVIEWED` — artefato documental/contratual revisado em Fase 0/1 sem execução de domínio.
2. `VERIFIED` — **exclusivo** para itens com evidência executável reproduzida; **terminantemente proibido** enquanto `Execution Status = NOT_RUN`.
3. `INDEPENDENTLY_REPRODUCED` — reprodução independente externa fora do ambiente de autoria (Portão 8.3).

| Item Auditado | Execution Status | Status Atual | Restrição `P0-10` |
| --- | --- | --- | --- |
| `P0-2` | `NOT_RUN` | `SPECIFICATION_REVIEWED` | Nunca marcar como `VERIFIED` enquanto `Execution Status = NOT_RUN` |
| `P0-3` | `NOT_RUN` | `SPECIFICATION_REVIEWED` | Nunca marcar como `VERIFIED` enquanto `Execution Status = NOT_RUN` |
| `Portão 7` | `NOT_RUN` | `SPECIFICATION_REVIEWED` | Nunca marcar como `VERIFIED` enquanto `Execution Status = NOT_RUN` |
| `P0-CRYPTO-01` | `NOT_RUN` | `SPECIFICATION_REVIEWED` | Nunca marcar como `VERIFIED` enquanto `Execution Status = NOT_RUN` |

---

## 2. Resolução Normativa dos Bloqueadores Críticos (`P0-01`..`P0-07` e `P0-10`..`P0-16`)

| ID | Problema Crítico | Resolução Normativa Obrigatória | Invariantes | Documentos Relacionados |
| --- | --- | --- | --- | --- |
| `P0-01` | Concorrência de escrita sem exclusividade | Todo escritor deve adquirir `exclusive_write_lock` antes de mutar WAL, log ou âncora; segunda instância falha fechado (`LockContention`). | `TX-I1`, `ARC-08` | `COMMIT_PROTOCOL.md`, `THREAT_MODEL.md` |
| `P0-02` | Substituição não atômica da âncora | Atualização da âncora exige ponto de linearização único (`write temp -> fsync(temp) -> rename(temp, commit.anchor) -> fsync(dir)`). | `M1A-I4`, `TX-I4` | `COMMIT_PROTOCOL.md`, `TRUST_BOUNDARIES.md` |
| `P0-03` | Recuperação parcial ou confiança cega em checkpoint | A recuperação pós-crash verifica integralmente o prefixo `1..=N` do log e reconstrói `TrustedAnchorCursor` antes de aceitar novas operações. | `M1A-I2`, `M1A-I6` | `RECOVERY_PROTOCOL.md` |
| `P0-04` | Ataques de symlink, path traversal e TOCTOU | Todas as operações de caminho em `m1a-store` rejeitam symlinks (`O_NOFOLLOW`), escapamentos `..` e divergências de inode/dispositivo sob a raiz canônica. | `ARC-07`, `M1A-I7` | `TRUST_BOUNDARIES.md`, `THREAT_MODEL.md` |
| `P0-05` | Replay de WAL, frames órfãos e liberação de TX confirmada | Cada frame do WAL encadeia `wal_seq` monotônico e `prev_frame_tag` SHA-256; `used_release_ids` bloqueia replay e `CannotReleaseCommittedTx` impede liberação de transação já confirmada. | `WAL-I1..WAL-I8` | `WAL_SPEC.md`, `THREAT_MODEL.md` |
| `P0-06` | Serialização ambígua / não determinística | Todo objeto hasheado ou persistido em JSON segue estritamente o perfil ACJP (sem floats, chaves ordenadas, UTF-8 NFC, sem chaves duplicadas). | `M1A-I3`, `ARC-04` | `ACJP_SPEC.md`, `HASH_PREIMAGES.md` |
| `P0-07` | Fallback silencioso em corrupção ou divergência | Qualquer erro de hash, assinatura/política M0, cadeia WAL, ACJP ou I/O transiciona a instância para `HaltedFailClosed` sem degradação silenciosa. | `M1A-I1`, `M1A-I8` | `INVARIANTS.md`, `RECOVERY_PROTOCOL.md` |
| `P0-10` | Mistura entre revisão documental e verificação executável | Separar explicitamente `SPECIFICATION_REVIEWED` vs `VERIFIED` (somente com evidência executável) vs `INDEPENDENTLY_REPRODUCED`. **Nunca** marcar `P0-2`, `P0-3`, `Portão 7` ou `P0-CRYPTO-01` como `VERIFIED` enquanto `Execution Status = NOT_RUN`. | `ARC-10`, `M1A-I8` | `README.md`, `TEST_MATRIX.md` |
| `P0-11` | Independência de quórum autodeclarada ou ambígua | Exigir derivação autenticada de `M0` no epoch normativo cobrindo as 6 dimensões obrigatórias: **identidade**, **organização**, **operador administrativo**, **infraestrutura**, **autoridade de emissão de chave** e **domínio de controle** — rejeitando (fail-closed) qualquer ausência, autodeclaração não autenticada ou ambiguidade. | `M0-I2`, `M0-I7` | `TRUST_BOUNDARIES.md`, `THREAT_MODEL.md`, `INVARIANTS.md` |
| `P0-12` | Revogação de witness baseada em relógio autodeclarado | Revogação de witness deve usar `anchor_authority_epoch` (campo normativo de época) resolvido contra `M0` histórico — **nunca** `sig.timestamp` autodeclarado nem relógio local de parede. | `M0-I8`, `M1A-I3` | `TRUST_BOUNDARIES.md`, `RECOVERY_PROTOCOL.md`, `HASH_PREIMAGES.md` |
| `P0-13` | Equivocação de witness e ausência de regra de fork | Política explícita de não-equivocação de witnesses (assinatura de duas âncoras conflitantes no mesmo `seq` gera `WitnessEquivocation` e invalidação/evidência) e regra determinística de resolução global/fork: se mais de uma âncora conflitante no mesmo `seq` permanecer admissível após validação `M0` e `1..=N`, transicionar fail-closed para `HaltedFailClosed` (`ForkDetected`) sem heurística de ordem de chegada ou relógio. | `M0-I9`, `M1A-I1`, `M1A-I2` | `COMMIT_PROTOCOL.md`, `RECOVERY_PROTOCOL.md`, `THREAT_MODEL.md` |
| `P0-14` | Múltiplos pontos de linearização e ambiguidade pré-`fsync(dir)` | Estabelecer ponto de linearização único (`write temp -> fsync(temp) -> rename(temp, commit.anchor) -> fsync(dir)`), tratar `anchor_history.log` estritamente como materialização recuperável pós-linearização, e especificar a máquina de recuperação cobrindo ambos os estados possíveis após crash pré-`fsync(dir)` (Estado A: `rename` não persistido; Estado B: `rename` persistido). | `M1A-I4`, `TX-I4` | `COMMIT_PROTOCOL.md`, `RECOVERY_PROTOCOL.md`, `INVARIANTS.md` |
| `P0-15` | Promoção implícita de eventos órfãos em `events.log` | Proibir promoção implícita de evento órfão em `events.log` (`EVENT_SYNCED` sem âncora durável em `commit.anchor`); distinguir formalmente último evento comprometido (`last_committed_seq`) vs último frame válido (`last_valid_frame_seq`). | `M1A-I4`, `M1A-I6`, `WAL-I3` | `COMMIT_PROTOCOL.md`, `RECOVERY_PROTOCOL.md`, `WAL_SPEC.md` |
| `P0-16` | Rastreabilidade incompleta, ausência de `T-CRASH-01..09` e rótulos sem `-draft` | Incluir em `INVARIANTS.md` e `TEST_MATRIX.md` a matriz `Invariante × Evento × Pré-condição × Transição × Pós-condição × Teste+ × Teste- × Falha × Recovery`; integrar `T-CRASH-01` a `T-CRASH-09` ao inventário `T-001..T-164`; preservar o sufixo `-draft` em todos os títulos/nomes/versões pré-freeze (`v2.4.0-draft`, `v0.2-draft`, `v1.3-draft`), sem declarar `FROZEN` ou `VERIFIED`. | `ARC-10`, `M1A-I6` | `INVARIANTS.md`, `TEST_MATRIX.md`, `README.md` |

---

## 3. Resolução Normativa dos Requisitos Estruturais (`P1-01`..`P1-25`)

| ID | Requisito | Resolução Normativa Obrigatória | Invariantes |
| --- | --- | --- | --- |
| `P1-01` | Separação de domínio criptográfica | Todo digest SHA-256 usa prefixo de domínio exclusivo `ARKHE-M1A-v2.4:<domínio>:` com campos prefixados por tamanho (`u64` big-endian). | `M1A-I3`, `ARC-04` |
| `P1-02` | Pureza absoluta da projeção | `m1a-projection` é função pura determinística sem qualquer dependência de I/O, relógio de parede ou entropia (`ARC-03`). | `ARC-03`, `M1A-I5` |
| `P1-03` | Imutabilidade da política raiz M0 | A raiz de política `M0` (`PolicyRoot`) é fixada por digest imutável; mutações não autorizadas são rejeitadas fail-closed. | `M0-I1..M0-I6` |
| `P1-04` | Vínculo criptográfico de checkpoint | Todo `CheckpointRecord` vincula `anchor_seq`, `log_head_digest`, `state_root_digest` e `policy_root_digest`. | `M1A-I6`, `ARC-09` |
| `P1-05` | Proteção anti-rollback de âncora e WAL | `anchor_seq` e `wal_seq` são estritamente monotônicos; regressões de sequência acionam erro `RollbackDetected`. | `M1A-I2`, `WAL-I1` |
| `P1-06` | Limites rígidos de tamanho de frame e payload | Frames WAL e entradas de crença obedecem tetos explícitos (`MAX_FRAME_BYTES`, `MAX_BELIEF_KEY_BYTES`, `MAX_BELIEF_VALUE_BYTES`). | `WAL-I6`, `M1A-I7` |
| `P1-07` | Taxonomia determinística de erros | `M1aError` distingue erros de validação, política M0, WAL, store, projeção, checkpoint, ACJP e corrupção fatal. | `M1A-I8` |
| `P1-08` | Fixação estrita de versão de esquema | Versão de esquema (`schema_version = "m1a.v2.4"`) obrigatória em âncoras, checkpoints e frames WAL; versões desconhecidas falham fechado. | `M1A-I3`, `WAL-I7` |
| `P1-09` | Prevenção de replay por `release_id` | `used_release_ids` persiste todos os `ReleaseId` consumidos e rejeita qualquer reuso com `DuplicateReleaseId`. | `WAL-I4`, `WAL-I5` |
| `P1-10` | Transições atômicas `Prepare -> Commit / Abort` | Nenhuma mutação se torna visível antes do commit durável; `Abort` descarta o delta sem alterar `BeliefState`. | `TX-I2`, `TX-I3`, `TX-I5` |
| `P1-11` | Semântica canônica de revisão de crenças | Operações sobre `BeliefState` (`Assert`, `Revise`, `Retract`) exigem monotonicidade de `revision` por `BeliefId`. | `M1A-I5` |
| `P1-12` | Detecção determinística de conflitos | Conflito de `expected_revision` ou violação de pré-condição aborta a transação sem efeito colateral. | `TX-I3`, `M1A-I5` |
| `P1-13` | Desempate determinístico | Estruturas ordenadas usam `BTreeMap`/`BTreeSet` (jamais `HashMap` com ordem dependente de semente aleatória). | `M1A-I5`, `ARC-03` |
| `P1-14` | Isolamento de leitura por snapshot | Leitores observam apenas o estado confirmado em `TrustedAnchorCursor`, nunca frames `Prepare` pendentes. | `TX-I6`, `M1A-I4` |
| `P1-15` | Emissão de metadados de auditoria sem efeito colateral | A projeção retorna apenas o novo estado e o digest canônico; persistência e auditoria ficam exclusivamente fora de `m1a-projection`. | `ARC-03`, `ARC-05` |
| `P1-16` | Exclusão de tempo de parede do hash de consenso | Timestamps de relógio do sistema (`sig.timestamp` ou relógio local) não entram em `belief_state_root`, `log_entry_hash` nem em decisões de revogação. | `M1A-I3`, `M1A-I5`, `M0-I8` |
| `P1-17` | Etiquetagem epistêmica honesta de portões | Documentos e relatórios preservam explicitamente `NOT_FROZEN`, `NOT_IMPLEMENTED`, `POST_FREEZE_VECTOR_PENDING` e `Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION`. | `ARC-10` |
| `P1-18` | Contrato de reprodução independente | A homologação final exige reprodução por terceiro independente fora do ambiente de autoria (`INDEPENDENTLY_REPRODUCED`); autoassinatura é proibida. | `ARC-10` |
| `P1-19` | Preservação estrita do sufixo `-draft` pré-freeze | Todos os títulos, nomes e versões de artefatos pré-freeze mantêm `-draft` (`v2.4.0-draft`, `v0.2-draft`, `v1.3-draft`), sem declarar `FROZEN` ou `VERIFIED` em itens `NOT_RUN`. | `ARC-10` |
| `P1-20` | `anchor_history.log` como materialização recuperável | `anchor_history.log` é mantido estritamente pós-linearização de `commit.anchor` e reconstruído deterministicamente em caso de divergência ou truncamento após crash. | `M1A-I4`, `TX-I4` |
| `P1-21` | Distinção formal de cursores de log | Protocolos e recuperação separam formalmente `last_committed_seq` (respaldado por `commit.anchor`) de `last_valid_frame_seq` (último frame íntegro em `events.log`). | `M1A-I4`, `M1A-I6` |
| `P1-22` | Matriz de rastreabilidade de 9 colunas | `INVARIANTS.md` e `TEST_MATRIX.md` publicam a matriz `Invariante × Evento × Pré-condição × Transição × Pós-condição × Teste+ × Teste- × Falha × Recovery`. | `ARC-10`, `M1A-I6` |
| `P1-23` | Integração explícita de `T-CRASH-01`..`T-CRASH-09` | A subsuíte de crash `T-CRASH-01..09` é integrada ao inventário `T-001..T-164` cobrindo todas as fronteiras de `fsync`, `rename`, `commit.anchor`, `events.log` e `anchor_history.log`. | `M1A-I4`, `M1A-I6` |
| `P1-24` | Evidência auditável de não-equivocação e fork | Qualquer par conflitante no mesmo `seq` produz prova verificável de `WitnessEquivocation` / `ForkDetected` e transição fail-closed sem desempate arbitrário. | `M0-I9`, `M1A-I1` |
| `P1-25` | Resolução offline de `M0` histórico por época | `anchor_authority_epoch` referencia snapshot histórico autenticado de `M0` contendo os 6 atributos de independência de quórum e o estado de revogação de cada witness. | `M0-I7`, `M0-I8` |

---

## 4. Tipos Canônicos do Núcleo (`m1a-types`)

- `Digest32([u8; 32])`: resumo SHA-256 em 32 bytes (representação textual ACJP em 64 caracteres hexadecimais minúsculos).
- `LogSeq(u64)`: sequência estritamente monotônica do log canônico (`1..=N`; `0` representa estado vazio inicial).
- `WalSeq(u64)`: sequência estritamente monotônica dos frames no WAL (`1..=M`).
- `TxId(u64)`: identificador monotônico de transação ativa.
- `ReleaseId(String)`: identificador único não vazio (ASCII imprimível, máximo 128 bytes) para controle anti-replay de liberação.
- `BeliefId(String)`: identificador canônico de crença (UTF-8 NFC, não vazio, máximo 256 bytes).
- `BeliefRevision(u64)`: número de revisão monotônico por `BeliefId`.
- `BeliefOperation`: `Assert { id, payload_acjp }`, `Revise { id, expected_revision, payload_acjp }`, `Retract { id, expected_revision }`.
- `BeliefState`: mapa ordenado (`BTreeMap<BeliefId, BeliefRecord>`) com `last_log_seq: LogSeq` e `state_root: Digest32`.
- `AnchorRecord` (persistido atomicamente em `commit.anchor`): contém `schema_version`, `anchor_seq: LogSeq`, `wal_seq: WalSeq`, `anchor_authority_epoch: u64`, `log_head_digest: Digest32`, `state_root: Digest32`, `policy_root: Digest32` e `anchor_digest: Digest32`.
- `TrustedAnchorCursor`: cursor verificado em memória após validação integral `1..=N` na recuperação, distinguindo formalmente `last_committed_seq` (comprometido em `commit.anchor`) de `last_valid_frame_seq` (último frame íntegro em `events.log`).
- `PolicyRoot`: configuração raiz `M0` por época normativa (`anchor_authority_epoch`) com conjunto de origens autorizadas, atributos autenticados de independência de quórum (identidade, organização, operador administrativo, infraestrutura, autoridade de emissão de chave, domínio de controle), tabela histórica de revogação de witnesses, limites e `policy_digest: Digest32`.
- `CheckpointRecord`: snapshot determinístico contendo `anchor_seq`, `log_head_digest`, `state_root`, `policy_root`, `canonical_state_acjp` e `checkpoint_digest`.

---

## 5. Máquina de Estados e Semântica Fail-Closed

```text
Init
  └─► Recovering (verifica prefixo integral 1..=N + âncora + WAL)
        ├─► [OK] Ready (TrustedAnchorCursor válido)
        │     └─► TxOpen (exclusive_write_lock adquirido)
        │           ├─► TxPrepared (WAL Prepare + fsync)
        │           │     ├─► Committed (commit.anchor atômico + fsync(dir) + anchor_history.log) ─► Ready
        │           │     └─► Aborted (WAL Abort + fsync) ────────────────────────────────────────► Ready
        │           └─► Aborted (falha de validação pré-WAL) ─────────────────► Ready
        └─► [ERRO FATAL] HaltedFailClosed (nenhuma escrita ou leitura confiável permitida)
```

### Regras Fail-Closed Obrigatórias
1. Qualquer divergência de digest, sequência fora de ordem, falha de `fsync`, detecção de symlink/TOCTOU, violação de política `M0` ou erro ACJP em artefato persistido **deve** abortar a operação e transicionar para `HaltedFailClosed`.
2. Em `HaltedFailClosed`, toda chamada subsequente de escrita ou avanço de cursor retorna `Err(M1aError::HaltedFailClosed)` sem mutar disco ou estado.
3. Nenhuma função de produção pode suprimir erros com `unwrap_or_default()` ou ignorar falhas de persistência.
