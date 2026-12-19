# M1-A Normative Invariants Catalog v2.4.0-draft

- **Documento:** `INVARIANTS.md`
- **Versão:** `v2.4.0-draft`
- **Especificação Pareada:** `M1-A BeliefState Core Contract v2.4.0-draft` / `Architecture & Trust Boundary Contract v0.2-draft` / `M1-A HOMOLOGATION MASTER MATRIX v1.3-draft`
- **Status:** `NOT_FROZEN` | `SPECIFICATION_REVIEWED` | `NOT_IMPLEMENTED` | `Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION`

---

## 1. Invariantes Arquiteturais (`ARC-01` a `ARC-10`)

| ID | Invariante | Definição Normativa |
| --- | --- | --- |
| `ARC-01` | **DAG Fechado e Acíclico** | O workspace `rattle-agi-m1a/` possui exatamente 9 crates formando um grafo direcionado acíclico sem arestas reversas nem dependências fora do conjunto declarado em `ARCHITECTURE.md`. |
| `ARC-02` | **Isolamento do Workspace** | `rattle-agi-m1a/Cargo.toml` é independente do workspace raiz de `arkhe-chain`, sem duplicar crates existentes e listado em `workspace.exclude`. |
| `ARC-03` | **Pureza Zero-I/O de `m1a-projection`** | `m1a-projection` não possui dependências de I/O (`std::fs`, `std::net`, `std::process`, `tokio`, `tempfile`, etc.) nem acesso a relógio ou entropia. |
| `ARC-04` | **Centralização Criptográfica e ACJP** | Toda computação de pré-imagem SHA-256 e canonicalização ACJP passa por `m1a-crypto`. |
| `ARC-05` | **Separação Validação vs Persistência** | `m1a-validation` nunca acessa `m1a-store`, `m1a-tx`, `m1a-checkpoint` ou `m1a-log`. |
| `ARC-06` | **Camada de Tipos sem Dependências Internas** | `m1a-types` não depende de nenhum outro crate do workspace. |
| `ARC-07` | **Encapsulamento Seguro de Armazenamento** | Toda operação de sistema de arquivos é concentrada em `m1a-store` com defesa anti-symlink e anti-TOCTOU. |
| `ARC-08` | **Serialização de Escritores** | Toda mutação persistida ocorre sob `exclusive_write_lock` gerenciado por `m1a-store` e orquestrado por `m1a-log`. |
| `ARC-09` | **Checkpoint Não-Autoritativo** | `m1a-checkpoint` depende apenas de `m1a-types`, `m1a-crypto`, `m1a-projection` e `m1a-store`, nunca substituindo a verificação integral `1..=N` de `m1a-log`. |
| `ARC-10` | **Honestidade Epistêmica e Anti-Autoassinatura** | Documentos, matrizes e relatórios preservam os vereditos honestos de portão (`NOT_FROZEN`, `NOT_IMPLEMENTED`, `POST_FREEZE_VECTOR_PENDING`, `RATTLE / AnTT NOT_RUN`, `M1-B / M5: CLOSED`, `EMPIRICAL AGI: NOT_DEMONSTRATED`, `Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION`). |

---

## 2. Invariantes do Núcleo M1-A (`M1A-I1` a `M1A-I8`)

| ID | Invariante | Definição Normativa |
| --- | --- | --- |
| `M1A-I1` | **Fail-Closed Universal** | Qualquer violação de integridade, política, esquema ou I/O impede avanço de estado e aciona `HaltedFailClosed`. |
| `M1A-I2` | **Monotonicidade Estrita de Sequência** | `LogSeq` e `anchor_seq` avançam estritamente em passo `+1` (`1..=N`) sem lacunas nem rollback. |
| `M1A-I3` | **Determinismo Canônico de Digests** | Mesma entrada lógica produz exatamente os mesmos bytes ACJP e o mesmo SHA-256 com separação de domínio em qualquer plataforma. |
| `M1A-I4` | **Ponto de Linearização Único e Atomicidade da Âncora (`P0-14`)** | A âncora em disco representa sempre um estado consistente completo via ponto de linearização único (`write temp -> fsync(temp) -> rename(temp, commit.anchor) -> fsync(dir)`); `anchor_history.log` é estritamente materialização recuperável pós-linearização. |
| `M1A-I5` | **Projeção Pura Determinística** | Reaplicar a mesma sequência de entradas `1..=N` a partir do estado inicial vazio produz o mesmo `BeliefState` e `state_root` bit a bit. |
| `M1A-I6` | **Verificação Integral `1..=N`, `TrustedAnchorCursor` e Não-Promoção de Órfãos (`P0-15`)** | A recuperação verifica toda a cadeia `1..=N` até `last_committed_seq`, distingue formalmente `last_committed_seq` de `last_valid_frame_seq` em `events.log`, proíbe promoção implícita de eventos órfãos (`EVENT_SYNCED` sem âncora) e valida qualquer checkpoint contra o estado recalculado. |
| `M1A-I7` | **Fronteiras de Tamanho e Caminho** | Entradas acima dos tetos normativos ou caminhos contendo symlinks/`..` são rejeitados antes de qualquer mutação. |
| `M1A-I8` | **Taxonomia de Erros sem Supressão** | Nenhum erro fatal é convertido silenciosamente em sucesso, valor padrão ou estado degradado. |

---

## 3. Invariantes da Política Raiz M0 (`M0-I1` a `M0-I9`)

| ID | Invariante | Definição Normativa |
| --- | --- | --- |
| `M0-I1` | **Raiz de Política Imutável** | `policy_root` é fixado na inicialização e verificado em toda transação e recuperação. |
| `M0-I2` | **Autenticidade de Origem** | Somente origens explicitamente autorizadas em `PolicyRoot` podem propor mutações de crença. |
| `M0-I3` | **Negação por Padrão** | Qualquer operação, origem ou domínio não listado explicitamente em `PolicyRoot` é negado (`Deny`). |
| `M0-I4` | **Vinculação ao Hash de Log** | Cada entrada do log registra o `policy_root` sob o qual foi admitida. |
| `M0-I5` | **Limites de Escopo M0** | Cotas de tamanho de payload e operações por transação definidas em `M0` são aplicadas antes do WAL. |
| `M0-I6` | **Zero Bypass de Política** | Nenhuma rota de recuperação, checkpoint ou release pode contornar a verificação `M0`. |
| `M0-I7` | **Independência de Quórum Autenticada via M0 (`P0-11`)** | Todo quórum de witnesses exige derivação autenticada de `M0` no epoch normativo cobrindo as 6 dimensões (identidade, organização, operador administrativo, infraestrutura, autoridade de emissão de chave, domínio de controle); ausência ou ambiguidade falha fechado. |
| `M0-I8` | **Revogação via `anchor_authority_epoch` sem `sig.timestamp` (`P0-12`)** | A elegibilidade/revogação de witness é decidida exclusivamente via `anchor_authority_epoch` resolvido em `M0` histórico — nunca via `sig.timestamp` autodeclarado ou relógio local. |
| `M0-I9` | **Não-Equivocação e Resolução Determinística de Fork (`P0-13`)** | Witness que assina duas âncoras conflitantes no mesmo `seq` incorre em `WitnessEquivocation`; múltiplas âncoras conflitantes admissíveis no mesmo `seq` acionam `HaltedFailClosed` (`ForkDetected`) sem desempate heurístico. |

---

## 4. Invariantes do WAL (`WAL-I1` a `WAL-I8`)

| ID | Invariante | Definição Normativa |
| --- | --- | --- |
| `WAL-I1` | **Monotonicidade de `wal_seq`** | `wal_seq` inicia em `1` e incrementa exatamente `+1` por frame gravado. |
| `WAL-I2` | **Encadeamento `prev_frame_tag`** | Todo frame `k > 1` referencia o `frame_tag` SHA-256 exato do frame `k - 1` (e o frame `1` referencia `GENESIS_WAL_TAG`). |
| `WAL-I3` | **Integridade de Frame e Cauda Rasgada** | Corrupção no interior da cadeia falha fechado; cauda rasgada no último frame não confirmado é diagnosticada de forma determinística na recuperação. |
| `WAL-I4` | **Conjunto Monotônico `used_release_ids`** | Todo `ReleaseId` utilizado é registrado e persistido; qualquer tentativa de reuso falha com `DuplicateReleaseId`. |
| `WAL-I5` | **Regra `CannotReleaseCommittedTx`** | Uma transação já confirmada (`Commit`) jamais pode ser liberada (`Release`) ou revertida; tentativa retorna `CannotReleaseCommittedTx`. |
| `WAL-I6` | **Limite de Tamanho de Frame** | Nenhum frame pode exceder `MAX_FRAME_BYTES` nem possuir comprimento zero. |
| `WAL-I7` | **Versão Canônica de Frame** | Cada frame carrega `schema_version` válido; versão incompatível falha fechado. |
| `WAL-I8` | **Barreira `fsync` Antes de Confirmação** | Nenhum frame `Prepare` ou `Commit` é considerado durável antes da conclusão bem-sucedida de `fsync`. |

---

## 5. Invariantes de Transação (`TX-I1` a `TX-I6`)

| ID | Invariante | Definição Normativa |
| --- | --- | --- |
| `TX-I1` | **Exclusividade de Escritor** | Apenas uma transação ativa por vez sob `exclusive_write_lock`. |
| `TX-I2` | **Atomicidade Tudo-ou-Nada** | Uma transação ou aplica todas as suas operações atomicamente ou não aplica nenhuma. |
| `TX-I3` | **Isolamento de Falha Pré-Commit** | Erro de validação, conflito de revisão ou `Abort` mantém o `BeliefState` anterior intacto. |
| `TX-I4` | **Ordem Estrita WAL -> Âncora** | O frame `Commit` no WAL com `fsync` precede obrigatoriamente a substituição atômica da âncora. |
| `TX-I5` | **Irreversibilidade Pós-Commit** | Após `Commit` durável, a transação é imutável (`CannotReleaseCommittedTx`) e visível na recuperação. |
| `TX-I6` | **Isolamento de Leitura Confirmada** | Leituras só enxergam o estado apontado por `TrustedAnchorCursor`, nunca transações `TxOpen` ou `TxPrepared`. |

---

## 6. Matriz Completa (`P0-16`, `P1-22`): `Invariante × Evento × Pré-condição × Transição × Pós-condição × Teste+ × Teste- × Falha × Recovery`

| Invariante | Evento | Pré-condição | Transição | Pós-condição | Teste+ | Teste- | Falha | Recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `ARC-01` | Verificação de manifesto/DAG | Workspace `rattle-agi-m1a/` com 9 crates | Ordenação topológica de Kahn sobre `Cargo.toml` | DAG fechado e acíclico comprovado (`9/9`) | `T-013` | `T-014` | Ciclo ou aresta fora do DAG | Corrigir `Cargo.toml` e reexecutar teste consumidor |
| `ARC-03` | Projeção de `LogEntry` | `m1a-projection` `#![no_std]` zero I/O | `(BeliefState, LogEntry) -> Result<BeliefState, M1aError>` | `state_root` determinístico sem efeito colateral | `T-016`, `T-113` | `T-017`, `T-120` | Dependência de I/O ou relógio | Remover I/O e revalidar pureza |
| `ARC-10` | Auditoria de portões (`P0-10`, `P0-16`) | Artefatos pré-freeze com sufixo `-draft` | Verificar `SPECIFICATION_REVIEWED` vs `VERIFIED` vs `INDEPENDENTLY_REPRODUCED` | Nenhum item `NOT_RUN` (`P0-2`, `P0-3`, `Portão 7`, `P0-CRYPTO-01`) marcado `VERIFIED` | `T-001`, `T-012` | `T-163` | Promoção prematura `VERIFIED`/`FROZEN` | Rebaixar para `SPECIFICATION_REVIEWED` / `NOT_FROZEN` |
| `M0-I7` | Validação de quórum (`P0-11`) | `M0` histórico disponível no epoch normativo | Derivar 6 dimensões (identidade, organização, operador administrativo, infraestrutura, autoridade de emissão de chave, domínio de controle) | Quórum independente autenticado | `T-053`, `T-055` | `T-056`, `T-152` | Dimensão ausente, autodeclarada ou ambígua | Rejeição fail-closed (`PolicyViolation`) sem mutar disco |
| `M0-I8` | Verificação de revogação (`P0-12`) | `anchor_authority_epoch` presente em `commit.anchor` | Resolver status de revogação no `M0` histórico da época | Assinatura aceita somente se não revogada no epoch | `T-054`, `T-059` | `T-062`, `T-152` | Uso de `sig.timestamp` ou witness revogado | Rejeição fail-closed (`PolicyViolation`) |
| `M0-I9` | Admissão / recuperação de âncora (`P0-13`) | Conjunto de âncoras candidatas no mesmo `seq` | Detectar `WitnessEquivocation` e aplicar resolução determinística de fork | Única âncora válida ou `HaltedFailClosed` (`ForkDetected`) | `T-134` | `T-149`, `T-CRASH-09` | Duas âncoras válidas conflitantes no mesmo `seq` | `HaltedFailClosed` com evidência de equivocação |
| `M1A-I4` | Commit atômico (`P0-14`) | `exclusive_write_lock` ativo + `events.log` gravado | `write temp -> fsync(temp) -> rename(temp, commit.anchor) -> fsync(dir)` -> materializar `anchor_history.log` | `commit.anchor` aponta atomicamente para `N` ou `N+1` | `T-074`, `T-076`, `T-CRASH-05` | `T-075`, `T-CRASH-04`, `T-CRASH-06` | Crash pré-`fsync(dir)` ou falha em `anchor_history.log` | Estado A (`N`, limpa `.tmp`) ou Estado B (`N+1` + `fsync(dir)` + reconstruir `anchor_history.log`) |
| `M1A-I6` | Recuperação pós-crash (`P0-15`) | `commit.anchor` em `N` e `events.log` com frame `N+1` (`EVENT_SYNCED`) | Distinguir `last_committed_seq = N` vs `last_valid_frame_seq = N+1` | `TrustedAnchorCursor` emitido estritamente em `N`; órfão não promovido | `T-127`, `T-128`, `T-CRASH-02` | `T-130`, `T-132`, `T-CRASH-03` | Promoção implícita de órfão ou truncamento `< N` | Manter `last_committed_seq = N` (ou `HaltedFailClosed` se `< N`) |
| `WAL-I4` | Emissão de `Release` | `used_release_ids` reconstruído na recuperação | Verificar ineditismo de `ReleaseId` e gravar frame + `fsync` | `ReleaseId` inserido em `used_release_ids` | `T-090` | `T-088`, `T-089`, `T-150` | Reuso de `ReleaseId` (`DuplicateReleaseId`) | Rejeitar sem gravar; em WAL corrompido -> `HaltedFailClosed` |
| `WAL-I5` | Tentativa de `Release`/`Abort` pós-`Commit` | `tx_id` já possui `Commit` durável no WAL | Verificar `committed_tx_ids` antes de emitir frame | `Commit` preservado imutavelmente | `T-098` | `T-091`, `T-092`, `T-093`, `T-151` | Tentativa de liberar TX confirmada (`CannotReleaseCommittedTx`) | Rejeitar chamada; no WAL histórico -> `HaltedFailClosed` |
| `TX-I1` | Abertura de transação | Store íntegro sem symlink (`ARC-07`) | Adquirir `exclusive_write_lock` | Apenas um escritor ativo | `T-067` | `T-065`, `T-066`, `T-156` | Contenção (`LockContention`) | Liberar lock em erro; segundo processo falha fechado |
