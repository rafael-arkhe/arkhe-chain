# M1-A Normative Invariants Catalog v2.4.0-draft

- **Documento:** `INVARIANTS.md`
- **Versão:** `v2.4.0-draft`
- **Especificação Pareada:** `M1-A BeliefState Core Contract v2.4.0-draft` / `Architecture & Trust Boundary Contract v0.2-draft`
- **Status:** `NOT_FROZEN` | `NOT_IMPLEMENTED` | `Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION`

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
| `M1A-I4` | **Atomicidade da Âncora** | A âncora em disco representa sempre um estado consistente completo (`temp -> fsync -> rename -> dir fsync`), nunca escrita parcial. |
| `M1A-I5` | **Projeção Pura Determinística** | Reaplicar a mesma sequência de entradas `1..=N` a partir do estado inicial vazio produz o mesmo `BeliefState` e `state_root` bit a bit. |
| `M1A-I6` | **Verificação Integral `1..=N` e `TrustedAnchorCursor`** | A recuperação verifica toda a cadeia `1..=N` antes de emitir `TrustedAnchorCursor` e valida qualquer checkpoint contra o estado recalculado. |
| `M1A-I7` | **Fronteiras de Tamanho e Caminho** | Entradas acima dos tetos normativos ou caminhos contendo symlinks/`..` são rejeitados antes de qualquer mutação. |
| `M1A-I8` | **Taxonomia de Erros sem Supressão** | Nenhum erro fatal é convertido silenciosamente em sucesso, valor padrão ou estado degradado. |

---

## 3. Invariantes da Política Raiz M0 (`M0-I1` a `M0-I6`)

| ID | Invariante | Definição Normativa |
| --- | --- | --- |
| `M0-I1` | **Raiz de Política Imutável** | `policy_root` é fixado na inicialização e verificado em toda transação e recuperação. |
| `M0-I2` | **Autenticidade de Origem** | Somente origens explicitamente autorizadas em `PolicyRoot` podem propor mutações de crença. |
| `M0-I3` | **Negação por Padrão** | Qualquer operação, origem ou domínio não listado explicitamente em `PolicyRoot` é negado (`Deny`). |
| `M0-I4` | **Vinculação ao Hash de Log** | Cada entrada do log registra o `policy_root` sob o qual foi admitida. |
| `M0-I5` | **Limites de Escopo M0** | Cotas de tamanho de payload e operações por transação definidas em `M0` são aplicadas antes do WAL. |
| `M0-I6` | **Zero Bypass de Política** | Nenhuma rota de recuperação, checkpoint ou release pode contornar a verificação `M0`. |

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
