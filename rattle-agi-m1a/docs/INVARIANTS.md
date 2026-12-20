# M1-A Normative Invariants Catalog v2.4.0-draft

- **Documento:** `INVARIANTS.md`
- **Versão:** `v2.4.0-draft`
- **Especificação Pareada:** `M1-A BeliefState Core Contract v2.4.0-draft` / `Architecture & Trust Boundary Contract v0.2-draft` / `M1-A HOMOLOGATION MASTER MATRIX v1.3-draft`
- **Fase Atual (HOLD):** Fases 0–1 pré-freeze (HOLD obrigatório mantido antes das Fases 2–5; zero implementação de domínio nas crates)
- **Status do Contrato:** `NOT_FROZEN` (`SPECIFICATION_REVIEWED`)
- **Status da Implementação de Domínio:** `NOT_IMPLEMENTED`
- **Vetores Criptográficos:** `POST_FREEZE_VECTOR_PENDING`
- **RATTLE / AnTT:** `RATTLE / AnTT NOT_RUN`
- **Portões Subsequentes:** `M1-B / M5: CLOSED`
- **Alegação Empírica:** `EMPIRICAL AGI: NOT_DEMONSTRATED`
- **Reprodução Independente:** `Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION`

---

## 0. Disciplina Epistêmica e Taxonomia de 5 Estados (`P0-10`)

Este catálogo opera sob disciplina epistêmica estrita (`P0-10`), separando cinco estados normativos que **jamais** podem ser fundidos, promovidos por inferência documental ou autoassinados:

| Estado Normativo | Definição Epistêmica Obrigatória | Evidência Exigida | Proibição Explícita |
| --- | --- | --- | --- |
| `OPEN` | Requisito, invariante ou portão identificado, ainda sem rascunho normativo completo. | Registro em backlog ou matriz pré-freeze. | Não pode ser tratado como especificado nem implementado. |
| `SPECIFICATION_DRAFT` | Especificação normativa inicial em redação, sujeita a revisões estruturais pré-freeze. | Documento `-draft` em revisão inicial. | Não pode ser tratado como revisado, congelado ou verificado. |
| `SPECIFICATION_REVIEWED` | Contrato documental revisado em Fases 0–1 pré-freeze, com fechamentos de auditoria (`v1.3-draft`) e sem execução de código de domínio. | Revisão documental e guardrails mecânicos de contrato/DAG. | **Nunca** pode ser promovido a `VERIFIED` enquanto `Execution Status = NOT_RUN`. |
| `VERIFIED` | **Exclusivo** para itens com evidência executável reproduzida (build, testes determinísticos, vetores pós-freeze ou provas executadas sobre o artefato exato). | Logs, digests e saídas executáveis vinculadas ao commit/artefato exato. | **Terminantemente proibido** em itens sem execução efetiva, em documentação isolada ou por extrapolação de forecast. |
| `INDEPENDENTLY_REPRODUCED` | Evidência executável reproduzida de forma cega e independente por terceiro externo fora do ambiente de autoria (Portão 8.3 / `F6`). | Pacote reproduzível assinado por avaliador externo segregado. | Autoassinatura pelo autor ou por automação interna é proibida (`P1-18`). |

Regra `P0-10`: enquanto `Execution Status = NOT_RUN`, nenhum item (`P0-2`, `P0-3`, `Portão 7`, `P0-CRYPTO-01` ou portão equivalente) pode receber o rótulo `VERIFIED`.

### Vereditos Epistêmicos Honestos Preservados (`P0-10`, `ARC-10`)

Todos os artefatos pré-freeze desta homologação preservam integralmente os 7 vereditos honestos abaixo:

1. `NOT_FROZEN` — contratos em `v2.4.0-draft` / `v0.2-draft` / `v1.3-draft` sob HOLD de Fases 2–5.
2. `NOT_IMPLEMENTED` — nenhuma implementação normativa de domínio concluída nas 9 crates.
3. `RATTLE / AnTT NOT_RUN` — nenhuma execução formal de RATTLE ou AnTT realizada nesta fase.
4. `POST_FREEZE_VECTOR_PENDING` — pré-imagens definidas em `HASH_PREIMAGES.md`; vetores congelados pendentes.
5. `M1-B / M5: CLOSED` — portões subsequentes fechados até homologação integral e congelamento de M1-A.
6. `EMPIRICAL AGI: NOT_DEMONSTRATED` — nenhuma alegação empírica de AGI demonstrada ou validada neste escopo.
7. `Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION` — reprodução externa independente pendente (`P0-10`).

| Item / Portão | Execution Status | Status Normativo | Restrição `P0-10` |
| --- | --- | --- | --- |
| `P0-2` | `NOT_RUN` | `SPECIFICATION_REVIEWED` | Proibido declarar evidência executável enquanto `NOT_RUN` |
| `P0-3` | `NOT_RUN` | `SPECIFICATION_REVIEWED` | Proibido declarar evidência executável enquanto `NOT_RUN` |
| `Portão 7` | `NOT_RUN` | `SPECIFICATION_REVIEWED` | Proibido declarar evidência executável enquanto `NOT_RUN` |
| `P0-CRYPTO-01` | `NOT_RUN` | `SPECIFICATION_REVIEWED` | Proibido declarar evidência executável enquanto `NOT_RUN` |

---

## 1. Invariantes Globais de Governança e Declaração de AGI (`AGI-I1`–`AGI-I8`)

Os invariantes `AGI-I1` a `AGI-I8` vinculam formalmente as fases do observatório e validação `F0–F6` (`F0` Baseline, `F1` Contratos/Manifestos, `F2` Protocolo de Avaliação AGI, `F3` Pipeline de Candidatos, `F4` Observatório AVC/Forecasts, `F5` Governança Operacional, `F6` Assurance Independente) ao portão fail-closed `AGIValidationGate`. Nenhuma propriedade interna de M1-A ou aprovação de testes de software equivale a demonstração empírica de AGI.

| ID | Invariante | Vínculo `F0–F6` / `AGIValidationGate` | Definição Normativa Fail-Closed |
| --- | --- | --- | --- |
| `AGI-I1` | **Bloqueio de Declaração Global de AGI sem Replicação Externa (`AGIValidationGate`)** | `F0–F6` -> `AGIValidationGate` | Nenhuma declaração global ou pública de AGI é permitida sem evidência empírica externa replicada (`INDEPENDENTLY_REPRODUCED`) cobrindo todas as fases `F0–F6` e aprovada integralmente pelo `AGIValidationGate`. Testes unitários, benchmarks sintéticos ou autoavaliação interna **nunca** satisfazem `AGIValidationGate`; na ausência de qualquer evidência obrigatória, o veredito permanece `EMPIRICAL AGI: NOT_DEMONSTRATED`. |
| `AGI-I2` | **Separação Estrita dos 4 Papéis** | `F1`, `F2`, `F3`, `F5`, `F6` -> `AGIValidationGate` | Os quatro papéis de governança — `candidate_generator`, `independent_evaluator`, `promotion_governor` e `operational_executor` — são estritamente segregados em identidade, credenciais, processos e fronteiras de confiança. Nenhuma entidade pode acumular dois ou mais papéis na mesma cadeia de avaliação, promoção ou execução. |
| `AGI-I3` | **Proibição de Autoaprovação** | `F0–F6` -> `AGIValidationGate` | Nenhum gerador (`candidate_generator`), executor (`operational_executor`) ou autor pode avaliar, assinar, ratificar ou promover a própria execução, artefato ou alegação. Qualquer interseção de identidade entre proponente, avaliador e promotor falha fechado no `AGIValidationGate` e invalida o recibo de avaliação. |
| `AGI-I4` | **Autoridade Operacional Desabilitada por Padrão (`operational_authority_granted == false`)** | `F3`, `F5`, `F6` -> `AGIValidationGate` | Todo candidato, modelo ou agente inicia e permanece com `operational_authority_granted == false` por padrão. Ganho de métrica, conclusão de tarefa em `F2`/`F3` ou aprovação no `AGIValidationGate` **nunca** concede autoridade operacional automaticamente; qualquer permissão exige política raiz explícita (`M0`), envelope operacional ativo e decisão segregada de `F5`. |
| `AGI-I5` | **Baseline Congelado e Rollback Atômico** | `F0`, `F1`, `F3`, `F5`, `F6` -> `AGIValidationGate` | Todo candidato é avaliado exclusivamente contra um baseline congelado e identificável por digest imutável (`F0`/`F1`). Qualquer regressão, violação de envelope operacional ou falha de verificação em `F3`/`F5`/`F6` aciona rollback atômico verificável para o baseline congelado sem deixar estado parcial ou autoridade residual. |
| `AGI-I6` | **Invalidação Transitiva por Hash de Contrato/Manifesto** | `F1` -> `F2–F6` -> `AGIValidationGate` | Toda evidência, avaliação e veredito vincula-se criptograficamente ao hash exato do contrato e manifesto de experimento (`F1`: código, pesos/modelo, prompt, dataset, seed, runtime, avaliador e ambiente). Qualquer alteração em qualquer dependência invalida transitivamente todas as evidências e vereditos downstream em `F2–F6` até reexecução integral limpa. |
| `AGI-I7` | **Proibição de `ForecastRecord` como Evidência, Promoção ou Autoridade** | `F4` -> `F2`, `F3`, `F5`, `F6` -> `AGIValidationGate` | Registros de previsão condicional (`ForecastRecord`, emitidos em `F4` / AVC) são estritamente separados de medições empíricas e vereditos. É terminantemente proibido admitir `ForecastRecord` como evidência empírica em `F2`, critério de promoção de candidato em `F3`/`F6` (`AGIValidationGate`) ou justificativa para concessão de autoridade operacional em `F5`; toda tentativa falha fechado. |
| `AGI-I8` | **Oráculo Diferencial e Anti-Drift (Especificação × Contrato × Verificador Independente)** | `F0`, `F1`, `F2`, `F6` -> `AGIValidationGate` | A especificação normativa, os contratos/manifestos executáveis (`F1–F5`) e o verificador independente (`F6` / `AGIValidationGate`) devem manter equivalência verificável por oráculo diferencial fail-closed. Qualquer drift semântico, divergência de schema ou contradição entre especificação, contrato e verificador bloqueia promoção, congelamento e declaração de AGI. |

---

## 2. Invariantes Arquiteturais do Núcleo Epistêmico (`ARC-01`–`ARC-10`)

| ID | Invariante | Definição Normativa |
| --- | --- | --- |
| `ARC-01` | **DAG Fechado e Acíclico** | O workspace `rattle-agi-m1a/` possui exatamente 9 crates formando um grafo direcionado acíclico sem arestas reversas nem dependências fora do conjunto declarado em `ARCHITECTURE.md`. |
| `ARC-02` | **Isolamento do Workspace** | `rattle-agi-m1a/Cargo.toml` é independente do workspace raiz de `arkhe-chain`, sem duplicar crates existentes e listado em `workspace.exclude`. |
| `ARC-03` | **Pureza `#![no_std]` Zero-I/O de `m1a-projection`** | `m1a-projection` declara `#![no_std]`, não possui dependências de I/O (`std::fs`, `std::net`, `std::process`, `tokio`, `tempfile`, etc.) nem acesso a relógio ou entropia. |
| `ARC-04` | **Centralização Criptográfica e ACJP** | Toda computação de pré-imagem SHA-256 e canonicalização ACJP passa por `m1a-crypto`. |
| `ARC-05` | **Separação Validação vs Persistência** | `m1a-validation` nunca acessa `m1a-store`, `m1a-tx`, `m1a-checkpoint` ou `m1a-log`. |
| `ARC-06` | **Camada de Tipos sem Dependências Internas** | `m1a-types` não depende de nenhum outro crate do workspace. |
| `ARC-07` | **Encapsulamento Seguro de Armazenamento** | Toda operação de sistema de arquivos é concentrada em `m1a-store` com defesa anti-symlink e anti-TOCTOU. |
| `ARC-08` | **Serialização de Escritores** | Toda mutação persistida ocorre sob `exclusive_write_lock` gerenciado por `m1a-store` e orquestrado por `m1a-log`. |
| `ARC-09` | **Checkpoint Não-Autoritativo** | `m1a-checkpoint` depende apenas de `m1a-types`, `m1a-crypto`, `m1a-projection` e `m1a-store`, nunca substituindo a verificação integral `1..=N` de `m1a-log`. |
| `ARC-10` | **Honestidade Epistêmica e Anti-Autoassinatura** | Documentos, matrizes e relatórios preservam os vereditos honestos de portão (`NOT_FROZEN`, `NOT_IMPLEMENTED`, `POST_FREEZE_VECTOR_PENDING`, `RATTLE / AnTT NOT_RUN`, `M1-B / M5: CLOSED`, `EMPIRICAL AGI: NOT_DEMONSTRATED`, `Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION`). |

---

## 3. Invariantes Epistêmicos do `BeliefState` (`M1A-I1`–`M1A-I8`)

| ID | Invariante | Definição Normativa |
| --- | --- | --- |
| `M1A-I1` | **Fail-Closed Universal** | Qualquer violação de integridade, política, esquema ou I/O impede avanço de estado e aciona `HaltedFailClosed`. |
| `M1A-I2` | **Monotonicidade Estrita de Sequência** | `LogSeq` e `anchor_seq` avançam estritamente em passo `+1` (`1..=N`) sem lacunas nem rollback. |
| `M1A-I3` | **Determinismo Canônico de Digests** | Mesma entrada lógica produz exatamente os mesmos bytes ACJP e o mesmo SHA-256 com separação de domínio em qualquer plataforma. |
| `M1A-I4` | **Ponto de Linearização Único e Atomicidade da Âncora (`P0-14`)** | A âncora em disco representa sempre um estado consistente completo via ponto de linearização único (`write temp -> fsync(temp) -> rename(temp, commit.anchor) -> fsync(dir)`); `anchor_history.log` é estritamente materialização recuperável pós-linearização, com recuperação determinística cobrindo Estado A (`rename` não persistido) e Estado B (`rename` persistido) após crash pré-`fsync(dir)`. |
| `M1A-I5` | **Projeção Pura Determinística** | Reaplicar a mesma sequência de entradas `1..=N` a partir do estado inicial vazio produz o mesmo `BeliefState` e `state_root` bit a bit. |
| `M1A-I6` | **Verificação Integral `1..=N`, `TrustedAnchorCursor` e Não-Promoção de Órfãos (`P0-15`)** | A recuperação verifica toda a cadeia `1..=N` até `last_committed_seq`, distingue formalmente `last_committed_seq` de `last_valid_frame_seq` em `events.log`, proíbe promoção implícita de eventos órfãos (`EVENT_SYNCED` sem âncora durável em `commit.anchor`) e valida qualquer checkpoint contra o estado recalculado. |
| `M1A-I7` | **Fronteiras de Tamanho e Caminho** | Entradas acima dos tetos normativos ou caminhos contendo symlinks/`..` são rejeitados antes de qualquer mutação. |
| `M1A-I8` | **Taxonomia de Erros sem Supressão** | Nenhum erro fatal é convertido silenciosamente em sucesso, valor padrão ou estado degradado. |

---

## 4. Invariantes de Autoridade (`M0-I1`–`M0-I9`), Persistência (`WAL-I1`–`WAL-I8`), Transações (`TX-I1`–`TX-I6`) e Matriz de 9 Colunas (`P0-16`)

### 4.1 Invariantes da Política Raiz M0 (`M0-I1`–`M0-I9`)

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

### 4.2 Invariantes de Persistência WAL (`WAL-I1`–`WAL-I3` núcleo + `WAL-I4`–`WAL-I8` extensão referenciada em `TEST_MATRIX.md`)

| ID | Escopo | Invariante | Definição Normativa |
| --- | --- | --- | --- |
| `WAL-I1` | Núcleo | **Monotonicidade de `wal_seq`** | `wal_seq` inicia em `1` e incrementa exatamente `+1` por frame gravado. |
| `WAL-I2` | Núcleo | **Encadeamento `prev_frame_tag`** | Todo frame `k > 1` referencia o `frame_tag` SHA-256 exato do frame `k - 1` (e o frame `1` referencia `GENESIS_WAL_TAG`). |
| `WAL-I3` | Núcleo | **Integridade de Frame e Cauda Rasgada** | Corrupção no interior da cadeia falha fechado; cauda rasgada no último frame não confirmado é diagnosticada de forma determinística na recuperação. |
| `WAL-I4` | Extensão (`TEST_MATRIX.md`) | **Conjunto Monotônico `used_release_ids`** | Todo `ReleaseId` utilizado é registrado e persistido; qualquer tentativa de reuso falha com `DuplicateReleaseId`. |
| `WAL-I5` | Extensão (`TEST_MATRIX.md`) | **Regra `CannotReleaseCommittedTx`** | Uma transação já confirmada (`Commit`) jamais pode ser liberada (`Release`) ou revertida; tentativa retorna `CannotReleaseCommittedTx`. |
| `WAL-I6` | Extensão (`TEST_MATRIX.md`) | **Limite de Tamanho de Frame** | Nenhum frame pode exceder `MAX_FRAME_BYTES` nem possuir comprimento zero. |
| `WAL-I7` | Extensão (`TEST_MATRIX.md`) | **Versão Canônica de Frame** | Cada frame carrega `schema_version` válido; versão incompatível falha fechado. |
| `WAL-I8` | Extensão (`TEST_MATRIX.md`) | **Barreira `fsync` Antes de Confirmação** | Nenhum frame `Prepare` ou `Commit` é considerado durável antes da conclusão bem-sucedida de `fsync`. |

### 4.3 Invariantes de Transação (`TX-I1`–`TX-I3` núcleo + `TX-I4`–`TX-I6` extensão referenciada em `TEST_MATRIX.md`)

| ID | Escopo | Invariante | Definição Normativa |
| --- | --- | --- | --- |
| `TX-I1` | Núcleo | **Exclusividade de Escritor** | Apenas uma transação ativa por vez sob `exclusive_write_lock`. |
| `TX-I2` | Núcleo | **Atomicidade Tudo-ou-Nada** | Uma transação ou aplica todas as suas operações atomicamente ou não aplica nenhuma. |
| `TX-I3` | Núcleo | **Isolamento de Falha Pré-Commit** | Erro de validação, conflito de revisão ou `Abort` mantém o `BeliefState` anterior intacto. |
| `TX-I4` | Extensão (`TEST_MATRIX.md`) | **Ordem Estrita WAL -> Âncora** | O frame `Commit` no WAL com `fsync` precede obrigatoriamente a substituição atômica da âncora. |
| `TX-I5` | Extensão (`TEST_MATRIX.md`) | **Irreversibilidade Pós-Commit** | Após `Commit` durável, a transação é imutável (`CannotReleaseCommittedTx`) e visível na recuperação. |
| `TX-I6` | Extensão (`TEST_MATRIX.md`) | **Isolamento de Leitura Confirmada** | Leituras só enxergam o estado apontado por `TrustedAnchorCursor`, nunca transações `TxOpen` ou `TxPrepared`. |

### 4.4 Matriz Completa (`P0-16`, `P1-22`): `Invariante × Evento × Pré-condição × Transição × Pós-condição × Teste+ × Teste- × Falha × Recovery`

| Invariante | Evento | Pré-condição | Transição | Pós-condição | Teste+ | Teste- | Falha | Recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `AGI-I1` | Submissão de alegação global de AGI (`F0–F6`) | Evidências externas `F0–F6` assinadas e replicadas | `AGIValidationGate::evaluate(bundle)` | Aprovação apenas com `INDEPENDENTLY_REPRODUCED`; caso contrário `EMPIRICAL AGI: NOT_DEMONSTRATED` | `F6::external_replication_pass` | `F6::internal_only_claim_rejected`, `T-162` | Alegação sem replicação externa completa | Bloqueio fail-closed; manter `EMPIRICAL AGI: NOT_DEMONSTRATED` |
| `AGI-I2` | Execução do ciclo `F1–F6` com 4 papéis | Identidades disjuntas (`candidate_generator`, `independent_evaluator`, `promotion_governor`, `operational_executor`) | Validar disjunção de papéis antes de aceitar recibo | Cada etapa assinada por papel exclusivo | `F6::four_role_separation_valid` | `F6::role_collision_rejected` | Sobreposição de dois ou mais papéis | Rejeição fail-closed e invalidação do lote |
| `AGI-I3` | Tentativa de aprovação ou promoção de candidato | Assinaturas de proponente e avaliador presentes | Verificar ausência de interseção entre gerador/executor e aprovador | Aprovação exclusivamente por entidade independente | `F6::independent_approval_ok` | `F6::self_approval_rejected`, `T-163` | Autoaprovação ou autoassinatura | Rejeição fail-closed e descarte do recibo |
| `AGI-I4` | Promoção de candidato avaliado (`F3`/`F5`/`F6`) | Candidato aprovado em `F2`/`F6` com `operational_authority_granted == false` | Emitir artefato promovido sem elevar autoridade | `operational_authority_granted == false` preservado até decisão explícita `M0`/`F5` | `F5::default_authority_false` | `F5::implicit_authority_escalation_rejected` | Elevação implícita de autoridade por ganho de métrica | Revogação imediata fail-closed e retenção em modo sem autoridade |
| `AGI-I5` | Avaliação e promoção contra baseline congelado | Baseline fixado por digest imutável (`F0`/`F1`) | Comparar candidato vs baseline e preparar rollback atômico | Baseline íntegro ou promoção reversível atomicamente | `F3::baseline_compare_and_rollback_ok` | `F3::unpinned_baseline_or_partial_rollback_rejected` | Baseline mutado ou regressão/falha de envelope | Rollback atômico verificável para o digest do baseline congelado |
| `AGI-I6` | Mutação de código, modelo, dado, seed ou manifesto (`F1`) | Grafo de dependências de hash do manifesto ativo | Recalcular hash do contrato/manifesto e propagar invalidação | Evidências e vereditos downstream marcados inválidos até reexecução | `F1::manifest_hash_invalidation_ok` | `F2::stale_verdict_reused_rejected` | Reuso de veredito após mudança de dependência | Invalidação transitiva fail-closed exigindo nova bateria `F2–F6` |
| `AGI-I7` | Submissão de `ForecastRecord` (`F4`) em `F2`/`F3`/`F5`/`F6` | Separação de tipos entre `ForecastRecord`, medição e veredito | Rejeitar `ForecastRecord` em portões de evidência, promoção e autoridade | `ForecastRecord` restrito ao observatório AVC sem efeito decisório | `F4::forecast_isolated_to_observatory` | `F2::forecast_as_evidence_rejected`, `F5::forecast_as_authority_rejected` | Uso de previsão como evidência empírica, promoção ou autoridade | Rejeição fail-closed sem mutar veredito ou política |
| `AGI-I8` | Verificação de paridade especificação × contrato × verificador | Artefatos `F0–F6` e verificador independente disponíveis | Executar oráculo diferencial entre especificação, contrato e verificador | Paridade confirmada sem drift | `F6::differential_oracle_parity_ok` | `F6::spec_contract_verifier_drift_rejected` | Drift ou contradição entre especificação, contrato e verificador | Bloqueio fail-closed de promoção e congelamento até reconciliação |
| `ARC-01` | Verificação de manifesto/DAG | Workspace `rattle-agi-m1a/` com 9 crates | Ordenação topológica de Kahn sobre `Cargo.toml` | DAG fechado e acíclico comprovado (`9/9`) | `T-013` | `T-014` | Ciclo ou aresta fora do DAG | Corrigir `Cargo.toml` e reexecutar teste consumidor |
| `ARC-03` | Projeção de `LogEntry` | `m1a-projection` `#![no_std]` zero I/O | `(BeliefState, LogEntry) -> Result<BeliefState, M1aError>` | `state_root` determinístico sem efeito colateral | `T-016`, `T-113` | `T-017`, `T-120` | Dependência de I/O ou relógio | Remover I/O e revalidar pureza |
| `ARC-10` | Auditoria de portões (`P0-10`, `P0-16`) | Artefatos pré-freeze com sufixo `-draft` | Verificar `SPECIFICATION_REVIEWED` vs evidência executável vs `INDEPENDENTLY_REPRODUCED` | Nenhum item sem execução (`P0-2`, `P0-3`, `Portão 7`, `P0-CRYPTO-01`) promovido prematuramente | `T-001`, `T-012` | `T-163` | Promoção prematura para estado executável ou `FROZEN` | Rebaixar para `SPECIFICATION_REVIEWED` / `NOT_FROZEN` |
| `M0-I7` | Validação de quórum (`P0-11`) | `M0` histórico disponível no epoch normativo | Derivar 6 dimensões (identidade, organização, operador administrativo, infraestrutura, autoridade de emissão de chave, domínio de controle) | Quórum independente autenticado | `T-053`, `T-055` | `T-056`, `T-152` | Dimensão ausente, autodeclarada ou ambígua | Rejeição fail-closed (`PolicyViolation`) sem mutar disco |
| `M0-I8` | Verificação de revogação (`P0-12`) | `anchor_authority_epoch` presente em `commit.anchor` | Resolver status de revogação no `M0` histórico da época | Assinatura aceita somente se não revogada no epoch | `T-054`, `T-059` | `T-062`, `T-152` | Uso de `sig.timestamp` ou witness revogado | Rejeição fail-closed (`PolicyViolation`) |
| `M0-I9` | Admissão / recuperação de âncora (`P0-13`) | Conjunto de âncoras candidatas no mesmo `seq` | Detectar `WitnessEquivocation` e aplicar resolução determinística de fork | Única âncora válida ou `HaltedFailClosed` (`ForkDetected`) | `T-134` | `T-149`, `T-CRASH-09` | Duas âncoras válidas conflitantes no mesmo `seq` | `HaltedFailClosed` com evidência de equivocação |
| `M1A-I4` | Commit atômico (`P0-14`) | `exclusive_write_lock` ativo + `events.log` gravado | `write temp -> fsync(temp) -> rename(temp, commit.anchor) -> fsync(dir)` -> materializar `anchor_history.log` | `commit.anchor` aponta atomicamente para `N` ou `N+1` | `T-074`, `T-076`, `T-CRASH-05` | `T-075`, `T-CRASH-04`, `T-CRASH-06` | Crash pré-`fsync(dir)` ou falha em `anchor_history.log` | Estado A (`N`, limpa `.tmp`) ou Estado B (`N+1` + `fsync(dir)` + reconstruir `anchor_history.log`) |
| `M1A-I6` | Recuperação pós-crash (`P0-15`) | `commit.anchor` em `N` e `events.log` com frame `N+1` (`EVENT_SYNCED`) | Distinguir `last_committed_seq = N` vs `last_valid_frame_seq = N+1` | `TrustedAnchorCursor` emitido estritamente em `N`; órfão não promovido | `T-127`, `T-128`, `T-CRASH-02` | `T-130`, `T-132`, `T-CRASH-03` | Promoção implícita de órfão ou truncamento `< N` | Manter `last_committed_seq = N` (ou `HaltedFailClosed` se `< N`) |
| `WAL-I4` | Emissão de `Release` | `used_release_ids` reconstruído na recuperação | Verificar ineditismo de `ReleaseId` e gravar frame + `fsync` | `ReleaseId` inserido em `used_release_ids` | `T-090` | `T-088`, `T-089`, `T-150` | Reuso de `ReleaseId` (`DuplicateReleaseId`) | Rejeitar sem gravar; em WAL corrompido -> `HaltedFailClosed` |
| `WAL-I5` | Tentativa de `Release`/`Abort` pós-`Commit` | `tx_id` já possui `Commit` durável no WAL | Verificar `committed_tx_ids` antes de emitir frame | `Commit` preservado imutavelmente | `T-098` | `T-091`, `T-092`, `T-093`, `T-151` | Tentativa de liberar TX confirmada (`CannotReleaseCommittedTx`) | Rejeitar chamada; no WAL histórico -> `HaltedFailClosed` |
| `TX-I1` | Abertura de transação | Store íntegro sem symlink (`ARC-07`) | Adquirir `exclusive_write_lock` | Apenas um escritor ativo | `T-067` | `T-065`, `T-066`, `T-156` | Contenção (`LockContention`) | Liberar lock em erro; segundo processo falha fechado |

---

## 5. Escopo Formal e Critério de Saída

### 5.1 Fronteira Formal: Hipóteses Criptográficas Externas vs Alvos Formais (`formal/lean` e `formal/antt`)

A verificação formal do núcleo M1-A e das regras de bloqueio `AGI-I1`–`AGI-I8` delimita explicitamente o que permanece **hipótese criptográfica externa** (TCB assumida, nunca provada em assistentes de prova) versus o que constitui **alvo formal verificável**:

| Categoria | Escopo Delimitado | Tratamento Normativo |
| --- | --- | --- |
| **Hipóteses Criptográficas Externas (TCB — Nunca provadas em Lean/AnTT)** | Resistência a colisões e segunda pré-imagem de `SHA-256`; infalsificabilidade existencial de assinaturas digitais (EUF-CMA); integridade da biblioteca criptográfica e do ambiente de execução/hardware. | Declaradas como axiomas externos auditáveis e rastreadas via vetores pós-freeze (`P0-CRYPTO-01` / `HASH_PREIMAGES.md`); **jamais** alegadas como teoremas provados em Lean ou AnTT. |
| **Alvos Formais em `formal/lean`** | Máquina de estados fail-closed (`HaltedFailClosed` absorvente), monotonicidade estrita de `LogSeq`/`WalSeq` (`M1A-I2`, `WAL-I1`), pureza determinística da projeção (`ARC-03`, `M1A-I5`), separação de cursores `last_committed_seq` vs `last_valid_frame_seq` (`P0-15`), não-equivocação e detecção determinística de fork (`M0-I9`), e regras de bloqueio do `AGIValidationGate` (`AGI-I1`–`AGI-I8`, incluindo proibição de autoaprovação e `ForecastRecord`). | Provas estruturais de invariantes de transição e paridade contra contratos executáveis; provas de propriedades de componentes **não** equivalem a demonstração empírica de AGI. |
| **Alvos Formais em `formal/antt`** | Checagem estrutural e tipada de contratos de transição, encadeamento WAL/âncora (`P0-14`) e propriedades de isolamento de papéis sob `RATTLE / AnTT`. | Adapter de pesquisa isolado (`RATTLE / AnTT NOT_RUN` nesta fase), sem autoridade operacional e sem poder de autoassinatura de portões. |

### 5.2 Critério de Saída Pré-Freeze e de Homologação

1. **Critério de Saída Pré-Freeze (Fases 0–1 -> liberação controlada de HOLD para Fases 2–5):**
   - Todos os 11 documentos normativos em `rattle-agi-m1a/docs/` consistentes, com sufixo `-draft`, fechamentos `P0-10`..`P0-16` e `P1-19`..`P1-25`, e cobertura contínua `T-001..T-164` + `T-CRASH-01..09`;
   - DAG fechado de 9 crates, `workspace.exclude` (`ARC-02`) e pureza `#![no_std]` zero-I/O de `m1a-projection` (`ARC-03`) validados mecanicamente;
   - Aprovação explícita de congelamento documental antes de iniciar qualquer implementação normativa nas Fases 2–5 (até lá permanece `NOT_FROZEN` e `NOT_IMPLEMENTED`).
2. **Critério de Saída de Homologação Integral (M1-A):**
   - Implementação integral das Fases 2–5 com execução determinística e aprovação sem falhas de `T-001..T-164` e `T-CRASH-01..09`;
   - Geração e conferência dos vetores criptográficos pós-freeze (`P0-CRYPTO-01`, encerrando `POST_FREEZE_VECTOR_PENDING`);
   - Execução reproduzível dos alvos formais aplicáveis em `formal/lean` e `formal/antt` (encerrando `RATTLE / AnTT NOT_RUN` somente após evidência executável);
   - Fechamento do **Portão 8.3** mediante reprodução cega externa (`INDEPENDENTLY_REPRODUCED`), encerrando `Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION` sem autoassinatura;
   - Mesmo após a homologação integral de M1-A, `M1-B / M5: CLOSED` só pode avançar por portão próprio e `EMPIRICAL AGI: NOT_DEMONSTRATED` permanece inalterado até satisfação integral de `AGI-I1`–`AGI-I8` sob `F0–F6` no `AGIValidationGate`.
