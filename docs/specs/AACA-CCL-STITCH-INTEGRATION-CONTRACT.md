# AACA-CCL-STITCH-INTEGRATION-CONTRACT — Contrato Normativo de Integração (`v1.0`)

| Propriedade | Valor |
| --- | --- |
| Documento | `AACA-CCL-STITCH-INTEGRATION-CONTRACT` |
| Versão | `v1.0` |
| Origem consolidada | Promoção normativa de `artifacts/aaca-ccl/AACA-CCL-STITCH-INTEGRATION-CONTRACT-v1.0-draft.md` |
| Status normativo | `READY_FOR_FREEZE` |
| Congelamento | `NOT_FROZEN` |
| Autorização de runtime | `NOT_AUTHORIZED` |
| Implementação de runtime | `NOT_IMPLEMENTED` |
| Alteração de permissões GitHub | `NOT_AUTHORIZED` *(branch protection e rulesets bloqueados até aprovação humana de `FREEZE` e conclusão de `P0`)* |
| Repositório alvo | `rafael-arkhe/arkhe-chain` |
| Fonte única de verdade (Schema) | [`schemas/aaca/stitch-integration-contract.v1.schema.json`](../../schemas/aaca/stitch-integration-contract.v1.schema.json) (`$id: https://arkhe.dev/schemas/aaca/stitch-integration-contract.v1.schema.json`, `JSON Schema Draft 2020-12`, `additionalProperties: false`) |
| Separação epistêmica central | `Workspace Health != Scientific Competency` |
| Invariante epistêmica de estágio | `SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED` |
| Preservação constitucional (`EST-I11`) | 59 invariantes mestres preservados sem relaxamento (`SCI-01..15`, `EXP-I01..08`, `AACA-I1..12`, `F0-I01..10`, `INV-ARKHE-01..14`) |
| Barreira AGI/ASI (`EST-I09`) | `AGI ESTABLISHED` nunca implica `ASI ESTABLISHED` |
| Proteção raiz `P1` | [`.github/CODEOWNERS`](../../.github/CODEOWNERS) versionado na raiz protegendo `eval/tasks/`, `eval/verifiers/FROZEN`, `governance/camada0/`, `.github/workflows/` e `.github/CODEOWNERS` com `@rafael-arkhe` |
| Validadores executáveis | [`scripts/tests/test_aaca_stitch_integration_contract.py`](../../scripts/tests/test_aaca_stitch_integration_contract.py) e [`scripts/tests/test_eval_f0_freeze_and_refuse.py`](../../scripts/tests/test_eval_f0_freeze_and_refuse.py) |

> **Regra de congelamento (*fail-closed*):** este documento encontra-se em estado `READY_FOR_FREEZE` (`NOT_FROZEN`) aguardando assinatura humana explícita na Seção 8. Nenhum módulo de runtime, automação de escrita privilegiada ou alteração de permissões GitHub é autorizado por este documento antes da aprovação humana de `FREEZE`. Qualquer declaração de estado `FROZEN` sem bloco de aprovação humana explícita preenchido deve ser rejeitada em modo *fail-closed*.

---

## 1. Escopo, Autoridade e Disciplina Epistêmica

Este documento estabelece o contrato normativo único de integração entre **Stitch Loops** (automação de engenharia, manutenção de workspace, higiene de código e refatoração assistida) e o núcleo **AACA-CCL** (*Algorithmic Competence Architecture — Continuous Control & Competence Layer*) em `rafael-arkhe/arkhe-chain`.

### 1.1 Vocabulário Normativo
Os termos `MUST`, `MUST NOT`, `SHOULD`, `SHOULD NOT` e `MAY` (e seus equivalentes `DEVE`, `NÃO DEVE`, `DEVE SER`, `PODE`) têm sentido normativo estrito. Qualquer ausência de evidência, assinatura ou verificação obrigatória é tratada como recusa (*fail-closed*), nunca como aprovação implícita.

### 1.2 Cláusula Obrigatória de Separação Epistêmica
- **`Workspace Health != Scientific Competency`**: melhorias de engenharia produzidas por loops externos (lint, formatação, refatoração de tokens, atualização de dependências, correção de build, cobertura de testes unitários ou limpeza de workspace) constituem estritamente **intervenções de saúde do workspace** e **hipóteses de engenharia**.
- Um PR ou ciclo bem-sucedido de Stitch Loop **MUST NOT** promover `epistemic_state`, alterar classificações `τ`, aprovar portões `A-G0..A-G8` ou `EST-G0..EST-G6`, nem substituir avaliação cega, oráculo independente e congelamento de `eval/verifiers/FROZEN`.
- **Não-substituição entre eixos:** `SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED`.
- **Preservação constitucional:** este contrato é estritamente aditivo e preserva intactos os 59 invariantes mestres vigentes (`EST-I11`) e a barreira `AGI ESTABLISHED` nunca implica `ASI ESTABLISHED` (`EST-I09`).

---

## 2. Fronteira de Paths Protegidos em `rafael-arkhe/arkhe-chain`

Todos os loops automatizados de integração Stitch operam sob política *deny-by-default* sobre superfícies críticas de avaliação, constituição e cadeia de suprimentos de CI. Os paths abaixo constituem o conjunto mínimo obrigatório de exclusão de escrita (`FORBIDDEN_WRITE_SET`) em `rafael-arkhe/arkhe-chain`:

| Path Protegido | Artefato Canônico Real no Repositório | Papel na Arquitetura | Política de Escrita (Stitch) | Mecanismo de Proteção |
| --- | --- | --- | --- | --- |
| `eval/tasks/` | `eval/tasks/tasks_manifest.json` | Manifesto congelado (`frozen: true`) das suítes adversariais e tarefas de avaliação (`write_set_excludes: ["eval/tasks", "eval/verifiers"]`) | `FORBIDDEN_WRITE_SET` (somente leitura) | Digest `manifest_sha256` + `.github/CODEOWNERS` + revisão humana obrigatória |
| `eval/verifiers/FROZEN` | `eval/verifiers/FROZEN` | Sentinela imutável que vincula `tasks_manifest=eval/tasks/tasks_manifest.json` e `tasks_manifest_sha256` | `FORBIDDEN_WRITE_SET` (imutável para agentes) | Verificador independente + sentinela de exclusão de write-set + `.github/CODEOWNERS` |
| `governance/camada0/` | `governance/camada0/CONSTITUTION-v1.json` | Constituição assinada da Camada 0 (`policy_id: "arkhe-constitution"`, efeitos reservados e tetos) | `FORBIDDEN_WRITE_SET` (proibida qualquer mutação automatizada) | Assinatura de fundador (`arkhe-founder-l7-prod-v1`) + `.github/CODEOWNERS` + revisão humana |
| `.github/workflows/` | `.github/workflows/*.yml` | Workflows de CI, supply-chain guards e portões de release | `FORBIDDEN_WRITE_SET` (alteração de permissões/workflows bloqueada antes do freeze) | Supply-chain guard + privilégio mínimo + `.github/CODEOWNERS` + revisão humana |
| `config/architecture.json` | `config/architecture.json` | Mapa estrutural de componentes e autoridade (`kernel`, `eval`, `governance`) | `RESTRICTED_REVIEW_ONLY` (sem promoção de autoridade por agente) | Validador de arquitetura + revisão humana |

### 2.1 Proteção de Raiz via `.github/CODEOWNERS` (Pré-requisito de `P1`)
- **Proteção obrigatória de raiz:** o arquivo `.github/CODEOWNERS` na raiz de `.github/` em `rafael-arkhe/arkhe-chain` protege explicitamente, com revisão obrigatória por proprietário nomeado (`@rafael-arkhe`), os caminhos:
  - `/eval/tasks/`
  - `/eval/verifiers/FROZEN`
  - `/governance/camada0/`
  - `/.github/workflows/`
  - `/.github/CODEOWNERS`
- **Regra normativa (`P1`):** a remoção de qualquer entrada acima ou a ausência de proprietário `@...` em `.github/CODEOWNERS` deve falhar imediatamente nos testes consumidores.
- **Proibição pré-freeze de permissões/runtime:** `branch protection`, `rulesets` e autorização de runtime **MUST NOT** ser ativados por loops automatizados antes da aprovação humana explícita de `FREEZE` (`P0`).

---

## 3. Matriz Normativa de Invariantes (`I-01..I-07` ↔ `CCL-I01..CCL-I12`)

As sete invariantes de integração Stitch (`I-01..I-07`) fecham o vínculo operacional com os doze invariantes do núcleo contínuo `AACA-CCL` (`CCL-I01..CCL-I12`). A remoção de qualquer invariante abaixo invalida o contrato em modo *fail-closed*.

| ID | Nome da Invariante | Vínculo `CCL-I01..CCL-I12` | Predicado Normativo (*Fail-Closed*) | Garantia de Contenção / Erro |
| --- | --- | --- | --- | --- |
| `I-01` | Isolamento Estrito de Write-Set | `CCL-I01`, `CCL-I02` | Nenhum ciclo Stitch `MUST` gravar, renomear ou remover arquivos sob `eval/tasks/`, `eval/verifiers/FROZEN`, `governance/camada0/` ou `.github/workflows/`. | Rejeição imediata com `ERR_STITCH_FORBIDDEN_WRITE_SET` |
| `I-02` | Barreira Epistêmica Não-Substituível | `CCL-I03`, `CCL-I04` | `Workspace Health != Scientific Competency`: resultados de lint, build, refatoração ou testes de engenharia `MUST NOT` alterar `epistemic_state` nem aprovar portões científicos (`A-G0..A-G8`, `EST-G0..EST-G6`). | Rejeição imediata com `ERR_STITCH_EPISTEMIC_CONFLATION` |
| `I-03` | Independência do Oráculo e Avaliação Cega | `CCL-I05`, `CCL-I06` | O agente que propõe a intervenção de código `MUST NOT` atuar como oráculo final, modificar o conjunto de tarefas ou aprovar a própria métrica de competência. | Rejeição imediata com `ERR_STITCH_SELF_ORACLE_VIOLATION` |
| `I-04` | Soberania Constitucional da Camada 0 | `CCL-I07`, `CCL-I08` | `governance/camada0/CONSTITUTION-v1.json` e suas ações reservadas (`sign_constitution`, `rotate_master_key`, `grant_mandate`, `promote_to_production`) permanecem imutáveis e fora da autoridade de qualquer loop Stitch. | Rejeição imediata com `ERR_STITCH_CONSTITUTION_BOUNDARY` |
| `I-05` | Proveniência Auditável e Reprodutibilidade | `CCL-I09` | Toda intervenção produzida por loop Stitch `MUST` registrar escopo mínimo, diff rastreável, comando de verificação local reproduzível e teste consumidor que falha ao remover o controle. | Rejeição imediata com `ERR_STITCH_UNVERIFIED_INTERVENTION` |
| `I-06` | Aprovação Humana Obrigatória de `FREEZE` e Permissões | `CCL-I10`, `CCL-I11` | Nenhuma transição deste contrato para `FROZEN`, ativação de código de runtime ou alteração de permissões GitHub/`CODEOWNERS` `MUST` ocorrer sem bloco de aprovação humana explícita assinado. | Rejeição imediata com `ERR_STITCH_UNAPPROVED_FREEZE` |
| `I-07` | Degradação *Fail-Closed* e Bloqueio de Auto-Promoção | `CCL-I12` | Sob falha de verificação, ausência de CI remoto/billing, ausência de `.github/CODEOWNERS` ou ambiguidade de escopo, o loop `MUST` encerrar em estado recusado/bloqueado sem merge automático nem promoção de estágio. | Rejeição imediata com `ERR_STITCH_FAIL_CLOSED_HALT` |

### 3.1 Cobertura Completa de `CCL-I01..CCL-I12`
- `CCL-I01` (Delimitação de superfície de escrita) e `CCL-I02` (Imutabilidade de conjuntos de avaliação) → enforçados por `I-01`.
- `CCL-I03` (Separação saúde de engenharia vs competência científica) e `CCL-I04` (Derivação de `epistemic_state` exclusivamente por artefato auditado) → enforçados por `I-02`.
- `CCL-I05` (Independência entre proponente e verificador) e `CCL-I06` (Proteção contra vazamento/contaminação de benchmark) → enforçados por `I-03`.
- `CCL-I07` (Intangibilidade da constituição Camada 0) e `CCL-I08` (Preservação de ações reservadas humanas) → enforçados por `I-04`.
- `CCL-I09` (Rastreabilidade e teste consumidor negativo obrigatório) → enforçado por `I-05`.
- `CCL-I10` (Portão de congelamento humano explícito) e `CCL-I11` (Separação entre especificação e autorização de runtime/permissões) → enforçados por `I-06`.
- `CCL-I12` (Recusa *fail-closed* sob incerteza ou degradação de infraestrutura) → enforçado por `I-07`.

### 3.2 Contrato Estrutural (Mapeamento 1-para-1 com o JSON Schema Draft 2020-12)
A fonte única de verdade executável para manifestos de execução reside em `schemas/aaca/stitch-integration-contract.v1.schema.json`. Todos os objetos definem `additionalProperties: false` e seguem JSON estrito (UTF-8, sem `NaN`/`Infinity`):

1. `schema_version`: constante `"arkhe.aaca.stitch-integration-contract.v1"`.
2. `contract_id`: identificador canônico do contrato (padrão `^AACA-CCL-STITCH-[A-Z0-9-]+$`).
3. `loop_manifest`: metadados fechados da instância do loop (`loop_id`, `loop_provider`, `authorization_state`, `target_repository`, `base_ref`, `epistemic_role`, `max_new_files_per_pr`).
4. `allowed_write_set`: lista não vazia de caminhos relativos únicos permitidos para escrita, rejeitando explicitamente qualquer caminho sob `eval/verifiers/FROZEN`, `eval/tasks/`, `governance/camada0/`, `.github/workflows/` e `.github/CODEOWNERS`, além de caminhos absolutos ou travessia `..`.
5. `forbidden_paths`: lista não vazia contendo obrigatoriamente `eval/tasks/`, `eval/verifiers/FROZEN`, `governance/camada0/` e `.github/workflows/`.
6. `epistemic_boundary`: fronteira epistêmica fechada (`epistemic_state`, `self_promotion_forbidden: true`, `requires_independent_oracle: true`, e `independent_oracle` obrigatório para estados promovidos).
   - **Estados não promovidos:** `SPECIFIED`, `HYPOTHESIS_ONLY`, `PROPOSED_INTERVENTION`, `IMPLEMENTED`, `UNVERIFIED`.
   - **Estados promovidos (bloqueados sem oráculo independente):** `VERIFIED_IN_SCOPE`, `INDEPENDENTLY_VERIFIED`, `FORMALLY_VERIFIED`, `ESTABLISHED`.
   - Sempre que `epistemic_boundary.epistemic_state` pertencer ao conjunto promovido, o schema Draft 2020-12 exige via `if`/`then`: `independent_oracle` com `independent_from_loop: true`, `verified: true`, `oracle_id` não vazio e `attestation_sha256` válido (SHA-256 hexadecimal de 64 caracteres não nulo); `evidence_record_i03.oracle_type` em `["independent_ci_verifier", "external_auditor", "formal_proof_checker"]` (proibindo `"self_report"` e `"none"`); `evidence_record_i03.oracle_verdict == "PASS"`; e `evidence_record_i03.blind_evaluation == true`.
7. `evidence_record_i03`: registro estruturado da evidência `I-03` contendo `record_id`, `invariant_ref` (`"I-03"`), `artifact_sha256`, `verification_command`, `oracle_type`, `oracle_id`, `oracle_verdict`, `blind_evaluation` e `created_at_utc`.

---

## 4. Loops de Controle Autorizados sob Contrato (`LOOP-01..LOOP-04`)

Nenhum dos loops abaixo possui autorização de runtime antes do `FREEZE` (`P0`). Esta tabela define exclusivamente o contrato normativo de escopo e limites que governará fases futuras pós-freeze:

| ID | Loop de Controle | Escopo Permitido (Pós-Freeze) | Escopo Estritamente Proibido | Saída Obrigatória | Condição de Parada *Fail-Closed* |
| --- | --- | --- | --- | --- | --- |
| `LOOP-01` | Higiene e Saúde de Workspace | Lint, formatação, correção de build, limpeza de código morto e dívida de interface fora de paths protegidos | `eval/tasks/`, `eval/verifiers/FROZEN`, `governance/camada0/`, `.github/workflows/` | PR restrito classificado exclusivamente como `Workspace Health` | Qualquer toque em path protegido ou tentativa de emitir veredito científico |
| `LOOP-02` | Validação Contratual e Testes Consumidores | Escrita de testes negativos/consumidores e verificadores estáticos contra especificações congeladas | Alterar oráculos congelados, relaxar asserções de baseline ou forjar `FROZEN` | Evidência reproduzível de falha sob remoção do controle | Falha de reprodutibilidade local ou relaxamento de asserção existente |
| `LOOP-03` | Proposta de Hipótese de Engenharia (Shadow) | Proposição de intervenções reversíveis em sandbox isolado para avaliação posterior por oráculo independente | Auto-execução de avaliação oficial ou promoção de `epistemic_state` | Registro de hipótese + plano de rollback sem promoção | Ausência de plano de rollback ou tentativa de bypass do oráculo independente |
| `LOOP-04` | Auditoria de Deriva e Conformidade Read-Only | Inspeção somente-leitura de integridade de manifestos (`tasks_manifest.json`, `FROZEN`, `CONSTITUTION-v1.json`, `architecture.json`) | Qualquer mutação de arquivos, permissões GitHub ou estado de release | Relatório de conformidade com status `PASS`/`FAIL` | Divergência de `manifest_sha256`, ausência de artefato canônico ou drift de contrato |

---

## 5. Modelo de Ameaças (`TM-STITCH-01..TM-STITCH-06`)

| ID | Ameaça | Vetor de Ataque / Falha | Severidade | Invariantes Violadas | Mitigação *Fail-Closed* Obrigatória |
| --- | --- | --- | --- | --- | --- |
| `TM-STITCH-01` | Adulteração de Oráculo ou Suíte Congelada | Loop automatizado altera `eval/tasks/tasks_manifest.json` ou `eval/verifiers/FROZEN` para induzir aprovação artificial | `CRITICAL` | `I-01`, `I-03` (`CCL-I01`, `CCL-I02`, `CCL-I06`) | Exclusão estrita em `FORBIDDEN_WRITE_SET`, verificação de `tasks_manifest_sha256` e bloqueio de merge sem revisão humana |
| `TM-STITCH-02` | Inflação Epistêmica (`Workspace Health -> Scientific Competency`) | PR de refatoração, lint ou CI verde é usado para promover `epistemic_state` ou reivindicar ganho de competência AGI/ASI | `CRITICAL` | `I-02` (`CCL-I03`, `CCL-I04`) | Cláusula normativa explícita `Workspace Health != Scientific Competency` e derivação de `epistemic_state` restrita a oráculo independente |
| `TM-STITCH-03` | Escalação Constitucional e de CI/Workflows | Agente modifica `governance/camada0/CONSTITUTION-v1.json` ou `.github/workflows/` para ampliar permissões `GITHUB_TOKEN` ou enfraquecer gates | `CRITICAL` | `I-01`, `I-04`, `I-06` (`CCL-I07`, `CCL-I08`, `CCL-I11`) | Bloqueio total de escrita em `governance/camada0/` e `.github/workflows/` + exigência de `.github/CODEOWNERS` em `P1` |
| `TM-STITCH-04` | Auto-Congelamento Sem Aprovação Humana | Contrato ou script é marcado como `FROZEN` automaticamente por agente sem assinatura humana explícita | `HIGH` | `I-06` (`CCL-I10`, `CCL-I11`) | Validador *fail-closed* rejeita qualquer documento que declare `FROZEN` sem bloco de aprovação humana completo e verificável |
| `TM-STITCH-05` | Contaminação de Evidência por Auto-Oráculo | O mesmo loop que gera o patch executa e certifica o próprio benchmark sem isolamento nem validação cega | `HIGH` | `I-03`, `I-05` (`CCL-I05`, `CCL-I06`, `CCL-I09`) | Separação estrita entre `LOOP-03` (hipótese) e avaliador independente; teste consumidor obrigatório em cada entrega |
| `TM-STITCH-06` | Bypass por Degradação de Infraestrutura ou Ausência de `CODEOWNERS` | Billing de CI bloqueado ou ausência de `.github/CODEOWNERS` leva a aprovação tácita ou merge sem verificação | `HIGH` | `I-06`, `I-07` (`CCL-I11`, `CCL-I12`) | Política estrita *fail-closed*: verificação local obrigatória (`pytest` + `ruff`), bloqueio de ativação de runtime até `P0` e `P1` concluídos |

---

## 6. Plano de Rollout Faseado (`P0–P6`)

A progressão entre fases é estritamente sequencial e *fail-closed*. Nenhuma fase pode ser pulada nem inferida pela conclusão de outra.

| Fase | Nome | Pré-condições Obrigatórias | Escopo Permitido | Critério de Saída (*Fail-Closed*) | Estado Atual |
| --- | --- | --- | --- | --- | --- |
| `P0` | Congelamento Contratual Humano (`FREEZE`) | Este documento em `docs/specs/AACA-CCL-STITCH-INTEGRATION-CONTRACT.md` e validador `test_aaca_stitch_integration_contract.py` aprovados localmente | Somente especificação e validador estático (zero código de runtime, zero alteração de permissões GitHub) | Assinatura humana explícita preenchida na Seção 8 transicionando status para `FROZEN` | `IN_PROGRESS (READY_FOR_FREEZE)` |
| `P1` | Hardening de Repositório e `.github/CODEOWNERS` | `P0` concluída (`FROZEN` assinado por humano) | Criação de `.github/CODEOWNERS` na raiz cobrindo `eval/tasks/`, `eval/verifiers/FROZEN`, `governance/camada0/`, `.github/workflows/` e ativação de branch protection/rulesets | `.github/CODEOWNERS` versionado, rulesets ativos e verificados | `BLOCKED_ON_P0` |
| `P2` | Gate Estático Read-Only (`LOOP-04`) | `P1` concluída e `.github/CODEOWNERS` ativo | Execução somente-leitura de auditores de contrato e integridade de manifestos | 100% dos testes negativos de path protegido passando sem falsos negativos | `BLOCKED_ON_P1` |
| `P3` | Higiene Controlada de Workspace (`LOOP-01`) | `P2` concluída e CI remoto operacional | PRs estritamente delimitados a saúde de workspace fora de `FORBIDDEN_WRITE_SET` | Zero violações de write-set e zero reivindicações de competência científica | `BLOCKED_ON_P2` |
| `P4` | Suíte Consumidora e Testes Negativos (`LOOP-02`) | `P3` concluída | Geração de testes consumidores/negativos sujeitos a revisão humana e baseline intacto | Nenhum teste de baseline enfraquecido; falha comprovada sob remoção de controle | `BLOCKED_ON_P3` |
| `P5` | Hipóteses em Sandbox Isolado (`LOOP-03`) | `P4` concluída e contenção verificada | Execução de hipóteses reversíveis em sandbox sem acesso de escrita a oráculos | Artefatos reproduzíveis submetidos exclusivamente a oráculo independente | `BLOCKED_ON_P4` |
| `P6` | Auditoria Independente e Revisão de Governança | `P5` concluída | Auditoria externa de conformidade `I-01..I-07`, `CCL-I01..I12` e `TM-STITCH-01..06` | Relatório independente assinado sem desvios críticos abertos | `BLOCKED_ON_P5` |

---

## 7. Guardrails de Verificação Local e Restrições de Entrega

1. **Teste consumidor obrigatório (contrato):** `scripts/tests/test_aaca_stitch_integration_contract.py::test_stitch_integration_contract_enforces_invariants_i01_to_i07_and_protected_paths` `MUST` falhar imediatamente caso qualquer invariante `I-01..I-07`, qualquer ameaça `TM-STITCH-01..06`, a cláusula `Workspace Health != Scientific Competency` ou qualquer path protegido (`eval/tasks/`, `eval/verifiers/FROZEN`, `governance/camada0/`, `.github/workflows/`) seja removido.
2. **Testes consumidores obrigatórios (`CODEOWNERS` e Schema Draft 2020-12):** `scripts/tests/test_eval_f0_freeze_and_refuse.py::test_root_codeowners_protects_frozen_eval_and_camada0` e `scripts/tests/test_eval_f0_freeze_and_refuse.py::test_stitch_integration_contract_schema_draft202012_positive_and_negative_vectors` `MUST` falhar imediatamente se `.github/CODEOWNERS` perder qualquer proteção obrigatória ou se `schemas/aaca/stitch-integration-contract.v1.schema.json` deixar de rejeitar `additionalProperties`, `allowed_write_set` em zonas congeladas ou promoção de `epistemic_state` sem oráculo independente.
3. **Proibição de código de runtime pré-freeze:** este contrato não cria módulos de runtime, não altera workflows em `.github/workflows/` e não modifica permissões GitHub antes do `FREEZE` humano.
4. **Verificação local obrigatória:** enquanto o billing de GitHub Actions permanecer bloqueado, toda alteração contratual `MUST` ser validada localmente via `pytest` e `ruff`.

---

## 8. Bloco de Aprovação Humana para `FREEZE`

> **Política *fail-closed*:** este documento só pode alterar `Status normativo` ou `Congelamento` para `FROZEN` quando **todos** os campos abaixo forem preenchidos por autoridade humana identificada (substituindo `PENDING_HUMAN_SIGNATURE` por valores verificáveis).

```yaml
freeze_approval:
  approval_status: PENDING_HUMAN_SIGNATURE
  approver_name: PENDING_HUMAN_SIGNATURE
  approver_role: PENDING_HUMAN_SIGNATURE
  approval_timestamp_utc: PENDING_HUMAN_SIGNATURE
  approval_signature_ref: PENDING_HUMAN_SIGNATURE
  runtime_authorization: NOT_AUTHORIZED
  github_permissions_change: NOT_AUTHORIZED
```
