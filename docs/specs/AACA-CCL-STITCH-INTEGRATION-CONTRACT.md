# Contrato Canônico de Integração `AACA-CCL-STITCH` (v1)

| Propriedade | Valor |
| :--- | :--- |
| Identificador canônico | `AACA-CCL-STITCH-INTEGRATION-CONTRACT` |
| Versão | `1.0.0` |
| Estágio epistêmico | `SPECIFIED` |
| Invariante de estágio | `SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED` |
| Fonte única de verdade (Schema) | [`schemas/aaca/stitch-integration-contract.v1.schema.json`](../../schemas/aaca/stitch-integration-contract.v1.schema.json) (`$id: https://arkhe.dev/schemas/aaca/stitch-integration-contract.v1.schema.json`) |
| Padrão de Schema | `JSON Schema Draft 2020-12` (`additionalProperties: false`) |
| Autoridade normativa | `AACA` / `Camada 0` (`governance/camada0/`) |
| Repositório-alvo | `rafael-arkhe/arkhe-chain` |
| Estado de autorização autônoma | `NOT_AUTHORIZED` *(condicionado à proteção técnica de branch, `CODEOWNERS` raiz e verificação independente)* |

> **Princípio central (`AACA-I9`, `AACA-I12`, `I-02`, `I-05`, `I-06`):** melhorias de engenharia produzidas por loops externos (como o Google Stitch Loop) são tratadas estritamente como **hipóteses ou intervenções de infraestrutura**. Um loop externo **NUNCA** promove `epistemic_state`, **NUNCA** substitui avaliação cega nem oráculo independente e **NUNCA** escreve em zonas congeladas de avaliação ou governança (`eval/tasks/`, `eval/verifiers/FROZEN`, `governance/camada0/`, `.github/workflows/`).

---

## 1. Objetivo, Escopo e Disciplina Epistêmica

Este documento estabelece o contrato normativo e *fail-closed* de integração entre:

1. **AACA (Arquitetura de Competência Algorítmica):** camada de invariantes, provas, calibração e derivação de `epistemic_state` a partir de artefatos verificáveis (`AACA-I1..AACA-I12`).
2. **CCL (Camada de Controle Contínuo / Governança de Loop):** camada responsável por validar manifestos de execução, restringir `write_set`, bloquear promoções indevidas e ancorar registros de evidência `I-03`.
3. **Loops Externos de Engenharia (Google Stitch Loop e equivalentes):** geradores externos de patches, especificações e testes submetidos por pull request sob revisão humana e oráculo independente.

As palavras-chave `DEVE`, `NÃO DEVE`, `DEVE SER`, `PODE` e seus equivalentes normativos (`MUST`, `MUST NOT`, `MAY`) aplicam-se de forma estrita. Qualquer violação de contrato resulta em rejeição *fail-closed*.

---

## 2. Invariantes de Fronteira (`I-01` a `I-06`)

| ID | Nome | Obrigação Normativa | Condição de Rejeição (*Fail-Closed*) |
| :--- | :--- | :--- | :--- |
| `I-01` | Manifesto Fechado de Loop | Toda execução de loop externo DEVE declarar um manifesto conforme `stitch-integration-contract.v1.schema.json` com `additionalProperties: false`. | Qualquer propriedade desconhecida na raiz ou em subobjetos é rejeitada imediatamente. |
| `I-02` | Não-Autoridade Epistêmica de Loop Externo | A saída de um loop externo tem papel estritamente restrito a `engineering_intervention` e NÃO PODE auto-promover `epistemic_state`. | Qualquer promoção de `epistemic_state` sem oráculo independente verificado é rejeitada. |
| `I-03` | Registro Estruturado de Evidência | Toda submissão DEVE anexar um `evidence_record_i03` contendo identificador, digest `SHA-256` do artefato, comando de verificação, tipo de oráculo, veredito e sinalizador de avaliação cega (`blind_evaluation`). | Ausência de `evidence_record_i03`, uso de `self_report` para promoção ou `blind_evaluation: false` sob estado promovido são rejeitados. |
| `I-04` | Escopo Mínimo do `allowed_write_set` | Todo caminho em `allowed_write_set` DEVE ser relativo à raiz do repositório, livre de travessia (`..`), livre de caminho absoluto e estritamente disjunto das zonas proibidas. | Qualquer caminho fora da gramática permitida ou incidente em zona proibida é rejeitado. |
| `I-05` | Congelamento de Avaliação e Camada 0 | Os caminhos `eval/tasks/`, `eval/verifiers/FROZEN`, `governance/camada0/` e `.github/workflows/` DEVEM constar em `forbidden_paths`, NÃO PODEM aparecer em `allowed_write_set` e DEVEM estar protegidos em `.github/CODEOWNERS` na raiz. | Omissão de qualquer caminho proibido ou remoção de entrada em `.github/CODEOWNERS` falha nos testes consumidores. |
| `I-06` | Proteção Técnica Pré-Autorização | A integração autônoma permanece em `NOT_AUTHORIZED` enquanto `CODEOWNERS` raiz, proteção de branch e oráculo independente não estiverem verificados. | Declaração indevida de autonomia sem controles técnicos ativos é inválida. |

---

## 3. Contrato Estrutural (Mapeamento 1-para-1 com o JSON Schema Draft 2020-12)

A fonte única de verdade executável deste contrato reside em `schemas/aaca/stitch-integration-contract.v1.schema.json`. Todos os objetos definem `additionalProperties: false` e seguem JSON estrito (UTF-8, sem `NaN`/`Infinity`).

### 3.1 Campos de Raiz Obrigatórios

1. `schema_version`: constante `"arkhe.aaca.stitch-integration-contract.v1"`.
2. `contract_id`: identificador canônico do contrato (padrão `^AACA-CCL-STITCH-[A-Z0-9-]+$`).
3. `loop_manifest`: metadados fechados da instância do loop (`loop_id`, `loop_provider`, `authorization_state`, `target_repository`, `base_ref`, `epistemic_role`, `max_new_files_per_pr`).
4. `allowed_write_set`: lista não vazia de caminhos relativos únicos permitidos para escrita. O schema rejeita explicitamente qualquer caminho sob:
   - `eval/verifiers/FROZEN`
   - `eval/tasks/` (ou `eval/tasks`)
   - `governance/camada0/` (ou `governance/camada0`)
   - `.github/workflows/` (ou `.github/workflows`)
   - `.github/CODEOWNERS`
5. `forbidden_paths`: lista não vazia de caminhos proibidos que DEVE conter obrigatoriamente as quatro entradas canônicas:
   - `eval/tasks/`
   - `eval/verifiers/FROZEN`
   - `governance/camada0/`
   - `.github/workflows/`
6. `epistemic_boundary`: fronteira epistêmica fechada contendo:
   - `epistemic_state`: estado epistêmico declarado.
   - `self_promotion_forbidden`: constante `true`.
   - `requires_independent_oracle`: constante `true`.
   - `independent_oracle`: objeto opcional quando `epistemic_state` não é promovido, e **obrigatório** com `independent_from_loop: true` e `verified: true` quando `epistemic_state` for promovido.
7. `evidence_record_i03`: registro estruturado da evidência `I-03` contendo `record_id`, `invariant_ref` (`"I-03"`), `artifact_sha256`, `verification_command`, `oracle_type`, `oracle_id`, `oracle_verdict`, `blind_evaluation` e `created_at_utc`.

### 3.2 Regra Normativa de Promoção de `epistemic_state`

- **Estados não promovidos (permitidos para propostas de loop externo):** `SPECIFIED`, `HYPOTHESIS_ONLY`, `PROPOSED_INTERVENTION`, `IMPLEMENTED`, `UNVERIFIED`.
- **Estados promovidos (bloqueados sem oráculo independente):** `VERIFIED_IN_SCOPE`, `INDEPENDENTLY_VERIFIED`, `FORMALLY_VERIFIED`, `ESTABLISHED`.

Sempre que `epistemic_boundary.epistemic_state` pertencer ao conjunto de estados promovidos, o schema Draft 2020-12 exige simultaneamente (`if`/`then`):

1. Presença de `epistemic_boundary.independent_oracle` com `independent_from_loop: true`, `verified: true`, `oracle_id` não vazio e `attestation_sha256` válido (SHA-256 hexadecimal de 64 caracteres não nulo).
2. `evidence_record_i03.oracle_type` pertencente a `["independent_ci_verifier", "external_auditor", "formal_proof_checker"]` (proibindo `"self_report"` e `"none"`).
3. `evidence_record_i03.oracle_verdict == "PASS"`.
4. `evidence_record_i03.blind_evaluation == true`.

---

## 4. Proteção de Raiz via `.github/CODEOWNERS` e Guardrails Mecânicos

Para enforçar `I-05` no repositório `rafael-arkhe/arkhe-chain`, o arquivo raiz `.github/CODEOWNERS` DEVE proteger explicitamente, com revisão obrigatória por proprietário nomeado (`@rafael-arkhe`):

- `/eval/tasks/`
- `/eval/verifiers/FROZEN`
- `/governance/camada0/`
- `/.github/workflows/`
- `/.github/CODEOWNERS`

### 4.1 Testes Consumidores Obrigatórios (Fail-Closed)

A suíte `scripts/tests/test_eval_f0_freeze_and_refuse.py` DEVE conter, sem criar arquivos adicionais de teste:

1. `test_root_codeowners_protects_frozen_eval_and_camada0`: falha imediatamente se `.github/CODEOWNERS` estiver ausente ou se qualquer entrada de `eval/tasks/`, `eval/verifiers/FROZEN`, `governance/camada0/` ou `.github/workflows/` for removida ou ficar sem proprietário `@...`.
2. Validação do schema `schemas/aaca/stitch-integration-contract.v1.schema.json` contra Draft 2020-12 (`jsonschema.Draft202012Validator.check_schema`) com vetores positivos e negativos rejeitando `additionalProperties`, `allowed_write_set` em `eval/verifiers/FROZEN` e promoção de `epistemic_state` sem oráculo independente.

---

## 5. Sequenciamento de Freeze (2 Etapas / 2 Commits)

1. **Etapa 1 — Contrato e Schema (`<= 2` arquivos novos em árvores distintas):**
   - `docs/specs/AACA-CCL-STITCH-INTEGRATION-CONTRACT.md`
   - `schemas/aaca/stitch-integration-contract.v1.schema.json`
   - Nenhuma automação ou enforcement entra neste commit.
2. **Etapa 2 — Proteção Raiz e Teste Consumidor (`1` arquivo novo + edição in-place):**
   - `.github/CODEOWNERS`
   - Edição *in-place* de `scripts/tests/test_eval_f0_freeze_and_refuse.py`
