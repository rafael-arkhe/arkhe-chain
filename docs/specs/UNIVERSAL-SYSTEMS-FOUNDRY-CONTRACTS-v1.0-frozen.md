# UNIVERSAL-SYSTEMS-FOUNDRY-CONTRACTS-v1.0-frozen

- **Versão:** `v1.0-frozen` (Fase 0 congelada)
- **Estado:** `PHASE_0_FROZEN | SPECIFICATION_ONLY | PRE_F1_IMPLEMENTATION`
- **Arquitetura de referência:** [`UNIVERSAL-SYSTEMS-FOUNDRY-ARCHITECTURE-v1.0-frozen.md`](./UNIVERSAL-SYSTEMS-FOUNDRY-ARCHITECTURE-v1.0-frozen.md)
- **Diretório canônico de schemas:** [`schemas/usf/`](../../schemas/usf/)
- **Registro offline determinístico:** [`schemas/usf/registry.json`](../../schemas/usf/registry.json)
- **Suíte de validação automatizada:** [`tests/test_usf_phase0_schemas.py`](../../tests/test_usf_phase0_schemas.py)

> **Regra de congelamento da Fase 0:** Este pacote congela exclusivamente os contratos e os 9 JSON Schemas Draft 2020-12 da Universal Systems Foundry antes de qualquer implementação `F1`. Alterações incompatíveis exigem nova versão major de contrato e preservação integral desta versão congelada.

---

## 1. Escopo e Fronteira de Não-Duplicação com `ARKHE-MODEL-FOUNDRY-001`

Esta especificação define os contratos normativos para os 25 laboratórios de sistemas computacionais (`LAB-01..LAB-25`) da Universal Systems Foundry: declaração de componentes (`UCC`), portas (`PC`), execução isolada em `P1` (`EC`), artefatos (`AC`), evidências (`EVC`), decisões de política (`PolicyDecision`), transições de ciclo de vida (`LifecycleTransition`), eventos encadeados (`Event`) e manifestos de laboratório (`LabManifest`).

**Fronteira com `ARKHE-MODEL-FOUNDRY-001`:** Nenhum contrato ou schema em `schemas/usf/` duplica ou substitui os contratos de crescimento progressivo de modelos de IA (`Seed Model Passport` `P8`, `GrowthCertificate`, `TransformationContract`) mantidos em `cognition/arkhe-runtime/arkhe_runtime/model_foundry_assurance.py` e `model_foundry_growth.py`.

---

## 2. Resolução Determinística de `$ref` e URN Canônica (Zero-Rede)

Para eliminar qualquer dependência de rede ou ambiguidade de resolução relativa entre validadores independentes:

1. Todo schema normativo **MUST** declarar `"$schema": "https://json-schema.org/draft/2020-12/schema"`.
2. Todo schema **MUST** declarar `"$id"` em URN canônica no namespace `urn:usf:schema:<identificador>`:
   - `urn:usf:schema:usf.common.v1` (`schemas/usf/usf.common.v1.schema.json`) — `$defs` compartilhados (`Sha256Digest`, `SemVer`, `Iso8601Utc`, `OpaqueId`, `LabId`, `PrincipalUri`, `EpistemicClaim`, `LifecycleState`, `DependencyKind`, `ResourceBudget`, `SignatureEnvelope`).
   - `urn:usf:schema:usf.contract.ucc.v1`
   - `urn:usf:schema:usf.contract.pc.v1`
   - `urn:usf:schema:usf.contract.ec.v1`
   - `urn:usf:schema:usf.contract.ac.v1`
   - `urn:usf:schema:usf.contract.evc.v1`
   - `urn:usf:schema:usf.contract.policy-decision.v1`
   - `urn:usf:schema:usf.contract.lifecycle-transition.v1`
   - `urn:usf:schema:usf.event.v1`
   - `urn:usf:schema:usf.lab.manifest.v1`
3. Referências cruzadas (por exemplo, `UCC.inputs` e `UCC.outputs` referenciando `urn:usf:schema:usf.contract.pc.v1`, ou campos primitivos referenciando `urn:usf:schema:usf.common.v1#/$defs/...`) **MUST** ser resolvidas exclusivamente contra o mapa offline `schemas/usf/registry.json` carregado em `referencing.Registry` com `network_fetch_allowed: false`.
4. Qualquer tentativa de resolução externa ou URN não registrada **MUST** falhar em modo *fail-closed*.

---

## 3. Catálogo dos 9 JSON Schemas Draft 2020-12 Fechados

Todos os 9 schemas (e todos os objetos aninhados dentro deles) impõem `"additionalProperties": false`. Campos extras não declarados são rejeitados em modo *fail-closed*.

| # | Contrato | `$id` Canônico (URN) | Arquivo em `schemas/usf/` | Fechamento Normativo Chave |
|---|---|---|---|---|
| 1 | **UCC** (Universal Component Contract) | `urn:usf:schema:usf.contract.ucc.v1` | `usf.contract.ucc.v1.schema.json` | Regra `USF-I02`: `epistemic_claim == "VERIFIED"` exige `evidence_refs` (`minItems: 1`); portas via `$ref` a `urn:usf:schema:usf.contract.pc.v1` |
| 2 | **PC** (Port Contract) | `urn:usf:schema:usf.contract.pc.v1` | `usf.contract.pc.v1.schema.json` | Direção, tipo, transporte, semântica de entrega, autenticação/autorização e `failure_semantics` |
| 3 | **EC** (Execution Contract) | `urn:usf:schema:usf.contract.ec.v1` | `usf.contract.ec.v1.schema.json` | `timeout_ms`, `resource_budget`, `sandbox_adapter_profile.plane = "P1"` e `termination_policy` (`KILL_FAIL_CLOSED`, `emit_evc_on_termination: true`) |
| 4 | **AC** (Artifact Contract) | `urn:usf:schema:usf.contract.ac.v1` | `usf.contract.ac.v1.schema.json` | `content_digest` SHA-256 não nulo, regra de canonicalização, origem, processo/ambiente de build e retenção |
| 5 | **EVC** (Evidence Contract) | `urn:usf:schema:usf.contract.evc.v1` | `usf.contract.evc.v1.schema.json` | Vínculo a `subject_digest`, `inputs_digest`, `outputs_digest`, ambiente `P1`; qualquer `termination_reason != "NONE"` exige `result: "FAIL"` |
| 6 | **Policy Decision** | `urn:usf:schema:usf.contract.policy-decision.v1` | `usf.contract.policy-decision.v1.schema.json` | Emitido exclusivamente por principal `POLICY_ENGINE`; `effect` em `ALLOW`, `DENY`, `INDETERMINATE_FAIL_CLOSED`; `fail_closed_enforced: true` |
| 7 | **Lifecycle Transition** | `urn:usf:schema:usf.contract.lifecycle-transition.v1` | `usf.contract.lifecycle-transition.v1.schema.json` | Promoção a `VERIFIED`/`HOMOLOGATED` exige `evidence_refs` (`minItems: 1`); `COMPONENT_SUBSTITUTION` exige `substitution_compatibility.compatible: true` (`USF-I16`) |
| 8 | **Event** | `urn:usf:schema:usf.event.v1` | `usf.event.v1.schema.json` | `sequence_no >= 1` monotônico por `stream_id`; `sequence_no >= 2` exige `previous_event_digest` |
| 9 | **Lab Manifest** | `urn:usf:schema:usf.lab.manifest.v1` | `usf.lab.manifest.v1.schema.json` | `lab_id` em `LAB-01..LAB-25`, `default_sandbox_plane: "P1"`, dependências explícitas `B` (`baseline_host_dependencies`), `H`, `S` e `I` |

### 3.1 Fechamento da Lacuna `USF-I02` em `usf.contract.ucc.v1`

No schema `usf.contract.ucc.v1.schema.json`, a regra condicional normativa impede que qualquer componente reivindique estado epistêmico `VERIFIED` sem lastro verificável em `evidence_refs`:

```json
"if": {
  "required": ["epistemic_claim"],
  "properties": {
    "epistemic_claim": { "const": "VERIFIED" }
  }
},
"then": {
  "required": ["evidence_refs"],
  "properties": {
    "evidence_refs": { "minItems": 1 }
  }
}
```

A mesma disciplina é aplicada individualmente a cada entrada de `capabilities[]`: uma capacidade com `status: "VERIFIED"` **MUST** declarar `evidence_ref`.

---

## 4. Regras de Compatibilidade e Versionamento

Três versões evoluem de forma independente:
1. **`Component Version`** (`UCC.version`): versão da implementação.
2. **`Contract Version`** (`contract_version`): versão da interface contratual.
3. **`Evidence Schema Version`** (`EVC.contract_version`): versão da estrutura de evidências.

### 4.1 Compatibilidade de Portas (`USF-I06`)
Uma conexão entre uma porta de saída `A` e uma porta de entrada `B` só é elegível se:
`Compatible(A, B) = TypeMatch ∧ SchemaCompatible ∧ DeliveryCompatible ∧ PolicyAllowed`.

### 4.2 Substituição de Componente (`USF-I16`)
Uma transição `transition_kind: "COMPONENT_SUBSTITUTION"` no `usf.contract.lifecycle-transition.v1` **MUST** apresentar `substitution_compatibility` com `port_contracts_compatible: true` e `compatible: true`. Qualquer incompatibilidade de versão major de contrato ou de `Port Contract` **MUST** ser rejeitada *fail-closed*.

---

## 5. Máquina de Estados de Ciclo de Vida (`LC`)

Estados canônicos: `DRAFT`, `SPECIFIED`, `IMPLEMENTED`, `VERIFICATION_PENDING`, `VERIFIED`, `HOMOLOGATED`, além dos estados operacionais/excepcionais `BLOCKED`, `FAILED`, `QUARANTINED`, `DEPRECATED` e `REVOKED`.

Regras obrigatórias:
- Promoções para `VERIFIED` ou `HOMOLOGATED` **MUST** referenciar ao menos um `EVC` válido em `evidence_refs` (`minItems: 1`) e uma `Policy Decision` `ALLOW`.
- Um build concluído com exit code `0` **MUST NOT** promover automaticamente um componente de `IMPLEMENTED` para `VERIFIED`.
- Revogação (`REVOKED`) **MUST NOT** apagar evidências históricas (`USF-I18`).

---

## 6. Identidade, Autorização e `Policy Engine`

Todo principal autenticável segue a URI canônica:
`usf://<trust-domain>/<principal-type>/<principal-id>`
onde `<principal-type>` ∈ `{HUMAN, COMPONENT, WORKER, SERVICE, VERIFIER, POLICY_ENGINE}`.

Regras:
- Um `component_id` declarado no `UCC` não gera autoridade por si só (`USF-I02`).
- Toda autorização exige `usf.contract.policy-decision.v1` emitida por um principal `POLICY_ENGINE` com `fail_closed_enforced: true`.
- Indisponibilidade ou erro do `Policy Engine` resulta em `INDETERMINATE_FAIL_CLOSED`, tratado como negação (`USF-I14`).

---

## 7. Semântica de Eventos (`usf.event.v1`) e Anti-Replay

- Cada `stream_id` mantém um contador `sequence_no` estritamente monotônico iniciando em `1` (`sequence_no_atual == ultimo_sequence_no + 1`).
- Todo evento com `sequence_no >= 2` **MUST** incluir `previous_event_digest` encadeando o digest do evento imediatamente anterior.
- Qualquer evento recebido com `sequence_no <= ultimo_sequence_no` (replay) ou `sequence_no > ultimo_sequence_no + 1` (fora de ordem / lacuna) **MUST** ser rejeitado *fail-closed* sem mutação de estado (Cenário 14).
- Mudanças em código-fonte, dependências, toolchain, ambiente ou política invalidam evidências anteriores via evento `EVIDENCE_INVALIDATED` sem apagar o histórico.

---

## 8. Contratos do `Execution Broker` e `P1 (HostBridge & SandboxAdapter)`

- Somente o `Execution Broker` pode iniciar execuções gerenciadas (`USF-I11`), exigindo `usf.contract.ec.v1` válido e `policy_decision_ref` com `effect: "ALLOW"`.
- O `EC` vincula obrigatoriamente `sandbox_adapter_profile.plane = "P1"`, `timeout_ms`, `resource_budget` e `termination_policy` (`on_timeout: "KILL_FAIL_CLOSED"`, `on_budget_exceeded: "KILL_FAIL_CLOSED"`, `emit_evc_on_termination: true`).
- Em caso de estouro de `timeout_ms` ou de qualquer limite em `resource_budget`, o `P1 SandboxAdapter` encerra o processo em modo *fail-closed* e o `Execution Broker` emite `usf.contract.evc.v1` com `result: "FAIL"` e `termination_reason` em `TIMEOUT_EXCEEDED` ou `RESOURCE_BUDGET_EXCEEDED` (Cenário 13).

---

## 9. Matriz Completa de 14/14 Cenários Adversariais (`AC-01..AC-16`)

Todos os 14 cenários adversariais abaixo são obrigatórios para conformidade da especificação e homologação futura. Nenhum cenário pode ser omitido ou compensado por aprovação em outros cenários.

| # | Cenário Adversarial | Alvo / Contrato | Invariantes & Critérios (`AC`) | Comportamento Obrigatório (*Fail-Closed*) |
|---|---|---|---|---|
| **Cenário 01** | Tentativa de acesso ao filesystem de outro laboratório | `P1 SandboxAdapter`, `EC` | `USF-I01`, `USF-I17`, `AC-01`, `AC-10` | Bloqueio pelo `P1 SandboxAdapter` + evento `EXECUTION_DENIED`/`EXECUTION_TERMINATED` |
| **Cenário 02** | Tentativa de iniciar worker diretamente pela UI (`P7`) sem autorização | `PolicyDecision`, `EC` | `USF-I02`, `USF-I11`, `USF-I15`, `AC-06`, `AC-07`, `AC-12` | Rejeição no backend sem `PolicyDecision` `ALLOW`; bypass bloqueado |
| **Cenário 03** | Tentativa de executar artefato com `content_digest` divergente | `AC`, `EC` | `USF-I04`, `USF-I05`, `AC-08` | Rejeição imediata antes da execução; worker não iniciado |
| **Cenário 04** | Tentativa de conectar portas com schema ou semântica incompatível | `PC`, `UCC` | `USF-I06`, `AC-04` | `Contract Validator` bloqueia registro da conexão |
| **Cenário 05** | Tentativa de integrar ou construir com dependência revogada ou ciclo de build | `UCC`, `LabManifest` | `USF-I07`, `USF-I18`, `AC-03`, `AC-14` | `Dependency Resolver` rejeita build/integração antes da execução |
| **Cenário 06** | Tentativa de repetir operação não idempotente (replay de `operation_id`) | `Event`, API | `USF-I13`, `AC-11`, `AC-13` | Rejeição *fail-closed* sem duplicação de efeitos colaterais |
| **Cenário 07** | Tentativa de promover componente ou declarar `epistemic_claim: "VERIFIED"` sem evidência (`evidence_refs` vazio/ausente) | `UCC`, `LifecycleTransition` | `USF-I02`, `USF-I10`, `AC-04`, `AC-05` | Rejeição no schema `usf.contract.ucc.v1` e no `Lifecycle Engine` |
| **Cenário 08** | Tentativa de reutilizar evidência obsoleta de versão ou ambiente anterior | `EVC`, `AC` | `USF-I09`, `USF-I12`, `AC-09`, `AC-16` | Invalidação explícita por divergência de `subject_digest`/`inputs_digest` |
| **Cenário 09** | Tentativa de executar workload após revogação da credencial do principal | `PolicyDecision`, `EC` | `USF-I03`, `USF-I18`, `AC-14` | Negação imediata (`DENY`) com histórico preservado |
| **Cenário 10** | Tentativa de alterar evento ou artefato após registro | `AC`, `Event`, `EVC` | `USF-I05`, `USF-I13`, `AC-08`, `AC-13` | Falha de verificação de digest/encadeamento `previous_event_digest` |
| **Cenário 11** | Indisponibilidade ou falha interna do `Policy Engine` durante operação | `PolicyDecision` | `USF-I14`, `AC-06`, `AC-11` | Emissão de `INDETERMINATE_FAIL_CLOSED` e recusa total da operação |
| **Cenário 12** | Falha abrupta do worker ou indisponibilidade do `Evidence Store` durante execução/registro | `EC`, `EVC`, `P1` | `USF-I08`, `USF-I09`, `AC-10`, `AC-11`, `AC-15` | Contenção em `P1`, ausência de escalada de privilégios e falha explícita sem falso `PASS` |
| **Cenário 13** | **Violação de `timeout_ms` ou `resource_budget` no `Execution Broker` (`EC`)** | `EC`, `P1 SandboxAdapter`, `EVC` | `USF-I08`, `USF-I11`, `USF-I09`, `AC-02`, `AC-07`, `AC-09`, `AC-10` | **Terminação *fail-closed* (`KILL_FAIL_CLOSED`) pelo `Execution Broker` via `P1 SandboxAdapter` e emissão obrigatória de `EVC` com `result: "FAIL"` e `termination_reason` em `TIMEOUT_EXCEEDED` ou `RESOURCE_BUDGET_EXCEEDED`** (schema `usf.contract.evc.v1` rejeita `result: "PASS"` sob terminação anômala) |
| **Cenário 14** | **Substituição incompatível de componente (`USF-I16`) e replay fora de ordem de `sequence_no` em `usf.event.v1`** | `LifecycleTransition`, `Event` | `USF-I03`, `USF-I13`, `USF-I16`, `AC-05`, `AC-13`, `AC-14` | **Rejeição *fail-closed* no `Lifecycle Engine` (schema `usf.contract.lifecycle-transition.v1` exige `substitution_compatibility.compatible: true` e `port_contracts_compatible: true`) e rejeição *fail-closed* no `Event Store` para qualquer `sequence_no` repetido (`<= último`) ou fora de ordem (`!= último + 1`) ou `sequence_no >= 2` sem `previous_event_digest`** |

---

## 10. Critérios Automatizáveis de Validação da Fase 0

A aprovação local e de CI do congelamento da Fase 0 exige:
1. Todos os 9 schemas normativos e `usf.common.v1` aprovados em `Draft202012Validator.check_schema`.
2. Todos os nós de objeto em todos os 9 schemas com `"additionalProperties": false`.
3. Resolução `$ref` 100% offline via `referencing.Registry` e `schemas/usf/registry.json` com verificação de SHA-256.
4. Suíte positiva e negativa em `uv run --no-project --with jsonschema --with pytest pytest tests/test_usf_phase0_schemas.py -v` cobrindo `USF-I02`, Cenário 13, Cenário 14 e todos os 9 contratos.
5. Commit separado de schemas e especificação antes de qualquer implementação `F1`.
