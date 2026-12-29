# CTRL-BASE-001 — Separação Documentação-para-Enforcement (*Documentary-to-Enforcement Separation*)

**Identificador:** `CTRL-BASE-001`  
**Contrato normativo pai:** [`ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1`](./ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1.md)  
**Repositório canônico:** `rafael-arkhe/arkhe-chain`  
**Implementações canônicas:** `browser/arkhe-agi-browser/trust_layer.mjs` (`ControlRegistry`) e `browser/arkhe-agi-browser/extension_webext.mjs` (`validateControlRecordEvidence`, `assertExtensionScopeTruth`, `buildTrustMonitorSnapshot`)

---

## 1. Princípio Normativo

Documentação, especificações, arquivos de configuração estática e *mocks* **nunca** constituem evidência de enforcement em runtime. Nenhum controle do Arkhe AGI Browser pode ser classificado como `ENFORCED_VERIFIED` — nem nenhum alvo de compatibilidade pode ser promovido de `SUPPORTED_BY_DOCUMENTATION` para `TESTED` / `TESTED_IN_REAL_BROWSER` — sem evidência criptográfica verificada produzida por execução real.

---

## 2. Taxonomia Fechada de Estados

### 2.1 Estados de Controle (`CONTROL_STATES` / `CONTROL_STATE`)

| Estado | Significado Normativo |
|---|---|
| `PLANNED` | Controle previsto em arquitetura, sem especificação fechada ou implementação. |
| `SPECIFIED` | Controle formalmente especificado em contrato normativo, ainda sem código executável. |
| `IMPLEMENTED_UNVERIFIED` | Controle implementado em código executável, porém sem evidência verificada de teste adversarial em runtime. |
| `ENFORCED_VERIFIED` | Controle ativo em código executável com evidência SHA-256 válida, recente e vinculada a teste negativo/adversarial executado em runtime. |
| `NOT_ENFORCEABLE_IN_SCOPE` | Controle fisicamente ou arquiteturalmente fora do escopo do modo de execução atual (ex.: modo `extension_only`). |

### 2.2 Estados de Auditoria (`AUDIT_STATES` / `AUDIT_STATE`)

| Estado | Significado Normativo |
|---|---|
| `FAILED` | Verificação executada com falha ou evidência expirada/inválida. |
| `NOT_TESTED` | Controle ainda não submetido a verificação executável. |
| `NOT_APPLICABLE` | Auditoria não aplicável ao escopo declarado. |
| `EXTERNAL_DEPENDENCY` | Garantia depende de camada externa fora da extensão (kernel do SO, HSM/TPM/TEE, binário nativo do navegador ou host WORM). |

---

## 3. Schema Obrigatório de `ControlRecord` (9 Campos)

Todo registro em `ControlRegistry` deve fornecer integralmente os 9 campos definidos em `CONTROL_RECORD_FIELDS`:

1. `control_id` (string não vazia)
2. `control_state` (um dos 5 valores de `CONTROL_STATES`)
3. `audit_state` (um dos 4 valores de `AUDIT_STATES`)
4. `enforcement_layer` (camada concreta de execução)
5. `code_location` (caminho do código executável ou referência `external://...` para limites fora de escopo)
6. `verification_method` (método de verificação empregado)
7. `evidence_hash` (digest SHA-256 de 64 caracteres hexadecimais não zerado para `ENFORCED_VERIFIED`, ou `null` quando não verificado)
8. `verified_at` (carimbo temporal válido dentro da janela de frescor para `ENFORCED_VERIFIED`, ou `null` quando não verificado)
9. `limitations` (descrição objetiva das limitações remanescentes)

Qualquer ausência de campo ou valor fora das enumerações fechadas resulta em rejeição fail-closed (`REJECTED_CONTROL_PROMOTION_VIOLATION`).

---

## 4. As 7 Regras Fail-Closed de Promoção para `ENFORCED_VERIFIED`

1. **Regra 1 (Proibição documental)**: métodos baseados apenas em documentação (`documentation`, `spec`, `readme`, `adr`, `markdown`, `design_doc`, `DOCUMENTARY`, `DOCUMENTARY_ONLY`, `DOC_ONLY`) são rejeitados.
2. **Regra 2 (Proibição de mock/estático)**: métodos baseados em *mock*, *stub* ou configuração estática (`mock`, `stub`, `static_config`, `yaml_config`, `json_config`, `config_only`, `MOCK`, `MOCKED`, `STATIC`, `STATIC_ANALYSIS`, `SELF_ATTESTED`, `MANUAL_CLAIM`, `NONE`) são rejeitados.
3. **Regra 3 (Teste negativo/adversarial obrigatório)**: `ENFORCED_VERIFIED` exige método válido de teste adversarial em runtime (`runtime_adversarial_test`, `runtime_negative_test`, `runtime_consumer_adversarial_test`, `RUNTIME_E2E_VERIFIED`, `BROWSER_INTEGRATION_TEST`, `CRYPTOGRAPHIC_ATTESTATION`, `LIVE_HARNESS_PROBE`) com aprovação explícita do teste negativo (`negative_test_passed === true`).
4. **Regra 4 (Integridade criptográfica da evidência)**: exige `evidence_hash` SHA-256 válido (64 dígitos hexadecimais) e diferente de `"0".repeat(64)`.
5. **Regra 5 (Frescor temporal da evidência)**: exige `verified_at` válido, não futuro (respeitada tolerância de deriva de relógio) e dentro da janela máxima de expiração (`maxEvidenceAgeMs`). Evidência expirada degrada o estado de auditoria para `FAILED`.
6. **Regra 6 (Localização executável concreta)**: exige `enforcement_layer` não vazio (diferente de `documentation`/`none`) e `code_location` apontando para código executável real (proibidos caminhos `.md` ou `docs/`).
7. **Regra 7 (Imutabilidade de limites fora de escopo)**: controles travados em `NOT_ENFORCEABLE_IN_SCOPE` não podem ser sobrescritos nem promovidos em modo `extension_only`.

---

## 5. Os 6 Limites Estruturais *Extension-Only*

Os seis controles abaixo são pré-registrados e travados em `control_state = "NOT_ENFORCEABLE_IN_SCOPE"` e `audit_state = "EXTERNAL_DEPENDENCY"` no modo `extension_only`:

| ID (`trust_layer.mjs`) | ID (`extension_webext.mjs`) | Camada Externa | Limitação Estrutural |
|---|---|---|---|
| `EXT-LIM-001` | `CTRL-EXT-LIMIT-01` | `OS_KERNEL_SANDBOX` | Isolamento de processos no kernel (`seccomp`/Landlock/AppContainer) não é aplicável por extensão de navegador. |
| `EXT-LIM-002` | `CTRL-EXT-LIMIT-02` | `HARDWARE_TEE_ROOT_OF_TRUST` | Custódia de chaves em hardware (HSM/TPM/TEE) e atestação remota estão fora do escopo WebExtension. |
| `EXT-LIM-003` | `CTRL-EXT-LIMIT-04` | `NATIVE_BROWSER_BINARY_INTEGRITY` | Integridade do binário nativo do navegador e imposição de política gerenciada corporativa exigem controle fora da extensão. |
| `EXT-LIM-004` | `CTRL-EXT-LIMIT-03` | `OS_NETWORK_EGRESS_FIREWALL` | Interceptação de sockets brutos e bloqueio de saída fora do navegador em nível de SO não são aplicáveis via extensão. |
| `EXT-LIM-005` | `CTRL-EXT-LIMIT-06` | `OS_PHYSICAL_INPUT_AUTHENTICITY` | Autenticidade de entrada física HID e prevenção de exfiltração por aplicativos externos estão fora do escopo da extensão. |
| `EXT-LIM-006` | `CTRL-EXT-LIMIT-05` | `OUT_OF_BAND_WORM_STORAGE` | Armazenamento WORM fora de banda resistente a adulteração do perfil local e proteção de persistência no kernel exigem daemon externo. |

---

## 6. Regra de Compatibilidade e Apresentação no Trust Monitor UI (`CTRL-I08`)

1. Todo manifesto gerado para WebExtensions MV3/Firefox nasce com `compatibility_status = "SUPPORTED_BY_DOCUMENTATION"`.
2. Nenhuma rotina ou arquivo sob `browser/arkhe-agi-browser/` pode promover `SUPPORTED_BY_DOCUMENTATION` para `TESTED` ou `TESTED_IN_REAL_BROWSER` sem `real_browser_verified = true` e `browser_execution_evidence_hash` SHA-256 válido.
3. O Trust Monitor UI (`CTRL-I08`) reporta exclusivamente os quatro contadores segregados (`ENFORCED_VERIFIED`, `IMPLEMENTED_UNVERIFIED`, `SPECIFIED_OR_PLANNED`, `NOT_ENFORCEABLE_IN_SCOPE`), sendo proibida qualquer métrica agregada que misture controles planejados/especificados ou fora de escopo com controles efetivamente verificados.
