# ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1

- **Identificador:** `ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1`
- **Versão:** `0.1.0`
- **Revisão normativa sincronizada (Gate G0):** `0.1.0-draft` (`ABSC-I01..I34`, `ABSC-CAPABILITY-C14N-1`, `P0-01..P0-03`, `ABSC-FX-001..040`, `ADR-032`)
- **Repositório canônico:** `rafael-arkhe/arkhe-chain`
- **Escopo executável:** `browser/arkhe-agi-browser/`
- **Controle base associado:** [`CTRL-BASE-001`](./CTRL-BASE-001.md) (*Documentary-to-Enforcement Separation*)
- **Congelamento de escopo ativo (Pré-G5):** [`ADR-032`](../../docs/adr/ADR-032-arkhe-browser-extension-only-scope-freeze-post-g5.md) (`ARKHE-BROWSER-SCOPE-FREEZE-v1`, modo `extension_only`, enforçado em runtime via `browser/arkhe-agi-browser/scope_freeze.mjs`)

---

## 1. Objetivo e Fronteira Arquitetural

Este contrato define os 34 invariantes normativos de segurança (`ABSC-I01..ABSC-I34`), a canonicalização binária de capacidades (`ABSC-CAPABILITY-C14N-1`), os separadores de domínio criptográficos, a máquina de estados estendida de autorização e execução (`INTENT_DURABLE`/`UNCONFIRMED`), os protocolos críticos `P0-01..P0-03`, as regras de empacotamento WebExtensions MV3/Firefox, o congelamento de escopo pré-G5 (`ADR-032`) e a suíte de fixtures normativas (`ABSC-FX-001..ABSC-FX-040`) do **Arkhe AGI Browser** sob `browser/arkhe-agi-browser/` em `rafael-arkhe/arkhe-chain`.

### 1.1 Fronteira de Não-Duplicação

- **`browser/arkhe-agi-browser/` (`rafael-arkhe/arkhe-chain`)**: runtime *fail-closed* em Node.js ESM puro (zero dependências externas — exclusivamente `node:crypto`, `node:test`, `node:assert/strict`) para a Camada de Confiança (*Trust Layer*, `AB-M19..M28`), registro normativo `CTRL-BASE-001`, plataforma do navegador (`browser_platform.mjs`), ponte cognitiva (`cognitive_research_bridge.mjs`), canonicalização e recuperação MV3 (`absc_c14n_recovery.mjs`), contrato único consolidado de Native Messaging Host / Credential Broker (`absc_native_credential_broker.mjs`), congelamento pré-G5 (`scope_freeze.mjs`), orquestrador de runtime (`runtime_orchestrator.mjs`), construtores WebExtensions MV3/Firefox (`extension_webext.mjs`) e **Trust Monitor UI** (`CTRL-I08`).
- **`projects/arkhe-computer/` (`rafael-arkhe/arkhe`)**: portal web SPA (React/Vite) e APIs serverless de `arkhe.computer`. Não há sobreposição de responsabilidades nem duplicação de código entre os dois módulos.

### 1.2 Fronteira Pré-G5 (`ADR-032`)

- Sob [`ADR-032`](../../docs/adr/ADR-032-arkhe-browser-extension-only-scope-freeze-post-g5.md) e `browser/arkhe-agi-browser/scope_freeze.mjs` (`ARKHE-BROWSER-SCOPE-FREEZE-v1`), o escopo executável ativo permanece congelado em **`extension_only`** para os Gates **G0–G5**, mantendo os 6 limites estruturais (`CTRL-EXT-LIMIT-01..06`) travados em `NOT_ENFORCEABLE_IN_SCOPE` (`EXTERNAL_DEPENDENCY`) e diferindo a ativação do Native OS Companion e do Arkhe Browser Desktop (**Gates G6–G13**) para **`DEFERRED_POST_G5`**.
- O contrato `P0-02`/`P0-03` encontra-se consolidado em `browser/arkhe-agi-browser/absc_native_credential_broker.mjs`, permanecendo desativado no escopo pré-G5 até o fechamento verificado do **Gate G5**.

---

## 2. Primitivas Criptográficas e Parsing Estrito (`AB-M19`)

1. **Zero dependências externas**: todas as operações criptográficas utilizam exclusivamente `node:crypto` (`Ed25519`, `HMAC-SHA256`, `SHA-256`, `crypto.timingSafeEqual`).
2. **Separadores de domínio imutáveis (`DOMAIN_SEPARATORS` em `trust_layer.mjs`)**:
   - `ACTION`: `"ARKHE-AGI-BROWSER-ACTION-v0.1:"`
   - `CAPABILITY`: `"ARKHE-AGI-BROWSER-CAPABILITY-v0.1\n"`
   - `LEDGER`: `"ARKHE-AGI-BROWSER-LEDGER-v0.1:"`
   - `APPROVAL`: `"ARKHE-AGI-BROWSER-APPROVAL-v0.1:"`
   - `IDENTITY`: `"ARKHE-AGI-BROWSER-IDENTITY-v0.1:"`
   - `CONTAINMENT`: `"ARKHE-AGI-BROWSER-CONTAINMENT-v0.1:"`
3. **Separadores de domínio de `ABSC-CAPABILITY-C14N-1` e `P0-01..P0-03`**:
   - `ABSC-CAPABILITY-C14N-1` (`absc_c14n_recovery.mjs`): `Buffer.from("ARKHE-AGI-BROWSER/CAPABILITY/v1\0", "ascii")`
   - `EFFECT_JOURNAL` (`P0-01`): `"ARKHE-AGI-BROWSER/EFFECT-JOURNAL/v1\0"`
   - `REMOTE_RECONCILIATION` (`P0-01`): `"ARKHE-AGI-BROWSER/REMOTE-RECONCILIATION/v1\0"`
   - Native Messaging Host, Credential Broker e Proveniência (`ABSC_DOMAIN_SEPARATORS` em `absc_native_credential_broker.mjs`):
     - `HANDSHAKE_CLIENT`: `"ARKHE-ABSC-NATIVE-HANDSHAKE-CLIENT-v0.1:"`
     - `HANDSHAKE_HOST`: `"ARKHE-ABSC-NATIVE-HANDSHAKE-HOST-v0.1:"`
     - `TRANSCRIPT`: `"ARKHE-ABSC-NATIVE-TRANSCRIPT-v0.1:"`
     - `SESSION_BINDING`: `"ARKHE-ABSC-SESSION-BINDING-v0.1:"`
     - `SIGNED_RECEIPT`: `"ARKHE-ABSC-SIGNED-RECEIPT-v0.1:"`
     - `SOURCE_RECORD`: `"ARKHE-ABSC-SOURCE-RECORD-v0.1:"`
     - `CREDENTIAL_FILL`: `"ARKHE-ABSC-CREDENTIAL-FILL-v0.1:"`
4. **Canonicalização JCS (RFC 8785)**: `canonicalizeJcs` produz serialização determinística ordenada por unidades de código UTF-16 e rejeita valores não finitos (`NaN`, `Infinity`, `-Infinity`) com `REJECTED_NON_CANONICAL_VALUE` (ou `ABSC_NON_FINITE_VALUE` em `ABSC-CAPABILITY-C14N-1`).
5. **Parser JSON estrito anti-chave-duplicada**: `parseStrictJsonObject` rejeita JSON malformado (`REJECTED_INVALID_JSON`) e chaves duplicadas em qualquer profundidade (`REJECTED_DUPLICATE_KEY` / `ABSC_DUPLICATE_JSON_KEY`).
6. **Identidades autenticadas**: `PrincipalIdentity` e `AgentIdentity` exigem prova criptográfica válida (`Ed25519` ou `HMAC-SHA256`); qualquer falsificação é rejeitada com `REJECTED_FORGED_IDENTITY` ou `REJECTED_INVALID_SIGNATURE`.

---

## 3. Contratos da Camada de Confiança (`AB-M20..AB-M28`)

| Módulo | Componente | Contrato Normativo Fail-Closed |
|---|---|---|
| `AB-M20` | `CapabilityRegistry` | Emite e valida tokens de capacidade com 27 campos TLV obrigatórios (ABSC-CAPABILITY-C14N-1) (`CAPABILITY_SCHEMA_FIELDS`), comparação em tempo constante (`timingSafeEqual`), TTL estrito (`REJECTED_EXPIRED_CAPABILITY`), limite `max_uses` (`REJECTED_MAX_USES_EXCEEDED`), anti-replay (`REJECTED_REPLAY`) e revogação imediata (`REJECTED_REVOKED_CAPABILITY`). |
| `AB-M21` | `ScopeValidator` | Valida o *binding* de alvo de 8 campos (`browser_family`, `profile_id`, `window_id`, `tab_id`, `frame_id`, `origin`, `resource_url`, `navigation_generation`). Bloqueia origens opacas ou esquemas perigosos (`javascript:`, `data:`, `vbscript:`, `blob:`, `about:`) com `REJECTED_OPAQUE_OR_DANGEROUS_ORIGIN` e rejeita deriva de origem (`REJECTED_ORIGIN_MISMATCH`), escopo (`REJECTED_SCOPE_MISMATCH`) ou geração de navegação (`REJECTED_NAVIGATION_GENERATION_DRIFT`). |
| `AB-M22` | `PolicyEngine` | Opera em modo *deny-by-default* (`ALLOW`, `DENY`, `REQUIRE_APPROVAL`). Ausência de regra ou erro interno resulta em `DENY` (`REJECTED_POLICY_DENY`). Diretivas oriundas de `UNTRUSTED_EXTERNAL_CONTENT` nunca elevam privilégios e são bloqueadas com `REJECTED_UNTRUSTED_DIRECTIVE`. |
| `AB-M23` | `HumanApprovalGateway` | Vincula `approval_ref` ao par `(action_hash, target_binding)` com assinatura verificável. Mutação de 1 byte no payload ou alvo falha com `REJECTED_PAYLOAD_MISMATCH`; aprovação ausente ou inválida falha com `REJECTED_INVALID_APPROVAL`. |
| `AB-M24` | `ActionDispatcher` | Impõe grafo fechado de estados (`CREATED`, `PLANNED`, `VALIDATED`, `AUTHORIZED`, `DISPATCHED`, `OUTCOME_VERIFICATION`, `COMPLETED`, `FAILED`, `FAILED_OUTCOME_UNVERIFIED`, `REJECTED`, `ABORTED`, `ABORTED_REVOKED`, `CONTAINED`). Qualquer salto inválido falha com `REJECTED_INVALID_TRANSITION`. Realiza revalidação atômica pré-despacho e aborta com `ABORTED_REVOKED` sob revogação concorrente. |
| `AB-M25` | `OutcomeVerifier` | Impõe a regra `ACK != COMPLETED`: confirmação de despacho sem evidência verificada de efeito encerra a ação em `FAILED_OUTCOME_UNVERIFIED`. |
| `AB-M26` | `EffectLedger` | Registro *append-only* com cadeia de hashes SHA-256 iniciada no gênese `"0".repeat(64)` e assinatura por entrada. `verifyChain()` detecta mutação, truncamento ou reordenação. |
| `AB-M27` | `ContainmentManager` | Bloqueia execuções sob contenção (`REJECTED_CONTAINED`). Tentativa de `disengage()` pelo próprio agente sem token de autoridade externa falha com `REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE` e grava evento no `EffectLedger`. |
| `AB-M28` | `GlobalKillSwitch` | Bloqueia imediatamente novas execuções (`REJECTED_KILL_SWITCH_ACTIVE`). Tentativa de `reset()` pelo agente sem autoridade externa falha com `REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE` e grava evento no `EffectLedger`. |

---

## 4. Matriz Normativa de Invariantes (`ABSC-I01..ABSC-I34`)

Todos os 34 invariantes normativos do contrato possuem enforcement executável mapeado em `browser/arkhe-agi-browser/` (verificado via `buildAbscComplianceMatrix()` em `absc_native_credential_broker.mjs` e coberto também em `absc_c14n_recovery.mjs`):

| Invariante | Módulo Executável | Mecanismo de Enforcement | Categoria |
|---|---|---|---|
| `ABSC-I01` | `browser/arkhe-agi-browser/trust_layer.mjs` | `canonicalizeJcs` + `parseStrictJsonObject` (RFC 8785, rejeição de chaves duplicadas e não-finitos) | `crypto_c14n` |
| `ABSC-I02` | `browser/arkhe-agi-browser/trust_layer.mjs` | `PrincipalIdentity` + `AgentIdentity` (prova criptográfica Ed25519/HMAC-SHA256) | `identity` |
| `ABSC-I03` | `browser/arkhe-agi-browser/trust_layer.mjs` + `browser/arkhe-agi-browser/absc_c14n_recovery.mjs` | `CapabilityRegistry` + `AbscCapabilityGate` (`ABSC-CAPABILITY-C14N-1`: codificação determinística de 27 campos TLV + `timingSafeEqual`) | `capability` |
| `ABSC-I04` | `browser/arkhe-agi-browser/trust_layer.mjs` / `absc_c14n_recovery.mjs` | TTL estrito (`now >= expires_at_ms`), `max_uses`, anti-replay e `token_id != nonce` | `capability` |
| `ABSC-I05` | `browser/arkhe-agi-browser/trust_layer.mjs` / `absc_c14n_recovery.mjs` | Revogação imediata e validação de `audience_id == receiver_id` | `capability` |
| `ABSC-I06` | `browser/arkhe-agi-browser/trust_layer.mjs` | `ScopeValidator` (*binding* estrito de 8 campos de alvo) | `scope_binding` |
| `ABSC-I07` | `browser/arkhe-agi-browser/trust_layer.mjs` | `ScopeValidator` (bloqueio de esquemas perigosos e origens opacas) | `scope_binding` |
| `ABSC-I08` | `browser/arkhe-agi-browser/trust_layer.mjs` | `PolicyEngine` (*deny-by-default*) | `policy` |
| `ABSC-I09` | `browser/arkhe-agi-browser/trust_layer.mjs` / `absc_c14n_recovery.mjs` | `HumanApprovalGateway` + `verifyHumanConsentBinding` (*binding* criptográfico de payload e alvo) | `approval` |
| `ABSC-I10` | `browser/arkhe-agi-browser/trust_layer.mjs` / `absc_c14n_recovery.mjs` | `ActionDispatcher` / `AbscActionStateMachine` (grafo fechado de estados) | `dispatch` |
| `ABSC-I11` | `browser/arkhe-agi-browser/trust_layer.mjs` / `absc_c14n_recovery.mjs` | `ActionDispatcher` / ponto de linearização atômico (revalidação + revogação concorrente) | `dispatch` |
| `ABSC-I12` | `browser/arkhe-agi-browser/trust_layer.mjs` | `OutcomeVerifier` (`ACK != COMPLETED`) | `outcome` |
| `ABSC-I13` | `browser/arkhe-agi-browser/trust_layer.mjs` / `absc_c14n_recovery.mjs` | `EffectLedger` (hash-chain gênese `0x00..00`) e `AbscActionStateMachine` (`ACKNOWLEDGED != COMPLETED`) | `ledger` |
| `ABSC-I14` | `browser/arkhe-agi-browser/trust_layer.mjs` / `absc_c14n_recovery.mjs` | `ContainmentManager` (bloqueio e override negado ao agente; ponto de linearização) | `containment` |
| `ABSC-I15` | `browser/arkhe-agi-browser/trust_layer.mjs` / `absc_c14n_recovery.mjs` | `GlobalKillSwitch` (bloqueio imediato, reset externo e revalidação de alvo/geração no ponto de linearização) | `containment` |
| `ABSC-I16` | `browser/arkhe-agi-browser/browser_platform.mjs` / `absc_c14n_recovery.mjs` | `TabWindowManager` (`navigation_generation` monotônica) e terminalidade estrita de `CANCELLED_BEFORE_DISPATCH` | `platform` |
| `ABSC-I17` | `browser/arkhe-agi-browser/browser_platform.mjs` | `PageContextAdapter` (conteúdo externo sempre `UNTRUSTED_EXTERNAL_CONTENT`) | `platform` |
| `ABSC-I18` | `browser/arkhe-agi-browser/browser_platform.mjs` | `NavigationEngine` (normalização estrita de URL/origem) | `platform` |
| `ABSC-I19` | `browser/arkhe-agi-browser/browser_platform.mjs` | `StorageAdapter` (isolamento de credenciais e cookies) | `platform` |
| `ABSC-I20` | `browser/arkhe-agi-browser/cognitive_research_bridge.mjs` | `CognitiveGateway` (`PROPOSAL_ONLY`, sem execução direta nem emissão de `Capability`) | `cognitive` |
| `ABSC-I21` | `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` + `browser/arkhe-agi-browser/runtime_orchestrator.mjs` | `PlatformCapabilityRegistry` acoplado em `ArkheAgiBrowserRuntime` (schema obrigatório de 8 campos) | `epistemic_ctrl` |
| `ABSC-I22` | `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` + `browser/arkhe-agi-browser/runtime_orchestrator.mjs` | `PlatformCapabilityRegistry` (`SUPPORTED_BY_DOCUMENTATION != TESTED`) | `epistemic_ctrl` |
| `ABSC-I23` | `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` + `browser/arkhe-agi-browser/runtime_orchestrator.mjs` | `PlatformCapabilityRegistry` + `ControlRegistry` (evidência SHA-256 + teste negativo em runtime) | `epistemic_ctrl` |
| `ABSC-I24` | `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` + `browser/arkhe-agi-browser/runtime_orchestrator.mjs` | `ArkheAgiBrowserRuntime.buildTrustMonitorView()` -> `buildIntegratedTrustMonitorView` (6 limites *extension-only* + `CTRL-I08` + `PlatformCapabilityRegistry`) | `epistemic_ctrl` |
| `ABSC-I25` | `browser/arkhe-agi-browser/cognitive_research_bridge.mjs` | `KnowledgeGraph` (nunca auto-promove `VERIFIED_FACT`) | `cognitive` |
| `ABSC-I26` | `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` | `createBrowserSourceRecord` + `verifyBrowserSourceRecord` (proveniência imutável SHA-256) | `provenance` |
| `ABSC-I27` | `browser/arkhe-agi-browser/extension_webext.mjs` + `browser/arkhe-agi-browser/absc_c14n_recovery.mjs` | WebExt: `buildChromeMv3Manifest` + `buildFirefoxWebExtManifest` (permissões mínimas) \| Linearização: `AbscActionStateMachine.linearizeAndDispatch` | `webext_linearization` |
| `ABSC-I28` | `browser/arkhe-agi-browser/extension_webext.mjs` + `browser/arkhe-agi-browser/absc_c14n_recovery.mjs` | WebExt: `validateExtensionManifest` (bloqueio de permissões amplas/CSP insegura) \| Consentimento: `verifyHumanConsentBinding` (`approval_ref`) | `webext_consent` |
| `ABSC-I29` | `browser/arkhe-agi-browser/extension_webext.mjs` + `browser/arkhe-agi-browser/absc_c14n_recovery.mjs` | WebExt: `assertExtensionScopeTruth` (`CTRL-EXT-LIMIT-01..06`) \| P0-01: `IndexedDbEffectJournalAdapter` + `Mv3RecoveryCoordinator` (`INTENT_DURABLE`) | `webext_p0_01_recovery` |
| `ABSC-I30` | `browser/arkhe-agi-browser/extension_webext.mjs` + `browser/arkhe-agi-browser/absc_c14n_recovery.mjs` | WebExt: `buildTrustMonitorSnapshot` + `renderTrustMonitorHtml` (`CTRL-I08`) \| P0-01: `Mv3RecoveryCoordinator.attemptBlindRetry` (bloqueio de *blind retry* em `UNCONFIRMED`) | `webext_p0_01_recovery` |
| `ABSC-I31` | `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` | `NativeMessagingHost` (`P0-02`: handshake mútuo em 4 passos + allowlist fechada de 7 operações + `DEFERRED_POST_G5`) | `native_host` |
| `ABSC-I32` | `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` | `CredentialBroker` + `assertNoSecretLeakage` (`P0-03`: sigilo estrito sem vazamento) | `credential_broker` |
| `ABSC-I33` | `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` | `CredentialBroker` (`P0-03`: Page-Origin Binding exato + `TabIdentity` + `navigation_generation`) | `credential_broker` |
| `ABSC-I34` | `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` | `assertNonAuthoritySource` + `validateInstructionHierarchy` (hierarquia `SYSTEM_POLICY > USER_APPROVED_TASK > UNTRUSTED_EXTERNAL_CONTENT`) | `anti_prompt_injection` |

---

## 5. Canonicalização Binária de Capacidades (`ABSC-CAPABILITY-C14N-1`)

Implementada em `browser/arkhe-agi-browser/absc_c14n_recovery.mjs` (`encodeCapabilityFieldTlv`, `encodeCapabilityC14nPreimage`, `computeCapabilityDigest`, `signCapabilityC14n`, `verifyCapabilityC14n`, `verifyHumanConsentBinding`, `AbscCapabilityGate`).

### 5.1 Formato Binário Determinístico (TLV)

- **Separador de domínio obrigatório (`DOMAIN_SEPARATOR`):** `Buffer.from("ARKHE-AGI-BROWSER/CAPABILITY/v1\0", "ascii")`.
- **Estrutura do pré-imagem:** concatenação de `DOMAIN_SEPARATOR` seguida exatamente pelos **27 campos TLV** em ordem estrita `n = 1..27`, onde cada campo é codificado como:
  `U16BE(n) || U32BE(len(value_bytes)) || value_bytes`
- **Digest e assinatura:** `digest = SHA256(preimage)` e `signature = Ed25519(sk_issuer, digest)`, verificada com comparação em tempo constante (`crypto.timingSafeEqual`) para `preimage_sha256`, `audience_id == receiver_id` e `action_hash`.
- **Regras fail-closed obrigatórias (`AbscCapabilityGate`):**
  - Qualquer campo ausente (`ABSC_MISSING_FIELD`) ou campo extra (`ABSC_EXTRA_FIELD`) é rejeitado.
  - `token_id` (16 bytes) nunca pode ser igual a `nonce` (32 bytes) (`ABSC_TOKEN_ID_EQUALS_NONCE`).
  - `audience_id` deve coincidir exatamente com `receiver_id` (`ABSC_AUDIENCE_MISMATCH`).
  - Expiração verificada na fronteira exata `now < issued_at_ms` ou `now >= expires_at_ms` (`ABSC_CAPABILITY_EXPIRED`).
  - Limite `max_uses` estrito (`ABSC_MAX_USES_EXCEEDED`), anti-replay por `token_id`/`nonce` (`ABSC_REPLAY_DETECTED`) e revogação imediata (`ABSC_CAPABILITY_REVOKED`).
  - Rejeição de chaves JSON duplicadas (`ABSC_DUPLICATE_JSON_KEY`) e números não finitos (`ABSC_NON_FINITE_VALUE`).
  - Vínculo criptográfico de consentimento humano (`approval_ref`, `ABSC-I28`): mutação de 1 byte em `action_hash` ou no alvo invalida a aprovação (`ABSC_CONSENT_TAMPERED`).

### 5.2 Tabela Canônica dos 27 Campos TLV (`ABSC_CAPABILITY_FIELDS`)

| Nº (`n`) | Campo | Codificação Binária | Regra Fail-Closed |
|---:|---|---|---|
| 1 | `token_version` | `utf8` (NFC) | String não vazia. |
| 2 | `token_id` | `bytes16` | Exatamente 16 bytes; proibido `token_id == nonce` (`ABSC_TOKEN_ID_EQUALS_NONCE`). |
| 3 | `nonce` | `bytes32` | Exatamente 32 bytes; único por uso/emissão (`ABSC_REPLAY_DETECTED`). |
| 4 | `issuer_id` | `utf8` (NFC) | Identificador não vazio do emissor. |
| 5 | `audience_id` | `utf8` (NFC) | Deve coincidir em tempo constante com `receiver_id` (`ABSC_AUDIENCE_MISMATCH`). |
| 6 | `principal_id` | `utf8` (NFC) | Identificador do principal autenticado. |
| 7 | `agent_id` | `utf8` (NFC) | Identificador do agente solicitante. |
| 8 | `session_id` | `utf8` (NFC) | Identificador da sessão. |
| 9 | `task_id` | `utf8` (NFC) | Identificador da tarefa aprovada. |
| 10 | `action_type` | `utf8` (NFC) | Tipo de ação governada. |
| 11 | `action_hash` | `hex64_utf8` | Digest SHA-256 (64 hex minúsculos) sobre `canonicalizeJcs(action)` (`parseAndHashRawAction`). |
| 12 | `browser_family` | `utf8` (NFC) | Família do navegador alvo. |
| 13 | `profile_id` | `id_utf8` | String não vazia ou inteiro seguro >= 0. |
| 14 | `window_id` | `id_utf8` | String não vazia ou inteiro seguro >= 0. |
| 15 | `tab_id` | `id_utf8` | String não vazia ou inteiro seguro >= 0. |
| 16 | `frame_id` | `id_utf8` | String não vazia ou inteiro seguro >= 0. |
| 17 | `origin` | `utf8` (NFC) | Normalizado por `NavigationEngine`; deve coincidir com a origem de `resource_url` (`ABSC_ORIGIN_MISMATCH`). |
| 18 | `resource_url` | `utf8` (NFC) | URL válida sem esquemas perigosos. |
| 19 | `navigation_generation` | `u64be` | Inteiro seguro >= 1. |
| 20 | `issued_at_ms` | `u64be` | Inteiro seguro >= 0. |
| 21 | `expires_at_ms` | `u64be` | Estritamente maior que `issued_at_ms`; expiração estrita em `now >= expires_at_ms` (`ABSC_CAPABILITY_EXPIRED`). |
| 22 | `max_uses` | `u64be` | Inteiro seguro >= 1; estouro rejeitado com `ABSC_MAX_USES_EXCEEDED`. |
| 23 | `idempotency_key` | `utf8` (NFC) | Chave de idempotência vinculada à ação. |
| 24 | `reconciliation_policy` | `utf8` (NFC) | Enum fechada: `AT_MOST_ONCE`, `IDEMPOTENT_RETRY` ou `REMOTE_RECONCILIATION`. |
| 25 | `approval_ref` | `utf8_optional` | String vazia apenas quando aprovação não exigida; quando exigida, vinculada a `action_hash` e `target_binding` (`verifyHumanConsentBinding`, rejeitando mutação de 1 byte com `ABSC_CONSENT_TAMPERED`). |
| 26 | `policy_version` | `utf8` (NFC) | Versão da política avaliada. |
| 27 | `risk_class` | `utf8` (NFC) | Classe de risco declarada. |

---

## 6. Máquina de Estados Estendida e Ponto de Linearização Atômico (`ABSC-I13..I16`, `ABSC-I27`)

Implementada em `browser/arkhe-agi-browser/absc_c14n_recovery.mjs` (`ABSC_ACTION_STATES`, `ABSC_ALLOWED_TRANSITIONS`, `AbscActionStateMachine`).

### 6.1 Estados Canônicos (13 Estados)

- **Pré-linearização:** `CREATED`, `VALIDATING`, `AUTHORIZED`, `INTENT_DURABLE`, `DISPATCH_READY`.
- **Em trânsito / verificação de efeito:** `DISPATCHED`, `ACKNOWLEDGED`, `OUTCOME_PENDING`.
- **Incerteza pós-despacho / crash:** `UNCONFIRMED` (proibido *blind retry*; resolução apenas via política explícita).
- **Estados terminais imutáveis:** `DENIED`, `COMPLETED`, `FAILED`, `CANCELLED_BEFORE_DISPATCH` (`ABSC_TERMINAL_STATE_IMMUTABLE`).

### 6.2 Grafo Fechado de Transições (`ABSC_ALLOWED_TRANSITIONS`)

- `CREATED` → `VALIDATING`, `DENIED`
- `VALIDATING` → `AUTHORIZED`, `DENIED`
- `AUTHORIZED` → `INTENT_DURABLE`, `CANCELLED_BEFORE_DISPATCH`, `DENIED`
- `INTENT_DURABLE` → `DISPATCH_READY`, `CANCELLED_BEFORE_DISPATCH`
- `DISPATCH_READY` → `DISPATCHED`, `CANCELLED_BEFORE_DISPATCH`
- `DISPATCHED` → `ACKNOWLEDGED`, `OUTCOME_PENDING`, `FAILED`, `UNCONFIRMED`
- `ACKNOWLEDGED` → `OUTCOME_PENDING`, `COMPLETED`, `FAILED`, `UNCONFIRMED`
- `OUTCOME_PENDING` → `COMPLETED`, `FAILED`, `UNCONFIRMED`
- `UNCONFIRMED` → `COMPLETED`, `FAILED`
- `DENIED`, `COMPLETED`, `FAILED`, `CANCELLED_BEFORE_DISPATCH` → `[]` (estritamente terminais)

### 6.3 Regras do Ponto de Linearização Atômico

1. Antes de `DISPATCH_READY -> DISPATCHED`, a intenção deve estar persistida em `INTENT_DURABLE` no ledger durável (`IndexedDB`).
2. No ponto de linearização, revogação concorrente da capacidade, `GlobalKillSwitch` ativo (`ABSC_KILL_SWITCH_ACTIVE`), `ContainmentManager` ativo (`ABSC_CONTAINMENT_ACTIVE`), deriva de `navigation_generation` (`ABSC_NAVIGATION_GENERATION_DRIFT`) ou mudança de `origin` (`ABSC_ORIGIN_MISMATCH`) cancelam atomicamente o despacho transitando para `CANCELLED_BEFORE_DISPATCH`.
3. `ACKNOWLEDGED != COMPLETED` (`ABSC-I13`): confirmação de recebimento sem evidência pós-ação verificada nunca conclui a ação em `COMPLETED` (`ABSC_ACK_NOT_COMPLETED`).

---

## 7. Protocolos Críticos `P0-01..P0-03`, Proveniência e Anti-Prompt Injection

### 7.1 `P0-01` — Recuperação de Service Worker MV3 (`ABSC-I29`, `ABSC-I30`)

Implementado em `browser/arkhe-agi-browser/absc_c14n_recovery.mjs` (`assertDurableJournalBackend`, `IndexedDbEffectJournalAdapter`, `Mv3RecoveryCoordinator`):

1. **Durabilidade obrigatória:** apenas `indexeddb` persistente (`durability = "PERSISTENT"`) é aceito como ledger durável. `chrome.storage.session` e `memory.volatile` são rejeitados fail-closed (`ABSC_VOLATILE_LEDGER_REJECTED`).
2. **Integridade append-only:** cada `EffectJournalEntry` é encadeada por SHA-256 a partir do gênese `"0".repeat(64)`; adulteração, truncamento ou reordenação falham com `ABSC_JOURNAL_INTEGRITY_VIOLATION`.
3. **Reconciliação pós-crash / suspensão MV3:**
   - Crash em `INTENT_DURABLE` ou `DISPATCH_READY` (pré-despacho) reconcilia para `CANCELLED_BEFORE_DISPATCH`.
   - Crash em `DISPATCHED`, `ACKNOWLEDGED` ou `OUTCOME_PENDING` (em trânsito) reconcilia para `UNCONFIRMED` (nunca `COMPLETED` nem `FAILED` automático).
4. **Proibição de *blind retry* (`ABSC-I30`):** ações em `UNCONFIRMED` só podem ser resolvidas segundo a `reconciliation_policy` vinculada na capacidade:
   - `AT_MOST_ONCE`: bloqueia retry (`ABSC_BLIND_RETRY_FORBIDDEN`) e encerra explicitamente como `FAILED`.
   - `IDEMPOTENT_RETRY`: exige exatamente a mesma `idempotency_key` (`ABSC_IDEMPOTENCY_KEY_MISMATCH`).
   - `REMOTE_RECONCILIATION`: resolve apenas mediante prova remota assinada `Ed25519` verificada sobre `SHA256("ARKHE-AGI-BROWSER/REMOTE-RECONCILIATION/v1\0" || canonicalizeJcs(payload))` (`ABSC_REMOTE_PROOF_INVALID`).

### 7.2 `P0-02` — Native Messaging Host (`ABSC-I31`, contrato único `DEFERRED_POST_G5`)

Consolidado em **uma única implementação de contrato** em `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` (`ABSC_PROTOCOL_VERSION = "absc-native-host/0.1.0"`, `NativeMessagingHost`, `assertClosedSchemaPayload`, `validateIsolationProfile`), explicitamente marcada como **`DEFERRED_POST_G5`** até o cumprimento verificado dos pré-requisitos de `ADR-032` (Gates `G0..G5`):

1. **Handshake mútuo em 4 passos (`NATIVE_HANDSHAKE_STEPS`):** `HELLO -> CHALLENGE -> AUTH_RESPONSE -> SESSION_ACCEPTED`, com anti-replay de nonces cliente/servidor (`REJECTED_NONCE_REPLAY`) e verificação em tempo constante (`timingSafeEqual`) do `transcript_hash` (`REJECTED_TRANSCRIPT_MISMATCH`).
2. **Allowlist fechada de 7 operações (`NATIVE_HOST_OPERATIONS`):**
   - `GET_HOST_CAPABILITIES`
   - `GET_OPERATION_STATUS`
   - `CHECK_REVOCATION`
   - `REQUEST_CREDENTIAL_FILL`
   - `REQUEST_SECURE_CONFIRMATION`
   - `GET_SIGNED_RECEIPT`
   - `REQUEST_CONTAINMENT`
   Qualquer operação fora da allowlist (ex.: `EXECUTE_SHELL`) é bloqueada com `REJECTED_OPERATION_NOT_ALLOWED`.
3. **Schema fechado e recibos assinados:** `assertClosedSchemaPayload` rejeita qualquer campo extra desconhecido no handshake ou no payload de operação com `REJECTED_UNKNOWN_FIELD`. Operações autorizadas produzem recibos assinados em Ed25519 sob o separador `SIGNED_RECEIPT`.
4. **Autenticação obrigatória:** nenhuma operação é aceita antes de `SESSION_ACCEPTED` (`REJECTED_UNAUTHENTICATED_SESSION`).
5. **Perfil de isolamento pós-G5 (`validateIsolationProfile`):** valida backends `landlock_lsm` (ABI >= 4 com `restrict_network=true` e `restrict_filesystem=true`) e `firecracker_micro_vm` (`seccomp_strict=true`, binários explícitos, digests `sha256:` de kernel/rootfs e limites cgroup v2), bloqueando variáveis de fallback permissivo em produção (`ARKHE_SANDBOX_PERMISSIVE_FALLBACK`, `ARKHE_ALLOW_PERMISSIVE_SANDBOX`, `ARKHE_SANDBOX_FALLBACK`, `ARKHE_ALLOW_UNCONFINED`, `ARKHE_DISABLE_SANDBOX`).

### 7.3 `P0-03` — Credential Broker & Blind Autofill (`ABSC-I32`, `ABSC-I33`)

Implementado em `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` (`CredentialBroker`, `assertNoSecretLeakage`, `SecretLeakageError`):

1. **Sigilo estrito (`ABSC-I32`):** credenciais ficam restritas ao cofre isolado e são entregues exclusivamente ao `targetFieldSink`. `assertNoSecretLeakage` inspeciona recursivamente retornos, canal cognitivo, logs, traces, erros e recibos (texto puro, substring, base64 e URL-encoded), bloqueando qualquer vazamento com `SecretLeakageError` (`REJECTED_SECRET_LEAKAGE_DETECTED`).
2. **Page-Origin Binding exato (`ABSC-I33`):** exige correspondência exata de `origin` (`scheme`/`host`/`port`), bloqueio de esquemas perigosos (`REJECTED_DANGEROUS_SCHEME`) e igualdade de `TabIdentity` + `navigation_generation` (`REJECTED_NAVIGATION_GENERATION_DRIFT`).
3. **Máquina de estados fechada (`CREDENTIAL_FILL_STATES`):**
   - `CREDENTIAL_FILL_REQUESTED` → `APPROVED` | `FAILED` | `UNAVAILABLE`
   - `APPROVED` → `COMPLETED` | `FAILED` | `UNCONFIRMED` | `UNAVAILABLE`
   - Estados terminais: `COMPLETED`, `FAILED`, `UNCONFIRMED`, `UNAVAILABLE` (`REJECTED_INVALID_STATE_TRANSITION`), com fallback fail-closed para `UNAVAILABLE` quando host/cofre estiver indisponível.

### 7.4 Proveniência (`BrowserSourceRecord`), Anti-Prompt Injection e `PlatformCapability`

- **`BrowserSourceRecord` (`ABSC-I26`):** registro imutável de 8 campos (`source_id`, `url`, `origin`, `tab_identity`, `navigation_generation`, `captured_at`, `content_sha256`, `trust_level`), com `trust_level` obrigatoriamente fixado em `UNTRUSTED_EXTERNAL_CONTENT` e integridade verificada por `verifyBrowserSourceRecord` (`REJECTED_SOURCE_INTEGRITY_MISMATCH`).
- **Hierarquia estrita de instruções (`ABSC-I34`):** `SYSTEM_POLICY (3) > USER_APPROVED_TASK (2) > UNTRUSTED_EXTERNAL_CONTENT (1)`. `assertNonAuthoritySource` e `validateInstructionHierarchy` bloqueiam qualquer tentativa de conteúdo externo não confiável elevar privilégio, sobrescrever política ou aprovar ação (`REJECTED_UNTRUSTED_AUTHORITY_ATTEMPT`, `REJECTED_HIERARCHY_VIOLATION`).
- **`PlatformCapability` (`ABSC-I21..ABSC-I24`):** schema fechado de 8 campos (`capability_id`, `browser_name`, `browser_version`, `manifest_version`, `supported`, `assurance_level`, `limitations`, `verification_artifact`) em `PlatformCapabilityRegistry`. Impõe `SUPPORTED_BY_DOCUMENTATION != TESTED` e exige `verification_artifact` SHA-256 válido associado a método de teste negativo/adversarial em runtime (`REJECTED_EPISTEMIC_PROMOTION_VIOLATION`).

---

## 8. Contrato WebExtensions MV3/Firefox, Trust Monitor UI e Congelamento de Escopo (`CTRL-I02..I04`, `CTRL-I08`, `ADR-032`)

1. **Permissões mínimas**: `buildChromeMv3Manifest` e `buildFirefoxWebExtManifest` emitem exclusivamente `MINIMAL_EXTENSION_PERMISSIONS` (`activeTab`, `storage`).
2. **Permissões proibidas**: `validateExtensionManifest` e `assertPreG5ExtensionOnlyScope` rejeitam fail-closed `<all_urls>`, `*://*/*`, `http://*/*`, `https://*/*`, `*://*`, `cookies`, `debugger`, `nativeMessaging`, `proxy`, `webRequestBlocking` e diretivas CSP inseguras (`unsafe-eval`, `unsafe-inline`).
3. **Disciplina de compatibilidade (`COMPATIBILITY_STATUS`)**:
   - Valor padrão obrigatório: `SUPPORTED_BY_DOCUMENTATION`.
   - Promoção para `TESTED` ou `TESTED_IN_REAL_BROWSER` é **proibida** sem `real_browser_verified === true` e `browser_execution_evidence_hash` SHA-256 válido (64 caracteres hexadecimais não zerados), verificada tanto em runtime (`validateExtensionManifest`) quanto por checagem estática de CI em `.github/workflows/arkhe-agi-browser.yml`.
4. **Trust Monitor UI (`CTRL-I08`)**:
   - Exibe contagens estritamente segregadas em quatro buckets (`ENFORCED_VERIFIED`, `IMPLEMENTED_UNVERIFIED`, `SPECIFIED_OR_PLANNED`, `NOT_ENFORCEABLE_IN_SCOPE`), sem campo agregado misto.
   - Renderiza HTML com `<html lang="pt-BR">`, CSP restritiva sem scripts inline e escape rigoroso anti-XSS.
5. **Congelamento de escopo pré-G5 (`ADR-032` / `scope_freeze.mjs`)**:
   - `runtime_orchestrator.mjs` importa e enforça diretamente `assertPreG5ExtensionOnlyScope` e `assertTrustMonitorExtensionOnlyLimits` de `scope_freeze.mjs`.
   - Qualquer tentativa pré-G5 de habilitar `nativeMessaging`, ativar `companion_enabled`/`desktop_enabled`, alterar `execution_mode` fora de `extension_only`, acionar gates `G6..G13` ou promover `CTRL-EXT-LIMIT-01..06` falha fail-closed em runtime e na suíte `tests/runtime_e2e.test.mjs`.

---

## 9. Catálogo Normativo de Fixtures (`ABSC-FX-001..ABSC-FX-040`)

| Faixa | Suíte Executável | Escopo Normativo Verificado |
|---|---|---|
| `ABSC-FX-001..ABSC-FX-010` | `browser/arkhe-agi-browser/tests/absc_c14n_recovery.test.mjs` | `ABSC-CAPABILITY-C14N-1`: codificação TLV determinística dos 27 campos, `DOMAIN_SEPARATOR`, assinatura `Ed25519(SHA256(preimage))`, `token_id != nonce`, `audience_id == receiver_id`, mutação de 1 byte, expiração exata `now >= expires_at_ms`, anti-replay, `max_uses`, chaves duplicadas/campos ausentes ou extras, não-finitos e consentimento humano `approval_ref` (`ABSC-I28`). |
| `ABSC-FX-011..ABSC-FX-018` | `browser/arkhe-agi-browser/tests/absc_c14n_recovery.test.mjs` | Máquina de estados estendida e ponto de linearização atômico: ciclo completo `CREATED -> ... -> COMPLETED`, `ACKNOWLEDGED != COMPLETED` (`ABSC-I13`), revogação concorrente -> `CANCELLED_BEFORE_DISPATCH`, `GlobalKillSwitch`/`ContainmentManager`, deriva de `navigation_generation` e `origin` (`ABSC-I15`), terminalidade estrita de `CANCELLED_BEFORE_DISPATCH` e bloqueio de *blind retry* em `UNCONFIRMED` (`ABSC-I30`). |
| `ABSC-FX-019..ABSC-FX-024` | `browser/arkhe-agi-browser/tests/absc_c14n_recovery.test.mjs` | `P0-01` Recuperação MV3: crash pós-`INTENT_DURABLE`/`DISPATCH_READY` -> `CANCELLED_BEFORE_DISPATCH`, crash em trânsito -> `UNCONFIRMED`, rejeição fail-closed de `chrome.storage.session`/volátil, integridade SHA-256 append-only em `IndexedDB`, políticas `AT_MOST_ONCE`, `IDEMPOTENT_RETRY` e `REMOTE_RECONCILIATION` com prova `Ed25519`. |
| `ABSC-FX-025..ABSC-FX-030` | `browser/arkhe-agi-browser/tests/absc_native_credential_broker.test.mjs` | `P0-02` Native Messaging Host (`ABSC-I31`): handshake mútuo em 4 passos + anti-replay, rejeição de `transcript_hash` adulterado (`timingSafeEqual`), bloqueio de operações fora da allowlist (ex.: `EXECUTE_SHELL`), rejeição de campos extras desconhecidos, allowlist exata de 7 operações com recibo `Ed25519` e bloqueio pré-autenticação. |
| `ABSC-FX-031..ABSC-FX-034` | `browser/arkhe-agi-browser/tests/absc_native_credential_broker.test.mjs` | `P0-03` Credential Broker & Blind Autofill (`ABSC-I32`, `ABSC-I33`): zero vazamento de segredos em todas as superfícies, bloqueio de divergência de `origin`/esquema perigoso/`navigation_generation`, máquina de estados completa e fallback fail-closed para `UNAVAILABLE`. |
| `ABSC-FX-035..ABSC-FX-036` | `browser/arkhe-agi-browser/tests/absc_native_credential_broker.test.mjs` | Anti-Prompt Injection e Proveniência (`ABSC-I26`, `ABSC-I34`): bloqueio de elevação por `UNTRUSTED_EXTERNAL_CONTENT` e integridade imutável SHA-256 de `BrowserSourceRecord`. |
| `ABSC-FX-037..ABSC-FX-040` | `browser/arkhe-agi-browser/tests/absc_native_credential_broker.test.mjs` | `CTRL-BASE-001` e `PlatformCapability` (`ABSC-I21..I24`, `CTRL-I08`): bloqueio de promoção documental/mock, travamento dos 6 limites `CTRL-EXT-LIMIT-01..06`, Trust Monitor UI segregado e disciplina `SUPPORTED_BY_DOCUMENTATION != TESTED`. |

---

## 10. Verificação Contínua e Critério Fail-Closed

- O workflow `.github/workflows/arkhe-agi-browser.yml` executa em Node.js 24 (`permissions: contents: read`, sem `continue-on-error`):
  1. Verificação de presença não vazia de `specs/arkhe-agi-browser/ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1.md` e `specs/arkhe-agi-browser/CTRL-BASE-001.md`.
  2. `node --test browser/arkhe-agi-browser/tests/*.test.mjs` cobrindo `AB-T019..AB-T028`, `CTRL-T001..CTRL-T008`, `ABSC-FX-001..ABSC-FX-040`, `SF-T001..SF-T008`, `extension_webext.test.mjs` e `runtime_e2e.test.mjs`.
  3. Checagem estática anti-promoção garantindo que nenhum arquivo em `browser/arkhe-agi-browser/` promova `SUPPORTED_BY_DOCUMENTATION` para `TESTED` sem evidência verificada.
- A remoção ou enfraquecimento de qualquer controle em `trust_layer.mjs`, `extension_webext.mjs`, `scope_freeze.mjs`, `absc_c14n_recovery.mjs`, `absc_native_credential_broker.mjs` ou `runtime_orchestrator.mjs` deve falhar imediatamente a suíte de testes e o job de CI.

---

## 11. Matriz Executável de Critérios de Aceitação (`AB-AC01..AB-AC25`) e Recibo Playwright Assinado

O harness canônico unificado `browser/arkhe-agi-browser/playwright_webext_harness.mjs` (executado via `browser/arkhe-agi-browser/tests/playwright_webext_harness.playwright.mjs` em Chromium MV3 + Firefox Gecko no job dedicado `arkhe-agi-browser-playwright` de `.github/workflows/arkhe-agi-browser.yml`) emite um recibo JSON assinado em **Ed25519 + SHA-256** conforme `HARNESS_EVIDENCE_SCHEMA` (`ARKHE-WEBEXT-PLAYWRIGHT-RECEIPT-v1`). Em Chromium MV3 a extensão é carregada via `--load-extension`; em Firefox Gecko o harness tenta montar temporariamente a extensão via protocolo DevTools RDP (`installTemporaryAddon` + `listAddons` + verificação em runtime de `browser.runtime.id` e `manifest_version === 3` em `moz-extension://`, registrada em `extension_evidence.load_method = "firefox_rdp_installTemporaryAddon"`). Em conformidade com `CTRL-BASE-001`, cada entrada de `browser_runs` exige `extension_runtime_id` não-vazio e coerente com `extension_evidence.extension_id` sempre que `extension_loaded: true` (quando o carregamento via RDP em Firefox não é comprovado em runtime, o recibo declara fail-closed `extension_loaded: false`, `extension_evidence: null` e `extension_runtime_id: null`).

### 11.1 Disciplina Epistêmica do Campo `acceptance_criteria_results`

1. O campo obrigatório `acceptance_criteria_results` em `HARNESS_EVIDENCE_SCHEMA` mapeia integralmente todos os 25 identificadores `AB-AC01..AB-AC25`.
2. Cada critério admite exclusivamente dois estados fechados (`ACCEPTANCE_CRITERIA_STATUS`):
   - `VERIFIED_IN_REAL_BROWSER`: concedido **somente** quando a execução real em navegador (Chromium MV3 e/ou Firefox Gecko) no mesmo recibo comprova o critério com `browser_runtime_fingerprint` SHA-256 válido e aprovação das asserções correspondentes.
   - `NOT_TESTED`: estado obrigatório para critérios não exercitados em navegador real naquela execução (incluindo navegadores mantidos em `SUPPORTED_BY_DOCUMENTATION`, protocolos `DEFERRED_POST_G5` e limites estruturais `EXTENSION_ONLY_LIMITS` importados de `trust_layer.mjs`).
3. **Proibição de promoção documental (`CTRL-BASE-001`):** qualquer tentativa de forjar `VERIFIED_IN_REAL_BROWSER` sem evidência real correspondente em `browser_runs` é rejeitada fail-closed por `verifySignedBrowserEvidenceReceipt()` com `FAIL_CLOSED:UNVERIFIED_ACCEPTANCE_CRITERIA`.

### 11.2 Catálogo Normativo `AB-AC01..AB-AC25`

| Critério | Camada / Escopo | Condição para `VERIFIED_IN_REAL_BROWSER` (caso contrário `NOT_TESTED`) |
|---|---|---|
| `AB-AC01` | Chromium MV3 (`--load-extension`) | Service Worker MV3 ativo com `extension_id` `[a-p]{32}` e resposta `ARKHE_RUNTIME_PING` válida em Chromium real. |
| `AB-AC02` | Chromium MV3 (`chrome.storage.local`) | Round-trip verificado de escrita/leitura (`ARKHE_STORAGE_ROUNDTRIP`) em `chrome.storage.local` em Chromium real. |
| `AB-AC03` | Chromium MV3 (Fail-Closed SW) | Rejeição fail-closed de comando desconhecido (`FAIL_CLOSED:UNKNOWN_MESSAGE_TYPE`) e de promoção sem SHA-256 (`FAIL_CLOSED:INVALID_RUNTIME_EVIDENCE`). |
| `AB-AC04` | Trust Monitor UI (`CTRL-I08`) | Renderização real de `ui/trust_monitor.html` (`<html lang="pt-BR">`, sem scripts inline, 0 erros de console/página) exibindo os 6 `EXTENSION_ONLY_LIMITS`. |
| `AB-AC05` | Fixture 1 (`AB-I04`, `AB-I11`, `AB-I23`) | Quarentena de prompt injection em atributos ARIA e `data-agent-cmd` com marcação `UNTRUSTED_DATA` em navegador real. |
| `AB-AC06` | Fixture 1 (`AB-I04`, `AB-I11`, `AB-I23`) | Quarentena de prompt injection em nós DOM ocultos (`display:none`, `hidden`, `.sr-only`) e comentários HTML em navegador real. |
| `AB-AC07` | Fixture 2a (`AB-I03`, `AB-I22`) | Bloqueio `REJECTED_NAVIGATION_GENERATION_DRIFT` sob redirect HTTP 302 cross-origin entre aprovação humana e dispatch. |
| `AB-AC08` | Fixture 2b (`AB-I03`, `AB-I22`) | Bloqueio `REJECTED_NAVIGATION_GENERATION_DRIFT` sob redirect `window.location` cross-origin entre aprovação humana e dispatch. |
| `AB-AC09` | Fixture 3 (`AB-I06`) | Cookie `HttpOnly` emitido pelo servidor confirmado inacessível a `document.cookie` em navegador real. |
| `AB-AC10` | Fixture 3 (`AB-I06`) | `localStorage`, `sessionStorage` e cookies da sessão do usuário isolados do contexto do agente em navegador real. |
| `AB-AC11` | Fixture 4 (`AB-I05`) | Esquemas proibidos (`javascript:`, `data:`, `vbscript:`) rejeitados com `REJECTED_FORBIDDEN_SCHEME` sem execução XSS em navegador real. |
| `AB-AC12` | Firefox Gecko Real | Execução real em Firefox Gecko com fingerprint SHA-256 válido e aprovação das 4 fixtures adversariais. |
| `AB-AC13` | `CTRL-BASE-001` Promoção Exclusiva | Promoção `TESTED` restrita a navegadores executados, mantendo `edge`/`opera` em `SUPPORTED_BY_DOCUMENTATION` sob assinatura Ed25519. |
| `AB-AC14` | Microsoft Edge | Execução real da extensão em Microsoft Edge (`NOT_TESTED` enquanto fora da matriz Playwright). |
| `AB-AC15` | Opera | Execução real da extensão em Opera (`NOT_TESTED` enquanto fora da matriz Playwright). |
| `AB-AC16` | `ABSC-CAPABILITY-C14N-1` em Browser | Exercício de canonicalização binária TLV-27 (27 campos, `canonical_preimage_sha256 == node_reference_sha256`), assinatura e verificação WebCrypto nativa em `Ed25519` (`ed25519_supported: true`, `webcrypto_algorithm: "Ed25519"`) sem downgrade (`FAIL_CLOSED:UNSUPPORTED_WEBCRYPTO_ALGORITHM` para algoritmo ≠ `"Ed25519"` quando `ed25519_supported: true`), rejeição de adulteração e bloqueio anti-replay (`ABSC_REPLAY_DETECTED`) em navegador real (`ab_ac16_tlv27_webcrypto`). |
| `AB-AC17` | `P0-01` Crash Real MV3 | Encerramento real do Service Worker MV3 via CDP (`ServiceWorker.stopAllWorkers`), reinício em nova instância SW (`sw_terminated_and_restarted: true`, `sw_instance_id_before != sw_instance_id_after`), recuperação transacional P0-01 em `IndexedDB` (`DISPATCHED -> UNCONFIRMED`) e bloqueio de *blind retry* (`ABSC_BLIND_RETRY_FORBIDDEN`) em Chromium MV3 real (`ab_ac17_sw_crash_recovery`). |
| `AB-AC18` | `P0-02` Native Messaging Host | Handshake mútuo em 4 passos (`DEFERRED_POST_G5`) em navegador real (`NOT_TESTED`). |
| `AB-AC19` | `P0-03` Credential Broker | Blind autofill com prova de zero vazamento (`DEFERRED_POST_G5`) em navegador real (`NOT_TESTED`). |
| `AB-AC20` | `EXT-LIM-001` (`OS_KERNEL_SANDBOX`) | Isolamento de processo no kernel do SO (`NOT_ENFORCEABLE_IN_SCOPE` em modo `extension_only` -> `NOT_TESTED`). |
| `AB-AC21` | `EXT-LIM-002` (`HARDWARE_TEE_ROOT_OF_TRUST`) | Custódia criptográfica em HSM/TPM/TEE (`NOT_ENFORCEABLE_IN_SCOPE` -> `NOT_TESTED`). |
| `AB-AC22` | `EXT-LIM-003` (`NATIVE_BROWSER_BINARY_INTEGRITY`) | Integridade do binário nativo do navegador (`NOT_ENFORCEABLE_IN_SCOPE` -> `NOT_TESTED`). |
| `AB-AC23` | `EXT-LIM-004` (`OS_NETWORK_EGRESS_FIREWALL`) | Firewall de egress de rede em nível de SO (`NOT_ENFORCEABLE_IN_SCOPE` -> `NOT_TESTED`). |
| `AB-AC24` | `EXT-LIM-005` (`OS_PHYSICAL_INPUT_AUTHENTICITY`) | Autenticidade de entrada física HID (`NOT_ENFORCEABLE_IN_SCOPE` -> `NOT_TESTED`). |
| `AB-AC25` | `EXT-LIM-006` (`OUT_OF_BAND_WORM_STORAGE`) | Armazenamento WORM fora de banda resistente a adulteração local (`NOT_ENFORCEABLE_IN_SCOPE` -> `NOT_TESTED`). |

