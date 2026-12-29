# ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1

**Identificador:** `ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1`  
**Versão:** `0.1.0`  
**Repositório canônico:** `rafael-arkhe/arkhe-chain`  
**Escopo executável:** `browser/arkhe-agi-browser/`  
**Controle base associado:** [`CTRL-BASE-001`](./CTRL-BASE-001.md) (*Documentary-to-Enforcement Separation*)  
**Congelamento de escopo associado:** [`ADR-032`](../../docs/adr/ADR-032-arkhe-browser-extension-only-scope-freeze-post-g5.md) (`ARKHE-BROWSER-SCOPE-FREEZE-v1`, `browser/arkhe-agi-browser/scope_freeze.mjs`)

---

## 1. Objetivo e Fronteira Arquitetural

Este contrato define os 34 invariantes normativos de segurança (`ABSC-I01..ABSC-I34`), o formato de canonicalização criptográfica de capacidades (`ABSC-CAPABILITY-C14N-1`), os contratos operacionais prioritários (`P0-01..P0-03`), os separadores de domínio criptográficos, as máquinas de estados de autorização/execução/recuperação e as regras de empacotamento WebExtensions MV3/Firefox do **Arkhe AGI Browser** sob `browser/arkhe-agi-browser/` em `rafael-arkhe/arkhe-chain`.

### 1.1 Fronteira de Não-Duplicação

- **`browser/arkhe-agi-browser/` (`rafael-arkhe/arkhe-chain`)**: runtime *fail-closed* em Node.js ESM puro (zero dependências externas — exclusivamente `node:crypto`, `node:test`, `node:assert/strict`) para a Camada de Confiança (*Trust Layer*, `AB-M19..M28`), `ABSC-CAPABILITY-C14N-1` e recuperação `P0-01` (`absc_c14n_recovery.mjs`), `P0-02`/`P0-03` e conformidade `ABSC-I01..I34` (`absc_native_credential_broker.mjs`), plataforma do navegador (`browser_platform.mjs`), ponte cognitiva (`cognitive_research_bridge.mjs`), registro normativo `CTRL-BASE-001`, congelamento pré-G5 (`scope_freeze.mjs`), construtores WebExtensions MV3/Firefox e **Trust Monitor UI** (`CTRL-I08`).
- **`projects/arkhe-computer/` (`rafael-arkhe/arkhe`)**: portal web SPA (React/Vite) e APIs serverless de `arkhe.computer`. Não há sobreposição de responsabilidades nem duplicação de código entre os dois módulos.

### 1.2 Fronteira Pré-G5 e Consolidação Diferida Pós-G5

- Sob [`ADR-032`](../../docs/adr/ADR-032-arkhe-browser-extension-only-scope-freeze-post-g5.md) e `browser/arkhe-agi-browser/scope_freeze.mjs` (`ARKHE-BROWSER-SCOPE-FREEZE-v1`), o escopo executável ativo permanece congelado em **`extension_only`** para os Gates **G0–G5**, mantendo os 6 limites estruturais (`CTRL-EXT-LIMIT-01..06`) travados em `NOT_ENFORCEABLE_IN_SCOPE` (`EXTERNAL_DEPENDENCY`) e diferindo o Native OS Companion e o Arkhe Browser Desktop (**Gates G6–G13**) para **`DEFERRED_POST_G5`**.
- **Consolidação arquitetural diferida:** a consolidação entre `browser/arkhe-agi-browser/companion_ipc.mjs` (contrato `ARKHE-AGI-BROWSER-COMPANION-CONTRACT-v0.1`, Gate G6) e `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` (contratos `P0-02` e `P0-03`), bem como o desacoplamento de `browser/arkhe-agi-browser/scope_freeze.mjs`, fica formalmente diferida para um PR posterior após o fechamento verificado do **Gate G5**.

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
   - Pré-imagem TLV de capacidade (`absc_c14n_recovery.mjs`): `"ARKHE-AGI-BROWSER/CAPABILITY/v1\0"` (ASCII com terminador nulo).
   - Diário de efeitos IndexedDB (`P0-01`): `"ARKHE-AGI-BROWSER/EFFECT-JOURNAL/v1\0"`.
   - Prova remota de reconciliação (`P0-01`): `"ARKHE-AGI-BROWSER/REMOTE-RECONCILIATION/v1\0"`.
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
| `AB-M20` | `CapabilityRegistry` | Emite e valida tokens de capacidade com 17 campos obrigatórios (`CAPABILITY_SCHEMA_FIELDS`), comparação em tempo constante (`timingSafeEqual`), TTL estrito (`REJECTED_EXPIRED_CAPABILITY`), limite `max_uses` (`REJECTED_MAX_USES_EXCEEDED`), anti-replay (`REJECTED_REPLAY`) e revogação imediata (`REJECTED_REVOKED_CAPABILITY`). |
| `AB-M21` | `ScopeValidator` | Valida o *binding* de alvo de 8 campos (`browser_family`, `profile_id`, `window_id`, `tab_id`, `frame_id`, `origin`, `resource_url`, `navigation_generation`). Bloqueia origens opacas ou esquemas perigosos (`javascript:`, `data:`, `vbscript:`, `blob:`, `about:`) com `REJECTED_OPAQUE_OR_DANGEROUS_ORIGIN` e rejeita deriva de origem (`REJECTED_ORIGIN_MISMATCH`), escopo (`REJECTED_SCOPE_MISMATCH`) ou geração de navegação (`REJECTED_NAVIGATION_GENERATION_DRIFT`). |
| `AB-M22` | `PolicyEngine` | Opera em modo *deny-by-default* (`ALLOW`, `DENY`, `REQUIRE_APPROVAL`). Ausência de regra ou erro interno resulta em `DENY` (`REJECTED_POLICY_DENY`). Diretivas oriundas de `UNTRUSTED_EXTERNAL_CONTENT` nunca elevam privilégios e são bloqueadas com `REJECTED_UNTRUSTED_DIRECTIVE`. |
| `AB-M23` | `HumanApprovalGateway` | Vincula `approval_ref` ao par `(action_hash, target_binding)` com assinatura verificável. Mutação de 1 byte no payload ou alvo falha com `REJECTED_PAYLOAD_MISMATCH`; aprovação ausente ou inválida falha com `REJECTED_INVALID_APPROVAL`. |
| `AB-M24` | `ActionDispatcher` | Impõe grafo fechado de estados (`CREATED`, `PLANNED`, `VALIDATED`, `AUTHORIZED`, `DISPATCHED`, `OUTCOME_VERIFICATION`, `COMPLETED`, `FAILED`, `FAILED_OUTCOME_UNVERIFIED`, `REJECTED`, `ABORTED`, `ABORTED_REVOKED`, `CONTAINED`). Qualquer salto inválido falha com `REJECTED_INVALID_TRANSITION`. Realiza revalidação atômica pré-despacho e aborta com `ABORTED_REVOKED` sob revogação concorrente. |
| `AB-M25` | `OutcomeVerifier` | Impõe a regra `ACK != COMPLETED`: confirmação de despacho sem evidência verificada de efeito encerra a ação em `FAILED_OUTCOME_UNVERIFIED`. |
| `AB-M26` | `EffectLedger` | Registro *append-only* com cadeia de hashes SHA-256 iniciada no gênese `"0".repeat(64)` e assinatura por entrada. `verifyChain()` detecta mutação, truncamento ou reordenação. |
| `AB-M27` | `ContainmentManager` | Bloqueia execuções sob contenção (`REJECTED_CONTAINED`). Tentativa de `disengage()` pelo próprio agente sem token de autoridade externa falha com `REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE` e grava evento no `EffectLedger`. |
| `AB-M28` | `GlobalKillSwitch` | Bloqueia imediatamente novas execuções (`REJECTED_KILL_SWITCH_ACTIVE`). Tentativa de `reset()` pelo agente sem autoridade externa falha com `REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE` e grava evento no `EffectLedger`. |

---

## 4. Canonicalização de Capacidades (`ABSC-CAPABILITY-C14N-1`)

Implementação canônica em `browser/arkhe-agi-browser/absc_c14n_recovery.mjs` (`encodeCapabilityFieldTlv`, `encodeCapabilityC14nPreimage`, `computeCapabilityDigest`, `signCapabilityC14n`, `verifyCapabilityC14n`, `verifyHumanConsentBinding`, `AbscCapabilityGate`).

### 4.1 Formato Binário TLV Determinístico (27 Campos)

1. **Pré-imagem canônico**: `DOMAIN_SEPARATOR || FIELD(1) || FIELD(2) || ... || FIELD(27)`, onde `DOMAIN_SEPARATOR = Buffer.from("ARKHE-AGI-BROWSER/CAPABILITY/v1\0", "ascii")`.
2. **Codificação de cada campo (`n = 1..27`)**: `U16BE(n) || U32BE(len(value_bytes)) || value_bytes`.
3. **Assinatura**: `Ed25519(sk_issuer, SHA256(preimage))`, com verificação em tempo constante (`crypto.timingSafeEqual`) para `preimage_sha256`, `audience_id == receiver_id` e `action_hash`.
4. **Schema fechado**: qualquer campo ausente (`ABSC_MISSING_FIELD`), campo extra (`ABSC_EXTRA_FIELD`), valor não finito (`ABSC_NON_FINITE_VALUE`) ou chave JSON duplicada na ação (`ABSC_DUPLICATE_JSON_KEY`) falha fechado.

| # | Campo | Codificação Canônica | Regra Fail-Closed |
|---|---|---|---|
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

### 4.2 Portão Stateful (`AbscCapabilityGate`)

`AbscCapabilityGate` impõe verificação de assinatura Ed25519 sobre `SHA256(preimage)`, checagem de expiração (`now < issued_at_ms` ou `now >= expires_at_ms`), revogação imediata por `token_id` (`ABSC_CAPABILITY_REVOKED`), detecção de replay de `nonce` e token de uso único (`ABSC_REPLAY_DETECTED`) e contagem estrita de `max_uses` (`ABSC_MAX_USES_EXCEEDED`).

---

## 5. Contratos Operacionais Prioritários (`P0-01..P0-03`)

### 5.1 `P0-01` — Máquina de Estados Estendida e Recuperação de Service Worker MV3

Implementação canônica em `browser/arkhe-agi-browser/absc_c14n_recovery.mjs` (`AbscActionStateMachine`, `assertDurableJournalBackend`, `IndexedDbEffectJournalAdapter`, `Mv3RecoveryCoordinator`).

1. **Máquina de estados estendida (13 estados — `ABSC_ACTION_STATES`)**:
   - Pré-linearização: `CREATED` -> `VALIDATING` -> `AUTHORIZED` -> `INTENT_DURABLE` -> `DISPATCH_READY` (com saídas terminais `DENIED` ou `CANCELLED_BEFORE_DISPATCH`).
   - Pós-linearização (efeito em voo): `DISPATCHED` -> `ACKNOWLEDGED` -> `OUTCOME_PENDING` -> `COMPLETED` | `FAILED` | `UNCONFIRMED`.
   - **Estados terminais imutáveis**: `DENIED`, `COMPLETED`, `FAILED`, `CANCELLED_BEFORE_DISPATCH` (`ABSC_TERMINAL_STATE_IMMUTABLE`).
   - **Regra `ACKNOWLEDGED != COMPLETED`**: confirmação de transporte nunca equivale a efeito concluído (`ABSC_ACK_NOT_COMPLETED`).
2. **Ponto de linearização atômico pré-despacho**: antes de transitar `DISPATCH_READY -> DISPATCHED`, o sistema revalida atomicamente revogação de capacidade, `GlobalKillSwitch` (`ABSC_KILL_SWITCH_ACTIVE`), `ContainmentManager` (`ABSC_CONTAINMENT_ACTIVE`), `origin` (`ABSC_ORIGIN_MISMATCH`) e `navigation_generation` em `TabWindowManager` (`ABSC_NAVIGATION_GENERATION_DRIFT`). Qualquer falha antes da linearização transita para `CANCELLED_BEFORE_DISPATCH`.
3. **Persistência durável obrigatória (`INTENT_DURABLE`)**:
   - O diário de efeitos (`IndexedDbEffectJournalAdapter`) exige backend `type = "indexeddb"` com `durability = "PERSISTENT"` e cadeia SHA-256 *append-only* (`verifyIntegrity()` detecta adulteração, truncamento e reordenação com `ABSC_JOURNAL_INTEGRITY_VIOLATION`).
   - `assertDurableJournalBackend` rejeita *fail-closed* `chrome.storage.session` e qualquer armazenamento volátil com `ABSC_VOLATILE_LEDGER_REJECTED`.
4. **Reconciliação pós-crash MV3 (`Mv3RecoveryCoordinator`)**:
   - Crash/suspensão em `INTENT_DURABLE` ou `DISPATCH_READY` reconcilia para `CANCELLED_BEFORE_DISPATCH`.
   - Crash/suspensão em `DISPATCHED`, `ACKNOWLEDGED` ou `OUTCOME_PENDING` reconcilia para `UNCONFIRMED` (nunca `COMPLETED` nem `FAILED`).
5. **Proibição de *blind retry* e políticas explícitas de resolução de `UNCONFIRMED`**:
   - Qualquer tentativa de *blind retry* falha com `ABSC_BLIND_RETRY_FORBIDDEN`.
   - `AT_MOST_ONCE`: proíbe reexecução e encerra explicitamente como `FAILED`.
   - `IDEMPOTENT_RETRY`: autoriza retentativa controlada somente com a mesma `idempotency_key` (`ABSC_IDEMPOTENCY_KEY_MISMATCH`).
   - `REMOTE_RECONCILIATION`: resolve para `COMPLETED` ou `FAILED` exclusivamente mediante prova remota Ed25519 verificada sobre `SHA256("ARKHE-AGI-BROWSER/REMOTE-RECONCILIATION/v1\0" || canonicalizeJcs(payload))` (`ABSC_REMOTE_PROOF_INVALID`).

### 5.2 `P0-02` — Native Messaging Host (`ABSC-I31`)

Implementação canônica em `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` (`NativeMessagingHost`, `assertClosedSchemaPayload`, `computeHandshakeTranscriptHash`, `createExtensionAuthResponse`, `verifyHostSessionAcceptance`).

1. **Protocolo**: `ABSC_PROTOCOL_VERSION = "absc-native-host/0.1.0"`.
2. **Handshake mútuo em 4 passos (`NATIVE_HANDSHAKE_STEPS`)**:
   - `HELLO` (extensão envia `version`, `extension_id`, `client_nonce`) -> `CHALLENGE` (host responde com `server_nonce`, `host_pubkey_fingerprint`, `timestamp_ms`) -> `AUTH_RESPONSE` (extensão assina `transcript_hash` e hash do token de capacidade em Ed25519) -> `SESSION_ACCEPTED` (host assina aceite da sessão em Ed25519).
   - `transcript_hash` é verificado em tempo constante (`timingSafeEqual`); replay de nonce falha com `REJECTED_NONCE_REPLAY` e divergência de transcript com `REJECTED_TRANSCRIPT_MISMATCH`.
   - Nenhuma operação pode ser invocada antes da conclusão autenticada da sessão (`REJECTED_UNAUTHENTICATED_SESSION`).
3. **Allowlist fechada de exatamente 7 operações (`NATIVE_HOST_OPERATIONS`)**:
   - `GET_HOST_CAPABILITIES`
   - `GET_OPERATION_STATUS`
   - `CHECK_REVOCATION`
   - `REQUEST_CREDENTIAL_FILL`
   - `REQUEST_SECURE_CONFIRMATION`
   - `GET_SIGNED_RECEIPT`
   - `REQUEST_CONTAINMENT`
   - Qualquer operação fora da allowlist (ex.: `EXECUTE_SHELL`) é rejeitada *fail-closed* com `REJECTED_OPERATION_NOT_ALLOWED`.
4. **Schema fechado e recibos assinados**: `assertClosedSchemaPayload` rejeita qualquer campo extra desconhecido no handshake ou no payload de operação com `REJECTED_UNKNOWN_FIELD`. Operações autorizadas produzem recibos assinados em Ed25519 sob o separador `SIGNED_RECEIPT`.

### 5.3 `P0-03` — Credential Broker & Blind Autofill (`ABSC-I32`, `ABSC-I33`)

Implementação canônica em `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` (`CredentialBroker`, `assertNoSecretLeakage`).

1. **Sigilo estrito (`ABSC-I32`)**: credenciais ficam restritas ao cofre isolado e são entregues exclusivamente ao `targetFieldSink`. `assertNoSecretLeakage` inspeciona recursivamente retorno ao agente, canal cognitivo, logs, traces, erros e recibos (incluindo texto puro, substring, base64 e URL-encoded), bloqueando qualquer vazamento com `SecretLeakageError` (`REJECTED_SECRET_LEAKAGE_DETECTED`).
2. **Binding exato de alvo (`ABSC-I33`)**: exige correspondência exata de `origin` (`scheme + host + port`), `TabIdentity` (`browser_family`, `profile_id`, `window_id`, `tab_id`, `frame_id`) e `navigation_generation`. Esquemas perigosos (`javascript:`, `data:`, `vbscript:`, `blob:`, `about:`) e origens opacas (`null`) são bloqueados com `REJECTED_DANGEROUS_SCHEME` / `REJECTED_ORIGIN_MISMATCH`; deriva de geração falha com `REJECTED_NAVIGATION_GENERATION_DRIFT`.
3. **Máquina de estados fechada (`CREDENTIAL_FILL_STATES`)**:
   - `CREDENTIAL_FILL_REQUESTED` -> `APPROVED` | `FAILED` | `UNAVAILABLE`
   - `APPROVED` -> `COMPLETED` | `FAILED` | `UNCONFIRMED` | `UNAVAILABLE`
   - Estados terminais: `COMPLETED`, `FAILED`, `UNCONFIRMED`, `UNAVAILABLE` (`REJECTED_INVALID_STATE_TRANSITION`).
4. **Fail-closed sob indisponibilidade**: quando o host ou cofre está indisponível, o broker retorna `UNAVAILABLE` sem qualquer fallback inseguro.

### 5.4 Proveniência (`BrowserSourceRecord`), Anti-Prompt Injection e `PlatformCapability`

- **`BrowserSourceRecord` (`ABSC-I26`)**: registro imutável de 8 campos (`source_id`, `url`, `origin`, `tab_identity`, `navigation_generation`, `captured_at`, `content_sha256`, `trust_level`), com `trust_level` obrigatoriamente fixado em `UNTRUSTED_EXTERNAL_CONTENT` e integridade verificada por `verifyBrowserSourceRecord` (`REJECTED_SOURCE_INTEGRITY_MISMATCH`).
- **Hierarquia estrita de instruções (`ABSC-I34`)**: `SYSTEM_POLICY (3) > USER_APPROVED_TASK (2) > UNTRUSTED_EXTERNAL_CONTENT (1)`. `assertNonAuthoritySource` e `validateInstructionHierarchy` bloqueiam qualquer tentativa de conteúdo externo não confiável elevar privilégio, sobrescrever política ou aprovar ação (`REJECTED_UNTRUSTED_AUTHORITY_ATTEMPT`, `REJECTED_HIERARCHY_VIOLATION`).
- **`PlatformCapability` (`ABSC-I21..ABSC-I24`)**: schema fechado de 8 campos (`capability_id`, `browser_name`, `browser_version`, `manifest_version`, `supported`, `assurance_level`, `limitations`, `verification_artifact`) em `PlatformCapabilityRegistry`. Impõe `SUPPORTED_BY_DOCUMENTATION != TESTED` e exige `verification_artifact` SHA-256 válido associado a método de teste negativo/adversarial em runtime (`REJECTED_EPISTEMIC_PROMOTION_VIOLATION`).

---

## 6. Matriz Canônica dos 34 Invariantes (`ABSC-I01..ABSC-I34`)

A matriz abaixo reflete integralmente `buildAbscComplianceMatrix()` em `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` e a cobertura estendida de `ABSC-CAPABILITY-C14N-1` / `P0-01` em `browser/arkhe-agi-browser/absc_c14n_recovery.mjs`:

| Invariante | Categoria | Módulo Executável Canônico | Enforcement Normativo |
|---|---|---|---|
| `ABSC-I01` | `crypto_c14n` | `browser/arkhe-agi-browser/trust_layer.mjs` | `canonicalizeJcs + parseStrictJsonObject` (RFC 8785 e parser anti-chave-duplicada) |
| `ABSC-I02` | `identity` | `browser/arkhe-agi-browser/trust_layer.mjs` | `PrincipalIdentity + AgentIdentity` (provas Ed25519 / HMAC-SHA256) |
| `ABSC-I03` | `capability` | `browser/arkhe-agi-browser/trust_layer.mjs` (+ `absc_c14n_recovery.mjs`) | `CapabilityRegistry` (17 campos + `timingSafeEqual`) e `ABSC-CAPABILITY-C14N-1` (27 campos TLV) |
| `ABSC-I04` | `capability` | `browser/arkhe-agi-browser/trust_layer.mjs` (+ `absc_c14n_recovery.mjs`) | `CapabilityRegistry` / `AbscCapabilityGate` (TTL estrito + `max_uses` + anti-replay) |
| `ABSC-I05` | `capability` | `browser/arkhe-agi-browser/trust_layer.mjs` (+ `absc_c14n_recovery.mjs`) | `CapabilityRegistry` / `AbscCapabilityGate` (revogação imediata) |
| `ABSC-I06` | `scope_binding` | `browser/arkhe-agi-browser/trust_layer.mjs` (+ `absc_c14n_recovery.mjs`) | `ScopeValidator` (*binding* de 8 campos de alvo) |
| `ABSC-I07` | `scope_binding` | `browser/arkhe-agi-browser/trust_layer.mjs` | `ScopeValidator` (bloqueio de origens opacas e esquemas perigosos) |
| `ABSC-I08` | `policy` | `browser/arkhe-agi-browser/trust_layer.mjs` | `PolicyEngine` (*deny-by-default*) |
| `ABSC-I09` | `approval` | `browser/arkhe-agi-browser/trust_layer.mjs` (+ `absc_c14n_recovery.mjs`) | `HumanApprovalGateway` + `verifyHumanConsentBinding` (*binding* de payload/alvo) |
| `ABSC-I10` | `dispatch` | `browser/arkhe-agi-browser/trust_layer.mjs` (+ `absc_c14n_recovery.mjs`) | `ActionDispatcher` / `AbscActionStateMachine` (grafo fechado de estados) |
| `ABSC-I11` | `dispatch` | `browser/arkhe-agi-browser/trust_layer.mjs` (+ `absc_c14n_recovery.mjs`) | `ActionDispatcher` / ponto de linearização atômico (revalidação + revogação concorrente) |
| `ABSC-I12` | `outcome` | `browser/arkhe-agi-browser/trust_layer.mjs` (+ `absc_c14n_recovery.mjs`) | `OutcomeVerifier` (`ACK != COMPLETED` / `ACKNOWLEDGED != COMPLETED`) |
| `ABSC-I13` | `ledger` | `browser/arkhe-agi-browser/trust_layer.mjs` (+ `absc_c14n_recovery.mjs`) | `EffectLedger` (hash-chain gênese `0x00..00`) e estados estendidos fail-closed |
| `ABSC-I14` | `containment` | `browser/arkhe-agi-browser/trust_layer.mjs` | `ContainmentManager` (bloqueio e override negado ao agente) |
| `ABSC-I15` | `containment` | `browser/arkhe-agi-browser/trust_layer.mjs` (+ `absc_c14n_recovery.mjs`) | `GlobalKillSwitch` (bloqueio imediato, reset externo e revalidação de alvo/navegação) |
| `ABSC-I16` | `platform` | `browser/arkhe-agi-browser/browser_platform.mjs` (+ `absc_c14n_recovery.mjs`) | `TabWindowManager` (`navigation_generation` monotônica) |
| `ABSC-I17` | `platform` | `browser/arkhe-agi-browser/browser_platform.mjs` | `PageContextAdapter` (conteúdo de página sempre `UNTRUSTED_EXTERNAL_CONTENT`) |
| `ABSC-I18` | `platform` | `browser/arkhe-agi-browser/browser_platform.mjs` | `NavigationEngine` (normalização estrita de URL/origem) |
| `ABSC-I19` | `platform` | `browser/arkhe-agi-browser/browser_platform.mjs` | `StorageAdapter` (isolamento de credenciais/cookies) |
| `ABSC-I20` | `cognitive` | `browser/arkhe-agi-browser/cognitive_research_bridge.mjs` | `CognitiveGateway` (`PROPOSAL_ONLY` sem execução direta) |
| `ABSC-I21` | `epistemic_ctrl` | `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` | `PlatformCapabilityRegistry` (schema fechado de 8 campos) |
| `ABSC-I22` | `epistemic_ctrl` | `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` | `PlatformCapabilityRegistry` (`SUPPORTED_BY_DOCUMENTATION != TESTED`) |
| `ABSC-I23` | `epistemic_ctrl` | `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` | `PlatformCapabilityRegistry + ControlRegistry` (SHA-256 + teste negativo em runtime) |
| `ABSC-I24` | `epistemic_ctrl` | `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` | `buildIntegratedTrustMonitorView` (6 limites *extension-only* + `CTRL-I08`) |
| `ABSC-I25` | `cognitive` | `browser/arkhe-agi-browser/cognitive_research_bridge.mjs` | `KnowledgeGraph` (nunca auto-promove `VERIFIED_FACT`) |
| `ABSC-I26` | `provenance` | `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` | `createBrowserSourceRecord + verifyBrowserSourceRecord` (proveniência imutável SHA-256) |
| `ABSC-I27` | `webext` | `browser/arkhe-agi-browser/extension_webext.mjs` (+ `absc_c14n_recovery.mjs`) | `buildChromeMv3Manifest + buildFirefoxWebExtManifest` (permissões mínimas) e linearização pré-despacho |
| `ABSC-I28` | `webext` | `browser/arkhe-agi-browser/extension_webext.mjs` (+ `absc_c14n_recovery.mjs`) | `validateExtensionManifest` (bloqueio de permissões amplas/CSP insegura) e consentimento criptográfico |
| `ABSC-I29` | `webext` | `browser/arkhe-agi-browser/extension_webext.mjs` (+ `absc_c14n_recovery.mjs`) | `assertExtensionScopeTruth` (`CTRL-EXT-LIMIT-01..06`) e persistência durável `INTENT_DURABLE` em IndexedDB (`P0-01`) |
| `ABSC-I30` | `webext` | `browser/arkhe-agi-browser/extension_webext.mjs` (+ `absc_c14n_recovery.mjs`) | `buildTrustMonitorSnapshot + renderTrustMonitorHtml` (`CTRL-I08`) e reconciliação pós-crash MV3 sem *blind retry* (`P0-01`) |
| `ABSC-I31` | `native_host` | `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` | `NativeMessagingHost` (handshake mútuo 4 passos + allowlist fechada de 7 operações — `P0-02`) |
| `ABSC-I32` | `credential_broker` | `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` | `CredentialBroker + assertNoSecretLeakage` (sigilo estrito zero vazamento — `P0-03`) |
| `ABSC-I33` | `credential_broker` | `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` | `CredentialBroker` (*Page-Origin Binding* + `TabIdentity` + `navigation_generation` — `P0-03`) |
| `ABSC-I34` | `anti_prompt_injection` | `browser/arkhe-agi-browser/absc_native_credential_broker.mjs` | `assertNonAuthoritySource + validateInstructionHierarchy` (anti-prompt injection) |

---

## 7. Contrato WebExtensions MV3/Firefox e Trust Monitor UI (`CTRL-I02..I04`, `CTRL-I08`)

1. **Permissões mínimas**: `buildChromeMv3Manifest` e `buildFirefoxWebExtManifest` emitem exclusivamente `MINIMAL_EXTENSION_PERMISSIONS` (`activeTab`, `storage`).
2. **Permissões proibidas**: `validateExtensionManifest` rejeita *fail-closed* `<all_urls>`, `*://*/*`, `http://*/*`, `https://*/*`, `*://*`, `cookies`, `debugger`, `nativeMessaging`, `proxy`, `webRequestBlocking` e diretivas CSP inseguras (`unsafe-eval`, `unsafe-inline`).
3. **Disciplina de compatibilidade (`COMPATIBILITY_STATUS`)**:
   - Valor padrão obrigatório: `SUPPORTED_BY_DOCUMENTATION`.
   - Promoção para `TESTED` ou `TESTED_IN_REAL_BROWSER` é **proibida** sem `real_browser_verified === true` e `browser_execution_evidence_hash` SHA-256 válido (64 caracteres hexadecimais não zerados), verificada tanto em runtime (`validateExtensionManifest`) quanto por checagem estática de CI em `.github/workflows/arkhe-agi-browser.yml`.
4. **Trust Monitor UI (`CTRL-I08`)**:
   - Exibe contagens estritamente segregadas em quatro buckets (`ENFORCED_VERIFIED`, `IMPLEMENTED_UNVERIFIED`, `SPECIFIED_OR_PLANNED`, `NOT_ENFORCEABLE_IN_SCOPE`), sem campo agregado misto.
   - Renderiza HTML com `<html lang="pt-BR">`, CSP restritiva sem scripts inline e escape rigoroso anti-XSS.

---

## 8. Verificação Contínua e Critério Fail-Closed

- O workflow `.github/workflows/arkhe-agi-browser.yml` executa em Node.js 24 (`permissions: contents: read`, sem `continue-on-error`):
  1. Verificação de presença não vazia de `specs/arkhe-agi-browser/ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1.md` e `specs/arkhe-agi-browser/CTRL-BASE-001.md`.
  2. `node --test browser/arkhe-agi-browser/tests/*.test.mjs`, cobrindo:
     - `AB-T019..AB-T028` e `CTRL-T001..CTRL-T008` (`trust_layer.test.mjs`)
     - `extension_webext.test.mjs`, `browser_platform.test.mjs`, `cognitive_research_bridge.test.mjs`, `cross_module_contracts.test.mjs`
     - `SF-T001..SF-T008` (`scope_freeze.test.mjs`)
     - `ABSC-FX-001..ABSC-FX-024` (`absc_c14n_recovery.test.mjs` — `ABSC-CAPABILITY-C14N-1`, máquina de estados estendida e recuperação `P0-01` MV3)
     - `ABSC-FX-025..ABSC-FX-040` (`absc_native_credential_broker.test.mjs` — `P0-02` Native Messaging Host, `P0-03` Credential Broker & Blind Autofill, `BrowserSourceRecord`, anti-prompt injection, `PlatformCapability` e matriz `ABSC-I01..I34`)
     - `companion_ipc.test.mjs` (Gate G6, consolidação diferida pós-G5)
  3. Checagem estática anti-promoção garantindo que nenhum arquivo em `browser/arkhe-agi-browser/` promova `SUPPORTED_BY_DOCUMENTATION` para `TESTED` sem evidência verificada.
- A remoção ou enfraquecimento de qualquer controle em `trust_layer.mjs`, `extension_webext.mjs`, `absc_c14n_recovery.mjs`, `absc_native_credential_broker.mjs` ou `scope_freeze.mjs` deve falhar imediatamente o job de CI.
