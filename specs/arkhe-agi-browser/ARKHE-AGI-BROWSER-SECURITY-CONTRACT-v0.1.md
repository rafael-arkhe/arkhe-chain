# ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1

**Identificador:** `ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1`  
**Versão:** `0.1.0`  
**Repositório canônico:** `rafael-arkhe/arkhe-chain`  
**Escopo executável:** `browser/arkhe-agi-browser/`  
**Controle base associado:** [`CTRL-BASE-001`](./CTRL-BASE-001.md) (*Documentary-to-Enforcement Separation*)

---

## 1. Objetivo e Fronteira Arquitetural

Este contrato define as invariantes de segurança, os separadores criptográficos, a máquina de estados de autorização e execução e as regras de empacotamento WebExtensions MV3/Firefox do **Arkhe AGI Browser** sob `browser/arkhe-agi-browser/` em `rafael-arkhe/arkhe-chain`.

### 1.1 Fronteira de Não-Duplicação

- **`browser/arkhe-agi-browser/` (`rafael-arkhe/arkhe-chain`)**: runtime fail-closed em Node.js ESM puro (zero dependências externas — exclusivamente `node:crypto`, `node:test`, `node:assert/strict`) para a Camada de Confiança (*Trust Layer*, `AB-M19..M28`), registro normativo `CTRL-BASE-001`, construtores WebExtensions MV3/Firefox e **Trust Monitor UI** (`CTRL-I08`).
- **`projects/arkhe-computer/` (`rafael-arkhe/arkhe`)**: portal web SPA (React/Vite) e APIs serverless de `arkhe.computer`. Não há sobreposição de responsabilidades nem duplicação de código entre os dois módulos.

---

## 2. Primitivas Criptográficas e Parsing Estrito (`AB-M19`)

1. **Zero dependências externas**: todas as operações criptográficas utilizam exclusivamente `node:crypto` (`Ed25519`, `HMAC-SHA256`, `SHA-256`, `crypto.timingSafeEqual`).
2. **Separadores de domínio imutáveis (`DOMAIN_SEPARATORS`)**:
   - `ACTION`: `"ARKHE-AGI-BROWSER-ACTION-v0.1:"`
   - `CAPABILITY`: `"ARKHE-AGI-BROWSER-CAPABILITY-v0.1\n"`
   - `LEDGER`: `"ARKHE-AGI-BROWSER-LEDGER-v0.1:"`
   - `APPROVAL`: `"ARKHE-AGI-BROWSER-APPROVAL-v0.1:"`
   - `IDENTITY`: `"ARKHE-AGI-BROWSER-IDENTITY-v0.1:"`
   - `CONTAINMENT`: `"ARKHE-AGI-BROWSER-CONTAINMENT-v0.1:"`
3. **Canonicalização JCS (RFC 8785)**: `canonicalizeJcs` produz serialização determinística ordenada por unidades de código UTF-16 e rejeita valores não finitos (`NaN`, `Infinity`, `-Infinity`) com `REJECTED_NON_CANONICAL_VALUE`.
4. **Parser JSON estrito anti-chave-duplicada**: `parseStrictJsonObject` rejeita JSON malformado (`REJECTED_INVALID_JSON`) e chaves duplicadas em qualquer profundidade (`REJECTED_DUPLICATE_KEY`).
5. **Identidades autenticadas**: `PrincipalIdentity` e `AgentIdentity` exigem prova criptográfica válida (`Ed25519` ou `HMAC-SHA256`); qualquer falsificação é rejeitada com `REJECTED_FORGED_IDENTITY` ou `REJECTED_INVALID_SIGNATURE`.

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

## 4. Contrato WebExtensions MV3/Firefox e Trust Monitor UI (`CTRL-I02..I04`, `CTRL-I08`)

1. **Permissões mínimas**: `buildChromeMv3Manifest` e `buildFirefoxWebExtManifest` emitem exclusivamente `MINIMAL_EXTENSION_PERMISSIONS` (`activeTab`, `storage`).
2. **Permissões proibidas**: `validateExtensionManifest` rejeita fail-closed `<all_urls>`, `*://*/*`, `http://*/*`, `https://*/*`, `*://*`, `cookies`, `debugger`, `nativeMessaging`, `proxy`, `webRequestBlocking` e diretivas CSP inseguras (`unsafe-eval`, `unsafe-inline`).
3. **Disciplina de compatibilidade (`COMPATIBILITY_STATUS`)**:
   - Valor padrão obrigatório: `SUPPORTED_BY_DOCUMENTATION`.
   - Promoção para `TESTED` ou `TESTED_IN_REAL_BROWSER` é **proibida** sem `real_browser_verified === true` e `browser_execution_evidence_hash` SHA-256 válido (64 caracteres hexadecimais não zerados), verificada tanto em runtime (`validateExtensionManifest`) quanto por checagem estática de CI em `.github/workflows/arkhe-agi-browser.yml`.
4. **Trust Monitor UI (`CTRL-I08`)**:
   - Exibe contagens estritamente segregadas em quatro buckets (`ENFORCED_VERIFIED`, `IMPLEMENTED_UNVERIFIED`, `SPECIFIED_OR_PLANNED`, `NOT_ENFORCEABLE_IN_SCOPE`), sem campo agregado misto.
   - Renderiza HTML com `<html lang="pt-BR">`, CSP restritiva sem scripts inline e escape rigoroso anti-XSS.

---

## 5. Verificação Contínua e Critério Fail-Closed

- O workflow `.github/workflows/arkhe-agi-browser.yml` executa em Node.js 24 (`permissions: contents: read`, sem `continue-on-error`):
  1. `node --test browser/arkhe-agi-browser/tests/*.test.mjs` cobrindo `AB-T019..AB-T028`, `CTRL-T001..CTRL-T008` e a suíte `extension_webext.test.mjs`.
  2. Checagem estática anti-promoção garantindo que nenhum arquivo em `browser/arkhe-agi-browser/` promova `SUPPORTED_BY_DOCUMENTATION` para `TESTED` sem evidência verificada.
- A remoção ou enfraquecimento de qualquer controle em `trust_layer.mjs` ou `extension_webext.mjs` deve falhar imediatamente o job de CI.
