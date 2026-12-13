# Faturamento unificado no Arkhe-Intra (Cloud PostgreSQL Gateway)

O `arkhe-intra` delega todas as consultas de catálogo, estado de assinatura,
sessões do Stripe Checkout e sessões do Customer Portal para o gateway cloud
`arkhe-provenance-mcp`, mantendo uma única fonte de verdade em PostgreSQL sob
`FORCE ROW LEVEL SECURITY` (`tenant_billing_accounts` e `stripe_webhook_events`).

Nenhuma tabela local SQLite (`tenant_billing`) é gravada pelo `arkhe-intra` e
nenhuma chave secreta do Stripe (`STRIPE_SECRET_KEY` ou `STRIPE_WEBHOOK_SECRET`)
fica exposta ao processo web do `arkhe-intra`.

## Configuração do gateway cloud

Configure no ambiente do servidor `arkhe-intra`:

| Variável | Descrição |
| --- | --- |
| `ARKHE_BILLING_GATEWAY_URL` | URL base do `arkhe-provenance-mcp` (ex.: `https://mcp.arkhe.cloud` ou `http://127.0.0.1:8080`). Fallback: `ARKHE_PROVENANCE_MCP_URL`. |
| `ARKHE_BILLING_BEARER_TOKEN` | Credencial Bearer (OIDC JWT ou `CallerToken`) do tenant. O `tenant_id` é derivado estritamente da credencial verificada no `arkhe-provenance-mcp`, nunca do navegador. Fallback: `ARKHE_PROVENANCE_MCP_TOKEN`. |
| `ARKHE_BILLING_ENFORCE` | `true` para exigir assinatura ativa ou em avaliação (`active` ou `trialing`) em `publish()`. Se `arkhe-provenance-mcp` estiver inacessível, o servidor falha fechado com HTTP `503`. |

### Modo offline / air-gapped

Para instalações locais independentes sem conectividade cloud, defina:

```bash
ARKHE_BILLING_ENFORCE=false
```

Nesse modo, `requireBillingAccess()` libera a publicação local sem chamadas ao
gateway e `/faturamento` informa o estado de bypass offline.

## Rotas BFF autenticadas (`/api/billing`)

Todas as rotas abaixo exigem sessão autenticada de **owner** (governança) e,
para `POST`, `Origin` permitido em `ARKHE_INTRA_ORIGIN`:

| Método e rota no `arkhe-intra` | Rota no `arkhe-provenance-mcp` | Descrição |
| --- | --- | --- |
| `GET /api/billing` | `GET /v1/billing/account` | Retorna `tenantId`, `customerId`, `subscriptionId`, `plan`, `status`, `anchoringAllowed` e `updatedAt`. |
| `GET /api/billing/plans` | `GET /v1/billing/plans` | Retorna o catálogo comercial (`starter`, `pro`, `enterprise`). |
| `POST /api/billing/checkout` | `POST /v1/billing/checkout-sessions` | Cria sessão hospedada do Stripe Checkout para `{ "plan": "starter" | "pro", "currency": "BRL" | "USD" }`. |
| `POST /api/billing/portal` | `POST /v1/billing/portal-sessions` | Cria sessão do Stripe Customer Portal com retorno para `/faturamento`. |

## Política de ancoragem e webhooks

- Assinaturas nos estados **`active`** e **`trialing`** retornam
  `anchoring_allowed: true` e liberam a publicação de documentos em
  `documents.publish()`.
- Demais estados (`incomplete`, `past_due`, `canceled`, `unpaid`, `paused`,
  `unconfigured`) bloqueiam a publicação com HTTP `402` e exibem um aviso
  direto com link para `/faturamento` na tela do documento.
- Webhooks do Stripe devem apontar diretamente para o gateway cloud em
  `POST /v1/billing/webhooks/stripe` no `arkhe-provenance-mcp`, onde são
  verificados com HMAC-SHA256 e persistidos em PostgreSQL com `SET LOCAL app.tenant_id`.
- Consumo medido (`POST /api/billing/usage`) e faturamento manual Enterprise
  Net 30 permanecem reservados ao endpoint administrativo corporativo.
