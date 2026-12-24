# Arkhe Verify Managed Cloud — Runbook SRE de Produção

## Escopo e Salvaguardas
- **Fronteira de Confiança**: o verificador hospedado NUNCA detém chaves privadas de assinatura de recibos de clientes. Os clientes possuem suas próprias raízes de confiança `trust.json` (`docs/mercado/oferta.md:L37`). Os anéis de chaves KMS/HSM (`ARKHE_KMS_KEYRING`) gerenciam estritamente credenciais de autenticação de **operadores** (`custody_scope: "operator-auth-only"`).
- **Independência do Verificador Offline**: `arkhe-provenance-mcp verify` e `arkhe-provenance-mcp mcp` permanecem 100% offline, com dependência zero de `DATABASE_URL`, OIDC, KMS ou Stripe.
- **Isolamento de Tenants no PostgreSQL**: todas as tabelas multi-tenant nas migrações ordenadas em `migrations/*.sql` (`provenance_observations`, `billing_meter_events`, `stripe_webhook_events`, `tenant_billing_accounts`, `stripe_invoices`, `revoked_tokens` e `api_keys`) impõem `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` via `arkhe_assert_tenant()`, e as tabelas de ledger imutáveis (`provenance_observations`, `billing_meter_events`, `stripe_webhook_events`) impõem gatilhos append-only `BEFORE UPDATE OR DELETE`.
- **Portões de Lançamento Externo**: alegações comerciais em `docs/mercado/oferta.md` e registros de portões em `docs/STATUS.md` / `docs/mercado/design-partners.md` permanecem inalterados até que um terceiro independente conclua o Gate 0 (M1) e um cliente pagante externo liquide uma fatura real no Stripe (M4).

## 1. Rotação de Chaves de Operador no KMS/HSM
1. Provisione uma nova versão de chave Ed25519 no KMS/HSM em nuvem (`Active`), mova a chave anterior para `VerifyOnly` e marque chaves expiradas como `Retired`.
2. Valide o keyring antes do rollout:
   ```bash
   arkhe-platform kms-check --keyring /etc/arkhe/kms-keyring.json
   ```
3. Atualize o Deployment; tokens assinados por chaves `VerifyOnly` continuam aceitos durante a janela de carência, enquanto chaves `Retired` são rejeitadas imediatamente.

## 2. Resposta a Incidentes de Revogação de Token
Revogue imediatamente um `jti` OIDC comprometido ou um `nonce` de token de operador:
```bash
curl -fsS -X POST https://verify.arkhe.cloud/v1/auth/revoke \
  -H "Authorization: Bearer $OPERATOR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"token_id":"jti-compromised","expires_at":1800000000}'
```

## 3. Faturamento Stripe, Broker de Eventos e Reconciliação
- Entregas de webhook do Stripe atingem `POST /v1/billing/webhooks/stripe` em `arkhe-verify-api` e são verificadas com HMAC-SHA256 RFC 2104 (`Stripe-Signature`) e janela de tolerância de replay de 300 segundos.
- **Desacoplamento Orientado a Eventos (NATS JetStream)**:
  - `arkhe-verify-api` (`/v1/verify`) realiza zero escritas síncronas de faturamento no PostgreSQL. Ele consulta um mapa local em cache de direitos de tenants (hidratado na inicialização, atualizado via `billing.entitlement.updates` e reconciliado periodicamente a partir do PostgreSQL a cada `ARKHE_ENTITLEMENT_RECONCILE_SECS=60`s) e publica eventos duráveis de uso em `billing.meter.events` com `tenant_id` e `idempotency_key`.
  - **SLA de Propagação de Direitos**: transições de estado via webhook (`active`, `trialing`, `past_due`, `canceled`, `unpaid`) propagam-se para todos os pods de `arkhe-verify-api` em `<= 5 segundos` via `billing.entitlement.updates` (e autorreparam-se em até 60 segundos via reconciliação PostgreSQL).
  - **Política de Indisponibilidade do Broker (`ARKHE_BROKER_OUTAGE_POLICY`)**: padrão `fail_closed` (HTTP 503 `BILLING_BROKER_UNAVAILABLE` se o JetStream estiver inacessível, garantindo que nenhuma verificação faturável seja descartada silenciosamente). O modo opcional `bounded_spill` grava até `ARKHE_BROKER_SPILL_MAX_EVENTS` registros JSONL em `ARKHE_BROKER_SPILL_PATH` e os drena automaticamente na recuperação, falhando de forma fechada ao atingir o limite.
  - O worker de faturamento integrado em `arkhe-verify-api` consome `billing.meter.events` no grupo de consumidores durável `arkhe-billing-meter-consumer`, persiste linhas em `billing_meter_events` sob `SET LOCAL app.tenant_id`, confirma (*ack*) apenas após commit e envia linhas pendentes de forma idempotente para o Stripe Meter Events.
- **IDs de Preço Stripe Obrigatórios**: `arkhe-verify-api` recusa iniciar se `ARKHE_STRIPE_PRICE_STARTER`, `ARKHE_STRIPE_PRICE_PRO` ou `ARKHE_STRIPE_PRICE_ENTERPRISE` estiver ausente, vazio, sem prefixo `price_` ou usando valor placeholder (`price_starter_replace_me`, etc.).
- Reconcilie diariamente o uso medido com `provenance_observations` no PostgreSQL via `arkhe-platform reconcile` e `BillingLedger::reconcile_with_observations`.

## 4. SLOs, Alertas e Sondas Sintéticas Multi-Região
- **SLO de Disponibilidade**: 99,90% (9990 bps) verificado por `>= 2` regiões externas independentes de sondas sintéticas.
- **SLO de Latência**: latência p99 de verificação `<= 250ms` (`ArkheVerifyHighLatencyP99` aciona `oncall-sre`).
- Avalie a conformidade do SLA voltado ao cliente (`customer_commitment: true`):
  ```bash
  arkhe-platform customer-sla --spec customer-sla-spec.json --probes external-probes.jsonl
  ```

## 5. Recuperação de Desastres e Ensaio de Failover
- **RPO alvo**: `<= 5 minutos` (arquivamento contínuo de WAL para S3 cifrado via CloudNativePG Barman).
- **RTO alvo**: `<= 15 minutos` (failover automático em cluster HA de 3 zonas + restauração PITR verificada).
- Execute o ensaio automatizado fail-closed de DR (que aplica todas as migrações ordenadas em `migrations/*.sql`, valida `ENABLE + FORCE ROW LEVEL SECURITY` em todas as 7 tabelas multi-tenant incluindo `api_keys`, executa `pg_dump` + restauração real via `pg_restore --no-owner --exit-on-error` em banco descartável com limpeza garantida via `trap cleanup EXIT`, verifica integridade no banco restaurado e emite evidência JSON determinística `arkhe-cloud-pg-dr-rehearsal/v1`) contra um cluster PostgreSQL 16 descartável:
  ```bash
  ARKHE_TEST_PREVIEW_ADMIN_DATABASE_URL="postgres://postgres@127.0.0.1:5432/postgres" \
    ./scripts/pg_dr_rehearsal.sh
  ```
