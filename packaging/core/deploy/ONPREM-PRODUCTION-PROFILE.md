# Perfil de Implantação em Produção On-Prem em Host Único (`packaging/core`)

Este perfil vincula [`compose.yaml`](./compose.yaml) a critérios concretos e verificáveis de aceitação operacional para o onboarding de um parceiro de design externo em um único host gerenciado pelo cliente.

## 1. Escopo e Não Objetivos Explícitos

- **No escopo**: implantação on-prem em host único de `arkhe-provenance-mcp serve` + PostgreSQL 16 na rede Docker `internal: true` (`private`), usando chaves gerenciadas pelo cliente, assentos (*seats*), tokens de chamador, listas de tenants (*tenant rosters*), reconciliação de medidor por arquivo, alertas Prometheus e ensaios cronometrados de backup/restauração do PostgreSQL.
- **Fora de escopo** (explicitamente excluído deste perfil, ver [`docs/mercado/oferta.md`](../../../docs/mercado/oferta.md)):
  - Hospedagem SaaS multi-tenant ou exposição pública na internet / WAF público.
  - Certificação regulatória de conformidade, custódia jurídica/fiduciária ou execução autônoma de efeitos.
  - `arkhe-provenance-mcp verify` continua operando 100% offline, sem `DATABASE_URL`, acesso de rede ou chaves privadas (`HOW_TO_AUDIT.md`).
  - `PASS` continua significando exclusivamente verificação criptográfica de assinatura Ed25519 e hash SHA-256 — nunca autorização de efeitos externos.

---

## 2. Custódia em KMS Gerenciado pelo Cliente (`--features external-signer`)

Sementes privadas de assinatura (`arkhe-secret/v1`) **nunca devem** ser montadas em `compose.yaml`, armazenadas em `.env` ou passadas via variáveis de ambiente.

1. Compile `arkhe-flow` com suporte a signatário externo habilitado:
   ```bash
   cd packaging/core
   cargo build --locked --release -p arkhe-flow --features external-signer
   ```
2. Configure o script ou binário wrapper de KMS/HSM/PKCS#11 gerenciado pelo cliente implementando o protocolo auxiliar stdin/stdout:
   - **Requisição (stdin)**: `{"schema":"arkhe-signer-request/v1","role":"<flow|storage|anchor|invariant>","preimage_hex":"<hex>"}`
   - **Resposta (stdout)**: `{"schema":"arkhe-signer-response/v1","signature_hex":"<128-hex-ed25519-sig>"}`
3. Publique apenas o catálogo de chaves públicas em `tenant-rosters.json` / `trust.json`, montado somente leitura (`:ro`) em `verify`.
4. **Verificação de aceitação**:
   - `cargo test --locked -p arkhe-flow --features external-signer` encerra com `0` falhas.
   - `grep -R "arkhe-secret/v1\|seed_hex" packaging/core/deploy/` retorna zero ocorrências nas configurações de runtime.
   - Um recibo assinado via helper KMS do cliente é verificado como `overall: PASS` contra o `trust.json` publicado pelo cliente (não `fixtures/gate0`).

---

## 3. Política e Procedimento de Rotação de Segredos

| Segredo / Artefato | Local de Armazenamento | Cadência de Rotação | Procedimento de Rotação |
|---|---|---|---|
| `POSTGRES_PASSWORD` | `deploy/.env` não versionado (`0600`) | A cada 90 dias ou troca de operador | 1. Atualize a senha da role no PostgreSQL (`ALTER ROLE arkhe WITH PASSWORD '...'`). 2. Atualize `.env`. 3. Reinicie `verify` (`docker compose up -d --no-deps verify`). 4. Verifique que `GET /health` retorna `postgres: "ready"`. |
| `caller-auth.pub.json` (chave de assinatura de `CallerToken`) | KMS do cliente + chave pública montada `:ro` | A cada 90 dias (tokens expiram em `<= 24h`) | 1. Gere novo par de chaves Ed25519 no KMS do cliente. 2. Substitua `caller-auth.pub.json` e reinicie `verify`. 3. Emita novos `CallerToken` de curta duração (`issued_at`/`expires_at`). |
| `tenant-rosters.json` | Montado `:ro` | Na rotação de chaves ou mudança de papel | 1. Atualize as chaves públicas do tenant/papel afetado. 2. Reinicie `verify`. 3. Verifique que `GET /health` reporta `tenant_rosters: "enforced"`. |
| `seats.json` | Montado `:ro` | Na ativação ou revogação de assento | 1. Defina `"active": false` para revogar ou adicione novo assento dentro de `seat_limit`. 2. Valide com `arkhe-platform seats --file seats.json`. 3. Reinicie `verify`. |

---

## 4. Limiares de Alerta Prometheus

As regras de alerta estão definidas em [`prometheus-alerts.yaml`](./prometheus-alerts.yaml). Os operadores devem carregar esse arquivo em sua instância interna de Prometheus / Alertmanager e validar o disparo de alertas antes do onboarding em produção.

| Alerta | Limiar / Condição | Duração (`for`) | Severidade |
|---|---|---|---|
| `ArkheVerifyDown` | `up{job="arkhe-verify"} == 0` | `1m` | `critical` |
| `ArkheVerifyHealthCheckFailed` | `probe_success{job="arkhe-verify-health"} == 0` | `1m` | `critical` |
| `ArkheVerifyHighErrorRate` | Taxa HTTP 5xx `> 1%` em `5m` | `5m` | `warning` |
| `ArkhePostgresDown` | `pg_up{job="arkhe-postgres"} == 0` | `1m` | `critical` |
| `ArkhePostgresHighConnections` | Conexões ativas `> 80%` de `max_connections` | `5m` | `warning` |
| `ArkheReconcileDriftDetected` | `arkhe_reconcile_ok == 0` (deriva medidor vs BD) | `15m` | `critical` |

**Verificação de aceitação**: dispare um teste sintético de alerta (por exemplo, parando `verify` em um stack compose de staging ou avaliando `promtool check rules prometheus-alerts.yaml`) e registre o timestamp do disparo na tabela de aprovação abaixo.

---

## 5. Ensaio de Backup e Restauração do PostgreSQL

- **RPO alvo**: `<= 24 horas` (cópia diária automatizada e cifrada fora do host com `pg_dump --format=custom`) + backup contínuo do volume de medição `events.jsonl`.
- **RTO alvo**: `<= 15 minutos` em host único.
- **Script de ensaio**: [`pg-backup-restore-rehearsal.sh`](./pg-backup-restore-rehearsal.sh)
  ```bash
  cd packaging/core/deploy
  ./pg-backup-restore-rehearsal.sh --project arkhe-prod
  ```
- O script executa:
  1. `pg_dump --format=custom` cronometrado do banco `arkhe` ativo.
  2. Criação de um banco temporário isolado (`arkhe_restore_rehearsal_<ts>`).
  3. Execução de `pg_restore --no-owner --exit-on-error` no banco temporário.
  4. Comparação da contagem de linhas de `provenance_observations` entre o banco de origem e o restaurado.
  5. Remoção do banco temporário e emissão de relatório JSON de ensaio (`duration_seconds`, `source_rows`, `restored_rows`, `ok`).

### 5.1 Inicialização de Esquema (`/docker-entrypoint-initdb.d`) e Atualização de Volumes Persistentes

O serviço `postgres` em [`compose.yaml`](./compose.yaml) monta [`./initdb`](./initdb/) como somente leitura em `/docker-entrypoint-initdb.d:ro` para provisionar `provenance_observations`, `revoked_tokens` e `arkhe_list_active_revoked_tokens()` fora do código de inicialização da aplicação (`arkhe-provenance-mcp` não executa DDL de revogação em `connect_if_configured()`).

- **Limitação de volume persistente**: o container `postgres:16` executa scripts em `/docker-entrypoint-initdb.d` **somente** quando o volume `pg` (`/var/lib/postgresql/data`) está vazio na primeira inicialização. Ao atualizar uma implantação existente com volume `pg` já populado, aplique a migração manualmente antes de reiniciar `verify`:
  ```bash
  cd packaging/core/deploy
  docker compose exec -T postgres psql -U arkhe -d arkhe -v ON_ERROR_STOP=1 \
    < ./initdb/20261217000001_onprem_init.sql
  docker compose up -d --no-deps verify
  ```
- **Privilégios de role não superusuária**: a função `arkhe_list_active_revoked_tokens()` revoga `EXECUTE` de `PUBLIC` (alinhada a `20261217000010_revoked_tokens_hydration_and_global.sql`). O template padrão de `compose.yaml` opera com o usuário `arkhe` (superusuário); caso o operador configure uma role de runtime customizada sem privilégio de superusuário, conceda explicitamente:
  ```sql
  GRANT SELECT, INSERT ON provenance_observations, revoked_tokens TO <role_runtime>;
  GRANT USAGE, SELECT ON SEQUENCE provenance_observations_id_seq TO <role_runtime>;
  GRANT EXECUTE ON FUNCTION arkhe_list_active_revoked_tokens() TO <role_runtime>;
  ```

---

## 6. Livro de Aprovação Operacional Pré-Onboarding

Não marque itens como aprovados até que sejam executados no host on-prem alvo (regra do repositório: nunca declarar resultados não medidos).

| Portão | Evidência Exigida | Status | Executado em (UTC) | Operador / Revisor |
|---|---|---|---|---|
| Testes PostgreSQL no CI (`0` pulos) | Execução verde de `ci.yml` rodando `preview_postgres`, `memo_postgres` e `postgres_regenerate` | Pendente de execução no CI no commit alvo | | |
| Custódia KMS (`external-signer`) | Helper KMS do cliente assina recibo; `trust.json` verifica `PASS`; zero sementes privadas em `deploy/` | Pendente de ensaio no host alvo | | |
| Simulação de rotação de segredos | Rotação de `POSTGRES_PASSWORD` em `.env` + `CallerToken` verificada em `GET /health` | Pendente de ensaio no host alvo | | |
| Disparo de alertas Prometheus | `prometheus-alerts.yaml` carregado e alerta de teste disparado para receptor interno | Pendente de ensaio no host alvo | | |
| Ensaio de restauração PostgreSQL | Saída JSON de `pg-backup-restore-rehearsal.sh` com `ok: true` e `duration_seconds <= 900` | Pendente de ensaio no host alvo | | |
| Reconciliação Medidor/BD | `arkhe-platform reconcile` encerra com `0` (`ok: true`) antes da emissão de fatura comercial | Pendente de fechamento de faturamento do parceiro | | |
