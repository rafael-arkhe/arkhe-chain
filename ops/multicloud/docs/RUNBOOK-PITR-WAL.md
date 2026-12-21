# Runbook de Arquivamento Contínuo de WAL e Restore Pontual (PITR)

Este runbook documenta o procedimento operacional de **Point-in-Time Recovery (PITR)**
para o PostgreSQL do ecossistema Arkhe (`arkhe-ask` e `storage/sql`), utilizando o
perfil declarativo [`ops/multicloud/postgres/pitr-wal-profile.yaml`](../postgres/pitr-wal-profile.yaml)
e o armazenamento WORM imutável provisionado pelo módulo Terraform
[`ops/multicloud/infra/modules/evidence-storage/main.tf`](../infra/modules/evidence-storage/main.tf).

> **Relação com `ops/enterprise/backup-daily.sh`:** este fluxo **não duplica** o backup
> diário de aplicação (`ops/enterprise/backup-daily.sh`). Ele adiciona arquivamento
> contínuo de WAL em PostgreSQL para permitir recuperação granular por timestamp
> (`recovery_target_time`) com RPO limitado a `archive_timeout` (60s).

## 1. Parâmetros Obrigatórios do Perfil PostgreSQL

O servidor primário deve operar com os seguintes parâmetros ativos:

- `wal_level = replica`
- `archive_mode = on`
- `archive_timeout = 60s`
- `archive_command = 'pgbackrest --stanza=arkhe-pg archive-push %p'` (ou alternativa `wal-g wal-push %p`)
- `restore_command = 'pgbackrest --stanza=arkhe-pg archive-get %f %p'` (ou alternativa `wal-g wal-fetch %f %p`)

Os segmentos WAL e basebackups são enviados com TLS obrigatório para:

1. **AWS S3 (`repo1-aws-s3`)**: bucket `module.evidence_storage.bucket` com `Object Lock` em modo `COMPLIANCE` e criptografia `AES256`.
2. **Azure Blob Storage (`repo2-azure-blob`)**: container `evidence` em `module.evidence_storage.blob_url` (ZRS, autenticação OAuth/Entra ID sem chave compartilhada e política de imutabilidade).

## 2. Pré-requisitos Antes do Restore Pontual

1. Confirme o instante exato desejado em UTC no formato ISO-8601 (por exemplo, `2026-12-20T18:00:00Z`).
2. Verifique a integridade do repositório WAL antes de iniciar:
   ```bash
   pgbackrest --stanza=arkhe-pg info
   pgbackrest --stanza=arkhe-pg check
   ```
3. Isole o tráfego de escrita (drene o PgBouncer com `PAUSE;` ou escale temporariamente os consumidores de escrita para `0`) e crie um novo diretório de dados limpo em uma instância isolada de recuperação — **nunca sobrescreva o volume primário em produção antes da validação**.

## 3. Procedimento de Restore (`recovery_target_time`)

### Com `pgBackRest` (primário)

```bash
export RECOVERY_TARGET_TIME="2026-12-20T18:00:00Z"

pgbackrest --stanza=arkhe-pg \
  --delta \
  --type=time \
  --target="${RECOVERY_TARGET_TIME}" \
  --target-action=promote \
  --target-timeline=latest \
  restore
```

O `pgBackRest` gera automaticamente `postgresql.auto.conf` e o arquivo sinalizador `recovery.signal` com:

```ini
restore_command = 'pgbackrest --stanza=arkhe-pg archive-get %f %p'
recovery_target_time = '2026-12-20T18:00:00Z'
recovery_target_inclusive = 'true'
recovery_target_timeline = 'latest'
recovery_target_action = 'promote'
```

### Alternativa com `WAL-G`

```bash
export RECOVERY_TARGET_TIME="2026-12-20T18:00:00Z"

wal-g backup-fetch /var/lib/postgresql/data LATEST
touch /var/lib/postgresql/data/recovery.signal
cat <<EOF >> /var/lib/postgresql/data/postgresql.auto.conf
restore_command = 'wal-g wal-fetch %f %p'
recovery_target_time = '${RECOVERY_TARGET_TIME}'
recovery_target_timeline = 'latest'
recovery_target_action = 'promote'
EOF
```

## 4. Inicialização e Verificação Pós-Restore

1. Inicie o PostgreSQL na instância de recuperação e acompanhe os logs até a mensagem de promoção (`database system is ready to accept connections`).
2. Valide consistência de schema, políticas RLS e continuidade das âncoras:
   ```sql
   SELECT pg_is_in_recovery(); -- deve retornar false após promoção
   SELECT max(created_at) FROM ask_verified_outbox;
   SELECT count(*) FROM _sqlx_migrations WHERE success = true;
   ```
3. Somente após validar integridade e reconciliar o epoch com o runbook de failover (`ops/multicloud/docs/RUNBOOK-FAILOVER.md`), redirecione o PgBouncer (`pool_mode = transaction`) para a instância restaurada e execute `RESUME;`.
