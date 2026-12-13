-- Runbook de reconciliação idempotente para migrações legadas em `_sqlx_migrations`.
--
-- Objetivo:
--   Atualizar com segurança ambientes de produção e homologação que já aplicaram
--   versões legadas curtas (`001_`..`006_`, incluindo as versões colidentes `003_`
--   e `006_`) nas suítes `arkhe-ask`, `cloud-billing` e `arkhe-custody` para os
--   novos prefixos canônicos de 14 dígitos (`YYYYMMDDNNNNNN_`) antes de executar
--   `arkhe-sql-migrate --suite <suíte> migrate`.
--
-- Garantias:
--   - Totalmente idempotente: seguro executar repetidamente em bancos novos,
--     já reconciliados ou em bancos que nunca criaram `_sqlx_migrations`.
--   - Os checksums SHA-384 em `_sqlx_migrations.checksum` são preservados sem
--     alteração porque o conteúdo SQL dos arquivos não foi modificado.
--   - Desambigua versões colidentes (`3` e `6`) usando a coluna `description`
--     registrada pelo SQLx.
--
-- Uso:
--   psql -X -v ON_ERROR_STOP=1 "$ADMIN_DATABASE_URL" \
--     -f storage/sql/scripts/reconcile_legacy_sqlx_migrations.sql

DO $$
DECLARE
    mapping RECORD;
BEGIN
    IF to_regclass('public._sqlx_migrations') IS NULL THEN
        RAISE NOTICE 'Tabela _sqlx_migrations ausente; nenhuma reconciliação necessária.';
        RETURN;
    END IF;

    FOR mapping IN
        SELECT *
        FROM (VALUES
            -- Suíte: storage-sql (storage/sql/migrations)
            (20261213000028::BIGINT, 'calibration pairs sequence'::TEXT, 20261213000029::BIGINT),
            (20261213000028::BIGINT, 'incremental calibration accumulator'::TEXT, 20261213000030::BIGINT),

            -- Suíte: arkhe-ask (apps/arkhe-ask/migrations)
            (1::BIGINT, 'chunks'::TEXT, 20261201000001::BIGINT),
            (2::BIGINT, 'tenant chunks'::TEXT, 20261201000002::BIGINT),
            (3::BIGINT, 'verified outbox'::TEXT, 20261201000003::BIGINT),
            (4::BIGINT, 'outbox trace context'::TEXT, 20261201000004::BIGINT),
            (5::BIGINT, 'proof anchor custody'::TEXT, 20261201000005::BIGINT),
            (6::BIGINT, 'custody batches and receipts'::TEXT, 20261201000006::BIGINT),
            (6::BIGINT, 'rls and roles'::TEXT, 20261201000007::BIGINT),
            (7::BIGINT, 'rls and roles'::TEXT, 20261201000007::BIGINT),
            (8::BIGINT, 'async outbox leases and kafka partitions'::TEXT, 20261201000008::BIGINT),
            (8::BIGINT, 'outbox leases and kafka quarantine'::TEXT, 20261201000009::BIGINT),

            -- Suíte: cloud-billing (packaging/core/deploy/cloud/migrations)
            (1::BIGINT, 'cloud billing rls'::TEXT, 20261201000001::BIGINT),
            (2::BIGINT, 'billing meter sync trigger'::TEXT, 20261201000002::BIGINT),
            (3::BIGINT, 'api keys rls'::TEXT, 20261201000003::BIGINT),
            (5::BIGINT, 'api keys rls'::TEXT, 20261201000003::BIGINT),
            (3::BIGINT, 'meter sync discovery'::TEXT, 20261201000004::BIGINT),
            (4::BIGINT, 'billing usage rollups and quota alerts'::TEXT, 20261201000005::BIGINT),
            (6::BIGINT, 'billing meter sync leases'::TEXT, 20261201000006::BIGINT),

            -- Suíte: arkhe-custody (apps/arkhe-custody/migrations)
            (1::BIGINT, 'custody records'::TEXT, 20261201000001::BIGINT)
        ) AS m(legacy_version, migration_description, canonical_version)
    LOOP
        IF EXISTS (
            SELECT 1
            FROM public._sqlx_migrations
            WHERE version = mapping.legacy_version
              AND description = mapping.migration_description
        ) THEN
            IF EXISTS (
                SELECT 1
                FROM public._sqlx_migrations
                WHERE version = mapping.canonical_version
            ) THEN
                DELETE FROM public._sqlx_migrations
                WHERE version = mapping.legacy_version
                  AND description = mapping.migration_description;
            ELSE
                UPDATE public._sqlx_migrations
                SET version = mapping.canonical_version
                WHERE version = mapping.legacy_version
                  AND description = mapping.migration_description;
            END IF;
        END IF;
    END LOOP;
END $$;
