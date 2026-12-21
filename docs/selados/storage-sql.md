# Guia Complementar em pt-BR — Pacote Selado `storage/sql/`

> **Aviso de não normatividade:** este documento é um guia complementar em português do Brasil (pt-BR) destinado à leitura e navegação. Ele **não é normativo** e **não substitui** os artefatos originais em inglês listados em [`storage/sql/MANIFEST.sha256`](../../storage/sql/MANIFEST.sha256). Os documentos sob `storage/sql/docs/` e `storage/sql/schema/` permanecem inalterados byte a byte para preservar a integridade criptográfica do selo SHA-256 verificado automaticamente pelo `ptbr_guard.py`.

## Visão geral do pacote selado

O diretório `storage/sql/` contém a camada de persistência PostgreSQL 16 da Arkhe (`arkhe-sql` e `arkhe-sql-migrate`), com controles estritos de imutabilidade *append-only* (via `REVOKE` e triggers), isolamento multi-tenant via Row-Level Security (RLS) com papel de runtime `NOSUPERUSER NOBYPASSRLS`, checkpoints MMR e projeções CQRS.

## Mapa dos documentos selados (`storage/sql/MANIFEST.sha256`)

| Arquivo selado | SHA-256 registrado | Escopo principal |
|---|---|---|
| [`storage/sql/docs/architecture.md`](../../storage/sql/docs/architecture.md) | `02804cf5d8d6fd8b88c8bbcd8c672b089428ddbdeb6cbd49de70021569a0a5e2` | Arquitetura da camada SQL, tabelas centrais, RLS, append-only e projeções |
| [`storage/sql/docs/EXECUTION.md`](../../storage/sql/docs/EXECUTION.md) | `30d8e8213c1d67be937c669cf8d0248c78d4a8d6dcf2dd475173ba7351527a21` | Procedimento de execução de migrações, auditorias e testes |
| [`storage/sql/docs/LIVE-EXECUTION-STATUS.md`](../../storage/sql/docs/LIVE-EXECUTION-STATUS.md) | `3ff7c99ee6dc7dee2508c92e76ea0bd0b2cd4771568cf03fc16987d86f60e37a` | Estado de execução ao vivo dos gates de validação |
| [`storage/sql/docs/POSTGRES16-GATE-PLAN.md`](../../storage/sql/docs/POSTGRES16-GATE-PLAN.md) | `8472c4df7c6d18d481736e59fa746ab487947af016068d67f637502fb44c574e` | Plano dos gates de segurança e conformidade em PostgreSQL 16 |
| [`storage/sql/docs/SOURCE-RECONCILIATION.md`](../../storage/sql/docs/SOURCE-RECONCILIATION.md) | `26fc64f77629f66f7b3a6484782b4cdd3ef935750cabea739e3f1601987ea9f3` | Reconciliação de fontes entre migrações, triggers e funções SQL |
| [`storage/sql/schema/mmr-profile-v1.md`](../../storage/sql/schema/mmr-profile-v1.md) | `c2a03091bda8cfa89a70b7c17bdbaf0cbc9a92627367eb199eb4abbec67359e1` | Especificação selada do perfil MMR v1 utilizada nos checkpoints SQL |
| [`docs/adr/ADR-022-append-only-via-revoke-and-trigger.md`](../adr/ADR-022-append-only-via-revoke-and-trigger.md) *(legado: `storage/sql/docs/adr/ADR-0001-...`)* | `de6e3b89d222d156046bd1a38595a796709215e093744566b4cc01063622bd52` | Imposição de append-only por revogação de privilégios e triggers |
| [`docs/adr/ADR-023-runtime-role-nosuperuser-nobypassrls.md`](../adr/ADR-023-runtime-role-nosuperuser-nobypassrls.md) *(legado: `storage/sql/docs/adr/ADR-0002-...`)* | `9ad3959172a7d657f33051af37656dd20bb6a8bf68cd91bc190a7df40a29acfc` | Papel de runtime restrito (`NOSUPERUSER NOBYPASSRLS`) |
| [`docs/adr/ADR-024-partitioning-deferred.md`](../adr/ADR-024-partitioning-deferred.md) *(legado: `storage/sql/docs/adr/ADR-0003-...`)* | `28310bf766722bc79b4ecabe6356326444ca950677f531b34e849625f4104ef9` | Decisão de postergar o particionamento inicial das tabelas |
| [`docs/adr/ADR-025-mmr-checkpoint.md`](../adr/ADR-025-mmr-checkpoint.md) *(legado: `storage/sql/docs/adr/ADR-0004-...`)* | `c394e78e38c6baa6e1c342cb40b791737d17e20820099689556bc024372cd432` | Modelo de checkpoints MMR na camada relacional |
| [`docs/adr/ADR-026-cqrs-materialized-views.md`](../adr/ADR-026-cqrs-materialized-views.md) *(legado: `storage/sql/docs/adr/ADR-0005-...`)* | `e051a55eee4930662b101faa3295794ad2b0bc55a4e819b90794ec5687248103` | Adoção de visões materializadas para projeções CQRS |

## Verificação de integridade

Os checksums dos documentos sob `storage/sql/docs/` e `storage/sql/schema/` podem ser conferidos contra [`storage/sql/MANIFEST.sha256`](../../storage/sql/MANIFEST.sha256), registrado em `sealedManifestPaths` no arquivo `.github/ptbr-guard.json`. Qualquer alteração em um arquivo selado gera falha `[sealed-manifest]` na CI.
