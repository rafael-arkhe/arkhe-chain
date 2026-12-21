# Índice Canônico de ADRs (`ADR-001` a `ADR-030`)

Este diretório centraliza todos os **30 Architecture Decision Records (ADRs)** do repositório `rafael-arkhe/arkhe-chain` sob numeração sequencial global única (`ADR-001`..`ADR-030`).

> **Integridade criptográfica (`ADR-021`):** os 12 ADRs históricos selados (`ADR-001`..`ADR-003` e `ADR-022`..`ADR-030`) permanecem inalterados **byte a byte**, preservando seus digests `SHA-256` originais registrados em [`MANIFEST.sha256`](../../MANIFEST.sha256).

## Índice Geral e Tabela de Aliases / Redirecionamentos

| ID Global | Documento | Domínio | Origem Legada (Alias) | Selo `SHA-256` |
|---|---|---|---|---|
| `ADR-001` | [ADR-001-cognition-no-authority.md](ADR-001-cognition-no-authority.md) | Core / Kernel | `docs/adr/ADR-001-cognition-no-authority.md` | Selado (`MANIFEST.sha256`) |
| `ADR-002` | [ADR-002-no-direct-wormgraph-write.md](ADR-002-no-direct-wormgraph-write.md) | Core / Kernel | `docs/adr/ADR-002-no-direct-wormgraph-write.md` | Selado (`MANIFEST.sha256`) |
| `ADR-003` | [ADR-003-work-environment-boundary.md](ADR-003-work-environment-boundary.md) | Core / Kernel | `docs/adr/ADR-003-work-environment-boundary.md` | Selado (`MANIFEST.sha256`) |
| `ADR-004` | [ADR-004-invariant-resolver.md](ADR-004-invariant-resolver.md) | Governança | `governance/arkhe-governance/docs/ADR-0001-invariant-resolver.md` | — |
| `ADR-005` | [ADR-005-ontology-snapshot.md](ADR-005-ontology-snapshot.md) | Governança | `governance/arkhe-governance/docs/ADR-0002-ontology-snapshot.md` | — |
| `ADR-006` | [ADR-006-resolution-bindings.md](ADR-006-resolution-bindings.md) | Governança | `governance/arkhe-governance/docs/ADR-0003-resolution-bindings.md` | — |
| `ADR-007` | [ADR-007-verified-path.md](ADR-007-verified-path.md) | KYA | `integration/arkhe-kya/docs/adr/ADR-006-verified-path.md` | — |
| `ADR-008` | [ADR-008-presentation-and-state.md](ADR-008-presentation-and-state.md) | KYA | `integration/arkhe-kya/docs/adr/ADR-007-presentation-and-state.md` | — |
| `ADR-009` | [ADR-009-onboarding-preview-before-commit.md](ADR-009-onboarding-preview-before-commit.md) | Enterprise | `arkhe-enterprise/specs/adr/ADR-010-onboarding-preview-before-commit.md` | — |
| `ADR-010` | [ADR-010-kya-brasil-consume-or-mirror.md](ADR-010-kya-brasil-consume-or-mirror.md) | KYA Brasil | `docs/adr/ADR-010-kya-brasil-consume-or-mirror.md` | — |
| `ADR-011` | [ADR-011-receipt-not-settlement.md](ADR-011-receipt-not-settlement.md) | Pix | `integration/arkhe-pix/docs/adr/ADR-001-receipt-not-settlement.md` | — |
| `ADR-012` | [ADR-012-pix-txid-as-evidence.md](ADR-012-pix-txid-as-evidence.md) | Pix | `integration/arkhe-pix/docs/adr/ADR-002-pix-txid-as-evidence.md` | — |
| `ADR-013` | [ADR-013-pinned-signer-poc.md](ADR-013-pinned-signer-poc.md) | Pix | `integration/arkhe-pix/docs/adr/ADR-003-pinned-signer-poc.md` | — |
| `ADR-014` | [ADR-014-afir-as-default.md](ADR-014-afir-as-default.md) | P2P | `p2p/docs/adr/ADR-001-afir-as-default.md` | — |
| `ADR-015` | [ADR-015-omninode-for-weights.md](ADR-015-omninode-for-weights.md) | P2P | `p2p/docs/adr/ADR-002-omninode-for-weights.md` | — |
| `ADR-016` | [ADR-016-mobile-mmr-strongbox.md](ADR-016-mobile-mmr-strongbox.md) | P2P | `p2p/docs/adr/ADR-003-mobile-mmr-strongbox.md` | — |
| `ADR-017` | [ADR-017-bft-limits.md](ADR-017-bft-limits.md) | P2P | `p2p/docs/adr/ADR-004-bft-limits.md` | — |
| `ADR-018` | [ADR-018-journal-persistence.md](ADR-018-journal-persistence.md) | Core / Journal | `docs/adr/ADR-018-journal-persistence.md` | — |
| `ADR-019` | [ADR-019-cloud-evidence-adapters.md](ADR-019-cloud-evidence-adapters.md) | Cloud | `docs/adr/ADR-019-cloud-evidence-adapters.md` | — |
| `ADR-020` | [ADR-020-juno-xclock-v2-and-cwhooks-exclusion.md](ADR-020-juno-xclock-v2-and-cwhooks-exclusion.md) | Juno | `docs/adr/ADR-020-juno-xclock-v2-and-cwhooks-exclusion.md` | — |
| `ADR-021` | [ADR-021-politica-documental-ptbr-e-artefatos-selados-sha256.md](ADR-021-politica-documental-ptbr-e-artefatos-selados-sha256.md) | Governança Documental | `docs/adr/ADR-021-politica-documental-ptbr-e-artefatos-selados-sha256.md` | — |
| `ADR-022` | [ADR-022-append-only-via-revoke-and-trigger.md](ADR-022-append-only-via-revoke-and-trigger.md) | Storage SQL | `storage/sql/docs/adr/ADR-0001-append-only-via-revoke-and-trigger.md` | Selado (`MANIFEST.sha256`) |
| `ADR-023` | [ADR-023-runtime-role-nosuperuser-nobypassrls.md](ADR-023-runtime-role-nosuperuser-nobypassrls.md) | Storage SQL | `storage/sql/docs/adr/ADR-0002-runtime-role-nosuperuser-nobypassrls.md` | Selado (`MANIFEST.sha256`) |
| `ADR-024` | [ADR-024-partitioning-deferred.md](ADR-024-partitioning-deferred.md) | Storage SQL | `storage/sql/docs/adr/ADR-0003-partitioning-deferred.md` | Selado (`MANIFEST.sha256`) |
| `ADR-025` | [ADR-025-mmr-checkpoint.md](ADR-025-mmr-checkpoint.md) | Storage SQL | `storage/sql/docs/adr/ADR-0004-mmr-checkpoint.md` | Selado (`MANIFEST.sha256`) |
| `ADR-026` | [ADR-026-cqrs-materialized-views.md](ADR-026-cqrs-materialized-views.md) | Storage SQL | `storage/sql/docs/adr/ADR-0005-cqrs-materialized-views.md` | Selado (`MANIFEST.sha256`) |
| `ADR-027` | [ADR-027-mcp-as-primary-surface.md](ADR-027-mcp-as-primary-surface.md) | Verification | `verification/docs/ADR/ADR-0001-mcp-as-primary-surface.md` | Selado (`MANIFEST.sha256`) |
| `ADR-028` | [ADR-028-cosign-as-container-bridge.md](ADR-028-cosign-as-container-bridge.md) | Verification | `verification/docs/ADR/ADR-0002-cosign-as-container-bridge.md` | Selado (`MANIFEST.sha256`) |
| `ADR-029` | [ADR-029-wormgraph-as-substrate.md](ADR-029-wormgraph-as-substrate.md) | Verification | `verification/docs/ADR/ADR-0003-wormgraph-as-substrate.md` | Selado (`MANIFEST.sha256`) |
| `ADR-030` | [ADR-030-golden-vectors-independence.md](ADR-030-golden-vectors-independence.md) | Verification | `verification/docs/ADR/ADR-0004-golden-vectors-independence.md` | Selado (`MANIFEST.sha256`) |

## Notas de Migração

- Todos os novos ADRs devem ser criados diretamente em `docs/adr/` a partir de `ADR-031`, redigidos em `pt-BR` canônico conforme [`ADR-021`](ADR-021-politica-documental-ptbr-e-artefatos-selados-sha256.md).
- Os pacotes selados de referência (`storage/sql` e `verification`) mantêm seus guias complementares em [`docs/selados/storage-sql.md`](../selados/storage-sql.md) e [`docs/selados/verification-docs.md`](../selados/verification-docs.md).
