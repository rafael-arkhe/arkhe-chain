# Catálogo Mestre de ADRs (`ADR-001` a `ADR-032`)

Este diretório centraliza todos os **32 Architecture Decision Records (ADRs)** do repositório `rafael-arkhe/arkhe-chain` sob numeração sequencial global única (`ADR-001`..`ADR-032`), consolidando o catálogo mestre auditado automaticamente por `scripts/check_architecture.py`.

> **Integridade criptográfica (`ADR-021`):** os 9 ADRs históricos selados migrados de `storage/sql` e `verification` (`ADR-022`..`ADR-030`) permanecem inalterados **byte a byte**, preservando seus digests `SHA-256` originais registrados em [`MANIFEST.sha256`](../../MANIFEST.sha256). Os registros `ADR-001`..`ADR-003` foram enriquecidos no formato MADR em `pt-BR` canônico preservando integralmente seus contratos originais.

## Índice Mestre (32 ADRs)

| ID | Título | Status | Data | Caminho | Domínio | Origem Legada (Alias) |
| --- | --- | --- | --- | --- | --- | --- |
| `ADR-001` | Cognição sem autoridade de transição protegida | Aceito | 2026-10-30 | [docs/adr/ADR-001-cognition-no-authority.md](ADR-001-cognition-no-authority.md) | Core / Kernel | `docs/adr/ADR-001-cognition-no-authority.md` |
| `ADR-002` | Cognição não pode gravar diretamente no WormGraph | Aceito | 2026-10-30 | [docs/adr/ADR-002-no-direct-wormgraph-write.md](ADR-002-no-direct-wormgraph-write.md) | Core / Kernel | `docs/adr/ADR-002-no-direct-wormgraph-write.md` |
| `ADR-003` | Camada de trabalho é mediação, não autoridade | Aceito | 2026-10-30 | [docs/adr/ADR-003-work-environment-boundary.md](ADR-003-work-environment-boundary.md) | Core / Kernel | `docs/adr/ADR-003-work-environment-boundary.md` |
| `ADR-004` | `InvariantResolver` local e contrato de resolução | Aceito (implementação local) | 2026-10-30 | [docs/adr/ADR-004-invariant-resolver.md](ADR-004-invariant-resolver.md) | Governança | `governance/arkhe-governance/docs/ADR-0001-invariant-resolver.md` |
| `ADR-005` | Identidade de snapshot imutável de invariantes | Aceito (perfil implementado) | 2026-10-30 | [docs/adr/ADR-005-ontology-snapshot.md](ADR-005-ontology-snapshot.md) | Governança | `governance/arkhe-governance/docs/ADR-0002-ontology-snapshot.md` |
| `ADR-006` | Seis bindings de auditoria no registro de resolução | Aceito (Frente A implementada) | 2026-10-30 | [docs/adr/ADR-006-resolution-bindings.md](ADR-006-resolution-bindings.md) | Governança | `governance/arkhe-governance/docs/ADR-0003-resolution-bindings.md` |
| `ADR-007` | Caminho `VERIFIED` condicionado por evidência real | Aceito (direção de produto) | 2026-10-23 | [docs/adr/ADR-007-verified-path.md](ADR-007-verified-path.md) | KYA | `integrations/arkhe-kya/docs/adr/ADR-006-verified-path.md` |
| `ADR-008` | Contêiner de apresentação `arkhe-kya-presentation@1` e estado do consumidor | Aceito (PoC) | 2026-10-23 | [docs/adr/ADR-008-presentation-and-state.md](ADR-008-presentation-and-state.md) | KYA | `integrations/arkhe-kya/docs/adr/ADR-007-presentation-and-state.md` |
| `ADR-009` | Preview por usuário e commit único por instalação no onboarding | Aceito | 2026-10-23 | [docs/adr/ADR-009-onboarding-preview-before-commit.md](ADR-009-onboarding-preview-before-commit.md) | Enterprise | `apps/arkhe-enterprise/docs/specs/adr/ADR-010-onboarding-preview-before-commit.md` |
| `ADR-010` | Consumir biblioteca KYA Brasil na v0 sem espelhar PKI | Aceito (integração pendente) | 2026-10-23 | [docs/adr/ADR-010-kya-brasil-consume-or-mirror.md](ADR-010-kya-brasil-consume-or-mirror.md) | KYA Brasil | `docs/adr/ADR-010-kya-brasil-consume-or-mirror.md` |
| `ADR-011` | Recibo assinado não comprova liquidação Pix | Aceito | 2026-10-30 | [docs/adr/ADR-011-receipt-not-settlement.md](ADR-011-receipt-not-settlement.md) | Pix | `integrations/arkhe-pix/docs/adr/ADR-001-receipt-not-settlement.md` |
| `ADR-012` | Identificador `txid` e E2E Pix como evidência sintática | Aceito | 2026-10-30 | [docs/adr/ADR-012-pix-txid-as-evidence.md](ADR-012-pix-txid-as-evidence.md) | Pix | `integrations/arkhe-pix/docs/adr/ADR-002-pix-txid-as-evidence.md` |
| `ADR-013` | Assinante fixado (*pinned signer*) no PoC Pix | Aceito (PoC) | 2026-10-30 | [docs/adr/ADR-013-pinned-signer-poc.md](ADR-013-pinned-signer-poc.md) | Pix | `integrations/arkhe-pix/docs/adr/ADR-003-pinned-signer-poc.md` |
| `ADR-014` | AFiR (ML-DSA-65) como mecanismo padrão de proveniência em L2 | Aceito | 2026-11-01 | [docs/adr/ADR-014-afir-as-default.md](ADR-014-afir-as-default.md) | P2P | `p2p/docs/adr/ADR-001-afir-as-default.md` |
| `ADR-015` | OmniNode para endereçamento de pesos por conteúdo | Aceito | 2026-11-01 | [docs/adr/ADR-015-omninode-for-weights.md](ADR-015-omninode-for-weights.md) | P2P | `p2p/docs/adr/ADR-002-omninode-for-weights.md` |
| `ADR-016` | MMR local selado no StrongBox com assinatura híbrida distribuída | Aceito | 2026-11-01 | [docs/adr/ADR-016-mobile-mmr-strongbox.md](ADR-016-mobile-mmr-strongbox.md) | P2P | `p2p/docs/adr/ADR-003-mobile-mmr-strongbox.md` |
| `ADR-017` | Limites de escala do consenso BFT em governança multiagente | Aceito | 2026-11-01 | [docs/adr/ADR-017-bft-limits.md](ADR-017-bft-limits.md) | P2P | `p2p/docs/adr/ADR-004-bft-limits.md` |
| `ADR-018` | Persistência do journal por perfil | Aceito (novo backend AGI proposto) | 2026-10-22 | [docs/adr/ADR-018-journal-persistence.md](ADR-018-journal-persistence.md) | Core / Journal | `docs/adr/ADR-018-journal-persistence.md` |
| `ADR-019` | Adaptadores de evidência AWS com admissão existente | Proposto | 2026-10-25 | [docs/adr/ADR-019-cloud-evidence-adapters.md](ADR-019-cloud-evidence-adapters.md) | Cloud | `docs/adr/ADR-019-cloud-evidence-adapters.md` |
| `ADR-020` | Supervisor Juno `x/clock` v2, TTL de heartbeat no `SafetyPlane` e exclusão de `cw-hooks` | Aceito | 2026-12-13 | [docs/adr/ADR-020-juno-xclock-v2-and-cwhooks-exclusion.md](ADR-020-juno-xclock-v2-and-cwhooks-exclusion.md) | Juno | `docs/adr/ADR-020-juno-xclock-v2-and-cwhooks-exclusion.md` |
| `ADR-021` | Política documental `pt-BR` e imutabilidade de artefatos selados por `MANIFEST.sha256` | Aceito | 2026-12-18 | [docs/adr/ADR-021-politica-documental-ptbr-e-artefatos-selados-sha256.md](ADR-021-politica-documental-ptbr-e-artefatos-selados-sha256.md) | Governança Documental | `docs/adr/ADR-021-politica-documental-ptbr-e-artefatos-selados-sha256.md` |
| `ADR-022` | Imutabilidade append-only por revogação de privilégios e gatilho | Aceito (selado SHA-256) | 2026-10-30 | [docs/adr/ADR-022-append-only-via-revoke-and-trigger.md](ADR-022-append-only-via-revoke-and-trigger.md) | Storage SQL | `storage/sql/docs/adr/ADR-0001-append-only-via-revoke-and-trigger.md` |
| `ADR-023` | Papéis de runtime não podem contornar RLS (`NOSUPERUSER NOBYPASSRLS`) | Aceito (selado SHA-256) | 2026-10-30 | [docs/adr/ADR-023-runtime-role-nosuperuser-nobypassrls.md](ADR-023-runtime-role-nosuperuser-nobypassrls.md) | Storage SQL | `storage/sql/docs/adr/ADR-0002-runtime-role-nosuperuser-nobypassrls.md` |
| `ADR-024` | Particionamento temporal adiado na fase P0 | Aceito (selado SHA-256) | 2026-10-30 | [docs/adr/ADR-024-partitioning-deferred.md](ADR-024-partitioning-deferred.md) | Storage SQL | `storage/sql/docs/adr/ADR-0003-partitioning-deferred.md` |
| `ADR-025` | Checkpoints MMR vinculados ao `MMRProfile v1` congelado | Aceito (selado SHA-256) | 2026-10-30 | [docs/adr/ADR-025-mmr-checkpoint.md](ADR-025-mmr-checkpoint.md) | Storage SQL | `storage/sql/docs/adr/ADR-0004-mmr-checkpoint.md` |
| `ADR-026` | Materialized views CQRS como estado derivado | Aceito (selado SHA-256) | 2026-10-30 | [docs/adr/ADR-026-cqrs-materialized-views.md](ADR-026-cqrs-materialized-views.md) | Storage SQL | `storage/sql/docs/adr/ADR-0005-cqrs-materialized-views.md` |
| `ADR-027` | MCP como superfície primária voltada a IDEs e agentes | Aceito (selado SHA-256) | 2026-10-30 | [docs/adr/ADR-027-mcp-as-primary-surface.md](ADR-027-mcp-as-primary-surface.md) | Verification | `verification/docs/ADR/ADR-0001-mcp-as-primary-surface.md` |
| `ADR-028` | Cosign como ponte para o ecossistema de contêineres | Aceito (selado SHA-256) | 2026-10-30 | [docs/adr/ADR-028-cosign-as-container-bridge.md](ADR-028-cosign-as-container-bridge.md) | Verification | `verification/docs/ADR/ADR-0002-cosign-as-container-bridge.md` |
| `ADR-029` | WormGraph como substrato causal de evidências | Aceito (selado SHA-256) | 2026-10-30 | [docs/adr/ADR-029-wormgraph-as-substrate.md](ADR-029-wormgraph-as-substrate.md) | Verification | `verification/docs/ADR/ADR-0003-wormgraph-as-substrate.md` |
| `ADR-030` | Independência dos vetores dourados (*golden vectors*) | Aceito (selado SHA-256) | 2026-10-30 | [docs/adr/ADR-030-golden-vectors-independence.md](ADR-030-golden-vectors-independence.md) | Verification | `verification/docs/ADR/ADR-0004-golden-vectors-independence.md` |
| `ADR-031` | Particionamento HASH de `chunks`, tuning HNSW e limpeza zero-downtime da outbox | Aceito | 2026-12-20 | [docs/adr/ADR-031-chunks-hash-partitioning-hnsw-outbox-cleanup.md](ADR-031-chunks-hash-partitioning-hnsw-outbox-cleanup.md) | Arkhe Ask / Storage | `docs/adr/ADR-031-chunks-hash-partitioning-hnsw-outbox-cleanup.md` |
| `ADR-032` | Congelamento de escopo em Arkhe Browser Extension (`extension-only`) e diferimento do Companion/Desktop para pós-G5 | Aceito | 2026-12-29 | [docs/adr/ADR-032-arkhe-browser-extension-only-scope-freeze-post-g5.md](ADR-032-arkhe-browser-extension-only-scope-freeze-post-g5.md) | Arkhe AGI Browser | `docs/adr/ADR-032-arkhe-browser-extension-only-scope-freeze-post-g5.md` |
| `ADR-033` | Admissão excepcional e isolada de 5 arquivos Kotlin (`.kt`) em escopo mobile Android (`LANG-001..015`) | Aceito | 2026-12-30 | [docs/adr/ADR-033-admissao-excepcional-kotlin-mobile-android.md](ADR-033-admissao-excepcional-kotlin-mobile-android.md) | Mobile Android / P2P | `docs/adr/ADR-033-admissao-excepcional-kotlin-mobile-android.md` |

## Notas de Migração

- Todos os novos ADRs devem ser criados diretamente em `docs/adr/` usando o próximo número sequencial livre após o último ADR do Índice Mestre (atualmente `ADR-034`), redigidos em `pt-BR` canônico conforme [`ADR-021`](ADR-021-politica-documental-ptbr-e-artefatos-selados-sha256.md).
- Os pacotes selados de referência (`storage/sql` e `verification`) mantêm seus guias complementares em [`docs/selados/storage-sql.md`](../selados/storage-sql.md) e [`docs/selados/verification-docs.md`](../selados/verification-docs.md).

## Como Criar um Novo ADR

1. Copie [`docs/adr/0000-template.md`](0000-template.md) para `docs/adr/ADR-<NÚMERO>-<slug-em-kebab-case>.md`, escolhendo o próximo número sequencial livre após o último ADR do Índice Mestre (atualmente `ADR-034`).
2. Redija o documento em **`pt-BR` canônico** (`ADR-021`), com tamanho mínimo de `800B` (sem stubs), incluindo cabeçalho `Status:` e `Reversibilidade:` válidos e todas as seções obrigatórias (`Contexto`, `Decisão`, `Alternativas Rejeitadas`, `Premissas & Incertezas`, `Tensões / Paradoxos Aceitos`, `Critério de Falsificação / Gatilho de Revisão`, `Responsável pela Revisão`, `Consequências`, `Análise Estrutural, Pre-mortem e Vieses`, `Contexto Geopolítico, Histórico e de Sistemas de Poder` e `Validação e Testes Consumidores`).
3. Adicione a entrada correspondente na tabela **Índice Mestre** deste arquivo (`docs/adr/README.md`) com data no formato `AAAA-MM-DD`.
4. Valide localmente antes de abrir o PR:

```bash
python3 -m unittest scripts/tests/test_check_architecture.py scripts/tests/test_check_adr_epistemic.py -v
python3 scripts/check_architecture.py
python3 scripts/check_adr_epistemic.py
```

## Referências Cross-Repo

- Para decisões locais de pesquisa e RFCs experimentais em `rafael-arkhe/quadratic-agi`, consulte `quadratic-agi/docs/adr/README.md`, que referencia este catálogo mestre e define os critérios de promoção para ADR global.
