# Catálogo Mestre Federado de ADRs (`arkhe-chain`)

Este documento é o **índice mestre** de todos os Architecture Decision Records (ADRs) do ecossistema Arkhe consolidados em `rafael-arkhe/arkhe-chain`.

Ele preserva integralmente os caminhos históricos e os artefatos selados por `MANIFEST.sha256` (conforme [`GLOBAL-021`](ADR-021-politica-documental-ptbr-e-artefatos-selados-sha256.md)), eliminando a ambiguidade numérica por meio de **identificadores qualificados por escopo** (`<ESCOPO>-<NÚMERO>`).

## Registro de Escopos Canônicos

| Prefixo de Escopo | Diretório Canônico | Domínio |
| --- | --- | --- |
| `GLOBAL` | `docs/adr/` | Decisões transversais de arquitetura, fronteiras do kernel, políticas e integrações globais |
| `SQL` | `storage/sql/docs/adr/` | Persistência PostgreSQL, RLS, checkpoints MMR e modelos derivados CQRS |
| `P2P` | `p2p/docs/adr/` | Camada P2P L1–L4, proveniência AFiR, OmniNode, StrongBox e limites BFT |
| `VERIF` | `verification/docs/ADR/` | Superfície de verificação MCP, Cosign, WormGraph e vetores dourados |
| `GOV` | `governance/arkhe-governance/docs/` | Resolução de invariantes, snapshots imutáveis e bindings de auditoria |
| `PIX` | `integration/arkhe-pix/docs/adr/` | Semântica de recibos Pix, `txid` e assinante fixado |
| `KYA` | `integration/arkhe-kya/docs/adr/` | Caminho `VERIFIED` e contêiner de apresentação KYA |
| `ENT` | `arkhe-enterprise/specs/adr/` | Decisões específicas de produto da plataforma Arkhe Enterprise |

## Índice Mestre (30 ADRs)

| ID | Título | Status | Data | Caminho |
| --- | --- | --- | --- | --- |
| `GLOBAL-001` | Cognição sem autoridade de transição protegida | Aceito | 2026-10-30 | [docs/adr/ADR-001-cognition-no-authority.md](ADR-001-cognition-no-authority.md) |
| `GLOBAL-002` | Cognição não pode gravar diretamente no WormGraph | Aceito | 2026-10-30 | [docs/adr/ADR-002-no-direct-wormgraph-write.md](ADR-002-no-direct-wormgraph-write.md) |
| `GLOBAL-003` | Camada de trabalho é mediação, não autoridade | Aceito | 2026-10-30 | [docs/adr/ADR-003-work-environment-boundary.md](ADR-003-work-environment-boundary.md) |
| `GLOBAL-010` | Consumir biblioteca KYA Brasil na v0 sem espelhar PKI | Aceito (integração pendente) | 2026-10-23 | [docs/adr/ADR-010-kya-brasil-consume-or-mirror.md](ADR-010-kya-brasil-consume-or-mirror.md) |
| `GLOBAL-018` | Persistência do journal por perfil | Aceito (novo backend AGI proposto) | 2026-10-22 | [docs/adr/ADR-018-journal-persistence.md](ADR-018-journal-persistence.md) |
| `GLOBAL-019` | Adaptadores de evidência AWS com admissão existente | Proposto | 2026-10-25 | [docs/adr/ADR-019-cloud-evidence-adapters.md](ADR-019-cloud-evidence-adapters.md) |
| `GLOBAL-020` | Supervisor Juno `x/clock` v2, TTL de heartbeat no `SafetyPlane` e exclusão de `cw-hooks` | Aceito | 2026-12-13 | [docs/adr/ADR-020-juno-xclock-v2-and-cwhooks-exclusion.md](ADR-020-juno-xclock-v2-and-cwhooks-exclusion.md) |
| `GLOBAL-021` | Política documental `pt-BR` e imutabilidade de artefatos selados por `MANIFEST.sha256` | Aceito | 2026-12-18 | [docs/adr/ADR-021-politica-documental-ptbr-e-artefatos-selados-sha256.md](ADR-021-politica-documental-ptbr-e-artefatos-selados-sha256.md) |
| `SQL-0001` | Imutabilidade append-only por revogação de privilégios e gatilho | Aceito (selado SHA-256) | 2026-10-30 | [storage/sql/docs/adr/ADR-0001-append-only-via-revoke-and-trigger.md](../../storage/sql/docs/adr/ADR-0001-append-only-via-revoke-and-trigger.md) |
| `SQL-0002` | Papéis de runtime não podem contornar RLS (`NOSUPERUSER NOBYPASSRLS`) | Aceito (selado SHA-256) | 2026-10-30 | [storage/sql/docs/adr/ADR-0002-runtime-role-nosuperuser-nobypassrls.md](../../storage/sql/docs/adr/ADR-0002-runtime-role-nosuperuser-nobypassrls.md) |
| `SQL-0003` | Particionamento temporal adiado na fase P0 | Aceito (selado SHA-256) | 2026-10-30 | [storage/sql/docs/adr/ADR-0003-partitioning-deferred.md](../../storage/sql/docs/adr/ADR-0003-partitioning-deferred.md) |
| `SQL-0004` | Checkpoints MMR vinculados ao `MMRProfile v1` congelado | Aceito (selado SHA-256) | 2026-10-30 | [storage/sql/docs/adr/ADR-0004-mmr-checkpoint.md](../../storage/sql/docs/adr/ADR-0004-mmr-checkpoint.md) |
| `SQL-0005` | Materialized views CQRS como estado derivado | Aceito (selado SHA-256) | 2026-10-30 | [storage/sql/docs/adr/ADR-0005-cqrs-materialized-views.md](../../storage/sql/docs/adr/ADR-0005-cqrs-materialized-views.md) |
| `P2P-001` | AFiR (ML-DSA-65) como mecanismo padrão de proveniência em L2 | Aceito | 2026-11-01 | [p2p/docs/adr/ADR-001-afir-as-default.md](../../p2p/docs/adr/ADR-001-afir-as-default.md) |
| `P2P-002` | OmniNode para endereçamento de pesos por conteúdo | Aceito | 2026-11-01 | [p2p/docs/adr/ADR-002-omninode-for-weights.md](../../p2p/docs/adr/ADR-002-omninode-for-weights.md) |
| `P2P-003` | MMR local selado no StrongBox com assinatura híbrida distribuída | Aceito | 2026-11-01 | [p2p/docs/adr/ADR-003-mobile-mmr-strongbox.md](../../p2p/docs/adr/ADR-003-mobile-mmr-strongbox.md) |
| `P2P-004` | Limites de escala do consenso BFT em governança multiagente | Aceito | 2026-11-01 | [p2p/docs/adr/ADR-004-bft-limits.md](../../p2p/docs/adr/ADR-004-bft-limits.md) |
| `VERIF-0001` | MCP como superfície primária voltada a IDEs e agentes | Aceito (selado SHA-256) | 2026-10-30 | [verification/docs/ADR/ADR-0001-mcp-as-primary-surface.md](../../verification/docs/ADR/ADR-0001-mcp-as-primary-surface.md) |
| `VERIF-0002` | Cosign como ponte para o ecossistema de contêineres | Aceito (selado SHA-256) | 2026-10-30 | [verification/docs/ADR/ADR-0002-cosign-as-container-bridge.md](../../verification/docs/ADR/ADR-0002-cosign-as-container-bridge.md) |
| `VERIF-0003` | WormGraph como substrato causal de evidências | Aceito (selado SHA-256) | 2026-10-30 | [verification/docs/ADR/ADR-0003-wormgraph-as-substrate.md](../../verification/docs/ADR/ADR-0003-wormgraph-as-substrate.md) |
| `VERIF-0004` | Independência dos vetores dourados (*golden vectors*) | Aceito (selado SHA-256) | 2026-10-30 | [verification/docs/ADR/ADR-0004-golden-vectors-independence.md](../../verification/docs/ADR/ADR-0004-golden-vectors-independence.md) |
| `GOV-0001` | `InvariantResolver` local e contrato de resolução | Aceito (implementação local) | 2026-10-30 | [governance/arkhe-governance/docs/ADR-0001-invariant-resolver.md](../../governance/arkhe-governance/docs/ADR-0001-invariant-resolver.md) |
| `GOV-0002` | Identidade de snapshot imutável de invariantes | Aceito (perfil implementado) | 2026-10-30 | [governance/arkhe-governance/docs/ADR-0002-ontology-snapshot.md](../../governance/arkhe-governance/docs/ADR-0002-ontology-snapshot.md) |
| `GOV-0003` | Seis bindings de auditoria no registro de resolução | Aceito (Frente A implementada) | 2026-10-30 | [governance/arkhe-governance/docs/ADR-0003-resolution-bindings.md](../../governance/arkhe-governance/docs/ADR-0003-resolution-bindings.md) |
| `PIX-001` | Recibo assinado não comprova liquidação Pix | Aceito | 2026-10-30 | [integration/arkhe-pix/docs/adr/ADR-001-receipt-not-settlement.md](../../integration/arkhe-pix/docs/adr/ADR-001-receipt-not-settlement.md) |
| `PIX-002` | Identificador `txid` e E2E Pix como evidência sintática | Aceito | 2026-10-30 | [integration/arkhe-pix/docs/adr/ADR-002-pix-txid-as-evidence.md](../../integration/arkhe-pix/docs/adr/ADR-002-pix-txid-as-evidence.md) |
| `PIX-003` | Assinante fixado (*pinned signer*) no PoC Pix | Aceito (PoC) | 2026-10-30 | [integration/arkhe-pix/docs/adr/ADR-003-pinned-signer-poc.md](../../integration/arkhe-pix/docs/adr/ADR-003-pinned-signer-poc.md) |
| `KYA-006` | Caminho `VERIFIED` condicionado por evidência real | Aceito (direção de produto) | 2026-10-23 | [integration/arkhe-kya/docs/adr/ADR-006-verified-path.md](../../integration/arkhe-kya/docs/adr/ADR-006-verified-path.md) |
| `KYA-007` | Contêiner de apresentação `arkhe-kya-presentation@1` e estado do consumidor | Aceito (PoC) | 2026-10-23 | [integration/arkhe-kya/docs/adr/ADR-007-presentation-and-state.md](../../integration/arkhe-kya/docs/adr/ADR-007-presentation-and-state.md) |
| `ENT-010` | Preview por usuário e commit único por instalação no onboarding | Aceito | 2026-10-23 | [arkhe-enterprise/specs/adr/ADR-010-onboarding-preview-before-commit.md](../../arkhe-enterprise/specs/adr/ADR-010-onboarding-preview-before-commit.md) |

## Desambiguação das 5 Colisões Históricas

Antes da criação deste índice federado, cinco números de ADR eram compartilhados entre subdomínios distintos. Em citações, revisões de PR e auditorias, utilize sempre o **ID qualificado por escopo**:

- **`ADR-001` / `ADR-0001`**: `GLOBAL-001`, `SQL-0001`, `P2P-001`, `VERIF-0001`, `GOV-0001`, `PIX-001`.
- **`ADR-002` / `ADR-0002`**: `GLOBAL-002`, `SQL-0002`, `P2P-002`, `VERIF-0002`, `GOV-0002`, `PIX-002`.
- **`ADR-003` / `ADR-0003`**: `GLOBAL-003`, `SQL-0003`, `P2P-003`, `VERIF-0003`, `GOV-0003`, `PIX-003`.
- **`ADR-004` / `ADR-0004`**: `SQL-0004`, `P2P-004`, `VERIF-0004`.
- **`ADR-010`**: `GLOBAL-010`, `ENT-010`.

Os arquivos originais em `storage/sql/docs/adr/` e `verification/docs/ADR/` permanecem intactos para preservar seus selos criptográficos em `MANIFEST.sha256` (`GLOBAL-021`).

## Como Criar um Novo ADR

1. Copie [`docs/adr/0000-template.md`](0000-template.md) para o diretório do escopo adequado com nome `ADR-<NÚMERO>-<slug-em-kebab-case>.md`, escolhendo o próximo número livre **dentro daquele escopo**.
2. Redija o documento em **`pt-BR` canônico** (`GLOBAL-021`), incluindo cabeçalho `Status:` válido (`Proposto`, `Aceito`, `Depreciado` ou `Substituído`) e todas as seções obrigatórias (`Contexto`, `Decisão`, `Alternativas Rejeitadas`, `Consequências` e `Validação e Testes Consumidores`).
3. Adicione a entrada correspondente na tabela **Índice Mestre** deste arquivo (`docs/adr/README.md`) com data no formato `AAAA-MM-DD`.
4. Valide localmente antes de abrir o PR:

```bash
python3 -m unittest scripts/tests/test_check_architecture.py -v
python3 scripts/check_architecture.py
```

## Referências Cross-Repo

- Para decisões locais de pesquisa e RFCs experimentais em `rafael-arkhe/quadratic-agi`, consulte `quadratic-agi/docs/adr/README.md`, que referencia este catálogo mestre e define os critérios de promoção para ADR global.
