# Índice Mestre — Camada Espelho `pt-BR` para Documentos Selados (`MANIFEST.sha256`)

Este índice estabelece o contrato e a rastreabilidade criptográfica da camada paralela em português do Brasil (`pt-BR`) para os **25 documentos normativos, ADRs e especificações em inglês selados por `MANIFEST.sha256`** em `rafael-arkhe/arkhe-chain`.

## 1. Contrato da Camada Espelho `pt-BR`

1. **Imutabilidade criptográfica absoluta:** Nenhum dos 25 arquivos originais selados — nem os cinco arquivos `MANIFEST.sha256` que os registram — pode ser editado. A integridade de cada artefato original permanece verificável via `sha256sum` e pela regra `sealed-manifest` de `ptbr_guard.py`.
2. **Fonte normativa vinculada por SHA-256:** Em caso de divergência interpretativa, prevalece o texto original em inglês selado cujo digest `SHA-256` consta nesta tabela e no respectivo manifesto.
3. **Estrutura enxuta e navegável:** Toda a camada espelho `pt-BR` é concentrada neste índice mestre (`docs/pt-br-selados/INDEX.md`) e no guia normativo consolidado por área ([`docs/pt-br-selados/GUIA-NORMATIVO-SELADO.md`](./GUIA-NORMATIVO-SELADO.md)), garantindo cobertura de 100% dos 25 documentos selados em inglês sem proliferar arquivos duplicados.
4. **Conformidade lexical `pt-BR`:** Todos os documentos sob `docs/pt-br-selados/` seguem o glossário canônico `pt-BR` (`arkhe/governance/ptbr-glossary.v1.json`), preservando termos técnicos consagrados (`SHA-256`, `BLAKE3`, `MMR`, `AKG`, `WASM`, `Cosign`, `MCP`, `RLS`, `WormGraph`, `Fail-Closed`) e bloqueando termos `pt-PT`.
5. **Política de isenção externa (`docsLanguageIgnoreGlobs`):** Listagens externas destinadas a marketplaces internacionais em inglês (como `integrations/near-agent-market/LISTING.md`) são isentadas de forma declarativa em `.github/ptbr-guard.json` (`docsLanguageIgnoreGlobs`), mantendo `.github/ptbr-baseline.json` com **0 entradas `docs-language`**.

## 2. Cobertura por Área (25 Documentos Selados)

| Área | Quantidade | Manifesto(s) | Seção no Guia Consolidado |
| :--- | :---: | :--- | :--- |
| **AKG (Arkhe Kernel Governance / Snapshots e Auditorias)** | 9 | `MANIFEST.sha256`, `specs/akg/MANIFEST.sha256` | [Seção 1 — Especificações AKG](./GUIA-NORMATIVO-SELADO.md#1-especificacoes-akg-9-documentos) |
| **MMR (Perfil de Merkle Mountain Range)** | 3 | `MANIFEST.sha256`, `specs/mmr/MANIFEST.sha256` | [Seção 2 — Especificações MMR](./GUIA-NORMATIVO-SELADO.md#2-especificacoes-mmr-3-documentos) |
| **Storage / SQL e ADRs** | 8 | `MANIFEST.sha256`, `storage/sql/MANIFEST.sha256` | [Seção 3 — Storage SQL e ADRs](./GUIA-NORMATIVO-SELADO.md#3-storage-sql-e-adrs-8-documentos) |
| **Verification (Arquitetura, Execução e Integrações)** | 4 | `MANIFEST.sha256`, `verification/MANIFEST.sha256` | [Seção 4 — Verification](./GUIA-NORMATIVO-SELADO.md#4-verification-4-documentos) |
| **Stitch Intranet (Design System Selado)** | 1 | `MANIFEST.sha256` | [Seção 5 — Stitch Intranet](./GUIA-NORMATIVO-SELADO.md#5-stitch-intranet-fiduciary-verifiable-intranet-1-documento) |
| **Total** | **25** | **5 manifestos `MANIFEST.sha256`** | [`GUIA-NORMATIVO-SELADO.md`](./GUIA-NORMATIVO-SELADO.md) |

## 3. Catálogo Completo com Caminho Original e Digest `SHA-256`

### 3.1. AKG (`specs/akg/`) — 9 documentos

| # | Caminho original selado | Manifesto(s) | Digest `SHA-256` intacto |
| :-: | :--- | :--- | :--- |
| 1 | [`specs/akg/README.md`](../../specs/akg/README.md) | `MANIFEST.sha256`, `specs/akg/MANIFEST.sha256` | `a02ffa0953a3d23ecf86fc044db21be7c7a9fda8fb8e3825c7ef5c214bb29202` |
| 2 | [`specs/akg/docs/01-Consolidated-Normative-Snapshot.md`](../../specs/akg/docs/01-Consolidated-Normative-Snapshot.md) | `MANIFEST.sha256`, `specs/akg/MANIFEST.sha256` | `4f5bb2fc5619b3b43c31876fab3fe7afd2f3f93e51eae775a7c409e63391416e` |
| 3 | [`specs/akg/docs/02-Wire-Closure-Patch-v3.md`](../../specs/akg/docs/02-Wire-Closure-Patch-v3.md) | `MANIFEST.sha256`, `specs/akg/MANIFEST.sha256` | `4eac4005fc3a2fa5c6f1b170429f1590b5d2314fb6e617478b179f437a596bd2` |
| 4 | [`specs/akg/docs/03-VerificationMethod-Subtypes-Clarification.md`](../../specs/akg/docs/03-VerificationMethod-Subtypes-Clarification.md) | `MANIFEST.sha256`, `specs/akg/MANIFEST.sha256` | `72f6f952677d078725792c9d3ff6751af4436254a790b3afe269adfe646c2759` |
| 5 | [`specs/akg/docs/04-PolicyResolutionProfile.md`](../../specs/akg/docs/04-PolicyResolutionProfile.md) | `MANIFEST.sha256`, `specs/akg/MANIFEST.sha256` | `b5bc7dc892f5885408f380d0144fd4c64d9750026137bfd0f728d7f417d46d9e` |
| 6 | [`specs/akg/docs/06-Domain-Registry-v1.md`](../../specs/akg/docs/06-Domain-Registry-v1.md) | `MANIFEST.sha256`, `specs/akg/MANIFEST.sha256` | `db5ce50ef9e12bae577e10b099695cbf58c641d7d07ff0e49840abd1fc530650` |
| 7 | [`specs/akg/docs/07-FindingPropagationAudit.md`](../../specs/akg/docs/07-FindingPropagationAudit.md) | `MANIFEST.sha256`, `specs/akg/MANIFEST.sha256` | `675deed2525cef73d3d69712c6860577dd1ee8d20146505a505a802d669fd4c8` |
| 8 | [`specs/akg/docs/08-PolicyDigestPropagationAudit.md`](../../specs/akg/docs/08-PolicyDigestPropagationAudit.md) | `MANIFEST.sha256`, `specs/akg/MANIFEST.sha256` | `91446c93c418fb4167f09cb8074206274f68e06f6ae2f5009bab153c025f9a89` |
| 9 | [`specs/akg/docs/10-B1-Conformance-Vector-Schema-DRAFT.md`](../../specs/akg/docs/10-B1-Conformance-Vector-Schema-DRAFT.md) | `MANIFEST.sha256`, `specs/akg/MANIFEST.sha256` | `12fb6695d0a830bd3f04612370c57c972137356cf0bd70b3167e627c553cafb8` |

### 3.2. MMR (`specs/mmr/`) — 3 documentos

| # | Caminho original selado | Manifesto(s) | Digest `SHA-256` intacto |
| :-: | :--- | :--- | :--- |
| 10 | [`specs/mmr/README.md`](../../specs/mmr/README.md) | `MANIFEST.sha256`, `specs/mmr/MANIFEST.sha256` | `3d48bb9064f7c8be8de4d8cdcdb1bc2e11de4c34b83a241db43185f22e7a2a1d` |
| 11 | [`specs/mmr/docs/EXECUTION.md`](../../specs/mmr/docs/EXECUTION.md) | `MANIFEST.sha256`, `specs/mmr/MANIFEST.sha256` | `be6368ee04961c2f1a53c773710f320c6136a29a14b3ff96f10eaa24d6ebd04a` |
| 12 | [`specs/mmr/spec/mmr-profile-v1.md`](../../specs/mmr/spec/mmr-profile-v1.md) | `MANIFEST.sha256`, `specs/mmr/MANIFEST.sha256` | `c2a03091bda8cfa89a70b7c17bdbaf0cbc9a92627367eb199eb4abbec67359e1` |

### 3.3. Storage / SQL e ADRs (`storage/sql/`) — 8 documentos

| # | Caminho original selado | Manifesto(s) | Digest `SHA-256` intacto |
| :-: | :--- | :--- | :--- |
| 13 | [`storage/sql/docs/EXECUTION.md`](../../storage/sql/docs/EXECUTION.md) | `MANIFEST.sha256`, `storage/sql/MANIFEST.sha256` | `30d8e8213c1d67be937c669cf8d0248c78d4a8d6dcf2dd475173ba7351527a21` |
| 14 | [`storage/sql/docs/LIVE-EXECUTION-STATUS.md`](../../storage/sql/docs/LIVE-EXECUTION-STATUS.md) | `MANIFEST.sha256`, `storage/sql/MANIFEST.sha256` | `3ff7c99ee6dc7dee2508c92e76ea0bd0b2cd4771568cf03fc16987d86f60e37a` |
| 15 | [`storage/sql/docs/POSTGRES16-GATE-PLAN.md`](../../storage/sql/docs/POSTGRES16-GATE-PLAN.md) | `MANIFEST.sha256`, `storage/sql/MANIFEST.sha256` | `8472c4df7c6d18d481736e59fa746ab487947af016068d67f637502fb44c574e` |
| 16 | [`storage/sql/docs/SOURCE-RECONCILIATION.md`](../../storage/sql/docs/SOURCE-RECONCILIATION.md) | `MANIFEST.sha256`, `storage/sql/MANIFEST.sha256` | `26fc64f77629f66f7b3a6484782b4cdd3ef935750cabea739e3f1601987ea9f3` |
| 17 | [`storage/sql/docs/adr/ADR-0001-append-only-via-revoke-and-trigger.md`](../../storage/sql/docs/adr/ADR-0001-append-only-via-revoke-and-trigger.md) | `MANIFEST.sha256`, `storage/sql/MANIFEST.sha256` | `de6e3b89d222d156046bd1a38595a796709215e093744566b4cc01063622bd52` |
| 18 | [`storage/sql/docs/adr/ADR-0003-partitioning-deferred.md`](../../storage/sql/docs/adr/ADR-0003-partitioning-deferred.md) | `MANIFEST.sha256`, `storage/sql/MANIFEST.sha256` | `28310bf766722bc79b4ecabe6356326444ca950677f531b34e849625f4104ef9` |
| 19 | [`storage/sql/docs/adr/ADR-0005-cqrs-materialized-views.md`](../../storage/sql/docs/adr/ADR-0005-cqrs-materialized-views.md) | `MANIFEST.sha256`, `storage/sql/MANIFEST.sha256` | `e051a55eee4930662b101faa3295794ad2b0bc55a4e819b90794ec5687248103` |
| 20 | [`storage/sql/schema/mmr-profile-v1.md`](../../storage/sql/schema/mmr-profile-v1.md) | `MANIFEST.sha256`, `storage/sql/MANIFEST.sha256` | `c2a03091bda8cfa89a70b7c17bdbaf0cbc9a92627367eb199eb4abbec67359e1` |

### 3.4. Verification (`verification/docs/`) — 4 documentos

| # | Caminho original selado | Manifesto(s) | Digest `SHA-256` intacto |
| :-: | :--- | :--- | :--- |
| 21 | [`verification/docs/ARCHITECTURE.md`](../../verification/docs/ARCHITECTURE.md) | `MANIFEST.sha256`, `verification/MANIFEST.sha256` | `3591e99adac1b19c59222448421967d5abda74dd3c02abe197abc7fe3f71a8d2` |
| 22 | [`verification/docs/EXECUTION.md`](../../verification/docs/EXECUTION.md) | `MANIFEST.sha256`, `verification/MANIFEST.sha256` | `42e12ea5c364a9b1e21b46b2c9916bd25b1f8330fe4d3a3f468b961ae93bd7b4` |
| 23 | [`verification/docs/INTEGRATIONS.md`](../../verification/docs/INTEGRATIONS.md) | `MANIFEST.sha256`, `verification/MANIFEST.sha256` | `32029a582a631cbe4997afc5a4028e434624e46b0b6ae5f9a4ea49ff5d557e6f` |
| 24 | [`verification/docs/MMR-PROFILE.md`](../../verification/docs/MMR-PROFILE.md) | `MANIFEST.sha256`, `verification/MANIFEST.sha256` | `c2a03091bda8cfa89a70b7c17bdbaf0cbc9a92627367eb199eb4abbec67359e1` |

### 3.5. Stitch Intranet (`design/stitch/`) — 1 documento

| # | Caminho original selado | Manifesto(s) | Digest `SHA-256` intacto |
| :-: | :--- | :--- | :--- |
| 25 | [`design/stitch/fiduciary_verifiable_intranet/DESIGN.md`](../../design/stitch/fiduciary_verifiable_intranet/DESIGN.md) | `MANIFEST.sha256` | `560c0aa339b2ce17930d1386e359429cff27c3149ad9525a83ef9682d05591a8` |

## 4. Verificação de Integridade

Para confirmar que nenhum dos 25 artefatos originais teve seu hash `SHA-256` alterado:

```bash
sha256sum \
  design/stitch/fiduciary_verifiable_intranet/DESIGN.md \
  specs/akg/README.md \
  specs/akg/docs/01-Consolidated-Normative-Snapshot.md \
  specs/akg/docs/02-Wire-Closure-Patch-v3.md \
  specs/akg/docs/03-VerificationMethod-Subtypes-Clarification.md \
  specs/akg/docs/04-PolicyResolutionProfile.md \
  specs/akg/docs/06-Domain-Registry-v1.md \
  specs/akg/docs/07-FindingPropagationAudit.md \
  specs/akg/docs/08-PolicyDigestPropagationAudit.md \
  specs/akg/docs/10-B1-Conformance-Vector-Schema-DRAFT.md \
  specs/mmr/README.md \
  specs/mmr/docs/EXECUTION.md \
  specs/mmr/spec/mmr-profile-v1.md \
  storage/sql/docs/EXECUTION.md \
  storage/sql/docs/LIVE-EXECUTION-STATUS.md \
  storage/sql/docs/POSTGRES16-GATE-PLAN.md \
  storage/sql/docs/SOURCE-RECONCILIATION.md \
  storage/sql/docs/adr/ADR-0001-append-only-via-revoke-and-trigger.md \
  storage/sql/docs/adr/ADR-0003-partitioning-deferred.md \
  storage/sql/docs/adr/ADR-0005-cqrs-materialized-views.md \
  storage/sql/schema/mmr-profile-v1.md \
  verification/docs/ARCHITECTURE.md \
  verification/docs/EXECUTION.md \
  verification/docs/INTEGRATIONS.md \
  verification/docs/MMR-PROFILE.md
```
