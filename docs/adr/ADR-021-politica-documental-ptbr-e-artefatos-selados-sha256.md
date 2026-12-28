# ADR-021 — Política Documental `pt-BR` e Imutabilidade de Artefatos Selados por `MANIFEST.sha256`

Data: 18/12/2026. Estado: aceito e em vigor.

## Contexto

O repositório `rafael-arkhe/arkhe-chain` adota **português do Brasil (`pt-BR`)** como idioma padrão de documentação, interfaces e guias operacionais, auditado de forma contínua pelo workflow `.github/workflows/ptbr-governance.yml` (que executa `rafael-arkhe/arkhe/tools/scripts/ptbr_guard.py` com `--check-docs-language true --fail-on-regression true --fail-on-stale-baseline true`).

Durante a eliminação completa da dívida histórica `docs-language` em `.github/ptbr-baseline.json`, duas categorias distintas de documentos em inglês exigiram tratamento formal de governança:

1. **Artefatos externos de listagem em inglês**: `integrations/near-agent-market/LISTING.md` é um manifesto de publicação voltado a um marketplace externo em inglês (NEAR Agent Market) e deve ser governado explicitamente em `docsLanguageIgnoreGlobs` de `.github/ptbr-guard.json`, e não mantido como dívida temporária no baseline.
2. **25 documentos históricos selados por `MANIFEST.sha256`**: especificações normativas, ADRs de armazenamento/verificação e um design system histórico permanecem redigidos em inglês e possuem seus hashes `SHA-256` congelados nos manifestos criptográficos do repositório (`MANIFEST.sha256`, `specs/akg/MANIFEST.sha256`, `specs/mmr/MANIFEST.sha256`, `storage/sql/MANIFEST.sha256` e `verification/MANIFEST.sha256`). Em `ptbr_guard.py`, a verificação `check_docs_language` isenta automaticamente arquivos listados em `MANIFEST.sha256` com hash `SHA-256` íntegro, enquanto a regra `sealed-manifest` e os verificadores `scripts/source_manifest.py` e `sha256sum -c` protegem a integridade desses selos.

Sem uma política explícita, revisores e auditores não conseguiam distinguir se esses 25 documentos em inglês representavam dívida de tradução pendente ou artefatos normativos congelados por contrato criptográfico. Por outro lado, criar cópias espelho traduzidas para documentos congelados introduziria risco de divergência normativa e custo recorrente de sincronização.

## Decisão

### 1. Imutabilidade dos 25 documentos históricos selados por `MANIFEST.sha256`

Os **25 documentos em inglês selados por `MANIFEST.sha256`** listados abaixo são formalmente reconhecidos como **artefatos históricos imutáveis por contrato criptográfico**:

- **Não devem ser editados** para tradução em loco, preservando integralmente seus hashes `SHA-256` originais e a cadeia de custódia verificável por `ptbr_guard.py` (`sealed-manifest`), `scripts/source_manifest.py` e `sha256sum -c`.
- **Não terão traduções espelho paralelas** mantidas no repositório, evitando divergência semântica entre especificações seladas e cópias derivadas.
- Permanecem automaticamente isentos na verificação `check_docs_language` de `ptbr_guard.py` enquanto seus hashes em `MANIFEST.sha256` permanecerem válidos.

#### Inventário dos 25 artefatos selados imutáveis

1. **Design System histórico (`MANIFEST.sha256` raiz — 1 arquivo):**
   - `design/stitch/fiduciary_verifiable_intranet/DESIGN.md`
2. **Especificação AKG (`specs/akg/MANIFEST.sha256` e `MANIFEST.sha256` raiz — 9 arquivos):**
   - `specs/akg/README.md`
   - `specs/akg/docs/01-Consolidated-Normative-Snapshot.md`
   - `specs/akg/docs/02-Wire-Closure-Patch-v3.md`
   - `specs/akg/docs/03-VerificationMethod-Subtypes-Clarification.md`
   - `specs/akg/docs/04-PolicyResolutionProfile.md`
   - `specs/akg/docs/06-Domain-Registry-v1.md`
   - `specs/akg/docs/07-FindingPropagationAudit.md`
   - `specs/akg/docs/08-PolicyDigestPropagationAudit.md`
   - `specs/akg/docs/10-B1-Conformance-Vector-Schema-DRAFT.md`
3. **Especificação MMR (`specs/mmr/MANIFEST.sha256` e `MANIFEST.sha256` raiz — 3 arquivos):**
   - `specs/mmr/README.md`
   - `specs/mmr/docs/EXECUTION.md`
   - `specs/mmr/spec/mmr-profile-v1.md`
4. **Armazenamento SQL e ADRs históricos (`storage/sql/MANIFEST.sha256` e `MANIFEST.sha256` raiz — 8 arquivos):**
   - `storage/sql/docs/EXECUTION.md`
   - `storage/sql/docs/LIVE-EXECUTION-STATUS.md`
   - `storage/sql/docs/POSTGRES16-GATE-PLAN.md`
   - `storage/sql/docs/SOURCE-RECONCILIATION.md`
   - `docs/adr/ADR-022-append-only-via-revoke-and-trigger.md` *(migrado byte a byte de `storage/sql/docs/adr/ADR-0001-append-only-via-revoke-and-trigger.md`, selo mantido no `MANIFEST.sha256` raiz)*
   - `docs/adr/ADR-024-partitioning-deferred.md` *(migrado byte a byte de `storage/sql/docs/adr/ADR-0003-partitioning-deferred.md`, selo mantido no `MANIFEST.sha256` raiz)*
   - `docs/adr/ADR-026-cqrs-materialized-views.md` *(migrado byte a byte de `storage/sql/docs/adr/ADR-0005-cqrs-materialized-views.md`, selo mantido no `MANIFEST.sha256` raiz)*
   - `storage/sql/schema/mmr-profile-v1.md`
5. **Documentação de Verificação (`verification/MANIFEST.sha256` e `MANIFEST.sha256` raiz — 4 arquivos):**
   - `verification/docs/ARCHITECTURE.md`
   - `verification/docs/EXECUTION.md`
   - `verification/docs/INTEGRATIONS.md`
   - `verification/docs/MMR-PROFILE.md`

### 2. Obrigatoriedade de `pt-BR` antes de qualquer selo futuro

Toda **nova especificação normativa**, **novo ADR**, **novo design system** ou **nova versão maior/revisão de especificação** (por exemplo, `v2` de um perfil normativo existente) criada em `rafael-arkhe/arkhe-chain`:

- **Deve nascer redigida em `pt-BR` canônico** (em conformidade com o glossário `rafael-arkhe/arkhe/governance/ptbr-glossary.v1.json`, sem termos `pt-PT` proibidos) **antes** de receber qualquer selo em `MANIFEST.sha256`.
- Não pode utilizar `MANIFEST.sha256` como mecanismo para contornar a política `pt-BR` em documentos novos.
- Caso uma especificação histórica congelada precise evoluir com mudanças normativas, a nova versão deve ser publicada como um novo documento versionado em `pt-BR` canônico, mantendo o artefato anterior congelado como referência histórica.

### 3. Isenções explícitas de documentos externos em `.github/ptbr-guard.json`

Documentos destinados a ecossistemas externos cujo contrato de publicação exige inglês (como `integrations/near-agent-market/LISTING.md`) devem ser declarados explicitamente em `docsLanguageIgnoreGlobs` em `.github/ptbr-guard.json`, jamais ocultados como dívida em `.github/ptbr-baseline.json`.

## Alternativas Rejeitadas

- **Traduzir em loco os 25 artefatos históricos selados em `MANIFEST.sha256`:** rejeitada por quebrar seus hashes criptográficos originais e invalidar a cadeia de custódia verificável por `sha256sum -c`, `scripts/source_manifest.py` e `ptbr_guard.py` (`sealed-manifest`).
- **Manter cópias espelho traduzidas paralelas para cada artefato selado:** rejeitada por introduzir risco recorrente de divergência normativa entre o documento congelado e a tradução derivada.
- **Ocultar documentos externos em inglês (como `LISTING.md`) no baseline de dívida `.github/ptbr-baseline.json`:** rejeitada por misturar contratos de publicação externa legítimos com dívida de tradução pendente.

## Premissas & Incertezas

- **Premissas verificadas:** `ptbr_guard.py` isenta automaticamente os 25 arquivos selados apenas enquanto seus digests `SHA-256` em `MANIFEST.sha256` permanecem íntegros, e bloqueia regressões de idioma em todos os documentos editáveis e novos.
- **Incertezas declaradas:** futuras revisões normativas (`v2`) das especificações seladas exigirão disciplina para nascerem em `pt-BR` canônico como novos artefatos versionados, sem reutilizar o mecanismo de selo como atalho de isenção.

## Tensões / Paradoxos Aceitos

- **Imutabilidade criptográfica histórica vs. cobertura linguística de 100% em `pt-BR` sobre todo o repositório:** aceitamos preservar os 25 artefatos históricos selados em inglês (incluindo os stubs `ADR-022`..`ADR-030`) em nome da integridade verificável por `SHA-256`, mantendo 100% de rigor `pt-BR` em todo documento editável ou novo.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** alteração de qualquer byte dos 25 artefatos selados sem quebra detectada em CI, ou tentativa de selar um novo documento normativo em inglês contornando a política `pt-BR`.
- **Gatilho de revisão:** publicação de uma nova versão maior (`v2`) em `pt-BR` que substitua especificações históricas seladas, alteração no contrato de `ptbr_guard.py`, ou revisão anual em `2027-12-18`.

## Responsável pela Revisão

- **Equipe responsável:** Governança Documental & Integridade Criptográfica (`docs/adr/` e `MANIFEST.sha256`), com revisão anual.

## Consequências

- **Zero dívida `docs-language` nos documentos editáveis**: todos os documentos ativos e editáveis do repositório respondem em `pt-BR` canônico, mantendo `Docs pt-BR` em 100,00% no `ptbr-guard` sem entradas `docs-language` no baseline.
- **Integridade criptográfica preservada**: os 5 manifestos `MANIFEST.sha256` e os 25 artefatos históricos selados permanecem intactos, sem quebra de hash e sem sobrecarga de manutenção de espelhos traduzidos.
- **Governança clara para revisores e auditores**: qualquer dúvida sobre o idioma dos 25 artefatos históricos remete diretamente a este ADR, enquanto qualquer novo documento normativo é bloqueado pelo CI se não nascer em `pt-BR` antes de ser selado.
