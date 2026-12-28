# Mapa de Navegação da Documentação (`docs/`)

Este índice organiza a documentação de `rafael-arkhe/arkhe-chain` separando explicitamente os **guias ativos** (mantidos para operação, arquitetura e avaliação atual) dos **relatórios históricos, memorandos de pesquisa e evidências seladas**.

> **Nota sobre transparência epistêmica e evidências seladas:** documentos históricos e pacotes em `docs/evidence/` ou `docs/selados/` preservam sua data, escopo e integridade original e não devem ser reescritos retroativamente. Para o estado consolidado atual, consulte sempre [`STATUS.md`](STATUS.md) e [`config/release-gates.json`](../config/release-gates.json).

---

## Guias ativos

Documentos principais para entender a arquitetura, o estado atual de prontidão e como executar os ambientes locais:

| Documento | Escopo |
|---|---|
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Arquitetura unificada do monorepo, autoridades por camada, fronteiras *fail-closed* e dependências canônicas. |
| [`STATUS.md`](STATUS.md) | Painel de estado verificado, resumo automático de portões de release (`Technical Preview` vs `Commercial GA`) e limites explícitos. |
| [`LIVE-RUNTIME.md`](LIVE-RUNTIME.md) | Execução e verificação do runtime HTTP autenticado (`arkhe-runtime`) com PostgreSQL persistente via Podman/Docker. |
| [`GOVTECH-APP.md`](GOVTECH-APP.md) | Fluxo, contas, módulos, verificação offline e limites de autoridade da aplicação local **Arkhe GovTech** (`/govtech`). |
| [`CAPABILITY-EVALUATION.md`](CAPABILITY-EVALUATION.md) | Protocolo de avaliação independente em `/avaliacoes`, baseline congelado, tarefas reservadas e critérios de comparação. |

### Guias operacionais e referências complementares ativas

- **Visão geral e contribuição:** [`README.md`](../README.md) · [`CONTRIBUTING.md`](../CONTRIBUTING.md) · [`AGENTS.md`](../AGENTS.md) · [`LICENSING.md`](../LICENSING.md)
- **Aplicação Intra e distribuição:** [`INTRA-DEVELOPMENT.md`](INTRA-DEVELOPMENT.md) · [`CREDENTIAL-REGISTRATION.md`](CREDENTIAL-REGISTRATION.md) · [`UI-REFRESH.md`](UI-REFRESH.md) · [`WINDOWS-DISTRIBUTION.md`](WINDOWS-DISTRIBUTION.md)
- **Segurança, contenção e release:** [`SECURITY-MODEL.md`](SECURITY-MODEL.md) · [`RUNTIME-CONTAINMENT.md`](RUNTIME-CONTAINMENT.md) · [`RELEASE-GATE-CLOSEOUT.md`](RELEASE-GATE-CLOSEOUT.md) · [`FORMAL-PREDICATES.md`](FORMAL-PREDICATES.md)
- **Decisões arquiteturais (ADRs):** [`adr/README.md`](adr/README.md)
- **Especificação de humanóide:** [`humanoid/architecture-spec-v1.md`](humanoid/architecture-spec-v1.md) · [`docs/README.md`](README.md)
- **Mercado e backlog:** [`mercado/README.md`](mercado/README.md) · [`backlog/README.md`](backlog/README.md)

---

## Relatórios históricos, memorandos e evidências seladas

Os documentos abaixo registram auditorias datadas, experimentos locais e trilhas históricas. Artefatos locais efêmeros gerados sob `output/...` ou caminhos do antigo workspace `agi-coder/...` são referenciados apenas em texto (`code span`) quando fora do controle de versão atual.

### Memorandos de reconciliação e persistência ARC Memo

- [`ARC-MEMO-RECONCILIATION.md`](ARC-MEMO-RECONCILIATION.md) — Consumo offline de memo bruto em Rust e derivação determinística de transferência.
- [`ARC-MEMO-MUTATION-AUDIT.md`](ARC-MEMO-MUTATION-AUDIT.md) — Auditoria local de mutação direcionada sobre a suíte de verificação de memo.
- [`ARC-MEMO-PERSISTENCE.md`](ARC-MEMO-PERSISTENCE.md) — Persistência durável opt-in de observações de memo no `PgWormGraph` e ensaio de queda/recuperação.
- [`ARC-MEMO-REKOR.md`](ARC-MEMO-REKOR.md) — Ancoragem de checkpoint MMR de memo no Rekor público com verificação offline combinada.

### Backlog histórico e relatórios datados

- [`backlog/BACKLOG.md`](backlog/BACKLOG.md) — Reconciliação histórica de 118 itens (snapshot local de 22/10/2026).
- [`audits/2026-10-22-five-layer-external-and-code-audit.md`](audits/2026-10-22-five-layer-external-and-code-audit.md) — Auditoria externa e de código em cinco camadas.
- [`PRODUCTION-READINESS-2026-10-24.md`](PRODUCTION-READINESS-2026-10-24.md) — Reconciliação do checklist de produção (24/10/2026).
- [`REGULATORY-ALIGNMENT-2026-10-24.md`](REGULATORY-ALIGNMENT-2026-10-24.md) — Alinhamento regulatório F0/F1 (24/10/2026).
- [`SALESFORCE-IMPLEMENTATION-2026-10-25.md`](SALESFORCE-IMPLEMENTATION-2026-10-25.md) — Escopo e limites da implementação local do Salesforce CRM Bridge (25/10/2026).
- [`RESEARCH-ROADMAP-2026-10-26.md`](RESEARCH-ROADMAP-2026-10-26.md) — Roadmap revisado de pesquisa e envelope de retrieval (26/10/2026).
- [`PROOF-CARRYING-BUDGET.md`](PROOF-CARRYING-BUDGET.md) · [`STAGE8-DETECTION.md`](STAGE8-DETECTION.md) · [`STAGE10-GGUF.md`](STAGE10-GGUF.md) — Provas de conceito laboratoriais com payloads sintéticos.

### Diretórios de evidências e arquivo

- [`evidence/`](evidence/) — Ledgers e resultados de execução datados (preservados sem alteração).
- [`selados/`](selados/) — Artefatos selados por hash.
- [`audits/`](audits/) — Relatórios de auditoria datados.
- [`normative-review/`](normative-review/) — Material de revisão normativa.
