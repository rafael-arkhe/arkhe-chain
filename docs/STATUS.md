# Status

<!-- RELEASE_GATES_SUMMARY:START -->
## Resumo Automático de Portões de Release (`config/release-gates.json`)

> Bloco gerado automaticamente por `python3 scripts/check_release_gates.py --sync-status`. Não editar manualmente.

| Portão | Prontidão de Código | Evidência Externa | Status Geral | Resumo de Evidências |
|---|---|---|---|---|
| `M1` — Gate 0 (Auditoria Independente) | `READY` | `OPEN` | `OPEN` | `0` relatórios válidos de terceiro independente (`0` pacotes assinados no ledger) |
| `M4` — Gate 1 (Primeiro Cliente Pagante) | `READY` | `OPEN` | `OPEN` | `0/10` entrevistas, `0` integrações de parceiros, `0` clientes pagantes |
| `salesforce_crm_bridge` — Sandbox & Governança | `READY` | `OPEN` | `OPEN` | `org_compilation_verified=false` (`0` evidências de sandbox, `0` no ledger) |
| `onprem_operational_signoffs` — Perfil On-Prem | `READY` | `OPEN` | `OPEN` | `0/6` aprovações operacionais concluídas em `ONPREM-PRODUCTION-PROFILE.md` |
| `windows_signed_release` — Release Windows Assinada | `READY` | `OPEN` | `OPEN` | `all_actions_pinned=true`, `cosign_job=true`, `0` atestações de release verificadas |
| `podman_runtime_containment` — Contenção Podman (22 vetores) | `READY` | `OPEN` | `OPEN` | `runtime_verified=false` (`0` pacotes assinados no ledger) |
| `acal_epistemic_qualification` — Qualificação Epistêmica ACAL (τ e ablação) | `READY` | `OPEN` | `OPEN` | `epistemic_qualified=false` (`0` pacotes assinados no ledger) |
| `aaca_algorithmic_competence` — Competência Algorítmica AACA (A1–A23, A-G0..A-G8) | `READY` | `OPEN` | `OPEN` | `competence_verified=false` (`0` pacotes assinados no ledger) |
<!-- RELEASE_GATES_SUMMARY:END -->


## Endurecimento de portões de CI e trilhas de release em camadas (`Technical Preview` vs `Commercial GA`) — 13/12/2026

- **Fingerprint de atualidade dos portões e workflows de release**: `release-status-fingerprint: bc8a63f1d0209fcf` (validado automaticamente por `scripts/check_release_gates.py --check` sempre que `config/release-gates.json` ou os workflows de release em `.github/workflows/` forem alterados).
- **Promoção de `reusable-release-publish.yml` (PRs `#3780` e `#3797`)**: atualizados [`.github/workflows/arkhe-verify-release.yml`](../.github/workflows/arkhe-verify-release.yml) e [`.github/workflows/windows-release.yml`](../.github/workflows/windows-release.yml) (habilitando guarda de branch `allowed_branch: main` e exigência de entrada em [`CHANGELOG.md`](../CHANGELOG.md) via `require_changelog_entry: true`, com pin SHA canônico sincronizado em `b81d54b9704c2bcbfa169b8b86dd71705b0b6a98`).
- **Normalização de erros do wrapper Gate 0 (`scripts/check_gate0_report.py`)**: corrigido `_format_legacy_error` para traduzir as mensagens em português de `packaging/core/scripts/verify_gate0_report.py`, restaurando os **17/17** testes verdes em `scripts/tests/test_check_gate0_report.py` e `scripts/tests/test_gate0_report_verify.py` (executados em [`.github/workflows/gate0-report-verify.yml`](../.github/workflows/gate0-report-verify.yml)).
- **Workflows Windows fixados por commit SHA e atestação Cosign OIDC**: fixadas todas as ações externas em [`.github/workflows/windows-release.yml`](../.github/workflows/windows-release.yml) (`Swatinem/rust-cache` e `taiki-e/install-action`) e [`.github/workflows/windows-msi.yml`](../.github/workflows/windows-msi.yml) (`taiki-e/install-action`) em commit SHAs imutáveis de 40 caracteres. Adicionado o job `sign-and-attest-windows` sem checkout em `windows-release.yml` para assinar `SHA256SUMS.json` via Cosign OIDC keyless e emitir atestações Sigstore OIDC para `SHA256SUMS.json` e instaladores Windows; artefatos de `windows-msi.yml` agora são marcados explicitamente como builds de preview não assinados (`unsigned preview`).
- **Salesforce CRM Bridge fail-closed em tags de release e execuções manuais**: atualizado [`.github/workflows/salesforce-crm-bridge.yml`](../.github/workflows/salesforce-crm-bridge.yml) para encerrar com erro (fail-closed) quando os segredos de `validation-qa` estiverem ausentes em tags de release, `workflow_dispatch` ou `schedule`, mantendo a validação offline não bloqueante em pull requests e preservando intactas as proteções de revisores obrigatórios dos ambientes `integration-qa` e `production`.
- **Política de trilhas `release_tier` em [`config/release-gates.json`](../config/release-gates.json)**:
  - **`Technical Preview` (`technical_preview`)**: prontidão de código e CI **READY** (testes Gate 0 verdes, workflows Windows fixados por SHA com assinatura Authenticode + atestação Cosign OIDC); elegibilidade geral permanece **OPEN** enquanto o portão externo **M1 / Gate 0** (`0` relatórios válidos de terceiro independente) estiver aberto. Releases **Technical Preview** nunca alegam prontidão de produção, fechamento de **M4** nem validação em org Salesforce.
  - **`Commercial GA` (`commercial_ga`)**: permanece **OPEN** — exige fechamento prévio de `Technical Preview` mais **M4 / Gate 1** (`0/10` entrevistas de descoberta, `0` integrações de parceiros e `0` clientes pagantes em [`docs/mercado/design-partners.md`](mercado/design-partners.md)), validação real em org sandbox do **Salesforce CRM Bridge** (`org_compilation_verified: false`) e os **6 sign-offs operacionais** (`0/6` concluídos) registrados em [`packaging/core/deploy/ONPREM-PRODUCTION-PROFILE.md`](../packaging/core/deploy/ONPREM-PRODUCTION-PROFILE.md).

## Automated Cosign, kind admission, and native C2PA CI gates — 2026-12-11

- **Native C2PA COSE_Sign1 + X.509 (`A02`)**: Implemented deterministic, offline RFC 9052 `COSE_Sign1` (`ES256`/`EdDSA`) and RFC 5280 X.509 certificate chain validation under versioned profile `c2pa-cose-sign1-x509-v1` in `arkhe-verify-core` (retaining `arkhe-c2pa-claim-signature-v1` for backward compatibility and `authority: false` always). Exposed across `arkhe-verify-wasm`, `arkhe-verify-cli` (`verify-c2pa-signature`), and `integrations/verify-mcp`. Promoted `C2PA-001` to `READY` in `verification/vectors/c2pa/valid-minimal.json` and `verification/tests/golden_vectors.json`, enforced by `verification/scripts/verify-vectors.py`.
- **Parameterized `ClusterImagePolicy` & `kind` admission (`A12`)**: Replaced empty `authorities: []` in `ops/verification/kubernetes/admission-policy/policy.yaml` with exact keyless OIDC issuer/subject bindings and added a fail-closed Helm template at `ops/multicloud/charts/arkhe-service/templates/cluster-image-policy.yaml` (fails non-zero on empty `authorities` or regex wildcards). Added the ephemeral `kind-admission` job in `.github/workflows/multicloud-validate.yml` running Sigstore Policy Controller to verify admission of signed digests and rejection of unsigned and wrong-identity images.
- **Cosign OCI publication & offline Rekor verification**: Extended `.github/workflows/arkhe-verify-release.yml` to push `arkhe-provenance-mcp` by immutable digest to GHCR, sign the digest and `RELEASE-SHA256SUMS` via keyless Cosign OIDC inside the zero-checkout `sign-and-attest-release` job (`create-storage-record: true` on tag releases), and verify both the OCI signature and offline Rekor bundle via `integrations/cosign/cli.mjs` in the downstream `verify-published-release` job.

## Broker isolado no host, conector AP2 v0.2 SD-JWT e qualificação Podman seccomp (P0 11.5, 13.1, 13.5)

- **Broker isolado (`arkhe-capability-broker`, 13.1)**: binário standalone em `orchestration/arkhe-runtime/src/bin/arkhe-capability-broker.rs` com `sqlite-dispatch` habilitado por padrão, inicialização fail-closed via `SqliteDispatchJournal::open_halted`, controle administrativo via Unix domain socket com autenticação `SO_PEERCRED` (`AuthenticatedOperator::from_os_peer`) para engajar/desengajar o kill switch global, separação de UID de SO (`enforce_l1_uid_separation`), e `HostPaymentExecutor` com credenciais restritas ao host derivando pagamentos exclusivamente dos campos verificados de `PaymentExecution`.
- **Conector externo AP2 v0.2 SD-JWT e consumo atômico (11.5)**: `orchestration/arkhe-runtime/src/ap2_role_connector.rs` implementa o protocolo `arkhe-ap2-payment-role@1` validando assinaturas EdDSA JWS, divulgações seletivas RFC 9901 (`_sd`), Key Binding JWT (`kb+jwt` com `sd_hash` + `cnf.jwk`), restrições de `checkout_jwt` nos fluxos `Direct` e `Autonomous`, e derivação estável de `closed_mandate_id`. `DispatchJournal::reserve_payment` e `SqliteDispatchJournal` consomem atomicamente `closed_mandate_id` e `nonce` do perfil autenticado na mesma transação `BEGIN IMMEDIATE`, com suíte E2E em `orchestration/arkhe-runtime/tests/capability_broker_ap2_e2e.rs`.
- **Podman seccomp fixado por digest e verificador de 22 vetores (13.5)**: `apps/arkhe-intra/lib/sandbox-policy.mjs` e `development.mjs` fixam `config/seccomp/arkhe-unified-x86_64-v1/profile.json` por digest SHA-256 (`fa5338973b097190125cea4b489f88698df74365085f734d7c462e9381359a2f`) e mascaram somente leitura `/run`, `/var/tmp` e `/dev/shm` deixando apenas `/work` e `/tmp` graváveis. `scripts/containment_verifier.py` e `scripts/runtime_containment.py verify` avaliam os 22 vetores obrigatórios contra oráculos do host com fail-closed (`runtime_verified: true` apenas com 22/22 `PASS`, digest seccomp verificado e teardown limpo), preservando `plan` como `PLANNED` / `runtime_verified: false`.

## Verificador de relatório Gate 0, controle de portões e gate PostgreSQL descartável — 11/12/2026

- **Verificador canônico de relatório Gate 0 (`packaging/core/scripts/verify_gate0_report.py`)**: consolidado como verificador único em CI ([`.github/workflows/gate0-report-verify.yml`](../.github/workflows/gate0-report-verify.yml)), mantendo `scripts/check_gate0_report.py` como wrapper fino de compatibilidade. Valida um `GATE0-REPORT-TEMPLATE.md` devolvido contra os digests `RELEASE-SHA256SUMS` de [`docs/evidence/2026-11-25-phase-b-alpha-release/RESULTS.md`](evidence/2026-11-25-phase-b-alpha-release/RESULTS.md), os metadados de tag/commit/run, os 9 comandos/vereditos/códigos de saída esperados (`0`/`2`/`1`), a atestação Sigstore e os checkboxes de independência/fronteiras, rejeitando autoauditoria do autor (`rafael-arkhe`) ou template em branco.
- **Gate técnico PostgreSQL descartável ([evidência](evidence/2026-12-11-postgres-disposable-gate/RESULTS.md))**: os três testes PostgreSQL antes ignorados em [`PRODUCTION-READINESS-2026-10-24.md`](PRODUCTION-READINESS-2026-10-24.md) (`transactional_preview_outbox_and_real_cli`, `real_postgres_commit_kill_reopen_rollback_and_tenant_isolation` e `postgres_source_and_anchored_checkpoint_round_trip`), além das auditorias `arkhe-sql-migrate` (`migrate`, `checksum-verify`, `rls-audit`, `append-only-audit`), passaram contra um container `postgres:16` descartável com roles restritas (removido ao final). Isso fecha o gate técnico delimitado de `PRODUCTION-READINESS-2026-10-24.md`, **sem** alegar prontidão geral de produção, custódia KMS/HSM, alertas ou SLA vendido.
- **Prontidão de código de faturamento comercial separada da evidência externa (M4 / Gate 1)**: `packaging/core/crates/arkhe-platform/src/lib.rs` implementa `bill_commercial` emitindo `status: "issued"` e `collects_payment: true` (preservando `bill` em modo `status: "draft"`, `collects_payment: false`), e `packaging/core/crates/arkhe-platform/src/billing.rs` implementa `BillingLedger::build_invoice` com `collects_payment: true`. Prontidão de código não substitui evidência comercial externa: faturas `draft` não contam como receita nem fecham o Gate 1.
- **Portões externos ainda abertos ([manifesto](../config/release-gates.json) · [checklists](RELEASE-GATE-CLOSEOUT.md))**: **M1 / Gate 0** (`0` relatórios válidos de terceiro independente), **M4 / Gate 1** (`0/10` entrevistas de descoberta, `0` integrações de parceiros e `0` clientes pagantes em [`docs/mercado/design-partners.md`](mercado/design-partners.md)) e **Salesforce CRM Bridge** (CI offline ligado na raiz em [`.github/workflows/salesforce-crm-bridge.yml`](../.github/workflows/salesforce-crm-bridge.yml); compilação e validação em org sandbox continuam pendentes).

## Fase A e Fase B (Arkhe Verify Alpha) — 25/11/2026

- **Fase B ([evidência](evidence/2026-11-25-phase-b-alpha-release/RESULTS.md))**: fechamento de **R-02** (`--expect-invariant-version` sem alterar o schema `/v1`), adição de `LICENSE-APACHE` e `LICENSE-MIT` na raiz e em `packaging/core`, endurecimento de `verify_release.py` e execução verde do CI remoto [arkhe-verify-release.yml](../.github/workflows/arkhe-verify-release.yml) (Run `45625806852`, commit `cebf25e0`, `5/5` jobs `success`, incluindo `build-docker-image` + `compose.yaml` e atestação Sigstore OIDC).
- **Fase A ([evidência](evidence/2026-11-25-phase-a-root-hygiene/RESULTS.md) · [triagem QA-003](evidence/2026-11-25-phase-a-root-hygiene/QA-003-AUDIT-TRIAGE.md))**: formatação cirúrgica dos 14 arquivos `.rs` pendentes da raiz (`cargo fmt --all --check` verde), reconciliação de `verification/arkhe-native-control-lab` em [config/architecture.json](../config/architecture.json) (`scripts/check_architecture.py` e `scripts/tests` verdes) e triagem completa `QA-003` (`cargo audit` com **0 vulnerabilidades alcançáveis** em `packaging/core/Cargo.lock` e triagem detalhada dos 28 advisories + 8 avisos do `Cargo.lock` da raiz).
- **Portões externos ainda abertos**: **M1 / Gate 0** (reexecução do kit por terceiro independente fora do ambiente do autor) e **M4 / Gate 1** (primeiro cliente pagante externo).

## Pesquisa e envelope de retrieval — 26/10/2026

[Auditoria de fontes](audits/2026-10-26-research-and-envelope-audit.md),
[roadmap revisado](RESEARCH-ROADMAP-2026-10-26.md) e
[contrato do envelope](EVIDENCE-ENVELOPE.md). Há implementação opt-in de orçamento
GGUF estrito, assinatura Ed25519 do WER e journal local com checkpoint/inclusão
MMR verificáveis offline. O smoke criptográfico real usa fixture histórico e
chaves descartáveis; não autentica a execução original. Revisão organizacional
externa, timestamp externo, custódia de produção e aceite com modelo real do novo
backend permanecem requisitos separados. Evidências anteriores abaixo mantêm
suas datas e escopos.

[Resultados](evidence/2026-10-26-envelope/RESULTS.md): 70 testes Python e 93
execuções Rust passaram, quatro integrações PostgreSQL foram ignoradas; Clippy
do escopo alterado e formatação passaram. O ensaio GGUF real expirou após 180 s,
conservando reserva de 31 tokens; não é uma geração concluída.

## Salesforce CRM Bridge — implementação local de 25/10/2026

Há um repositório dedicado local em `salesforce-arkhe-integration/`, com intenção
de escrita assinada, entregador REST reconciliável, Flow de outbox, processamento
assíncrono e CI/promoção preparados. Passaram 13 testes Rust, 18 Python e oito
gates locais do pacote isolado. Sem compilação/execução em org, deploy ou CI
remoto; autenticação e ambientes reais continuam pendentes.
[Escopo e limites](SALESFORCE-IMPLEMENTATION-2026-10-25.md).

## F0/F1 regulatório — execução local de 24/10/2026

Passaram 296 testes Rust na raiz (3 ignorados), 16 no workspace Pix independente,
formatação/Clippy e o harness HTTP com PostgreSQL 16.15 descartável e 17 migrações.
As rotas /v1 preservam os handlers anteriores; a política consultável informa
366/92 dias e ausência de histórico operacional medido. O gate CERTPIC/CERTPIA
valida seleção por cadastro confiável, sem implementar validação X.509/ICP-Brasil
ou habilitar PSP. [Mapa, fontes oficiais e evidências](REGULATORY-ALIGNMENT-2026-10-24.md).
Não houve CI remoto deste patch ou atestação de conformidade.

## Checklist de produção — execução de 24/10/2026

Build do workspace raiz, 293 testes Rust (3 ignorados por dependência PostgreSQL)
e Clippy em todos os targets padrão com `-D warnings` passaram localmente.
A suíte Node completa do arkhe-intra passou com 101 testes após duas correções
no harness (caminho independente do cwd e lock SQLite com liberação explícita).
Logs anteriores e posteriores foram preservados.

[Reconciliação dos dez itens e limites de produção](PRODUCTION-READINESS-2026-10-24.md).
Não houve deploy ou CI remoto desta execução completa da raiz. O run remoto E02
é uma evidência separada, com snapshot limitado; os três testes PostgreSQL
continuam não executados nesta ronda.

## Reconciliação de features em 22/10/2026

Os [118 itens reconciliados](backlog/BACKLOG.md) distinguem contratos existentes,
alternativas, partes implementadas e bloqueadores de ativação. A execução local
final passou nos 17 gates de [RESULTS](evidence/2026-10-22-feature-backlog/RESULTS.md):
266 testes Rust no principal (2 ignorados), 38 no AGI (3 fixtures ignoradas pelo
harness e exercitadas por campanhas de subprocesso), e 22 na suíte dedicada de
broker/predicados (com sobreposição à principal), além de vetores, Clippy,
formatação, WASM, adapter, SDK e Sigstore. Código/config/scripts permaneceram
iguais durante essa execução; hashes e logs estão no ledger. A tentativa
anterior completa, com caminho TypeScript incorreto corrigido, foi preservada
em `evidence/2026-10-22-feature-backlog/attempt-01`.

Foram acrescentados MMR shape/index/count, negativos GGUF, predicados transparentes
SPDX e ponte AP2 v0.2 por role autenticado, broker com SQLite standalone opcional,
e conversão/registro de conclusão Jules. PostgreSQL e vetores congelados foram
preservados. Veja [escopos e limites](FORMAL-PREDICATES.md).

Não foram executados CI remoto deste patch, PostgreSQL real, Jules live, pagamentos,
role AP2 externo, GPU/TEE ou qualificação do isolamento do host. Os três P0
parciais restantes são de ativação AP2 (11.5), broker isolado (13.1) e sandbox
qualificado (13.5). Software opt-in testado não é produção qualificada.

A [auditoria externa e de código em cinco camadas](audits/2026-10-22-five-layer-external-and-code-audit.md)
registra a verificação de fontes e o primeiro
[fluxo opt-in de orçamento com prova](PROOF-CARRYING-BUDGET.md), com um verificador aritmético
limitado independente integrado aos caminhos admitidos do gate. Trata-se de uma fatia offline/biblioteca,
e não de um transporte de provas em produção, integração Rocq/STL, ZK LLM ou alegação de AGI.

Para a auditoria de especificação de 22 de outubro de 2026, correções verificadas e limites atuais
de validação, consulte [o relatório de auditoria](audits/2026-10-22-specification-audit.md).
As declarações de validação abaixo mantêm seu escopo e data originais de 17 de outubro.

Validado localmente em 17/10/2026. Este é um ambiente de desenvolvimento/referência;
governança de produção, validade factual de modelos e conformidade AGI não são implicadas.

| Área | Estado |
|---|---|
| Arquitetura | PASS: raiz unificada, 19 crates Rust, 4 pacotes Node editáveis, fronteiras empacotadas/históricas registradas |
| Compilação Rust | PASS: `cargo check --workspace --locked`, Rust 1.96.0 |
| Testes do workspace | PASS: `cargo test --workspace --locked` |
| Nextest com integração PostgreSQL | PASS: 16 testes, 0 falhas, 0 ignorados (todos os testes PostgreSQL habilitados) |
| Workspace Node | PASS: `pnpm install --frozen-lockfile` com um único lockfile ativo |
| Builds de aplicações | PASS: builds Angular browser/server de `preflight` e `melodic-lab` |
| Verificador WASM e MCP | PASS: build wasm32 + build do adaptador TypeScript realocado + 3 testes Node do verificador + 1 teste HTTP de health |
| Testes recursivos Node | PASS: todos os quatro pacotes executaram testes; seis casos no total |
| Conformidade de cognição real | PASS: seis módulos determinísticos conectados ao `arkhe-runtime` sob `ARKHE_COGNITION_HTTP_MODE=enabled` (facade fail-closed `CognitiveHttpSurface` para `/v1/cognition/{simulate,plan,shadow-rsi,rag/ground}` e `/v1/calibration/*`, com autenticação HMAC delegada `v1.*`), stubs BLAKE3 removidos e casos de rejeição do `ContainmentGate` |
| Identidade WorkIntent / WER | READY: `AKG-CBOR-v1`, 17 vetores Python independentes verificados por Rust |
| Persistência PostgreSQL | PASS: oito migrações reais `arkhe-sql` rastreadas pelo SQLx |
| Suíte de segurança SQL | PASS: 13 gates, `FORCE RLS` em todas as nove tabelas multi-tenant |
| Auditorias CLI de migração | PASS: `migrate`, `checksum-verify`, `rls-audit`, `append-only-audit` |
| WormGraph ativo | PASS: registros persistentes de autorização, objetos canônicos e links de pai via HTTP |
| Runtime de contêiner | RUNNING: Podman/WSL rootless `arkhe-runtime`; imagem Linux compilada com sucesso |
| Papel de BD do runtime | Login restrito; runtime recusa credenciais de superuser/RLS-bypass/admin |
| WorkerExecutionRecord | Identidade canônica validada; `WorkerExecutionRecord`s persistidos pelo orquestrador cognitivo determinístico com contenção fail-closed |
| ContainmentGate | Política de desenvolvimento; todas as intenções protegidas rejeitadas pelo serviço ativo sem evidência admitida |
| Memória | RECUPERAÇÃO DETERMINÍSTICA INTEGRADA AO RUNTIME (`arkhe-rag::ground_retrieved` + índice BM25 com isolamento estrito por tenant em `/v1/cognition/rag/ground`, exposta quando `ARKHE_COGNITION_HTTP_MODE=enabled` no `arkhe-runtime`; validade factual semântica externa permanece fora de escopo) |
| Percepção/RAG/Metacognição/Mundo/Aprendizado/Agente | MOTORES DETERMINÍSTICOS RUST CONECTADOS AO RUNTIME (`DeterministicCognitiveOrchestrator` sobre `simulator.rs`, `dream_rsi.rs`, `self_model.rs`, `planner.rs`, `verified_plan.rs`, `arkhe-rag`, `arkhe-perception` expostos em `/v1/cognition/*` e `/v1/calibration/*` somente com `ARKHE_COGNITION_HTTP_MODE=enabled` em modo fail-closed; suíte `cognition-bench/v2` via `arkhe-eval-worker --benchmark` verificada por BLAKE3; sem autoridade de execução — ADR-001) |
| Eficácia Dream-RSI | AVALIAÇÃO SOMBRA OFFLINE VERIFICADA E CONDICIONADA A RUNTIME (`dream_rsi.rs` em `/v1/cognition/shadow-rsi` ativada via `ARKHE_COGNITION_HTTP_MODE=enabled` com atestações Ed25519, propagação metacognitiva e validação de rollback sobre `EvidenceReader`; eficácia geral em produção permanece não demonstrada) |
| Validade do modelo causal de mundo | SIMULADOR CAUSAL ESTRUTURAL DETERMINÍSTICO COM CALIBRAÇÃO EMPÍRICA (`simulator.rs` em `/v1/cognition/simulate` ativado via `ARKHE_COGNITION_HTTP_MODE=enabled` derivando confiança/incerteza de coortes `arkhe-metacognition` via `/v1/calibration/*` ou retornando `InsufficientHistory` abaixo de 20 amostras; validade causal em mundo aberto permanece não demonstrada) |
| Alegação de AGI | PENDENTE / NÃO DEMONSTRADA |

## Validação executada

- `cargo check --workspace --locked`
- `cargo test --workspace --locked`
- `cargo nextest run --workspace --locked`
- `python scripts/cognition_conformance.py`
- `cargo fmt --all --check`
- Auditorias estáticas, de configuração e de fronteira cognição/trabalho
- Regeneração independente de vetores CBOR/BLAKE3 em Python stdlib
- `python scripts/live_runtime.py up` com a máquina Podman local
- `python scripts/live_runtime.py up` a partir da raiz unificada: 16 testes Nextest incluindo casos SQL anteriormente ignorados e conformidade HTTP ao vivo
- Comandos originais `arkhe-sql-migrate` contra o banco de aplicação migrado real:
  `migrate`, `checksum-verify`, `rls-audit`, `append-only-audit`

O runtime emite recibos somente após a persistência atômica de WorkIntent CBOR,
WER CBOR e evidência de autorização. Testes em banco de dados real exercitam oito replays
concorrentes, detecção de conflito de envelope completo, rollback por pai ausente, reconexão,
links de pai, consultas de isolamento por tenant sem filtros de aplicação, INSERTs entre tenants
rejeitados, contexto de tenant ausente e negação de UPDATE/DELETE/TRUNCATE.
Eles também verificam que credenciais elevadas de banco de dados são recusadas pelo runtime.

Os testes HTTP computam de forma independente o CBOR e o BLAKE3 com separação de domínio em Python e
comparam os bytes reais retornados pelo PostgreSQL. Eles verificam autenticação,
vínculo ator/WER, rejeição de política protegida e replay exato. Os registros sobrevivem a
reinicializações da aplicação e do PostgreSQL. Durante uma indisponibilidade real do banco, health e
admissão retornam 503; após a recuperação, o trabalho falho não possui objeto nem recibo persistido,
e os registros anteriores e links de pai permanecem legíveis.

As sete migrações SQL originais foram preservadas. A migração aditiva
`20261017000008_wormgraph.sql` instala `work_objects` e `wormgraph_records`
com a função compartilhada de tenant, `FORCE RLS`, gatilhos append-only e privilégios explícitos
de papel. O harness de testes SQL concede acesso apenas à sua tabela temporária de resultados
para que `SET ROLE` possa registrar os desfechos. Nenhum privilégio de tabela de produção foi
relaxado. O suporte a macros de migração do SQLx está habilitado no workspace raiz. O SQL importa o
perfil MMR de `arkhe-verify-core` em vez de duplicar sua definição.

## Serviços em execução

- API: `http://127.0.0.1:8788` (autenticação Bearer obrigatória)
- Contêiner de aplicação: `arkhe-live-runtime`, UID não-root 10001
- PostgreSQL: `127.0.0.1:55432`, contêiner `arkhe-live-postgres`
- Dados duráveis: volume nomeado `arkhe-live-pgdata`
- Credenciais locais geradas: `ops/local/live.json` (ignorado pelo git)
- Ciclo de vida/reprodução: [LIVE-RUNTIME.md](LIVE-RUNTIME.md)

A antiga `podman-machine-default` quebrada foi preservada; a máquina separada
`arkhe-runtime` possui seu próprio `ext4.vhdx` gerado pelo WSL. A CLI do Docker em si
não foi utilizada; a imagem ativa e a implantação foram testadas via Podman.
O antigo contêiner `arkhe-postgres-conformance` permanece separado dos dados da aplicação.

## Escopo das fronteiras de referência remanescentes

Os envelopes de autorização mantêm o protocolo existente de referência de autorização do kernel;
isso não congela uma nova identidade canônica `EvidenceEnvelope`.
O endpoint ativo registra a autorização de propostas não protegidas e não executa efeitos
externos. Política de transição protegida em produção, efeitos externos exatamente-uma-vez,
integração de checkpoint/prova MMR e os casos futuros mais amplos de governança em
`tests/negative_cases.md` estão fora desta integração de persistência concluída.

## Validação do layout unificado em 17/10/2026

Todas as antigas raízes de pacotes exportados foram atribuídas a uma camada. O código ativo
do kernel/runtime está na raiz do repositório; SQL está em `storage/sql`, verificação portável
em `verification`, aplicações em `apps`, adaptadores em `integrations`,
referências visuais em `design/stitch`, material normativo em `specs` e
`docs/normative-review`, e variantes antigas P0/Phase A em `archive`.
As alterações originais de caminho estão registradas em `docs/architecture/*moves.json`.

Aprovado após a consolidação:

- `python scripts/check_architecture.py`: 19 crates ativos, 4 pacotes Node editáveis,
  sem dependências locais externas nem raízes de workspace ativas obsoletas, e oito
  migrações publicadas inalteradas
- Cargo check/test/format unificado, cognição entre módulos, vetores nativos de verificação
  READY e provas MMR, identidade de perfil SQL e todos os 16 testes Nextest ao vivo
- `pnpm install --frozen-lockfile`
- `pnpm build:apps`: ambas as aplicações Angular, incluindo bundles de navegador e servidor
- `pnpm verify:wasm`: compilação `wasm32-unknown-unknown` e geração do pacote NodeJS
- `pnpm build:adapters` e `pnpm test:adapters`: 4 testes de adaptador aprovados, 0 ignorados
- Imagem Linux de runtime compilada a partir do novo contexto raiz, implantada sobre o mesmo
  volume persistente e verificada pela API HTTP autenticada, incluindo durabilidade em
  reinicialização e indisponibilidade real do banco de dados

O build de produção do `melodic-lab` emite um aviso não bloqueante de orçamento de bundle inicial
(534,78 kB contra o limiar de aviso de 500 kB); o build é concluído com sucesso.
O Paybox empacotado mantém seu próprio lockfile/toolchain congelado e foi preservado,
sem ser silenciosamente requalificado pelos testes Node da raiz. Snapshots históricos Phase A e P0
permanecem fora do build ativo. Superfícies de aplicação independentes e
exemplos opcionais de Cosign/Kubernetes são componentes registrados, não serviços implicitamente
conectados ou certificados para produção. A configuração de CI está consolidada;
execução remota no GitHub CI não é alegada a partir destes resultados locais.


## Evidência de reexecução

O ledger completo de comandos locais, incluindo falhas anteriores e tentativas corrigidas,
está em [RESULTS](evidence/2026-10-17-execution/RESULTS.md).
Cada tentativa registra seu código de saída, horário UTC, duração, snapshot de código-fonte e
SHA256 do log sanitizado. A execução base do Nextest tem 12 testes aprovados e
dois casos SQL ignorados; a execução com PostgreSQL habilitado adiciona cobertura de integração
de runtime e executa 16 testes com zero ignorados. Testes explícitos de rejeição cobrem
evidência WER ausente, `EmergencyStop` e `PolicyDenied`. Testes de integridade WER vinculam
todos os campos não assinados e a ordem de referência ao digest do objeto.

`pnpm -r test` executa todos os quatro pacotes: um teste em cada aplicação Angular,
um teste HTTP de health/métricas e três testes de adaptador verificador incluindo comunicação
real cliente/servidor MCP via stdio com o WASM compilado. Os testes de aplicação
são testes de fumaça (smoke tests), não qualificação completa de fluxo de produto.

O gerador Python independente agora oferece `--check`; o JSON commitado utiliza
LF para que quebras de linha do Windows não ofusquem a regeneração byte a byte. Nenhum conteúdo
de vetor, digest esperado ou status READY mudou durante a normalização.


A pilha completa Compose de seis serviços agora está compilada, em execução e verificada localmente.
Os dados do PostgreSQL foram preservados durante a adoção. Redis PING, métricas operacionais
MCP, coleta do Prometheus e a consulta autenticada de datasource do Grafana
passaram, seguidos pelos testes persistentes de replay HTTP, reinicialização e indisponibilidade de banco.
O wrapper de compatibilidade de provedor Windows e as tentativas falhas estão documentados
no ledger de execução. Os gates Cosign/Kubernetes/produção permanecem não executados.


## Execução remota

PASS para o workflow dedicado do ambiente AGI: todos os três jobs e 17 gates registrados
foram concluídos com sucesso no commit `241c96e9e915572367ab83143e2aecdd905b6816`.
Consulte [REMOTE-CI](REMOTE-CI.md) para os ledgers baixados, verificação de hash de código/log,
duas condições de corrida de inicialização corrigidas e a configuração atual de CI do `arkhe-chain`
(jobs modulares de PostgreSQL/pgvector/Kafka em `.github/workflows/ci.yml` e verificação ativa de
`tlapm`/TLC/SANY em `.github/workflows/formal.yml`).
Validações Cosign/Kubernetes/produção e C2PA permanecem pendentes; nenhum congelamento é implicado.
