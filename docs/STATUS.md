# Status

## Verificador de relatório Gate 0 e gate PostgreSQL descartável — 11/12/2026

- **Verificador de relatório Gate 0 (`scripts/check_gate0_report.py`)**: adicionado script leve em Python (com 9 testes unitários em `scripts/tests/test_check_gate0_report.py`) que valida um `GATE0-REPORT-TEMPLATE.md` devolvido contra os digests `RELEASE-SHA256SUMS` de [`docs/evidence/2026-11-25-phase-b-alpha-release/RESULTS.md`](evidence/2026-11-25-phase-b-alpha-release/RESULTS.md), os 9 comandos/vereditos/códigos de saída esperados (`0`/`2`/`1`), os checkboxes de independência/fronteiras e rejeita autoauditoria do autor (`rafael-arkhe`) ou template em branco.
- **Gate técnico PostgreSQL descartável ([evidência](evidence/2026-12-11-postgres-disposable-gate/RESULTS.md))**: os três testes PostgreSQL antes ignorados em [`PRODUCTION-READINESS-2026-10-24.md`](PRODUCTION-READINESS-2026-10-24.md) (`transactional_preview_outbox_and_real_cli`, `real_postgres_commit_kill_reopen_rollback_and_tenant_isolation` e `postgres_source_and_anchored_checkpoint_round_trip`), além das auditorias `arkhe-sql-migrate` (`migrate`, `checksum-verify`, `rls-audit`, `append-only-audit`), passaram contra um container `postgres:16` descartável com roles restritas (removido ao final). Isso fecha o gate técnico delimitado de `PRODUCTION-READINESS-2026-10-24.md`, **sem** alegar prontidão geral de produção, custódia KMS/HSM, alertas ou SLA vendido.
- **Faturamento somente leitura preservado**: `packaging/core/crates/arkhe-platform/src/lib.rs` permanece inalterado (`status: "draft"`, `collects_payment: false`); faturas `draft` não contam como receita nem fecham o Gate 1.
- **Portões externos ainda abertos**: **M1 / Gate 0** (aguardando reexecução independente por terceiro fora do ambiente do autor e devolução de `GATE0-REPORT-TEMPLATE.md` válido), **10 entrevistas de descoberta** (`docs/mercado/design-partners.md` / `docs/mercado/piloto.md`) e **M4 / Gate 1** (primeiro cliente pagante externo com liquidação manual comprovável).

## Fase A e Fase B (Arkhe Verify Alpha) — 25/11/2026

- **Fase B ([evidência](evidence/2026-11-25-phase-b-alpha-release/RESULTS.md))**: fechamento de **R-02** (`--expect-invariant-version` sem alterar o schema `/v1`), adição de `LICENSE-APACHE` e `LICENSE-MIT` na raiz e em `packaging/core`, endurecimento de `verify_release.py` e execução verde do CI remoto [arkhe-verify-release.yml](../../.github/workflows/arkhe-verify-release.yml) (Run `45625806852`, commit `cebf25e0`, `5/5` jobs `success`, incluindo `build-docker-image` + `compose.yaml` e atestação Sigstore OIDC).
- **Fase A ([evidência](evidence/2026-11-25-phase-a-root-hygiene/RESULTS.md) · [triagem QA-003](evidence/2026-11-25-phase-a-root-hygiene/QA-003-AUDIT-TRIAGE.md))**: formatação cirúrgica dos 14 arquivos `.rs` pendentes da raiz (`cargo fmt --all --check` verde), reconciliação de `verification/arkhe-native-control-lab` em [config/architecture.json](../../config/architecture.json) (`scripts/check_architecture.py` e `scripts/tests` verdes) e triagem completa `QA-003` (`cargo audit` com **0 vulnerabilidades alcançáveis** em `packaging/core/Cargo.lock` e triagem detalhada dos 28 advisories + 8 avisos do `Cargo.lock` da raiz).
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
[fluxo de orçamento portador de prova (proof-carrying budget)](PROOF-CARRYING-BUDGET.md) opt-in,
com um verificador aritmético limitado independente integrado aos caminhos admitidos do gate.
Trata-se de uma fatia offline/de biblioteca, não de transporte de provas em produção,
integração Rocq/STL, ZK LLM ou reivindicação de AGI.

Para a auditoria de especificação de 22 de outubro de 2026, correções verificadas e limites
atuais de validação, consulte o [relatório de auditoria](audits/2026-10-22-specification-audit.md).
As declarações de validação abaixo mantêm seu escopo e data originais de 17 de outubro.

Validado localmente em 2026-10-17. Este é um ambiente de desenvolvimento/referência;
governança de produção, validade factual de modelo e conformidade com AGI não estão implícitas.

| Área | Estado |
|---|---|
| Arquitetura | PASS: raiz unificada, 19 crates Rust, 4 pacotes Node editáveis, fronteiras empacotadas/históricas registradas |
| Compilação Rust | PASS: `cargo check --workspace --locked`, Rust 1.96.0 |
| Testes do workspace | PASS: `cargo test --workspace --locked` |
| Nextest com integração PostgreSQL | PASS: 16 testes, 0 falhas, 0 ignorados (todos os testes PostgreSQL habilitados) |
| Workspace Node | PASS: `pnpm install --frozen-lockfile` com um único lockfile ativo |
| Builds de aplicações | PASS: builds Angular browser/server de `preflight` e `melodic-lab` |
| Verificador WASM e MCP | PASS: build `wasm32` + build do adaptador TypeScript realocado + 3 testes Node do verificador + 1 teste HTTP de saúde |
| Testes recursivos Node | PASS: todos os quatro pacotes executaram testes; seis casos no total |
| Conformidade de cognição real | PASS: seis módulos e casos de rejeição do `ContainmentGate` |
| Identidade `WorkIntent` / WER | READY: `AKG-CBOR-v1`, 17 vetores Python independentes verificados por Rust |
| Persistência PostgreSQL | PASS: oito migrações reais de `arkhe-sql` rastreadas por SQLx |
| Suíte de segurança SQL | PASS: 13 gates, `FORCE RLS` em todas as nove tabelas multi-inquilino |
| Auditorias da CLI de migração | PASS: `migrate`, `checksum-verify`, `rls-audit`, `append-only-audit` |
| `WormGraph` ativo | PASS: registros de autorização persistentes, objetos canônicos e vínculos de pai via HTTP |
| Runtime de contêiner | RUNNING: Podman/WSL rootless `arkhe-runtime`; imagem Linux compilada com sucesso |
| Papel de BD do runtime | Login restrito; o runtime recusa credenciais de superusuário/bypass de RLS/admin |
| `WorkerExecutionRecord` | Identidade canônica validada; semântica dos módulos permanece de referência |
| `ContainmentGate` | Política de desenvolvimento; todas as intenções protegidas rejeitadas pelo serviço ativo |
| Memória | IMPLEMENTAÇÃO DE REFERÊNCIA |
| Percepção/RAG/Metacognição/Mundo/Aprendizado/Agente | IMPLEMENTAÇÕES DE REFERÊNCIA |
| Eficácia do Dream-RSI | CONJECTURA |
| Validade do modelo causal de mundo | CONJECTURA |
| Reivindicação de AGI | PENDENTE / NÃO DEMONSTRADA |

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
- Comandos originais do `arkhe-sql-migrate` contra o banco de dados real migrado da aplicação:
  `migrate`, `checksum-verify`, `rls-audit`, `append-only-audit`

O runtime emite recibos somente após a persistência atômica do CBOR de `WorkIntent`,
do CBOR de WER e da evidência de autorização. Testes reais em banco de dados exercitam oito replays
concorrentes, detecção de conflito de envelope completo, rollback por pai ausente, reconexão,
vínculos de pai, consultas de isolamento por inquilino sem filtros na aplicação, `INSERT`s entre inquilinos
rejeitados, contexto de inquilino ausente e `UPDATE`/`DELETE`/`TRUNCATE` negados.
Também verificam que credenciais elevadas de banco de dados são recusadas pelo runtime.

Os testes HTTP computam CBOR e BLAKE3 com separação de domínio de forma independente em Python e
comparam os bytes reais retornados pelo PostgreSQL. Eles verificam autenticação,
vínculo ator/WER, rejeição de política protegida e replay exato. Os registros sobrevivem
a reinicializações da aplicação e do PostgreSQL. Durante uma indisponibilidade real do banco de dados,
health e admissão retornam 503; após a recuperação, o trabalho que falhou não possui objeto ou
recibo persistido, e os registros anteriores e vínculos de pai permanecem legíveis.

As sete migrações SQL originais foram preservadas. A migração aditiva
`20261017000008_wormgraph.sql` instala `work_objects` e `wormgraph_records`
com a função compartilhada de inquilino, `FORCE RLS`, gatilhos append-only e privilégios explícitos
de papel. O harness de testes SQL concede acesso apenas à sua tabela temporária de resultados
para que `SET ROLE` possa registrar os desfechos. Nenhum privilégio de tabela de produção foi
relaxado. O suporte a macros de migração SQLx está habilitado no workspace raiz. O SQL importa o
perfil MMR de `arkhe-verify-core` em vez de duplicar sua definição.

## Serviços em execução

- API: `http://127.0.0.1:8788` (autenticação Bearer obrigatória)
- Contêiner da aplicação: `arkhe-live-runtime`, UID não-root 10001
- PostgreSQL: `127.0.0.1:55432`, contêiner `arkhe-live-postgres`
- Dados duráveis: volume nomeado `arkhe-live-pgdata`
- Credenciais locais geradas: `ops/local/live.json` (ignorado pelo Git)
- Ciclo de vida/reprodução: [LIVE-RUNTIME.md](LIVE-RUNTIME.md)

A máquina anterior quebrada `podman-machine-default` foi preservada; a máquina separada
`arkhe-runtime` possui seu próprio `ext4.vhdx` gerado pelo WSL. A CLI do Docker em si
não foi utilizada; a imagem ao vivo e a implantação foram testadas por meio do Podman.
O contêiner antigo `arkhe-postgres-conformance` é separado dos dados da aplicação.

## Escopo das fronteiras de referência restantes

Os envelopes de autorização mantêm o protocolo existente de referência de autorização do kernel;
isso não congela uma nova identidade canônica de `EvidenceEnvelope`.
O endpoint ao vivo registra autorização de propostas desprotegidas e não executa
efeitos externos. Política de transição protegida em produção, efeitos externos exactly-once,
integração de checkpoint/prova MMR e os casos futuros mais amplos de governança
em `tests/negative_cases.md` estão fora desta integração de persistência concluída.

## Validação do layout unificado em 2026-10-17

Todas as antigas raízes de pacotes exportados foram atribuídas a uma camada. O código ativo
de kernel/runtime está na raiz do repositório; SQL está em `storage/sql`, verificação portável
em `verification`, aplicações em `apps`, adaptadores em `integrations`,
referências visuais em `design/stitch`, material normativo em `specs` e
`docs/normative-review`, e variantes antigas de P0/Fase A em `archive`.
As alterações originais de caminho estão registradas em `docs/architecture/*moves.json`.

Aprovado após a consolidação:

- `python scripts/check_architecture.py`: 19 crates ativas, 4 pacotes Node editáveis,
  nenhuma dependência local externa ou raiz de workspace ativa obsoleta, e oito
  migrações publicadas inalteradas
- Cargo check/test/format unificado, cognição entre módulos, vetores nativos de verificação
  READY e provas MMR, identidade do perfil SQL e todos os 16 testes Nextest ao vivo
- `pnpm install --frozen-lockfile`
- `pnpm build:apps`: ambas as aplicações Angular, incluindo bundles browser e server
- `pnpm verify:wasm`: compilação `wasm32-unknown-unknown` e geração do pacote NodeJS
- `pnpm build:adapters` e `pnpm test:adapters`: 4 testes de adaptador aprovados, 0 ignorados
- Imagem Linux do runtime compilada a partir do novo contexto raiz, implantada sobre o mesmo
  volume persistente e verificada por meio da API HTTP autenticada, incluindo
  durabilidade após reinicialização e uma indisponibilidade real do banco de dados

O build de produção do `melodic-lab` emite um aviso não bloqueante de orçamento de bundle inicial
(534,78 kB frente ao limiar de aviso de 500 kB); o build conclui com sucesso.
O Paybox empacotado mantém seu próprio lockfile/toolchain congelados e foi preservado,
não sendo requalificado silenciosamente pelos testes Node da raiz. Snapshots históricos da Fase A e P0
permanecem fora do build ativo. Superfícies de aplicação independentes e
exemplos opcionais de Cosign/Kubernetes são componentes registrados, não serviços
implicitamente conectados ou certificados para produção. A configuração de CI está consolidada;
execução remota no GitHub CI não é reivindicada a partir destes resultados locais.


## Evidência de reexecução

O registro completo de comandos locais, incluindo falhas anteriores e retentativas corrigidas,
está em [RESULTS](evidence/2026-10-17-execution/RESULTS.md).
Cada tentativa registra seu código de saída, horário UTC, duração, snapshot de código-fonte e
SHA256 do log sanitizado. A execução baseline do Nextest tem 12 testes aprovados e
dois casos SQL ignorados; a execução com PostgreSQL habilitado adiciona cobertura de integração
de runtime e executa 16 testes com zero ignorados. Testes explícitos de rejeição cobrem
evidência WER ausente, `EmergencyStop` e `PolicyDenied`. Testes de integridade WER vinculam
todos os campos não assinados e a ordem de referência ao digest do objeto.

`pnpm -r test` executa todos os quatro pacotes: um teste em cada aplicação Angular,
um teste HTTP de saúde/métricas e três testes do adaptador verificador incluindo comunicação
MCP stdio real cliente/servidor com o WASM compilado. Os testes de aplicação
são testes de fumaça (smoke tests), não qualificação completa de fluxo de produto.

O gerador Python independente agora oferece `--check`; o JSON commitado utiliza
LF para que quebras de linha do Windows não ocultem a regeneração byte a byte. Nenhum conteúdo de vetor,
digest esperado ou status READY foi alterado durante a normalização.


A pilha completa de seis serviços do Compose agora está compilada, em execução e verificada localmente.
Os dados do PostgreSQL foram preservados durante a adoção. `PING` do Redis, métricas operacionais do MCP,
coleta do Prometheus e a consulta autenticada da fonte de dados do Grafana
passaram, seguidos de testes persistentes de replay HTTP, reinicialização e indisponibilidade do banco de dados.
O wrapper de compatibilidade de provedor para Windows e as tentativas com falha estão documentados
no registro de execução. Os gates de Cosign/Kubernetes/produção permanecem não executados.


## Execução remota

PASS para o workflow dedicado do ambiente AGI: todos os três jobs e 17 gates registrados
concluíram com sucesso no commit `241c96e9e915572367ab83143e2aecdd905b6816`.
Consulte [REMOTE-CI](REMOTE-CI.md) para os registros baixados, verificação de hash de código-fonte/log,
duas condições de corrida de inicialização corrigidas e a configuração atual de CI do `arkhe-chain`
(jobs modulares de PostgreSQL/pgvector/Kafka em `.github/workflows/ci.yml` e verificação ativa
de `tlapm`/TLC/SANY em `.github/workflows/formal.yml`).
Validação de Cosign/Kubernetes/produção e C2PA permanecem pendentes; nenhum congelamento está implícito.
