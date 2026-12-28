# Arkhe Chain

> **O Arkhe liga ações protegidas a evidências criptograficamente assinadas e a decisões explícitas de política, com verificação portátil e offline contra raízes de confiança configuradas à parte.**

[![Rust 1.100.1](https://img.shields.io/badge/Rust-1.100.1-orange?logo=rust)](rust-toolchain.toml)
[![Python 3.11–3.13 | uv](https://img.shields.io/badge/Python-3.11--3.13%20%7C%20uv-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Node 24.x | pnpm 11.25.0](https://img.shields.io/badge/Node-24.x%20%7C%20pnpm%2011.25.0-339933?logo=node.js&logoColor=white)](package.json)
[![Foundry v1.10.1](https://img.shields.io/badge/Foundry-v1.10.1-111111)](.devcontainer/Dockerfile)
[![Licença Apache-2.0 OR MIT](https://img.shields.io/badge/Licen%C3%A7a-Apache--2.0%20OR%20MIT-blue)](LICENSING.md)

---

## Navegação rápida

- [O que é o Arkhe? (para qualquer pessoa)](#o-que-é-o-arkhe-para-qualquer-pessoa)
- [Como funciona na prática](#como-funciona-na-prática)
- [Estado atual e transparência epistêmica](#estado-atual-e-transparência-epistêmica)
- [Mapa do monorepo](#mapa-do-monorepo)
- [Início rápido para desenvolvedores](#início-rápido-para-desenvolvedores)
- [Aplicações locais e provedores](#aplicações-locais-e-provedores)
- [Verificação por pilha tecnológica](#verificação-por-pilha-tecnológica)
- [Provas de conceito e documentação de referência](#provas-de-conceito-e-documentação-de-referência)
- [Licenciamento e contribuição](#licenciamento-e-contribuição)

---

## O que é o Arkhe? (para qualquer pessoa)

Sistemas de inteligência artificial e automação já geram textos, pareceres, códigos e sugestões que equipes usam para tomar decisões reais. O problema é que, na maioria das vezes, **o resultado de um modelo é aceito por confiança cega**: quando algo dá errado, não existe uma prova independente que mostre **o que exatamente foi avaliado**, **quem aprovou**, **qual regra autorizou** e **se nada foi alterado depois**.

O **Arkhe** é um monorepo de engenharia aberto criado para resolver esse problema. Ele separa rigidamente três papéis que normalmente ficam misturados:

1. **Quem propõe** (um usuário ou um modelo de IA local): sugere uma minuta, resposta ou ação, **sem autoridade** para aprovar ou executar efeitos por conta própria.
2. **Quem autoriza** (política explícita + revisores humanos + portão *fail-closed*): confere assinaturas, regras e limites; se faltar qualquer requisito, a ação é **bloqueada por padrão** (*fail-closed*).
3. **Quem verifica** (verificador independente portátil): um conferidor separado (em CLI, WebAssembly ou MCP) que qualquer auditor pode executar **offline**, usando apenas as chaves e políticas configuradas pela própria equipe.

**Por que isso importa?**
Porque um recibo gerado pelo Arkhe vincula os bytes exatos da proposta, as assinaturas digitais (`Ed25519` / `ECDSA`) e a decisão de política em uma trilha somente-acréscimo (*append-only*). Se um único byte for modificado depois, a verificação independente falha imediatamente.

---

## Como funciona na prática

No fluxo principal do Arkhe (por exemplo, na aplicação local **Arkhe-Intra** ou no **runtime persistente**), uma ação protegida percorre cinco etapas claras:

```mermaid
flowchart LR
    P["1. Proposta<br/>(Usuário ou IA local<br/>sem autoridade)"] --> R["2. Revisão e Política<br/>(Regras explícitas +<br/>assinaturas separadas)"]
    R --> G["3. Portão Fail-Closed<br/>(ContainmentGate /<br/>ActionGate)"]
    G -- "Recusa se faltar<br/>prova ou política" --> X["Bloqueado<br/>(sem efeito)"]
    G -- "Autorizado" --> E["4. Trilha Imutável<br/>(WormGraph / MMR /<br/>Rekor ou on-chain)"]
    E --> V["5. Verificação Offline<br/>(CLI, WASM ou MCP<br/>independente)"]
```

1. **Proposta (`WorkIntent` / `WER`)**: uma pessoa ou um assistente local (como o Ollama) cria uma proposta estruturada. Módulos cognitivos e assistentes nunca têm acesso a chaves de assinatura de governança nem autoridade de escrita.
2. **Revisão e política (`governance/`)**: regras de política avaliam a proposta e, quando o fluxo exige, papéis distintos (autoria, revisão e governança) assinam digitalmente cada etapa com chaves separadas.
3. **Portão *fail-closed* (`kernel/` e `contracts/`)**: o portão de contenção (`ContainmentGate` em Rust ou `ActionGate` / `AgiN1GateFacade` em Solidity) valida política, assinaturas, *nonces* e parada de emergência. Qualquer falha bloqueia a admissão.
4. **Registro imutável (`evidence/` e `storage/sql/`)**: a autorização e os objetos canônicos são gravados atomicamente em PostgreSQL (com `FORCE RLS` e gatilhos *append-only*) ou SQLite local, com opção de ancoragem em log público (Rekor) ou contratos *on-chain*.
5. **Verificação portátil (`verification/`)**: um pacote JSON exportável viaja com o artefato e pode ser conferido offline por terceiros usando o núcleo puro `arkhe-verify-core` (CLI nativa, pacote WebAssembly ou adaptador MCP).

---

## Estado atual e transparência epistêmica

Este repositório separa explicitamente **prontidão de código** de **evidência externa de produção**. O painel detalhado e atualizado por automação está em [`docs/STATUS.md`](docs/STATUS.md) e no manifesto [`config/release-gates.json`](config/release-gates.json).

| Dimensão | Estado atual verificado | O que isso significa na prática |
|---|---|---|
| **Trilha `Technical Preview`** | Código `READY` · Evidência externa `OPEN` | Workspace unificado, suítes de testes, verificação offline e workflows de release assinados estão implementados; o portão externo **M1 / Gate 0** (reexecução por terceiro independente) continua aberto (`0` relatórios externos). |
| **Trilha `Commercial GA`** | `OPEN` | Exige fechamento prévio de `Technical Preview`, **M4 / Gate 1** (`0/10` entrevistas, `0` integrações de parceiros, `0` clientes pagantes), validação real em org sandbox do **Salesforce CRM Bridge** e **6 aprovações operacionais on-prem** (`0/6`). |
| **Módulos cognitivos (`cognition/`)** | Implementações determinísticas de referência e pesquisa | Conectáveis ao `arkhe-runtime` apenas sob `ARKHE_COGNITION_HTTP_MODE=enabled`, sem autoridade de execução (ADR-001). **Capacidade AGI não foi demonstrada.** |
| **Esqueleto de fronteiras (`barrier/`, `state/`, `probes/`)** | Sem efeito externo (`unwired`) | Existem para manter fronteiras arquiteturais explícitas; não liberam efeitos externos nem retomam trabalho automaticamente. |
| **PoCs (`arkhe-gov`, Stage 8, Stage 10)** | Payloads e cenários sintéticos | Validam provas MMR, trilhas causais e verificação estrutural de GGUF em laboratório; **não** são verificadores oficiais CIN/VIO nem certificação regulatória. |

> **Regra de ouro do projeto:** software testado localmente e provas de conceito não equivalem a produção qualificada, custódia jurídica ou certificação regulatória. A confiança operacional permanece sob controle de quem opera as chaves, as políticas e a infraestrutura.

---

## Mapa do monorepo

O repositório consolida um workspace Cargo unificado na raiz (`127` crates membros ativos em [`Cargo.toml`](Cargo.toml)), um workspace Python `uv` (`15` pacotes em [`pyproject.toml`](pyproject.toml)), um workspace Node/TypeScript (`pnpm` em [`pnpm-workspace.yaml`](pnpm-workspace.yaml)), `7` projetos Foundry Solidity, `7` contratos/crates CosmWasm e `43` migrações SQL.

| Diretório | Papel no monorepo |
|---|---|
| [`kernel/`](kernel/) | Identidade canônica (`arkhe-core`), contratos USF, `arkhe-kernel`, `arkhe-chain`, `arkhe-consensus-core` e `arkhe-gate` (espécime *fail-closed* fora do caminho de autorização). |
| [`governance/`](governance/), [`work/`](work/) | Resolução de política (`arkhe-governance`, única fonte de `PolicyVerdict`), verificador RSI (`arkhe-rsi-verifier`), parser SDD, pedidos e canais. |
| [`evidence/`](evidence/), [`storage/sql/`](storage/sql/) | `arkhe-wormgraph`, `arkhe-memory`, `arkhe-spice`, API de evidências e sequência única de `43` migrações PostgreSQL com `FORCE RLS` e *append-only*. |
| [`cognition/`](cognition/) | Módulos cognitivos substituíveis (`arkhe-perception`, `arkhe-rag`, `arkhe-metacognition`, `arkhe-world-model`, `arkhe-learning`, `arkhe-agent`, `arkhe-runtime` Python) sem autoridade de escrita nem acesso a `SigningKey`. |
| [`orchestration/`](orchestration/) | Runtime HTTP (`arkhe-runtime`), broker isolado de capacidades (`arkhe-capability-broker`), supervisor, daemons de atestação, segurança, telemetria e health. |
| [`verification/`](verification/) | Núcleo puro de verificação (`arkhe-verify-core`), CLI (`arkhe-verify-cli`), WebAssembly (`arkhe-verify-wasm`), `c2pa-sidecar`, `arkhe-spdx-eval` e *golden vectors*. |
| [`contracts/`](contracts/) | Contratos *on-chain*: projetos Foundry em [`contracts/agievm/`](contracts/agievm/), [`contracts/agi-n1/`](contracts/agi-n1/), `contracts/bridges/` e `contracts/p2p/`, além dos contratos CosmWasm em `contracts/cosmwasm/`. |
| [`p2p/`](p2p/) | Pilha AGI-P2P L1–L4 (`arkhe-p2p-core`, `arkhe-crypto`, `arkhe-afir`, `arkhe-mobile-mmr`, `arkhe-openclaw`, `arkhe-tee`) e serviços de rede/governança. |
| [`python/`](python/) | Workspace Python `uv`: ponte nativa PyO3 (`arkhe-native`), `arkhe-attestation`, `arkhe-validators`, núcleo USF P7 (`python/usf_mvp/`, ponte determinística com `schemas/usf/` e `architecture-registry.toml`) e pacotes de validação cruzada e pesquisa em `python/packages/`. |
| [`apps/`](apps/), [`packages/`](packages/) | Interfaces e aplicações (`arkhe-intra`, `arkhe-govtech`, `arkhe-enterprise`, `arkhe-ask`, `arkhe-custody`, `chladni-dashboard`, `preflight`, `melodic-lab`, `arkhe-afir-desktop`, `arkhe-shmup`, `arkhe-shmup-unity`) e pacotes compartilhados (`tokens`, `i18n-pt-br`, `offline-web-policy`, `i18n-kit`, `preflight-a11y`). |
| [`integration/`](integration/), [`integrations/`](integrations/) | Provedores e adaptadores sem autoridade do kernel: `arkhe-ollama`, `arkhe-gov`, `arkhe-pix`, `arkhe-crm-bridge`, `arkhe-rbb`, `arkhe-bugbounty`, `verify-mcp`, `mcp-server`, `cosign`, `afir-anchor-evm` e `quasar-anchor`. |
| [`barrier/`](barrier/), [`state/`](state/), [`probes/`](probes/) | Esqueleto de fronteiras no workspace: segura efeito (`Held(Unmediated)`), não retoma automaticamente e mede a barreira. |
| [`models/`](models/), [`formal/`](formal/), [`eval/`](eval/) | Cliente sem snapshot, modelos TLA+/TLAPS verificados em CI, provas Lean 4 (`formal/lean-llm-agi/`) e avaliação congelada fora do *write set*. |
| [`firmware/`](firmware/), [`os/`](os/) | Firmware de segurança STM32H7 (`arkhe-safety-mcu`) e camada `arkhe-os` (licença `AGPL-3.0-only`, isolada das camadas permissivas). |
| [`plugins/paybox/`](plugins/paybox/) | Pacote isolado com contrato, toolchain e lockfile próprios preservados (fora do workspace `pnpm` da raiz). |
| [`specs/`](specs/), [`schemas/usf/`](schemas/usf/), [`docs/`](docs/), [`design/`](design/), [`config/`](config/), [`scripts/`](scripts/) | Especificações normativas, catálogo offline de schemas JSON e perfil RC4 do USF P7 (`schemas/usf/registry.json`, `schemas/usf/canon_v1_rc4/`), documentação, referências visuais, registros canônicos (`architecture-registry.toml`, `config/architecture.json`) e scripts de verificação/operação. |

Referências estruturais: [Mapa da documentação](docs/INDEX.md) · [Arquitetura e limites](docs/ARCHITECTURE.md) · [Estado verificado](docs/STATUS.md) · [Registro de componentes](config/architecture.json) · [Registro canônico cross-repo](architecture-registry.toml) · [Mapa da reorganização](docs/architecture/moves.json).

---

## Início rápido para desenvolvedores

### Pré-requisitos e DevContainer unificado

Para paridade completa de sistema operacional Linux com os runners de CI, abra o repositório no DevContainer oficial ([`.devcontainer/devcontainer.json`](.devcontainer/devcontainer.json)), que já provisiona e valida:

- **Rust `1.100.1`** (`rustfmt`, `clippy`, target `wasm32-unknown-unknown`) — [`rust-toolchain.toml`](rust-toolchain.toml)
- **`uv 0.13.10` + Python `3.12`** (suporte `>=3.11,<3.14`) — [`pyproject.toml`](pyproject.toml)
- **Node.js `24.x` + `pnpm 11.25.0`** — [`package.json`](package.json)
- **Foundry `v1.10.1`** (`forge`, `cast`, `anvil`, `chisel`) com verificação obrigatória de hash `SHA-256` — [`.devcontainer/Dockerfile`](.devcontainer/Dockerfile)

Na criação do contêiner, `.devcontainer/post-create.sh` valida os toolchains, cria `.env` a partir de `.env.example` (quando ausente), sincroniza `uv` e `pnpm` com lockfiles travados e verifica o workspace Cargo.

### Diagnóstico e bootstrap local (fluxo único de entrada)

Na raiz do repositório, execute o diagnóstico *fail-closed* de ambiente e a sincronização travada de `uv`, `pnpm` e `cargo`:

```bash
make doctor
make bootstrap
```

Para executar a validação estática básica, compilação e verificação dos artefatos WASM e adaptadores a partir da raiz:

```bash
python3 scripts/check_architecture.py
cargo check --workspace --locked
cargo test --workspace --locked
pnpm install --frozen-lockfile
pnpm build:apps
pnpm verify:wasm
pnpm build:adapters
pnpm test:adapters
```

> **Nota sobre lockfiles e fronteiras:** há um `Cargo.lock`, um `uv.lock` e um `pnpm-lock.yaml` para o código ativo na raiz. O `plugins/paybox` preserva seu próprio pacote e lockfile congelados. A política de desenvolvimento do runtime rejeita ações protegidas por padrão.

---

## Aplicações locais e provedores

### 1. Arkhe-Intra (aplicação fullstack local)

Implementa as telas de `design/stitch` em [`apps/arkhe-intra/`](apps/arkhe-intra/), com API, SQLite local, sessões, papéis (autoria, revisão e governança), assinaturas `Ed25519`, trilha de auditoria, adaptador Rekor, verificador offline WASM e assistente Ollama opcional.

```bash
pnpm intra:prepare
pnpm dev:intra
```

- **Endereço local:** `http://127.0.0.1:3003`
- **Credenciais locais geradas:** `ops/local/intra/credentials.json` (ignorado pelo Git)
- **Limites:** publicação exige Rekor e chave confiável configurados; o assistente apenas propõe e não assina nem admite.
- **Guias:** [Guia, testes e limites do Intra](apps/arkhe-intra/README.md) · [Revisão visual (UI-REFRESH)](docs/UI-REFRESH.md) · [Registro de credenciais](docs/CREDENTIAL-REGISTRATION.md) · [Bancada de desenvolvimento](docs/INTRA-DEVELOPMENT.md) · [Avaliações em `/avaliacoes`](docs/CAPABILITY-EVALUATION.md) · [Distribuição Windows (ZIP/MSI)](docs/WINDOWS-DISTRIBUTION.md) · [Build Windows](packaging/windows/README.md).

### 2. Arkhe GovTech (aplicação local em `/govtech`)

Fluxo local de processos, revisão assinada, políticas por órgão, parada de emergência, journal do simulador e verificação offline, com banco próprio em `ops/local/govtech`.

```bash
pnpm dev:govtech
```

- **Endereço local:** `http://127.0.0.1:3012/govtech`
- **Documentação:** [Fluxo, contas e limites](docs/GOVTECH-APP.md).

### 3. Runtime persistente (Podman / Docker + PostgreSQL)

Sobe a API autenticada do `arkhe-runtime` (`http://127.0.0.1:8788`) com PostgreSQL persistente, executando os gates de arquitetura e segurança antes da publicação e preservando o volume existente:

```bash
# Usando Podman (padrão do script live_runtime.py)
python3 scripts/live_runtime.py up

# Usando Docker (ou via alvo do Makefile)
python3 scripts/live_runtime.py up --engine docker
make up
```

- **Documentação:** [Operação e autenticação](docs/LIVE-RUNTIME.md) · [Matriz Dev-Prod Parity](docs/LIVE-RUNTIME.md#matriz-dev-prod-parity) · [Admissão de preview Rust (`arkhe-preview`)](docs/PREVIEW-ADMISSION.md) · [Worker e cockpit de preview](docs/PREVIEW-EXECUTION.md).

### 4. Ollama local (provedor de propostas)

Usa o servidor Ollama local com o modelo e digest configurados em [`config/ollama.json`](config/ollama.json) (`north-mini-code-1.0:latest`). Também implementa `LlmAnalyzer` no módulo de bug bounty. Respostas continuam sendo apenas propostas: assinatura, admissão e política permanecem separadas.

```bash
python3 scripts/ollama.py status
python3 scripts/ollama.py chat "Explique o fluxo de evidência do Arkhe."
python3 scripts/ollama.py triage report.json High Triaged
```

- **Documentação:** [Uso e limites do provedor Ollama](integration/arkhe-ollama/README.md).

---

## Verificação por pilha tecnológica

Abaixo estão os principais comandos locais alinhados aos workflows de CI (veja a lista completa em [`AGENTS.md`](AGENTS.md) e no [`Makefile`](Makefile)):

| Pilha | Comandos verificados |
|---|---|
| **Rust (workspace raiz)** | `cargo fmt --all --check` · `cargo check --workspace --locked` · `cargo clippy --workspace --all-targets --locked -- -D warnings` · `cargo test --workspace --locked` |
| **Python (`uv` + guardrails)** | `uv sync --frozen` · `python3 scripts/check_architecture.py` · `python3 scripts/check_pt_br_locale.py` · `python3 scripts/check_docs_i18n_parity.py --mode warn` · `python3 -m unittest discover -s scripts/tests -v` |
| **Node / TypeScript / WASM** | `pnpm install --frozen-lockfile` · `pnpm ensure:wasm` · `pnpm build:apps` · `pnpm build:adapters` · `pnpm test:adapters` · `node scripts/check-pt-br-localization.mjs` |
| **Solidity / Foundry (`AGIEVM` e `AGI-N1`)** | `git submodule update --init --recursive contracts/agievm/lib/openzeppelin-contracts contracts/agievm/lib/forge-std` · `(cd contracts/agievm && forge build --force && forge test -vv)` · `(cd contracts/agi-n1 && forge build --force && forge test -vv --no-match-path "**/fork/*")` |
| **CosmWasm (`contracts/cosmwasm/`)** | `rustup target add wasm32-unknown-unknown` · `cargo check --locked --target wasm32-unknown-unknown -p receipt-anchor` (ver matriz completa em [`AGENTS.md`](AGENTS.md)) |
| **Preflight, USF P7 e pipeline local** | `python3 tools/scripts/guardrail_preflight.py` · `make verify-usf-p7` · `make validate` |

---

## Provas de conceito e documentação de referência

| Tema | Resumo objetivo e limites | Referência |
|---|---|---|
| **Orçamento com prova aritmética** | Produtor e checker separados, integração opt-in ao gate e exemplo offline (fatia de biblioteca, não transporte de produção). | [PROOF-CARRYING-BUDGET.md](docs/PROOF-CARRYING-BUDGET.md) |
| **Auditoria em cinco camadas** | Separa fontes externas verificadas, capacidades locais implementadas e hipóteses abertas sobre AGI. | [Auditoria das cinco camadas](docs/audits/2026-10-22-five-layer-external-and-code-audit.md) |
| **Reconciliação de 118 features e P0** | Mapeia fontes, testes, prioridades, predicados SPDX/AP2 e resultados locais com limites explícitos. | [Backlog](docs/backlog/README.md) · [Predicados formais](docs/FORMAL-PREDICATES.md) · [Resultados locais](docs/evidence/2026-10-22-feature-backlog/RESULTS.md) |
| **Contratos `AGIEVM` e `AGI-N1`** | `ActionGate`, `AgiN1GateFacade`, `SafetyPlane`, `ModelRegistry`, `AegisPolicyRegistry`, exportação determinística de ABIs e harness fork em Arbitrum Sepolia. | [AGIEVM](contracts/agievm/README.md) · [AGI-N1](contracts/agi-n1/README.md) |
| **Evidência governamental sintética (`arkhe-gov`)** | PoC em Rust/WASM que verifica 4 payloads sintéticos e provas MMR com testes negativos; não é verificador CIN/VIO. | [integration/arkhe-gov/README.md](integration/arkhe-gov/README.md) |
| **Detecção causal sintética (Stage 8)** | PoC que admite eventos assinados no WormGraph, gera alerta causal de falhas de login seguidas de sucesso e exporta trilha verificável offline. | [STAGE8-DETECTION.md](docs/STAGE8-DETECTION.md) |
| **Verificação GGUF sintética (Stage 10) e Cosign** | PoC de validação estrutural de GGUF (`SHA-256`/`BLAKE3`, proveniência assinada e inclusão RFC 6962) + adaptador offline Sigstore/Fulcio/Rekor. | [STAGE10-GGUF.md](docs/STAGE10-GGUF.md) · [integrations/cosign/README.md](integrations/cosign/README.md) |
| **Oferta e descoberta de mercado** | Frase de produto, escopo real da demo do Intra, deck com lacunas explícitas e piloto; preço, tração e receita permanecem em aberto. | [docs/mercado/README.md](docs/mercado/README.md) |

---

## Licenciamento e contribuição

- **Licenciamento dual e fronteiras explícitas ([`LICENSING.md`](LICENSING.md)):**
  - Camadas principais (`kernel/`, `governance/`, `verification/`, `evidence/`, `cognition/`, `orchestration/`, `storage/`, `work/`, `barrier/`, `state/`, `probes/`, `p2p/`, `integration/`, `integrations/`, `apps/`, `formal/lean-llm-agi/`): **`Apache-2.0 OR MIT`** ([`LICENSE-APACHE`](LICENSE-APACHE) · [`LICENSE-MIT`](LICENSE-MIT)).
  - Camada `os/` (origem `arkhe-os`): **`AGPL-3.0-only`**; crates permissivos do núcleo não devem depender de crates `AGPL-3.0-only`.
- **Como contribuir:** siga a política de idioma `pt-BR` e o glossário canônico em [`CONTRIBUTING.md`](CONTRIBUTING.md) e os comandos de verificação de CI/guardrails em [`AGENTS.md`](AGENTS.md).
