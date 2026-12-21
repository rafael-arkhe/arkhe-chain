# AGENTS.md

Diretrizes operacionais e política de idioma (`pt-BR`) para pessoas desenvolvedoras e agentes de código que contribuem neste repositório (`rafael-arkhe/arkhe-chain`).

## Política de Idioma (`pt-BR`)

Todo novo texto de interface, documentação (`README.md`, `docs/**`), comentários públicos e guias operacionais deve ser redigido em **português do Brasil (`pt-BR`)**, seguindo o glossário canônico publicado em [`rafael-arkhe/arkhe/docs/GLOSSARIO-PT-BR.md`](https://github.com/rafael-arkhe/arkhe/blob/main/docs/GLOSSARIO-PT-BR.md):

- Documentos `.html` devem declarar `<html lang="pt-BR">`.
- Termos e arquivos em português europeu (`pt-PT`, como `ficheiro`, `registo`, `artefacto`, `controlo`, `utilizador`) são bloqueados fora do baseline de dívida conhecida.
- Termos técnicos preservados em inglês (`SHA-256`, `WASM`, `MMR`, `trust root`, nomes de crates Rust, comandos CLI e identificadores de API) são mantidos no original conforme o glossário canônico.
- A dívida histórica conhecida é registrada em `.github/ptbr-baseline.json`. Ao corrigir um arquivo listado, remova a linha correspondente do baseline.

## Verificação Local de Governança `pt-BR`

Workflow de CI: job `ptbr-guard` em `.github/workflows/ptbr-governance.yml` (fixado em `ptbr-guard-v1.3.0`).

## Guardrails de `pre-commit` e Auditoria Centralizada

Este repositório consome o hub centralizado de guardrails em `rafael-arkhe/arkhe` por meio do workflow `.github/workflows/guardrail-audit.yml` (job `guardrail-audit`), que valida `Cargo.toml`, `.pre-commit-config.yaml`, a fixação por commit SHA de 40 caracteres, as referências de jobs em `AGENTS.md` e a paridade entre CI e guardrails locais.

Execute o portão unificado de preflight localmente em um único comando antes de enviar um branch:

```bash
python3 tools/scripts/guardrail_preflight.py
# Ou via hook local do pre-commit:
pre-commit run guardrail-preflight --all-files
```

```bash
pip install pre-commit
pre-commit install
pre-commit run --all-files
```

## Verificações Locais de Rust, Python e TypeScript

### Validação Unificada de Workspaces Cargo (`workspace-metadata-gate`)

Workflow de CI: job `workspace-metadata-gate` em `.github/workflows/ci.yml` (fixado por SHA em `rafael-arkhe/arkhe/.github/workflows/reusable-cargo-workspace-validation.yml`).

Com um clone local de `rafael-arkhe/arkhe` ao lado deste repositório (por exemplo em `../arkhe`), execute localmente na raiz do repositório antes de abrir um pull request:

```bash
python3 ../arkhe/tools/scripts/validate_cargo_workspaces.py --repo-root . --workspace Cargo.toml --locked --check-lockfile
```

### Rust (`kernel-and-contracts` e `p2p-acquisition`)

Workflow de CI: jobs `kernel-and-contracts` e `p2p-acquisition` em `.github/workflows/ci.yml`.

Todos os crates Rust do repositório — incluindo os cinco contratos CosmWasm sob `contracts/cosmwasm/*` (`bn254-groth16-verifier`, `metacognitive-gate`, `proof-scheme-router`, `receipt-anchor` e `xclock-heartbeat-supervisor`) — pertencem ao workspace Cargo unificado na raiz (`Cargo.toml` e `Cargo.lock` único).

```bash
cargo fmt --all --check
cargo check --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo nextest run --workspace --locked
RUSTFLAGS="-Dwarnings -C link-arg=--allow-undefined -C target-cpu=mvp" \
  cargo check --locked --target wasm32-unknown-unknown \
    -p bn254-groth16-verifier \
    -p metacognitive-gate \
    -p proof-scheme-router \
    -p receipt-anchor \
    -p xclock-heartbeat-supervisor
RUSTFLAGS="-Dwarnings -C link-arg=--allow-undefined -C target-cpu=mvp" \
  cargo build --locked --profile wasm-release --target wasm32-unknown-unknown -p receipt-anchor
cargo fmt --manifest-path integration/arkhe-p2p/Cargo.toml --check
cargo clippy --manifest-path integration/arkhe-p2p/Cargo.toml --locked --all-targets -- -D warnings
cargo test --manifest-path integration/arkhe-p2p/Cargo.toml --locked
```

### CosmWasm (`cosmwasm-contracts`)

Workflow de CI: job `cosmwasm-contracts` em `.github/workflows/cosmwasm-contracts.yml` (matriz sobre os cinco contratos em `contracts/cosmwasm/`).

```bash
rustup target add wasm32-unknown-unknown
for dir in \
  contracts/cosmwasm/bn254-groth16-verifier \
  contracts/cosmwasm/metacognitive-gate \
  contracts/cosmwasm/proof-scheme-router \
  contracts/cosmwasm/receipt-anchor \
  contracts/cosmwasm/xclock-heartbeat-supervisor; do
  (
    cd "$dir"
    cargo fmt --check
    cargo clippy --locked --all-targets -- -D warnings
    cargo test --locked
    cargo check --locked --target wasm32-unknown-unknown
  )
done
```

### Python

Workflows de CI: jobs `kernel-and-contracts` e `repo-hygiene` em `.github/workflows/ci.yml`, job `python-ruff` em `.github/workflows/python-ruff.yml` (fixado por SHA em `rafael-arkhe/arkhe/.github/workflows/reusable-python-ruff.yml`, com configuração canônica em `ruff.toml`), job `python-runtime` em `.github/workflows/monorepo-ci.yml`, jobs `humanoid-conformance-unit` e `sign-arkhe-chain-attestations` em `.github/workflows/humanoid-conformance-gate.yml`, job `uv-workspace-and-native` em `.github/workflows/python-monorepo-ci.yml` (sem filtros de caminho, seguro como verificação obrigatória de proteção de branch), jobs `rsi-jax-cpu` e `quadratic-agi-cpsat` em `.github/workflows/python-heavy-ml-ci.yml` (com filtro de caminhos para PRs e agendamento semanal; não marcar como verificação obrigatória de proteção de branch), além de `.github/workflows/architecture-registry-guard.yml`, `.github/workflows/docs-i18n-parity.yml`, `.github/workflows/governance-meta-gate.yml` e `.github/workflows/release-train-gate.yml`. Os hooks `ruff-check` e `ruff-format` em `.pre-commit-config.yaml` validam todos os arquivos `.py` em stage.

```bash
# Suíte unificada do workspace uv (paridade com uv-workspace-and-native)
uv sync --frozen
uv run --frozen --no-sync pytest \
  python/arkhe-native/tests \
  python/arkhe-attestation/tests \
  python/arkhe-validators/tests \
  integrations/arkhe-python-runtime/tests \
  cognition/arkhe-runtime/tests/test_gate_invariants.py \
  cognition/arkhe-runtime/tests/test_lifelong_attestation.py \
  python/packages/causal-topological-blockchain/tests \
  python/packages/catedral-os/tests \
  python/packages/arkhe-rf/tests \
  python/packages/quadratic-agi/tests \
  python/packages/sophia-v5/tests \
  python/packages/q-agi/tests \
  python/packages/cross-verification/tests \
  -m "not very_slow" \
  --import-mode=importlib \
  -v

# Suítes pesadas opcionais (paridade com python-heavy-ml-ci.yml)
uv sync --frozen --extra rsi-jax
JAX_PLATFORMS=cpu uv run --frozen --no-sync pytest \
  python/packages/arkhe-rsi-jax/tests \
  python/packages/arkhe-rsi-jax/test_*.py \
  --import-mode=importlib \
  -v

uv sync --frozen --extra cpsat
uv run --frozen --no-sync pytest \
  python/packages/quadratic-agi/tests \
  python/packages/cross-verification/tests \
  -m "not very_slow" \
  --import-mode=importlib \
  -v

pip install ruff==0.17.6
ruff check .
ruff format --check .
pre-commit validate-config
pre-commit run ruff-check --files <caminho.py>
python3 -m unittest discover -s scripts/tests -v
python3 tools/scripts/guardrail_preflight.py
python3 scripts/check_cargo_manifests.py
python3 scripts/check_cargo_workspace_ci_coverage.py
python3 scripts/check_rust_workspaces.py
python3 scripts/check_single_workspace.py --repo-root .
python3 scripts/check_architecture.py
python3 scripts/check_telemetry_deps.py
python3 scripts/check_ci_ignored_tests.py
python3 scripts/check_binary_hardening.py --cargo-config .cargo/config.toml --profile rust-stable
python3 scripts/check_sensitive_port_exposure.py
python3 scripts/check_sql_migrations_zero_downtime.py
python3 tools/scripts/check_repo_hygiene.py
python3 scripts/check_evm_artifacts.py
python3 scripts/check_feature_backlog.py
python3 scripts/check_pt_br_locale.py
python3 scripts/check_domains.py
python3 scripts/check_docs_i18n_parity.py --mode warn
python3 scripts/check_formal_lockfile.py
python3 scripts/check_python_undefined_names.py
python3 scripts/check_architecture_registry.py --repo rafael-arkhe/arkhe-chain
python3 scripts/check_release_gates.py --check
python3 scripts/check_binary_hardening.py --cargo-config .cargo/config.toml --profile rust-stable
python3 scripts/check_sensitive_port_exposure.py
python3 scripts/check_sql_migrations_zero_downtime.py

# Build local do wheel PyO3 arkhe-native e execução dos testes do runtime cognitivo e conformidade humanoide
python3 -m pip install maturin pytest numpy blake3 cryptography
maturin build --release --manifest-path python/arkhe-native/Cargo.toml --out /tmp/arkhe-wheels
python3 -m pip install /tmp/arkhe-wheels/arkhe_native-*.whl -e "python/arkhe-attestation[solidity]" -e cognition/arkhe-runtime
python3 -m pytest cognition/arkhe-runtime/tests --ignore=cognition/arkhe-runtime/tests/test_agi_n1_copilot.py -v
python3 -B -m unittest discover -s tests -p "test_humanoid_conformance_gate.py" -v
```

### TypeScript e Node (`surfaces-and-wasm`, `ptbr-localization`, `preflight-a11y` e `js-lint`)

Workflows de CI: jobs `surfaces-and-wasm` e `ptbr-localization` em `.github/workflows/ci.yml`, job `build-and-test` em `.github/workflows/preflight-a11y.yml` e jobs `site-biome`, `melodic-lab-ng-lint`, `preflight-ng-lint`, `enterprise-typecheck`, `enterprise-a11y`, `govtech-typecheck`, `intra-typecheck` e `paybox-typecheck` em `.github/workflows/js-lint.yml` (fixado por SHA em `rafael-arkhe/arkhe/.github/workflows/reusable-js-lint.yml`).

- `site/` utiliza **Biome** (`biome check --error-on-warnings .` e `biome format .`).
- `apps/melodic-lab` e `apps/preflight` mantêm **Angular ESLint (`ng lint`)**, preservando as regras de acessibilidade de template (`@angular-eslint/template/*` e `arkhe-a11y/no-unpaired-outline-none`).
- `apps/arkhe-enterprise`, `apps/arkhe-govtech`, `apps/arkhe-intra` e `plugins/paybox` executam verificação estrita de tipos (`tsc --noEmit`).

```bash
pnpm install --frozen-lockfile
pnpm ensure:wasm
pnpm build:adapters
pnpm -r test
node scripts/check-pt-br-localization.mjs
pnpm --filter @arkhe/melodic-lab run lint
pnpm --filter @arkhe/preflight-ui run lint
pnpm build:apps
pnpm --filter @arkhe/enterprise run typecheck
pnpm --filter @arkhe/govtech run typecheck
pnpm --filter @arkhe/intra run typecheck
node packages/i18n-kit/bin/arkhe-i18n.mjs --check

# Lint e formatação padronizados (paridade com .github/workflows/js-lint.yml)
npm --prefix site run lint
npm --prefix site run format:check
pnpm --filter @arkhe/melodic-lab lint
pnpm --filter @arkhe/preflight-ui lint
pnpm --filter @arkhe/enterprise typecheck
pnpm --filter @arkhe/govtech typecheck
pnpm --filter @arkhe/intra typecheck
pnpm --dir plugins/paybox run typecheck
pnpm --dir p2p run lint
```

### Solidity e Foundry (`forge fmt --check` e `solhint`)

Workflows de CI: `.github/workflows/agievm-contracts.yml` (jobs `agievm-foundry` e `agievm-downstream-quadratic-agi`, que executa `scripts/check_agievm_abi_drift.py --canonical-manifest` e as suítes Python de `agievm_verifier` e `agievm-client` em `rafael-arkhe/quadratic-agi` contra o PR candidato), `.github/workflows/agi-n1-stage0.yml` (job `agi-n1-foundry`), `.github/workflows/bridge-contracts.yml` (job `bridge-contracts-foundry`), `.github/workflows/evm-anchors.yml` (jobs `afir-anchor-evm` e `quasar-anchor`), `.github/workflows/arkhe-rbb-contracts.yml` (job `arkhe-rbb-foundry`) e `.github/workflows/reusable-foundry-ci.yml` (job `foundry-ci`), delegando para `rafael-arkhe/arkhe/.github/workflows/reusable-foundry-lint-and-test.yml` fixado por SHA de commit, além de `.github/workflows/p2p-zk-contracts.yml` (job `foundry-contracts`) para `contracts/p2p`.

Os 7 projetos Foundry com `.solhint.json` canônico (`contracts/agievm`, `contracts/agi-n1`, `contracts/bridges`, `contracts/p2p`, `integration/arkhe-rbb/contracts`, `integrations/quasar-anchor` e `integrations/afir-anchor-evm`) executam `forge fmt --check`, `solhint --max-warnings 0`, `forge build` e `forge test`:

```bash
for dir in contracts/agievm contracts/agi-n1 contracts/bridges contracts/p2p integration/arkhe-rbb/contracts integrations/quasar-anchor integrations/afir-anchor-evm; do
  (cd "$dir" && forge fmt --check && npx --yes solhint@6.2.5 --max-warnings 0 "src/**/*.sol" "contracts/**/*.sol" "*.sol" "test/**/*.sol" "script/**/*.sol")
done
```

Para formatar automaticamente arquivos Solidity com drift antes de abrir um pull request, execute `forge fmt` no diretório do projeto Foundry correspondente.

## Segurança da Cadeia de Suprimentos em Workflows (`.github/workflows/`)

Toda edição ou criação de workflows do GitHub Actions neste repositório deve seguir as regras obrigatórias abaixo:

- **Fixação por SHA em `uses:`:** Todas as ações externas (`uses:`) devem ser fixadas em um commit SHA completo de 40 caracteres hexadecimais com comentário de versão ao final (por exemplo, `uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4`). Nunca utilize tags mutáveis (`@v4`, `@latest`) ou nomes de branch (`@main`, `@stable`).
- **Verificação de integridade SHA-256 para instaladores e binários:** Não execute scripts remotos via pipe não verificado (`curl ... | sh`) nem compile dependências a partir de `git clone` sem commit SHA fixado. Todo artefato baixado em etapas de shell deve apontar para uma versão ou commit fixado e ter seu resumo `SHA-256` validado com `sha256sum -c -` antes da execução.
- **Privilégio mínimo:** Preserve os blocos `permissions:` restritos e `persist-credentials: false` em etapas de checkout; instale binários auxiliares em `$HOME/.local/bin` (adicionando ao `$GITHUB_PATH`) sem `sudo`.
- **Atualizações automatizadas:** Mantenha `.github/dependabot.yml` configurado para o ecossistema `github-actions` (com agrupamento `groups.github-actions`) para manter os SHAs atualizados com segurança.

Workflow de CI: `.github/workflows/ci-supply-chain-guard.yml` (fixado por SHA em `rafael-arkhe/arkhe/.github/workflows/reusable-ci-supply-chain-guard.yml`) e job `workflow-permissions-audit` em `.github/workflows/ci.yml`.

Execute localmente na raiz do repositório para auditar permissões mínimas em `.github/workflows/` sem depender de repositórios externos:

```bash
python3 scripts/check_workflow_permissions.py
python3 -m unittest scripts/tests/test_check_workflow_permissions.py -v
```

Com um clone local de `rafael-arkhe/arkhe` ao lado deste repositório (por exemplo em `../arkhe`), execute localmente na raiz do repositório antes de abrir um pull request:

```bash
python3 ../arkhe/tools/scripts/ci_supply_chain_guard.py --repo-root .
zizmor --offline .github/workflows
```

## Verificação em Camadas (`arkhe-chain-gate`)

Workflow de CI: `.github/workflows/arkhe-chain-gate.yml`.

### Portões Rápidos de Pull Request (bloqueantes)

Antes de abrir um pull request que altere `arkhe-chain`, execute os portões determinísticos rápidos (`c1-quick`, `c2-quick` e `c3-audit-bundle`):

```bash
cargo test --locked -p arkhe-chain --test c1_reorg -- --nocapture
cargo test --locked -p arkhe-chain --test c2_canonical_vote -- --nocapture
cargo test --locked -p arkhe-chain --test audit_bundle -- --nocapture
cargo test --locked -p arkhe-chain --test rekor_fixture -- --nocapture
```

### Suíte Completa Agendada / `main` (`chain-suite`)

A suíte completa em modelo de thread única (`chain-suite`) executa de forma estrita (sem `continue-on-error`) em `push` para `main`, `schedule` noturno e `workflow_dispatch`, preservando o log `arkhe-chain-gate.log`:

```bash
cargo test --locked -p arkhe-chain -- --test-threads=1
```

## Validação Local de Workflows e Filtros de Caminhos Cargo (`.github/workflows/**`)

Workflow de CI: `.github/workflows/workflow-lint.yml` (job `workflow-lint`, fixado por SHA em `rafael-arkhe/arkhe/.github/workflows/reusable-workflow-guard.yml`).

Com um clone local de `rafael-arkhe/arkhe` ao lado deste repositório (por exemplo em `../arkhe`), execute localmente na raiz do repositório após alterar `.github/workflows/**` ou `**/Cargo.toml`:

```bash
python3 ../arkhe/tools/scripts/validate_workflows.py --repo-root . --baseline .github/workflow-lint-baseline.json
```

## Contrato Unificado de Release-Train e Promoção para Staging

Os workflows de release, assinatura Windows, atestação MSI e promoção para staging seguem um contrato único de privilégio mínimo:

- **Assinatura e atestação Windows reutilizável (`.github/workflows/reusable-windows-build-and-sign.yml`, job `build-and-sign-windows`):** executa em `windows-latest` dentro do GitHub Environment `windows-release`, rejeita execução em `pull_request`, solicita apenas `contents: read`, `id-token: write` e `attestations: write`, normaliza tags com o prefixo `^(arkhe-verify-|intra-)?v` e exporta `version` e `artifact_name` (`arkhe-windows-x64-<version>`).
- **Publicação de release Windows (`.github/workflows/windows-release.yml`, jobs `build-and-sign-windows` e `publish-release`):** delega build e assinatura para `reusable-windows-build-and-sign.yml` e só executa `publish-release` (via `reusable-release-publish.yml`) quando `(github.event_name == 'push' && startsWith(github.ref, 'refs/tags/')) || inputs.publish_release == true`.
- **Portão agregador do release-train (`.github/workflows/release-train-gate.yml`, job `windows-release`):** chama `reusable-windows-build-and-sign.yml` diretamente com `contents: read`, `id-token: write` e `attestations: write` (sem `contents: write`) para validar assinatura Authenticode e atestação Cosign OIDC sem publicar releases.
- **Preview MSI não assinado em `main` (`.github/workflows/windows-msi.yml`, job `windows-msi`):** publica o artefato `arkhe-windows-msi-unsigned-preview-${{ github.run_attempt }}`.
- **Promoção automatizada para staging por digest imutável (`.github/workflows/arkhe-verify-release.yml`, job `promote-staging`, e `.github/workflows/staging-promotion.yml`, job `promote-and-probe-staging`):** após `verify-published-release` em tags `arkhe-verify-v*`, `arkhe-verify-release.yml` chama `staging-promotion.yml` via `workflow_call` passando `needs.docker-image.outputs.oci_image_name` e `needs.docker-image.outputs.oci_image_digest`. As sondas negativas (`staging_admission_probe.py`) exigem três referências distintas fixadas por digest e leem `vars.ARKHE_STAGING_UNSIGNED_PROBE_IMAGE` e `vars.ARKHE_STAGING_UNAUTHORIZED_PROBE_IMAGE` (com falha fechada se ausentes, aceitando sobrescritas opcionais via inputs).

### Validação Local dos Workflows de Release e Guardrails

Com `rafael-arkhe/arkhe` clonado em `../arkhe`, execute na raiz de `arkhe-chain`:

```bash
python3 ../arkhe/tools/scripts/validate_workflows.py --repo-root . --require-actionlint --baseline .github/workflow-lint-baseline.json --repository-name rafael-arkhe/arkhe-chain
python3 ../arkhe/tools/scripts/workflow_permissions_guard.py --repo-root . --repository-name rafael-arkhe/arkhe-chain
python3 ../arkhe/tools/scripts/ci_supply_chain_guard.py --repo-root . --repository-name rafael-arkhe/arkhe-chain
python3 ../arkhe/tools/scripts/audit_guardrails.py --repo-root . --repository-name rafael-arkhe/arkhe-chain --validate-precommit true --enforce-sha-pins true --validate-agents-jobs true
zizmor --offline .github/workflows
python3 -m unittest packaging/windows/tests/test_release_pipeline.py ops/multicloud/tests/test_admission_policy.py -v
```
