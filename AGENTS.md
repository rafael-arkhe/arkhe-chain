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

Este repositório consome o hub centralizado de guardrails em `rafael-arkhe/arkhe` por meio do workflow `.github/workflows/guardrail-audit.yml` (job `guardrail-audit`), que valida `.pre-commit-config.yaml`, a fixação por commit SHA de 40 caracteres e as referências de jobs em `AGENTS.md`.

```bash
pip install pre-commit
pre-commit install
pre-commit run --all-files
```

## Verificações Locais de Rust, Python e TypeScript

### Rust (`kernel-and-contracts` e `p2p-acquisition`)

Workflow de CI: jobs `kernel-and-contracts` e `p2p-acquisition` em `.github/workflows/ci.yml`.

```bash
cargo fmt --all --check
cargo check --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo nextest run --workspace --locked
cargo fmt --manifest-path integration/arkhe-p2p/Cargo.toml --check
cargo clippy --manifest-path integration/arkhe-p2p/Cargo.toml --locked --all-targets -- -D warnings
cargo test --manifest-path integration/arkhe-p2p/Cargo.toml --locked
```

### Python

Workflow de CI: job `kernel-and-contracts` em `.github/workflows/ci.yml`.

```bash
python3 -m unittest discover -s scripts/tests -v
python3 scripts/check_architecture.py
python3 scripts/check_pt_br_locale.py
python3 scripts/check_domains.py
```

### TypeScript e Node (`surfaces-and-wasm` e `ptbr-localization`)

Workflow de CI: jobs `surfaces-and-wasm` e `ptbr-localization` em `.github/workflows/ci.yml`.

```bash
pnpm install --frozen-lockfile
pnpm ensure:wasm
pnpm build:adapters
pnpm -r test
node scripts/check-pt-br-localization.mjs
node i18n/scripts/build_i18n.mjs --check
pnpm build:apps
```

## Segurança da Cadeia de Suprimentos em Workflows (`.github/workflows/`)

Toda edição ou criação de workflows do GitHub Actions neste repositório deve seguir as regras obrigatórias abaixo:

- **Fixação por SHA em `uses:`:** Todas as ações externas (`uses:`) devem ser fixadas em um commit SHA completo de 40 caracteres hexadecimais com comentário de versão ao final (por exemplo, `uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4`). Nunca utilize tags mutáveis (`@v4`, `@latest`) ou nomes de branch (`@main`, `@stable`).
- **Verificação de integridade SHA-256 para instaladores e binários:** Não execute scripts remotos via pipe não verificado (`curl ... | sh`) nem compile dependências a partir de `git clone` sem commit SHA fixado. Todo artefato baixado em etapas de shell deve apontar para uma versão ou commit fixado e ter seu resumo `SHA-256` validado com `sha256sum -c -` antes da execução.
- **Privilégio mínimo:** Preserve os blocos `permissions:` restritos e `persist-credentials: false` em etapas de checkout; instale binários auxiliares em `$HOME/.local/bin` (adicionando ao `$GITHUB_PATH`) sem `sudo`.
- **Atualizações automatizadas:** Mantenha `.github/dependabot.yml` configurado para o ecossistema `github-actions` (com agrupamento `groups.github-actions`) para manter os SHAs atualizados com segurança.

Workflow de CI: `.github/workflows/ci-supply-chain-guard.yml` (fixado por SHA em `rafael-arkhe/arkhe/.github/workflows/reusable-ci-supply-chain-guard.yml`).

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

## Detecção Dinâmica de Crates Cargo Afetados (`cargo-affected-changes`)

Os workflows `.github/workflows/arkhe-chain-gate.yml` (jobs `changes` e `arkhe-chain-gate-status`) e `.github/workflows/e02-m3-m20.yml` (jobs `changes` e `e02-m3-m20-gate`) utilizam a ação composta compartilhada `rafael-arkhe/arkhe/.github/actions/cargo-affected-changes` fixada por SHA de commit de 40 caracteres para resolver automaticamente dependências locais transitivas a partir dos manifestos `Cargo.toml`.

Com um clone local de `rafael-arkhe/arkhe` ao lado deste repositório (por exemplo em `../arkhe`), execute localmente na raiz do repositório antes de enviar alterações:

```bash
python3 ../arkhe/.github/actions/cargo-affected-changes/cargo_affected_changes.py \
  --manifest kernel/arkhe-chain/Cargo.toml \
  --extra-path '.github/workflows/arkhe-chain-gate.yml' \
  --base-ref origin/main \
  --head-ref HEAD

python3 ../arkhe/.github/actions/cargo-affected-changes/cargo_affected_changes.py \
  --manifest verification/crates/arkhe-verify-wasm/Cargo.toml \
  --manifest verification/crates/arkhe-verify-core/Cargo.toml \
  --extra-path 'apps/arkhe-intra/**' \
  --extra-path 'verification/vectors/mmr/**' \
  --extra-path 'scripts/build_verifier.py' \
  --extra-path 'scripts/verify_e02_delivery.py' \
  --extra-path 'scripts/e02_*.mjs' \
  --extra-path 'specs/mmr/**' \
  --extra-path '.github/workflows/e02-m3-m20.yml' \
  --base-ref origin/main \
  --head-ref HEAD
```
