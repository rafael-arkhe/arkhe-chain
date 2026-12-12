# AGENTS.md

Diretrizes operacionais e política de idioma (`pt-BR`) para pessoas desenvolvedoras e agentes de código que contribuem neste repositório (`rafael-arkhe/arkhe-chain`).

## Política de Idioma (`pt-BR`)

Todo novo texto de interface, documentação (`README.md`, `docs/**`), comentários públicos e guias operacionais deve ser redigido em **português do Brasil (`pt-BR`)**, seguindo o glossário canônico publicado em [`rafael-arkhe/arkhe/docs/GLOSSARIO-PT-BR.md`](https://github.com/rafael-arkhe/arkhe/blob/main/docs/GLOSSARIO-PT-BR.md):

- Documentos `.html` devem declarar `<html lang="pt-BR">`.
- Termos e arquivos em português europeu (`pt-PT`, como `ficheiro`, `registo`, `artefacto`, `controlo`, `utilizador`) são bloqueados fora do baseline de dívida conhecida.
- Termos técnicos preservados em inglês (`SHA-256`, `WASM`, `MMR`, `trust root`, nomes de crates Rust, comandos CLI e identificadores de API) são mantidos no original conforme o glossário canônico.
- A dívida histórica conhecida é registrada em `.github/ptbr-hygiene-expected.txt`. Ao corrigir um arquivo listado, remova a linha correspondente do baseline.

## Verificação Local de Higiene `pt-BR`

Antes de abrir um pull request, execute na raiz do repositório:

```bash
python3 tools/scripts/check_ptbr_hygiene.py
```

Workflow de CI: jobs `ptbr-hygiene` e `ptbr-localization` em `.github/workflows/ci.yml`.

```bash
python3 scripts/check_pt_br_locale.py
node i18n/scripts/build_i18n.mjs --check
node scripts/check_ptbr_localization.mjs
```

## Guardrails de `pre-commit`

Este repositório utiliza [`pre-commit`](https://pre-commit.com/) configurado em `.pre-commit-config.yaml` e validado pelo job `pre-commit-validate` em `.github/workflows/ci.yml`.

```bash
pip install pre-commit
pre-commit install
pre-commit run --all-files
pre-commit validate-config
```

## Comandos Locais de Lint, Formatação e Testes (Paridade com `.github/workflows/ci.yml`)

### Rust — Workspace Raiz (`kernel-and-contracts` e `ai-security`)

```bash
cargo fmt --all -- --check
cargo check --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo nextest run --workspace --locked
cargo test -p arkhe-rag --test adversarial --locked
cargo test -p arkhe-ollama --test client --locked
```

### Rust — Workspace P2P (`p2p-acquisition`)

```bash
cargo fmt --manifest-path integration/arkhe-p2p/Cargo.toml --check
cargo clippy --manifest-path integration/arkhe-p2p/Cargo.toml --locked --all-targets -- -D warnings
cargo test --manifest-path integration/arkhe-p2p/Cargo.toml --locked
```

### Python — Scripts e Conformidade (`kernel-and-contracts` e `ai-security`)

```bash
python3 -m unittest discover -s scripts/tests -v
python3 scripts/check_architecture.py
python3 scripts/check_feature_backlog.py
python3 scripts/check_pt_br_locale.py
python3 verification/scripts/verify-vectors.py
python3 scripts/check_domains.py
python3 scripts/cognition_conformance.py
python3 scripts/check_ai_release.py
```

### TypeScript / Node (`surfaces-and-wasm`, `playwright-e2e` e `ptbr-localization`)

```bash
pnpm install --frozen-lockfile
pnpm ensure:wasm
pnpm build:adapters
pnpm -r test
node scripts/check-pt-br-localization.mjs
pnpm build:apps
pnpm build:intra
pnpm --filter @arkhe/intra exec playwright test
(cd apps/chladni-dashboard && node --test tests/http.test.mjs tests/protocol.test.mjs)
```
