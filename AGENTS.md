# AGENTS.md

Diretrizes operacionais e política de idioma (`pt-BR`) para pessoas desenvolvedoras e agentes de código que contribuem neste repositório (`rafael-arkhe/arkhe-os`).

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

Workflow de CI: job `ptbr-localization` em `.github/workflows/ci.yml`.

## Guardrails de `pre-commit` e Auditoria Centralizada

Este repositório consome o hub centralizado de guardrails em `rafael-arkhe/arkhe` por meio do workflow `.github/workflows/guardrail-audit.yml` (job `guardrail-audit`), que valida `.pre-commit-config.yaml`, a fixação por commit SHA de 40 caracteres e as referências de jobs em `AGENTS.md`.

```bash
pip install pre-commit
pre-commit install
pre-commit run --all-files
```

## Verificações Locais de Rust, Python e TypeScript/Node

### Rust (`fmt`, `clippy`, `test`, `check-targets`)

Workflow de CI: jobs `fmt`, `clippy`, `test` e `check-targets` em `.github/workflows/ci.yml` (executados com `RUSTFLAGS="-D warnings"`).

```bash
RUSTFLAGS="-D warnings" cargo fmt --all -- --check
RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTFLAGS="-D warnings" cargo test --workspace --all-features
RUSTFLAGS="-D warnings" cargo check --workspace --all-targets
```

### Python e TypeScript/Node (`ptbr-localization`)

Workflow de CI: job `ptbr-localization` em `.github/workflows/ci.yml`.

```bash
python3 scripts/ci/check_pt_br_locale.py
node i18n/scripts/build_i18n.mjs --check
node scripts/ci/check_ptbr_localization.mjs
node scripts/ci/check_i18n_catalogs.mjs
node scripts/check-pt-br-localization.mjs
```

## Segurança da Cadeia de Suprimentos em Workflows (`.github/workflows/`)

Toda edição ou criação de workflows do GitHub Actions neste repositório deve seguir as regras obrigatórias abaixo:

- **Fixação por SHA em `uses:`:** Todas as ações externas (`uses:`) devem ser fixadas em um commit SHA completo de 40 caracteres hexadecimais com comentário de versão ao final (por exemplo, `uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4`). Nunca utilize tags mutáveis (`@v4`, `@latest`) ou nomes de branch (`@main`, `@stable`).
- **Verificação de integridade SHA-256 para instaladores e binários:** Não execute scripts remotos via pipe não verificado (`curl ... | sh`) nem compile dependências a partir de `git clone` sem commit SHA fixado. Todo artefato baixado em etapas de shell deve apontar para uma versão ou commit fixado e ter seu resumo `SHA-256` validado com `sha256sum -c -` antes da execução.
- **Privilégio mínimo:** Preserve os blocos `permissions:` restritos e `persist-credentials: false` em etapas de checkout; instale binários auxiliares em `$HOME/.local/bin` (adicionando ao `$GITHUB_PATH`) sem `sudo`.
- **Atualizações automatizadas:** Mantenha `.github/dependabot.yml` configurado para o ecossistema `github-actions` para manter os SHAs atualizados com segurança.
