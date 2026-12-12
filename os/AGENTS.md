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

## Verificação em Camadas (`packaging`)

Workflow de CI: `.github/workflows/packaging.yml`.

### Portão Rápido de Pull Request (`packaging-lint`, permissões somente leitura)

Em pull requests que alteram `packaging/**`, o CI executa apenas `packaging-lint` (sem publicação Docker nem assinatura Cosign). Para validar localmente o empacotamento Debian e as unidades `systemd`:

```bash
pkg_name=$(dpkg-parsechangelog -l packaging/debian/changelog -S Source)
pkg_ver=$(dpkg-parsechangelog -l packaging/debian/changelog -S Version)
upstream_ver="${pkg_ver%-*}"
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
mkdir -p "$tmpdir/${pkg_name}-${upstream_ver}/debian/source"
cp README.md Cargo.toml "$tmpdir/${pkg_name}-${upstream_ver}/"
tar -cJf "$tmpdir/${pkg_name}_${upstream_ver}.orig.tar.xz" -C "$tmpdir" "${pkg_name}-${upstream_ver}"
cp -r packaging/debian/. "$tmpdir/${pkg_name}-${upstream_ver}/debian/"
printf '3.0 (quilt)\n' > "$tmpdir/${pkg_name}-${upstream_ver}/debian/source/format"
chmod +x "$tmpdir/${pkg_name}-${upstream_ver}/debian/rules"
(cd "$tmpdir" && dpkg-source -b "${pkg_name}-${upstream_ver}")
lintian --fail-on error "$tmpdir/${pkg_name}"_*.dsc

for unit in packaging/arkhe-os/etc/systemd/system/*.service; do
  systemd-analyze verify "$unit"
done
```

### Publicação Completa (`main` e `workflow_dispatch`)

Em `push` para `main` e `workflow_dispatch`, o job `docker` constrói, publica e assina as imagens com Cosign além da validação `packaging-lint`.
