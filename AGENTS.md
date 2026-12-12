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

Workflow de CI: job `ptbr-hygiene` em `.github/workflows/ci.yml`.

## Validação de Empacotamento (`.github/workflows/packaging.yml`)

O job `packaging-lint` valida os metadados Debian de `packaging/debian/` com `lintian --fail-on error` e verifica os arquivos de unidade `systemd` em modo estrito (*fail-closed*).

Execute localmente na raiz do repositório (requer `lintian`, `dpkg-dev` e `systemd`):

```bash
set -euo pipefail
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
```

Validação das unidades `systemd`:

```bash
for unit in packaging/arkhe-os/etc/systemd/system/*.service; do
  systemd-analyze verify "$unit"
done
```
