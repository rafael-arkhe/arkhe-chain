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

## Verificação em Camadas (`packaging`)

Workflow de CI: `.github/workflows/packaging.yml`.

### Portão Rápido de Pull Request (`packaging-lint`, permissões somente leitura)

Em pull requests que alteram `packaging/**`, o CI executa apenas `packaging-lint` (sem publicação Docker nem assinatura Cosign). Para validar localmente o empacotamento Debian e as unidades `systemd`:

```bash
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
src_version="$(dpkg-parsechangelog -l packaging/debian/changelog -S Version | sed 's/-.*//')"
mkdir -p "$tmpdir/arkhe-os-${src_version}/debian/source"
cp Cargo.toml README.md "$tmpdir/arkhe-os-${src_version}/"
cp -r packaging/debian/* "$tmpdir/arkhe-os-${src_version}/debian/"
printf '3.0 (quilt)\n' > "$tmpdir/arkhe-os-${src_version}/debian/source/format"
tar -cJf "$tmpdir/arkhe-os_${src_version}.orig.tar.xz" -C "$tmpdir" --exclude=debian "arkhe-os-${src_version}"
(cd "$tmpdir" && dpkg-source -b "arkhe-os-${src_version}")
lintian --fail-on error "$tmpdir"/*.dsc

for unit in packaging/arkhe-os/etc/systemd/system/*.service; do
  systemd-analyze verify "$unit"
done
```

### Publicação Completa (`main` e `workflow_dispatch`)

Em `push` para `main` e `workflow_dispatch`, o job `docker` constrói, publica e assina as imagens com Cosign além da validação `packaging-lint`.
