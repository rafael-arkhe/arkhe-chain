# `@arkhe/i18n-kit`

Pacote compartilhado versionado (`2.0.0`) que centraliza o pipeline de internacionalização `pt-BR` do ecossistema Arkhe (`arkhe`, `arkhe-chain` e `arkhe-os`).

## Recursos

- **Parser HTML5 AST (`parse5`)**: extração de texto visível e ingestão de templates Stitch preservando integralmente estilos, fontes e classes Tailwind, separando automaticamente texto de UI de blocos `<code>`, `<pre>`, `<kbd>`, `<samp>` e `<svg>`.
- **Schema de catálogo `2.0.0`**: suporte opcional a `keyMeta` (`kind: "ui" | "code"`) para distinguir chaves de código/CLI dos textos de interface sem falsos positivos.
- **Validação linguística NLP (`nspell` + `dictionary-pt` + `dictionary-en`)**: bloqueia termos `pt-PT` (`descarregar`, `sob gestão`, `ecrã`, `ficheiro`, etc.), traduções literais proibidas (`Zero-Copiar`) e frases em inglês em chaves `ui` e `page_title`, respeitando rigorosamente `preservedTechnicalTerms`.
- **Descoberta automática de telas Stitch**: verifica diretórios configurados em `stitchDiscoveryDirs` no `i18n/manifest.json` e falha o CI com o caminho exato de qualquer `code.html` não registrado.
- **Migração automática (`migrate`)**: converte catálogos `1.0.0` para `2.0.0` inferindo `keyMeta` via AST dos templates.

## Instalação

`@arkhe/i18n-kit` é um pacote npm isolado com seu próprio `packages/i18n-kit/package-lock.json` e é excluído do workspace pnpm raiz (`!packages/i18n-kit` em `pnpm-workspace.yaml`).

Antes de executar os scripts raiz `i18n:*` (`pnpm run i18n:build`, `pnpm run i18n:check`, `pnpm run i18n:migrate` ou `pnpm run i18n:test`) ou invocar a CLI diretamente, instale as dependências do pacote com:

```bash
npm ci --prefix packages/i18n-kit
```

## Uso da CLI

```bash
# Construir HTMLs e bundles JSON a partir dos catálogos e templates
arkhe-i18n build --repo-root .

# Validar schema, glossário, NLP pt-BR, cobertura de telas Stitch e zero drift (CI)
arkhe-i18n check --repo-root .

# Ingerir nova tela Stitch HTML
arkhe-i18n ingest caminho/para/code.html --domain stitch-os --screen minha_tela --repo-root .

# Migrar catálogos v1.0.0 para v2.0.0
arkhe-i18n migrate --write --repo-root .
```
