# Pipeline de Templates Compartilhados e Dicionário `pt-BR`

Este diretório contém os catálogos, templates e manifesto de localização em **português do Brasil (`pt-BR`)** processados pelo pacote compartilhado `@arkhe/i18n-kit` v2.0.0 (`packages/i18n-kit/`).

## Estrutura

```text
i18n/
├── catalogs/
│   ├── common.pt-BR.json         # Termos canônicos compartilhados (Schema v2.0.0)
│   └── <dominio>.pt-BR.json      # Catálogos por domínio (chladni, stitch-*)
├── templates/
│   ├── base/stitch-shell.html    # Cabeçalho HTML + Tailwind compartilhado
│   ├── themes/*.json             # Presets canônicos de configuração Tailwind
│   └── <dominio>/*.tpl.html      # Templates parametrizados com marcadores {{t "chave"}}
└── manifest.json                 # Mapa de templates, catálogos, saídas HTML e diretórios de descoberta Stitch
```

O motor AST (`parse5`), o glossário canônico (`ptbr-glossary.json`), o JSON Schema v2.0.0 (`catalog.schema.json`) e o validador linguístico baseado em dicionários (`dictionary-pt` / `dictionary-en`) são mantidos em fonte única em `packages/i18n-kit/`.

## Comandos

> **Pré-requisito:** `@arkhe/i18n-kit` é mantido como pacote npm isolado (`!packages/i18n-kit` em `pnpm-workspace.yaml`). Antes de executar qualquer comando abaixo ou os scripts raiz `i18n:*`, instale suas dependências com `npm ci --prefix packages/i18n-kit`.

### 1. Gerar artefatos HTML e bundles JSON (build determinístico)

```bash
node packages/i18n-kit/bin/arkhe-i18n.mjs build
```

### 2. Verificar integridade, glossário, descoberta Stitch e drift (usado em CI)

```bash
node packages/i18n-kit/bin/arkhe-i18n.mjs --check
```

O modo `--check` falha se detectar:
- Violação do Schema v2.0.0 em qualquer catálogo `*.pt-BR.json`;
- Termos em português europeu (`descarregar`, `sob gestão`, `consola`, `paragem`, `ecrã`, `registos`, `artefactos`, etc.);
- Traduções literais proibidas (`Zero-Copiar` em vez de `Zero-Copy`);
- Textos de interface ou `page_title` em inglês fora de chaves tipadas como `kind: "code"`;
- Palavras em português sem acentuação obrigatória;
- Telas Stitch (`code.html`) em `stitchDiscoveryDirs` não registradas em `i18n/manifest.json`;
- Chaves ausentes, órfãs ou placeholders `{{...}}` não resolvidos;
- Ausência de `lang="pt-BR"` no elemento `<html>`;
- Divergência (drift) entre os arquivos gerados em memória e os artefatos versionados em git.

### 3. Migrar catálogos v1.0.0 para Schema v2.0.0 (`keyMeta`)

```bash
node packages/i18n-kit/bin/arkhe-i18n.mjs migrate --write
```

### 4. Ingestão de nova exportação do Stitch (fluxo da equipe de design)

```bash
node packages/i18n-kit/bin/arkhe-i18n.mjs --ingest caminho/para/code.html \
  --domain <dominio> \
  --screen <identificador_da_tela> \
  --output caminho/relativo/final/code.html
```
