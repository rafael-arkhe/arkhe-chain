# Pipeline de Templates Compartilhados e Dicionário `pt-BR`

Este diretório contém a arquitetura compartilhada de localização em **português do Brasil (`pt-BR`)** sincronizada entre os repositórios `arkhe`, `arkhe-chain` e `arkhe-os`.

## Estrutura

```text
i18n/
├── catalogs/
│   ├── common.pt-BR.json         # Termos canônicos compartilhados entre os 3 repositórios
│   └── <dominio>.pt-BR.json      # Catálogos por domínio (chladni, catedral, arkhe-os-mocks, stitch-*)
├── glossary/
│   └── ptbr-glossary.json        # Glossário canônico, termos pt-PT proibidos e regras de acentuação
├── schema/
│   └── catalog.schema.json       # JSON Schema de validação dos catálogos
├── scripts/
│   └── build_i18n.mjs            # CLI determinística (build, --check, --ingest) sem dependências externas
├── templates/
│   ├── base/stitch-shell.html    # Cabeçalho HTML + Tailwind compartilhado
│   ├── themes/*.json             # Presets canônicos de configuração Tailwind
│   └── <dominio>/*.tpl.html      # Templates parametrizados com marcadores {{t "chave"}}
└── manifest.json                 # Mapa de templates, catálogos, saídas HTML e bundles JSON de runtime
```

## Comandos

### 1. Gerar artefatos HTML e bundles JSON (build determinístico)

```bash
node i18n/scripts/build_i18n.mjs
```

### 2. Verificar integridade, glossário e drift (usado em CI)

```bash
node i18n/scripts/build_i18n.mjs --check
```

O modo `--check` falha se detectar:
- Violação de schema em qualquer catálogo `*.pt-BR.json`;
- Termos em português europeu (`Consola`, `Paragem`, `Ecrã`, `Registos`, `Artefactos`, etc.);
- Palavras em português sem acentuação obrigatória;
- Rótulos de UI em inglês proibidos pelo glossário;
- Chaves ausentes ou placeholders `{{...}}` não resolvidos;
- Chaves órfãs em catálogos de template puro;
- Ausência de `lang="pt-BR"` no elemento `<html>`;
- Divergência (drift) entre os arquivos gerados em memória e os artefatos versionados em git.

### 3. Ingestão de nova exportação do Stitch (fluxo da equipe de design)

Quando uma nova tela for exportada diretamente do Stitch como HTML bruto:

```bash
node i18n/scripts/build_i18n.mjs --ingest caminho/para/code.html \
  --domain <dominio> \
  --screen <identificador_da_tela> \
  --output caminho/relativo/final/code.html
```

O comando:
1. Extrai `<head>`, fontes e configuração Tailwind para o template base compartilhado (`stitch-shell.html`) e reaproveita ou cria um preset em `i18n/templates/themes/`;
2. Extrai todos os textos visíveis e atributos traduzíveis (`title`, `placeholder`, `aria-label`, `alt`) para o catálogo `<dominio>.pt-BR.json`, vinculando automaticamente termos canônicos a `common.pt-BR.json`;
3. Salva o template parametrizado em `i18n/templates/<dominio>/<identificador_da_tela>.tpl.html` e registra a entrada em `i18n/manifest.json`;
4. Em seguida, revise os textos extraídos no catálogo `pt-BR` e execute `node i18n/scripts/build_i18n.mjs` e `node i18n/scripts/build_i18n.mjs --check`.
