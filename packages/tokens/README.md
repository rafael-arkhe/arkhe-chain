# `@arkhe/tokens`

Fonte única e canônica de design tokens no formato W3C DTCG para todas as superfícies do ecossistema Arkhe (`@arkhe/ui`, `@arkhe/design-system`, `arkhe-intra`, `arkhe-enterprise`, `arkhe-govtech`, `preflight`, `melodic-lab`, `arkhe-chain/site` e `arkhe-solana/frontend`).

## Arquitetura em Duas Camadas

1. **Camada 1 (`src/dtcg/primitives.tokens.json`)**: primitivos brutos (`--palette-*`), tipografia offline (`Inter Variable` e `IBM Plex Mono`), espaçamento, raios e sombras.
2. **Camada 2 (`src/dtcg/semantic.tokens.json`)**: tokens semânticos de superfícies, texto, bordas, marca, foco e estados para tema escuro (`:root` e `[data-theme="dark"]`) e tema claro (`[data-theme="light"]` e `@media (prefers-color-scheme: light)`).
3. **Presets de superfície (`src/dtcg/surfaces.tokens.json`)**: acentos com escopo `[data-surface="core"]`, `[data-surface="enterprise"]` e `[data-surface="govtech"]`, preservando neutros, texto e estados idênticos.

## Adaptadores Gerados

Execute `pnpm --filter @arkhe/tokens build` para gerar os quatro artefatos sincronizados em `dist/`:

- `@arkhe/tokens/tokens.css`: variáveis CSS padrão para Angular 21 e folhas de estilo comuns.
- `@arkhe/tokens/tailwind-v4.css`: ponte `@theme inline` para Tailwind CSS v4.
- `@arkhe/tokens/tailwind-v3`: preset Tailwind CSS v3 baseado em `var(--arkhe-*)`.
- `@arkhe/tokens`: metadados ESM tipados (`SURFACE_PALETTES`, `THEME_TOKENS`, `TYPOGRAPHY_STACKS`, `resolveSurfaceFromPathname`).

## Verificação

```bash
pnpm --filter @arkhe/tokens check
```
