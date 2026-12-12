# `@arkhe/ui-tokens`

Tokens visuais compartilhados do ecossistema Arkhe (`arkhe-chain` e `arkhe-os`):

- Espaçamento, raios de borda, tipografia e superfícies claras padronizadas.
- Presets de destaque em modo claro com escopo por superfície (`data-surface="core"`, `data-surface="enterprise"`, `data-surface="govtech"`), preservando a mesma geometria de shell.
- Todos os pares de contraste de destaque atendem ao critério WCAG AA em fundos brancos e cinza-frio claro.

## Uso

```ts
import '@arkhe/ui-tokens/tokens.css';
import { SURFACES, resolveSurfaceFromPathname } from '@arkhe/ui-tokens';
```
