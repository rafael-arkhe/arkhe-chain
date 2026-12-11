# `@arkhe/i18n-pt-br`

Pacote compartilhado, sem dependências de framework, com glossário canônico `pt-BR`, resolvedor de locale com padrão `pt-BR`, interpolador de placeholders `{nome}`, catálogos por domínio e adaptadores leves para React/Next.js, Angular 21 e UIs estáticas.

## Domínios incluídos

- `aegis`: Console Aegis (100% das 2.942 chaves + acesso a workspace hospedado)
- `site`: Portal `arkhe-chain/site`
- `solana`: Painel `arkhe-solana/frontend`
- `preflight`: Verificador canônico `arkhe-chain/apps/preflight`
- `melodic`: Laboratório canônico `arkhe-chain/apps/melodic-lab`
- `e02`: Verificador E02 (`arkhe-intra` em `arkhe-chain` e `arkhe-os`)
- `agi-coder`: Console estático `agi-coder-cli/ui`

## Comandos

```bash
pnpm --filter @arkhe/i18n-pt-br build
pnpm --filter @arkhe/i18n-pt-br validate
pnpm --filter @arkhe/i18n-pt-br test
```
