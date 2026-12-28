# Arkhe Enterprise — Workspace Corporativo de Evidências (`@arkhe/enterprise`)

Aplicação web em Next.js 15 / React 19 (pacote `@arkhe/enterprise` em [`package.json`](package.json)) dedicada ao workspace corporativo de evidências, perfis/personas, onboarding e conformidade verificável em `pt-BR`.

## O que esta aplicação faz (e seus limites)

- **Propósito:** oferecer um painel corporativo em `http://127.0.0.1:3004` para acompanhamento de evidências, trilhas verificáveis, onboarding assistido e perfis operacionais, reutilizando os pacotes compartilhados `@arkhe/tokens`, `@arkhe/i18n-pt-br` e `@arkhe/ui`.
- **Segurança de superfície (`middleware.ts`):** o [`middleware.ts`](middleware.ts) gera um `nonce` criptográfico por requisição, aplica `Content-Security-Policy` estrita (`script-src 'self' 'nonce-...' 'strict-dynamic' 'wasm-unsafe-eval'`, `object-src 'none'`, `frame-ancestors 'none'`, `base-uri 'none'`), publica `Trusted Types` em modo *report-only* com envio para `/api/csp-report` e define `Cache-Control: no-store` para páginas HTML.
- **Fronteiras de autoridade:** a interface corporativa é uma camada de apresentação e consulta; **não** detém chaves de governança do kernel nem substitui a validação *fail-closed* do runtime Rust ou a verificação offline independente. A rota opcional `/recibos` (avaliação sintética de recibos Pix) só é exibida quando `ARKHE_PIX_RECEIPTS=1`.

## Rotas e estrutura principal

| Caminho | Papel |
| --- | --- |
| [`app/page.tsx`](app/page.tsx) | Painel corporativo principal (`/`). |
| [`app/onboarding/`](app/onboarding/) | Fluxo de onboarding e rascunhos de configuração. |
| [`app/perfis/`](app/perfis/) | Gestão e visualização de perfis/personas operacionais. |
| [`app/recibos/`](app/recibos/) | Avaliação sintética opcional de recibos Pix (`ARKHE_PIX_RECEIPTS=1`). |
| [`app/api/`](app/api/) | Route handlers internos, incluindo `/api/csp-report` e proxy `/api/[...path]`. |
| [`middleware.ts`](middleware.ts) | Geração de nonce, cabeçalhos CSP e política `Trusted Types` (*report-only*). |
| [`tests/`](tests/) e [`e2e/`](e2e/) | Testes unitários/contrato (shell, onboarding, recovery, CSP/XSS), acessibilidade (`axe-core` + Playwright) e E2E. |

## Pré-requisitos e execução local

A aplicação pertence ao workspace `pnpm` na raiz do monorepo (Node `24.x` e `pnpm 11.25.0`). Na raiz do repositório:

```bash
pnpm install --frozen-lockfile
pnpm dev:enterprise
# Equivalente com filtro explícito:
pnpm --filter @arkhe/enterprise dev
```

A aplicação sobe em **`http://127.0.0.1:3004`** (porta `3004`, vinculada apenas a loopback `127.0.0.1`).

Para build e execução em modo de produção local:

```bash
pnpm --filter @arkhe/enterprise build
pnpm --filter @arkhe/enterprise start
```

## Scripts de verificação, acessibilidade e XSS ([`package.json`](package.json))

| Script | Comando a partir da raiz | O que valida |
| --- | --- | --- |
| `dev` | `pnpm --filter @arkhe/enterprise dev` | Servidor Next.js em desenvolvimento (`127.0.0.1:3004`). |
| `build` | `pnpm --filter @arkhe/enterprise build` | Build de produção via `node scripts/build.mjs`. |
| `start` | `pnpm --filter @arkhe/enterprise start` | Servidor Next.js de produção (`127.0.0.1:3004`). |
| `typecheck` | `pnpm --filter @arkhe/enterprise typecheck` | Verificação estrita de tipos (`tsc --noEmit`). |
| `test` | `pnpm --filter @arkhe/enterprise test` | Testes de shell corporativo, onboarding, limites de recuperação e middleware CSP/XSS. |
| `test:a11y` | `pnpm --filter @arkhe/enterprise test:a11y` | Auditoria automatizada de acessibilidade (`tests/enterprise-axe.a11y.test.mjs`). |
| `test:e2e` | `pnpm --filter @arkhe/enterprise test:e2e` | Suíte ponta a ponta Playwright (`playwright.config.ts`). |
| `xss:gate` | `pnpm --filter @arkhe/enterprise xss:gate` | Portão bloqueante de segurança XSS/CSP (`apps/arkhe-intra/scripts/xss-gate.mjs`). |
| `xss:audit` | `pnpm --filter @arkhe/enterprise xss:audit` | Relatório somente-auditoria (`--report-only`) do gate XSS/CSP. |
