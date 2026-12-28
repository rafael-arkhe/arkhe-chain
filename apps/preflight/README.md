# Arkhe Preflight — Verificador de Proveniência (`@arkhe/preflight-ui`)

Aplicação web local (Angular 21 + SSR Express) para verificação prévia (*preflight*) de proveniência criptográfica de áudio e evidências. Em termos práticos, atua como painel de conferência antes da publicação ou auditoria, reunindo inspeção de manifestos **C2PA**, provas de inclusão em **MMR** (*Merkle Mountain Range*), ancoragem opcional em **Solana**, vínculo a política de confiança (*trust policy*) e calibração estatística de Clopper-Pearson (veja [`metadata.json`](metadata.json) e [`package.json`](package.json)).

## O que esta aplicação faz (e o que não faz)

- **Escopo:** pacote privado `@arkhe/preflight-ui` integrado aos pacotes internos de localização (`@arkhe/i18n-pt-br`), acessibilidade (`@arkhe/preflight-a11y`) e política offline (`@arkhe/offline-web-policy`). Atua como interface de pré-verificação e inspeção local em `http://127.0.0.1:3000` (porta registrada em [`config/ports.json`](../../config/ports.json)), com servidor SSR em [`src/server.ts`](src/server.ts) restrito a loopback (`127.0.0.1`, `localhost`, `::1`) e métricas Prometheus em `/metrics`.
- **Fronteiras de autoridade:** o Preflight **não** possui autoridade de admissão no kernel, **não** assina decisões de governança e **não** substitui o verificador independente do núcleo (`arkhe-verify-core`). Toda verificação segue postura *fail-closed*: ausência de evidência válida ou host não autorizado resulta em recusa.
- **Variáveis de ambiente opcionais:** consulte [`.env.example`](.env.example) para configuração local de variáveis opcionais (copiando-o localmente sem versionar segredos, como `GEMINI_API_KEY`, quando o fluxo opcional de análise estiver habilitado, e `ARKHE_SOLANA_RPC_ALLOWLIST` / `ARKHE_CSP_REPORT_DB_PATH` no servidor SSR).

## Pré-requisitos e execução local

A aplicação pertence ao workspace `pnpm` da raiz do monorepo (Node `24.x` e `pnpm 11.25.0`). Na raiz do repositório:

```bash
pnpm install --frozen-lockfile
pnpm dev:preflight
# ou diretamente pelo filtro do workspace:
# pnpm --filter @arkhe/preflight-ui dev
```

O servidor local sobe em **`http://127.0.0.1:3000`**.

Para compilar e servir o bundle SSR localmente:

```bash
pnpm --filter @arkhe/preflight-ui build
pnpm --filter @arkhe/preflight-ui serve:ssr:app
```

## Endpoints locais do servidor SSR ([`src/server.ts`](src/server.ts))

- `GET /metrics` — métricas Prometheus do processo `arkhe-preflight`.
- `GET /api/health` — saúde do servidor local.
- `POST /api/verify` e `POST /api/preflight` — verificação e execução do fluxo de preflight.
- `GET /api/c2pa/status` e `POST /api/c2pa/inspect` — status e inspeção de manifestos C2PA.
- `POST /api/solana/rpc` — proxy restrito à allowlist `ARKHE_SOLANA_RPC_ALLOWLIST`.
- `POST /api/csp-report` — coleta local de relatórios CSP.

## Scripts de verificação e qualidade

Todos os comandos abaixo refletem [`package.json`](package.json) e os workflows de CI (`preflight-ng-lint`, `preflight-a11y`):

```bash
# Verificação de tipos e lint Angular (incluindo regras de acessibilidade de template)
pnpm --filter @arkhe/preflight-ui typecheck
pnpm --filter @arkhe/preflight-ui lint

# Build de produção e suítes de testes
pnpm --filter @arkhe/preflight-ui build
pnpm --filter @arkhe/preflight-ui test
pnpm --filter @arkhe/preflight-ui test:api
pnpm --filter @arkhe/preflight-ui test:e2e:tt

# Portões de XSS, política offline e telemetria CSP
pnpm --filter @arkhe/preflight-ui xss:gate
pnpm --filter @arkhe/preflight-ui check:offline-policy
```
