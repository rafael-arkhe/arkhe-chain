# `@arkhe/offline-web-policy`

Pacote compartilhado do ecossistema Arkhe para garantir zero requisições remotas de fontes, bloqueio de SDKs de telemetria de terceiros e Content-Security-Policy (CSP) offline estrita em todas as superfícies web.

## O que este pacote exporta

1. **Subconjuntos locais de fontes (`@fontsource`) e tokens CSS** (compatíveis com Tailwind CSS v3, Tailwind CSS v4 e CSS puro):
   - `@arkhe/offline-web-policy/fonts/tokens.css` — variáveis CSS `:root` sem diretivas exclusivas de Tailwind.
   - `@arkhe/offline-web-policy/fonts/core.css` — `Inter`, `Plus Jakarta Sans` e `IBM Plex Mono`.
   - `@arkhe/offline-web-policy/fonts/site.css` — `Instrument Sans`, `Syne` e `IBM Plex Mono` (subconjunto exclusivo de `arkhe-chain/site`).
   - `@arkhe/offline-web-policy/fonts/solana.css` — `Inter`, `Space Grotesk` e `JetBrains Mono` (subconjunto exclusivo de `arkhe-solana/frontend`).
   - `@arkhe/offline-web-policy/fonts` — constante `FONT_STACKS` em JS/TS para configurações do Tailwind.

2. **Gerador configurável de CSP offline (`@arkhe/offline-web-policy/csp`)**:
   - `buildOfflineCsp(options?)` — gera cabeçalho HTTP `Content-Security-Policy` com `font-src 'self'` obrigatório e opt-ins explícitos para WASM (`allowWasm`) e origens RPC Solana (`solanaRpcOrigins`).
   - `buildCspMetaTag(options?)` — gera `<meta http-equiv="Content-Security-Policy" ... />` para hospedagem estática (omitindo `frame-ancestors`).
   - `buildVercelSecurityHeaders(options?)` — gera o bloco `headers` para `vercel.json`.

3. **Verificador automatizado e CLI (`arkhe-offline-policy-check`)**:
   - Audita arquivos HTML, CSS, JS/TS, `package.json` e configurações de CSP (`vercel.json`, `index.html` ou string CSP literal).
   - Bloqueia Google Fonts, CDNs de fontes, `<link>`/`<script>` externos e SDKs de telemetria (`@vercel/analytics`, `@vercel/speed-insights`, etc.).

## Uso rápido

```bash
# Verificar aplicação com CSP em index.html (ex.: arkhe-chain/site)
npx arkhe-offline-policy-check --root . --csp-source index.html

# Verificar aplicação com CSP em vercel.json (ex.: arkhe-solana/frontend)
npx arkhe-offline-policy-check --root . --csp-source vercel.json

# Gerar tag <meta> CSP para site estático
npx arkhe-offline-policy-check --print-csp-meta

# Gerar bloco headers para vercel.json com WASM e RPC Solana Devnet
npx arkhe-offline-policy-check --print-vercel-headers \
  --allow-wasm \
  --allow-localhost \
  --solana-rpc https://api.devnet.solana.com \
  --solana-rpc wss://api.devnet.solana.com
```

## Processo de publicação e vendorização em `arkhe-solana/vendor/`

Para evitar divergência de versão entre `arkhe-chain` (fonte canônica) e `arkhe-solana` (consumidor com tarball vendorizado):

1. Atualize a versão em `packages/offline-web-policy/package.json` (Seguindo SemVer).
2. Compile e valide o pacote em `arkhe-chain`:
   ```bash
   node packages/offline-web-policy/scripts/build.mjs
   node --test packages/offline-web-policy/tests/*.test.mjs
   ```
3. Gere o tarball determinístico a partir de `packages/offline-web-policy`:
   ```bash
   cd packages/offline-web-policy
   npm pack --pack-destination /tmp
   ```
4. Copie `arkhe-offline-web-policy-<versao>.tgz` para `arkhe-solana/vendor/`, remova o tarball anterior, atualize a referência `file:../vendor/arkhe-offline-web-policy-<versao>.tgz` em `arkhe-solana/frontend/package.json` e regenere `arkhe-solana/frontend/package-lock.json` via `npm install`.
5. Execute `npm run check:offline-policy && npm run build` em `arkhe-solana/frontend` antes de abrir o pull request.
