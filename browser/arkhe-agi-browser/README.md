# Arkhe AGI Browser (`browser/arkhe-agi-browser`)

Runtime fail-closed em Node.js ESM puro (zero dependências externas — exclusivamente APIs nativas `node:crypto`, `node:test`, `node:assert/strict`) para a Camada de Confiança (*Trust Layer*, `AB-M19..M28`), separação Documentação-para-Enforcement (`CTRL-BASE-001`), manifestos WebExtensions MV3/Firefox e Trust Monitor UI (`CTRL-I08`).

## Especificações Normativas

- [`specs/arkhe-agi-browser/ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1.md`](../../specs/arkhe-agi-browser/ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1.md)
- [`specs/arkhe-agi-browser/CTRL-BASE-001.md`](../../specs/arkhe-agi-browser/CTRL-BASE-001.md)

## Fronteira de Não-Duplicação

Este diretório pertence canonicamente a `rafael-arkhe/arkhe-chain` (registrado em `architecture-registry.toml` sob `[repositories.arkhe-chain]`) e **não duplica nem substitui** `projects/arkhe-computer/` em `rafael-arkhe/arkhe` (portal web SPA e APIs serverless de `arkhe.computer`).

## Execução dos Testes

### Testes Unitários e de Contrato em Node Puro (sem Playwright)

```bash
node --test browser/arkhe-agi-browser/tests/*.test.mjs
```

### Harness E2E em Navegador Real (Playwright: Chromium MV3 + Firefox Gecko)

Requer Playwright instalado no workspace (`pnpm install --frozen-lockfile`) e emite recibo JSON assinado em Ed25519 com a matriz executável `AB-AC01..AB-AC25`:

```bash
ARKHE_HARNESS_BROWSERS=chromium,firefox \
ARKHE_HARNESS_RECEIPT_OUT=/tmp/arkhe-webext-receipt.json \
node --test browser/arkhe-agi-browser/tests/playwright_webext_harness.playwright.mjs
```
