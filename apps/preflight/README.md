# Arkhe Preflight (`@arkhe/preflight-ui`)

O **Arkhe Preflight** é a aplicação web em Angular deste monorepo responsável pela etapa de verificação prévia (*preflight*) de proveniência criptográfica de áudio. Em termos simples, ela funciona como um painel de conferência antes da publicação ou auditoria: ajuda a inspecionar manifestos C2PA, provas de inclusão em *Merkle Mountain Range* (MMR), vínculos de política de confiança e calibração estatística de forma legível no navegador.

> **Escopo no monorepo:** pacote privado `@arkhe/preflight-ui` definido em [`package.json`](package.json), integrado aos pacotes internos de localização (`@arkhe/i18n-pt-br`), acessibilidade (`@arkhe/preflight-a11y`) e política offline (`@arkhe/offline-web-policy`).

## Pré-requisitos e configuração

- **Node.js** e **pnpm** instalados na raiz do monorepo (`pnpm install --frozen-lockfile`).
- Para configurar variáveis de ambiente opcionais em desenvolvimento local, utilize [`apps/preflight/.env.example`](.env.example) como referência (copiando-o localmente sem versionar segredos).

## Comandos principais

Execute os scripts a partir da raiz do repositório usando o filtro do workspace `pnpm`:

- **Servidor de desenvolvimento local** (`http://127.0.0.1:3000`):
  ```bash
  pnpm --filter @arkhe/preflight-ui dev
  ```
- **Build de produção**:
  ```bash
  pnpm --filter @arkhe/preflight-ui build
  ```
- **Verificação de tipos TypeScript/Angular**:
  ```bash
  pnpm --filter @arkhe/preflight-ui typecheck
  ```
- **Testes unitários da interface**:
  ```bash
  pnpm --filter @arkhe/preflight-ui test
  ```
- **Testes da camada de API**:
  ```bash
  pnpm --filter @arkhe/preflight-ui test:api
  ```
- **Portão de segurança XSS / Trusted Types**:
  ```bash
  pnpm --filter @arkhe/preflight-ui xss:gate
  ```
- **Verificação da política offline**:
  ```bash
  pnpm --filter @arkhe/preflight-ui check:offline-policy
  ```
