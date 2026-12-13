# Página inicial arkhe-chain (GitHub Pages)

Site estático de apresentação para [arkhe-chain](https://github.com/rafael-arkhe/arkhe-chain).

## Stack

- Vite + React 19 + TypeScript
- Tailwind CSS v4 (`@tailwindcss/vite`)
- Micro-interações com [Motion](https://motion.dev/)

## Componentes Amicro

Pretendíamos executar `npx shadcn@latest add @amicro/<name>`. O registro Amicro retornou **HTTP 429** durante a configuração, portanto quatro padrões vivem em `src/components/amicro/` como **equivalentes MIT embutidos** alinhados à documentação do [Amicro](https://amicro.dev/) (botão magnético com mola, revelação com desfoque, pontos pulsantes, barras de status mono). Substitua por cópias via CLI quando o registro estiver acessível:

```bash
npx shadcn@latest add @amicro/magnetic-button @amicro/blur-reveal @amicro/pulse-dots
```

## Desenvolvimento local

```bash
npm install
npm run dev
```

Pré-visualize com o mesmo caminho base do GitHub Pages:

```bash
npm run build
npm run preview
```

Abra `http://localhost:4173/arkhe-chain/`.

## GitHub Pages

Workflow: [`.github/workflows/pages.yml`](../.github/workflows/pages.yml).

1. No repositório: **Settings → Pages → Build and deployment → Source: GitHub Actions**.
2. Push para `main` executa o workflow; o artefato é a saída `dist/` do Vite.

**URL publicada (site de projeto):** `https://rafael-arkhe.github.io/arkhe-chain/`

`vite.config.ts` define `base: '/arkhe-chain/'` para esse layout.

## Texto e alegações

O texto do site está em `pt-BR` (via `@arkhe/i18n-pt-br`) e acompanha o README da crate / registro de gates. Ele **não** reivindica homologação; A3/A4 permanecem PENDENTES.
