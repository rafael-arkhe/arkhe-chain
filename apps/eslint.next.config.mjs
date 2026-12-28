/**
 * Configuração ESLint compartilhada para os aplicativos Next.js da Arkhe
 * (`arkhe-enterprise`, `arkhe-govtech` e `arkhe-intra`).
 *
 * Recebe o parser TypeScript injetado por cada aplicativo para respeitar o
 * isolamento estrito de `node_modules` do pnpm em instalações filtradas de CI.
 */
export function createNextEslintConfig({ parser }) {
  return [
    {
      ignores: [
        '.next/**',
        'out/**',
        'node_modules/**',
        'public/**',
        'scripts/**',
        'tests/**',
        'e2e/**',
        'test-results/**',
        'playwright-report/**',
        'coverage/**',
        'next-env.d.ts',
      ],
    },
    {
      files: ['**/*.{js,jsx,mjs,cjs,ts,tsx}'],
      languageOptions: {
        parser,
        ecmaVersion: 'latest',
        sourceType: 'module',
        parserOptions: {
          ecmaFeatures: {
            jsx: true,
          },
        },
      },
      rules: {
        'no-console': ['error', { allow: ['warn', 'error'] }],
      },
    },
  ];
}
