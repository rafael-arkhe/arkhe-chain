import { defineConfig, devices } from '@playwright/test';

export const ENTERPRISE_EXPECTED_ROUTES = [
  '/',
  '/perfis',
  '/onboarding',
  '/rota-inexistente',
] as const;

export type EnterpriseExpectedRoute = (typeof ENTERPRISE_EXPECTED_ROUTES)[number];

const port = Number(process.env.ARKHE_ENTERPRISE_E2E_PORT || 3104);
const baseURL = `http://127.0.0.1:${port}`;
const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || undefined;

process.env.ARKHE_ENTERPRISE_E2E_PORT = String(port);

export default defineConfig({
  testDir: './e2e',
  testMatch: /.*\.spec\.(mjs|ts)$/,
  fullyParallel: false,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  workers: 1,
  timeout: 60_000,
  expect: {
    timeout: 15_000,
  },
  reporter: [
    ['list'],
    ['html', { open: 'never', outputFolder: 'playwright-report' }],
  ],
  outputDir: 'test-results',
  use: {
    baseURL,
    trace: process.env.CI ? 'retain-on-failure' : 'on-first-retry',
    screenshot: 'only-on-failure',
    video: 'off',
    locale: 'pt-BR',
    viewport: { width: 1280, height: 800 },
  },
  projects: [
    {
      name: 'chromium',
      use: {
        ...devices['Desktop Chrome'],
        launchOptions: executablePath
          ? { executablePath, args: ['--no-sandbox'] }
          : undefined,
      },
    },
    {
      name: 'firefox',
      use: { ...devices['Desktop Firefox'] },
    },
    {
      name: 'webkit',
      use: { ...devices['Desktop Safari'] },
    },
  ],
  webServer: {
    command: `node ./node_modules/next/dist/bin/next start --hostname 127.0.0.1 --port ${port}`,
    url: `${baseURL}/api/health`,
    reuseExistingServer: !process.env.CI && process.env.ARKHE_E2E_REUSE === '1',
    timeout: 120_000,
    env: {
      ...process.env,
      NEXT_TELEMETRY_DISABLED: '1',
    },
  },
});
