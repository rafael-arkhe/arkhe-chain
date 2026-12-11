import { defineConfig, devices } from '@playwright/test';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const port = Number(process.env.ARKHE_E2E_PORT || 3103);
const baseURL = `http://127.0.0.1:${port}`;
const fixtureFile = process.env.ARKHE_E2E_FIXTURE_FILE || resolve(__dirname, '.e2e-fixture.json');

process.env.ARKHE_E2E_FIXTURE_FILE = fixtureFile;
process.env.ARKHE_E2E_PORT = String(port);

export default defineConfig({
  testDir: './e2e',
  testMatch: /.*\.spec\.mjs$/,
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  timeout: 45_000,
  expect: {
    timeout: 15_000,
  },
  reporter: [
    ['list'],
    ['html', { outputFolder: 'playwright-report', open: 'never' }],
  ],
  use: {
    baseURL,
    trace: process.env.CI ? 'retain-on-failure' : 'on-first-retry',
    screenshot: 'only-on-failure',
    locale: 'pt-BR',
    viewport: { width: 1280, height: 800 },
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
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
    command: `node e2e/server.mjs`,
    url: `${baseURL}/api/health`,
    reuseExistingServer: !process.env.CI && process.env.ARKHE_E2E_REUSE === '1',
    timeout: 120_000,
    env: {
      ...process.env,
      ARKHE_E2E_PORT: String(port),
      ARKHE_E2E_FIXTURE_FILE: fixtureFile,
    },
  },
});
