import { defineConfig, devices } from '@playwright/test';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const port = Number(process.env.ARKHE_E2E_PORT || 3103);
const baseURL = `http://127.0.0.1:${port}`;
const fixtureFile = process.env.ARKHE_E2E_FIXTURE_FILE || resolve(__dirname, '.e2e-fixture.json');
const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || undefined;
const pixReceipts = process.env.ARKHE_PIX_RECEIPTS ?? '1';

process.env.ARKHE_E2E_FIXTURE_FILE = fixtureFile;
process.env.ARKHE_E2E_PORT = String(port);
process.env.ARKHE_PIX_RECEIPTS = pixReceipts;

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
    command: 'node e2e/server.mjs',
    url: `${baseURL}/api/health`,
    reuseExistingServer: !process.env.CI && process.env.ARKHE_E2E_REUSE === '1',
    timeout: 120_000,
    env: {
      ...process.env,
      ARKHE_E2E_PORT: String(port),
      ARKHE_E2E_FIXTURE_FILE: fixtureFile,
      ARKHE_PIX_RECEIPTS: pixReceipts,
    },
  },
});
