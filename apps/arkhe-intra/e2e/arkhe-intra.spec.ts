import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test, expect, type Page } from '@playwright/test';
import { startIsolatedIntraServer } from './helpers/fixture.mjs';

interface RoleCredential {
  email: string;
  password: string;
  privateKeyPath: string;
}

interface FixtureHandle {
  origin: string;
  govtechOrigin: string;
  dataDir: string;
  trustPath: string;
  credentials: Record<'author' | 'reviewer' | 'owner', RoleCredential>;
  stop: () => Promise<void>;
}

const screenshotDir = process.env.ARKHE_E2E_SCREENSHOT_DIR || '';

async function maybeCapture(page: Page, filename: string) {
  if (!screenshotDir) return;
  mkdirSync(screenshotDir, { recursive: true });
  await page.screenshot({ path: join(screenshotDir, filename), fullPage: true });
}

async function loginAs(
  page: Page,
  origin: string,
  cred: RoleCredential,
  nextPath?: string,
  govtechOrigin?: string,
) {
  const url = nextPath ? `${origin}/login?next=${encodeURIComponent(nextPath)}` : `${origin}/login`;
  await page.goto(url);
  await page.locator('input[name="email"]').fill(cred.email);
  await page.locator('input[name="password"]').fill(cred.password);
  await page.getByRole('button', { name: /Acessar ambiente/i }).click();
  if (nextPath && (nextPath === '/govtech' || nextPath.startsWith('/govtech/'))) {
    const expectedOrigin = govtechOrigin || 'http://127.0.0.1:3012';
    const expectedPath = nextPath.slice('/govtech'.length) || '/';
    await page.waitForURL((targetUrl) => targetUrl.origin === expectedOrigin && targetUrl.pathname === expectedPath);
  } else if (nextPath) {
    await page.waitForURL(new RegExp(`${nextPath.replace('/', '\\/')}$`));
  } else {
    await page.waitForURL(`${origin}/`);
  }
}

test.describe('Arkhe-Intra E2E workflows', () => {
  let fixture: FixtureHandle;

  test.beforeAll(async () => {
    fixture = await startIsolatedIntraServer() as FixtureHandle;
  });

  test.afterAll(async () => {
    await fixture?.stop();
  });

  test('login, document creation, 3-role Ed25519 signing, audit trail, and offline WASM verification', async ({ browser }) => {
    const authorContext = await browser.newContext();
    const authorPage = await authorContext.newPage();

    // 1. Author logs in and creates a synthetic document.
    await loginAs(authorPage, fixture.origin, fixture.credentials.author);
    await authorPage.goto(`${fixture.origin}/documentos/novo`);
    await authorPage.locator('input[name="title"]').fill('Política Sintética E2E Playwright');
    await authorPage.locator('select[name="department"]').selectOption('Governança');
    await authorPage.locator('textarea[name="body"]').fill(
      'Minuta sintética gerada pelo teste E2E automatizado. Sem credenciais reais ou escrita Rekor.',
    );
    await authorPage.getByRole('button', { name: /Salvar rascunho/i }).click();
    await authorPage.waitForURL(/\/documentos\/[0-9a-f-]+$/);

    const docUrl = authorPage.url();
    const docId = docUrl.split('/').at(-1)!;
    expect(docId).toBeTruthy();

    // 2. Author signs and submits for review with Ed25519 private key in browser.
    await authorPage.locator('input[name="privateKey"]').setInputFiles(fixture.credentials.author.privateKeyPath);
    await authorPage.locator('form.signing input[type="checkbox"]').check();
    await authorPage.getByRole('button', { name: /Assinar e enviar à revisão/i }).click();
    await expect(authorPage.getByText(/Assinatura validada/i)).toBeVisible();
    await expect(authorPage.getByText('1 de 3 etapas')).toBeVisible();
    await authorContext.close();

    // 3. Reviewer logs in and signs independent review.
    const reviewerContext = await browser.newContext();
    const reviewerPage = await reviewerContext.newPage();
    await loginAs(reviewerPage, fixture.origin, fixture.credentials.reviewer);
    await reviewerPage.goto(`${fixture.origin}/documentos/${docId}`);
    await reviewerPage.locator('input[name="privateKey"]').setInputFiles(fixture.credentials.reviewer.privateKeyPath);
    await reviewerPage.locator('form.signing input[type="checkbox"]').check();
    await reviewerPage.getByRole('button', { name: /Assinar revisão/i }).click();
    await expect(reviewerPage.getByText(/Assinatura validada/i)).toBeVisible();
    await expect(reviewerPage.getByText('2 de 3 etapas')).toBeVisible();
    await reviewerContext.close();

    // 4. Owner logs in, signs approval, inspects audit trail, and exports evidence.
    const ownerContext = await browser.newContext();
    const ownerPage = await ownerContext.newPage();
    await loginAs(ownerPage, fixture.origin, fixture.credentials.owner);
    await ownerPage.goto(`${fixture.origin}/documentos/${docId}`);
    await ownerPage.locator('input[name="privateKey"]').setInputFiles(fixture.credentials.owner.privateKeyPath);
    await ownerPage.locator('form.signing input[type="checkbox"]').check();
    await ownerPage.getByRole('button', { name: /Assinar aprovação/i }).click();
    await expect(ownerPage.getByText(/Assinatura validada/i)).toBeVisible();
    await expect(ownerPage.getByText('3 de 3 etapas')).toBeVisible();
    await maybeCapture(ownerPage, 'e2e-document-approved.png');

    // Verify audit trail shows intact local BLAKE3 chain and all 4 lifecycle events.
    await ownerPage.goto(`${fixture.origin}/auditoria`);
    await expect(ownerPage.getByRole('heading', { name: /Trilha de auditoria/i })).toBeVisible();
    await expect(ownerPage.locator('.badge.pass', { hasText: 'Cadeia local' })).toBeVisible();
    await expect(ownerPage.getByText('Minuta criada')).toBeVisible();
    await expect(ownerPage.getByText('Enviado à revisão')).toBeVisible();
    await expect(ownerPage.getByText('Revisão assinada')).toBeVisible();
    await expect(ownerPage.getByText('Aprovação assinada')).toBeVisible();
    await maybeCapture(ownerPage, 'e2e-audit-trail.png');

    // Export evidence JSON and verify in standalone offline WASM verifier.
    const exportRes = await ownerPage.request.get(`${fixture.origin}/api/documents/${docId}/export`);
    expect(exportRes.status()).toBe(200);
    const evidencePath = join(fixture.dataDir, `evidence-${docId}.json`);
    writeFileSync(evidencePath, await exportRes.text(), 'utf8');

    await ownerPage.goto(`${fixture.origin}/offline/index.html`);
    await ownerPage.locator('#evidence').setInputFiles(evidencePath);
    await ownerPage.locator('#trust').setInputFiles(fixture.trustPath);
    await ownerPage.locator('#verify').click();

    await expect(ownerPage.locator('#result')).toBeVisible();
    const checksText = await ownerPage.locator('#checks').innerText();
    expect(checksText).toContain('Integridade BLAKE3');
    expect(checksText).toContain('PASS');
    expect(checksText).toContain('Ancoragem Rekor');
    expect(checksText).toContain('INCONCLUSIVE');
    const details = JSON.parse((await ownerPage.locator('#details').textContent()) || '{}');
    expect(details.integrity).toBe('PASS');
    expect(details.state).toBe('PASS');
    expect(details.signatures).toBe('PASS');
    expect(details.anchor).toBe('INCONCLUSIVE');
    await maybeCapture(ownerPage, 'e2e-offline-verifier.png');

    await ownerContext.close();
  });
});
