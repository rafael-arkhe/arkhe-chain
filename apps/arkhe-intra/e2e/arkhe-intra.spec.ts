import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test, expect, type Page } from '@playwright/test';
import { loadFixture, loginAs, privateKeyPath } from './helpers.mjs';

interface FixtureHandle {
  origin: string;
  govtechOrigin: string;
  dataDir: string;
  trustPath: string;
}

const screenshotDir = process.env.ARKHE_E2E_SCREENSHOT_DIR || '';

async function maybeCapture(page: Page, filename: string) {
  if (!screenshotDir) return;
  mkdirSync(screenshotDir, { recursive: true });
  await page.screenshot({ path: join(screenshotDir, filename), fullPage: true });
}

test.describe('Arkhe-Intra E2E workflows', () => {
  test('login, document creation, 3-role Ed25519 signing, audit trail, and offline WASM verification', async ({ browser, browserName }) => {
    const fixture = loadFixture() as FixtureHandle;
    const authorContext = await browser.newContext({ baseURL: fixture.origin });
    const authorPage = await authorContext.newPage();

    // 1. Author logs in and creates a synthetic document.
    await loginAs(authorPage, 'author');
    await authorPage.goto(`${fixture.origin}/documentos/novo`);
    await authorPage.locator('input[name="title"]').fill(`Política Sintética E2E Playwright ${browserName} ${Date.now()}`);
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
    await authorPage.locator('input[name="privateKey"]').setInputFiles(privateKeyPath('author'));
    await authorPage.locator('form.signing input[type="checkbox"]').check();
    await authorPage.getByRole('button', { name: /Assinar e enviar à revisão/i }).click();
    await expect(authorPage.getByText(/Assinatura validada/i)).toBeVisible();
    await expect(authorPage.getByText('1 de 3 etapas')).toBeVisible();
    await authorContext.close();

    // 3. Reviewer logs in and signs independent review.
    const reviewerContext = await browser.newContext({ baseURL: fixture.origin });
    const reviewerPage = await reviewerContext.newPage();
    await loginAs(reviewerPage, 'reviewer');
    await reviewerPage.goto(`${fixture.origin}/documentos/${docId}`);
    await reviewerPage.locator('input[name="privateKey"]').setInputFiles(privateKeyPath('reviewer'));
    await reviewerPage.locator('form.signing input[type="checkbox"]').check();
    await reviewerPage.getByRole('button', { name: /Assinar revisão/i }).click();
    await expect(reviewerPage.getByText(/Assinatura validada/i)).toBeVisible();
    await expect(reviewerPage.getByText('2 de 3 etapas')).toBeVisible();
    await reviewerContext.close();

    // 4. Owner logs in, signs approval, inspects audit trail, and exports evidence.
    const ownerContext = await browser.newContext({ baseURL: fixture.origin });
    const ownerPage = await ownerContext.newPage();
    await loginAs(ownerPage, 'owner');
    await ownerPage.goto(`${fixture.origin}/documentos/${docId}`);
    await ownerPage.locator('input[name="privateKey"]').setInputFiles(privateKeyPath('owner'));
    await ownerPage.locator('form.signing input[type="checkbox"]').check();
    await ownerPage.getByRole('button', { name: /Assinar aprovação/i }).click();
    await expect(ownerPage.getByText(/Assinatura validada/i)).toBeVisible();
    await expect(ownerPage.getByText('3 de 3 etapas')).toBeVisible();
    await maybeCapture(ownerPage, 'e2e-document-approved.png');

    // Verify audit trail shows intact local BLAKE3 chain and all 4 lifecycle events.
    await ownerPage.goto(`${fixture.origin}/auditoria`);
    await expect(ownerPage.getByRole('heading', { name: /Trilha de auditoria/i })).toBeVisible();
    await expect(ownerPage.locator('.badge.pass', { hasText: 'Cadeia local' })).toBeVisible();
    await expect(ownerPage.getByText('Minuta criada').first()).toBeVisible();
    await expect(ownerPage.getByText('Enviado à revisão').first()).toBeVisible();
    await expect(ownerPage.getByText('Revisão assinada').first()).toBeVisible();
    await expect(ownerPage.getByText('Aprovação assinada').first()).toBeVisible();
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

  test('draft autosave, template insertion, and reload recovery across NewDocument and DocumentDetail', async ({ browser }) => {
    const fixture = loadFixture() as FixtureHandle;
    const authorContext = await browser.newContext({ baseURL: fixture.origin });
    const authorPage = await authorContext.newPage();

    // 1. Author logs in and opens /documentos/novo.
    await loginAs(authorPage, 'author');
    await authorPage.goto(`${fixture.origin}/documentos/novo`);

    // 2. Insert a starter template on an empty form and verify fields populate.
    await authorPage.getByRole('button', { name: 'Jurídico & Compliance' }).click();
    await expect(authorPage.locator('input[name="title"]')).toHaveValue(
      'Política de Uso de Inteligência Artificial',
    );
    await expect(authorPage.locator('select[name="department"]')).toHaveValue('Jurídico & Compliance');
    await expect(authorPage.locator('textarea[name="body"]')).toContainText('1. Objetivo');

    // 3. Edit draft text and confirm replacing non-empty text prompts before overwriting.
    const customTitle = `Política de IA Autosave ${Date.now()}`;
    await authorPage.locator('input[name="title"]').fill(customTitle);
    await authorPage.locator('textarea[name="body"]').fill(
      '1. Objetivo\nConteúdo personalizado antes do reload para validar persistência local.',
    );
    await expect(authorPage.getByText(/Rascunho salvo localmente às/i)).toBeVisible();

    await authorPage.getByRole('button', { name: 'Tecnologia' }).click();
    await expect(authorPage.getByText(/Substituir o texto atual pelo modelo/i)).toBeVisible();
    await authorPage.getByRole('button', { name: 'Cancelar' }).click();
    await expect(authorPage.locator('input[name="title"]')).toHaveValue(customTitle);

    // 4. Reload /documentos/novo (accepting beforeunload guard) and verify recovery banner + state.
    let beforeUnloadFired = false;
    authorPage.once('dialog', async dialog => {
      if (dialog.type() === 'beforeunload') beforeUnloadFired = true;
      await dialog.accept();
    });
    await authorPage.reload();
    expect(beforeUnloadFired).toBe(true);

    await expect(authorPage.getByText(/Rascunho local recuperado/i)).toBeVisible();
    await expect(authorPage.locator('input[name="title"]')).toHaveValue(customTitle);
    await expect(authorPage.locator('textarea[name="body"]')).toContainText(
      'Conteúdo personalizado antes do reload',
    );
    await maybeCapture(authorPage, 'e2e-new-document-draft-recovery.png');

    // 5. Submit draft and verify localStorage key for new draft is cleared.
    await authorPage.getByRole('button', { name: /Salvar rascunho/i }).click();
    await authorPage.waitForURL(/\/documentos\/[0-9a-f-]+$/);
    const docUrl = authorPage.url();
    const docId = docUrl.split('/').at(-1)!;
    expect(docId).toBeTruthy();

    const remainingNewDraft = await authorPage.evaluate(() =>
      window.localStorage.getItem('arkhe-intra:draft:new'),
    );
    expect(remainingNewDraft).toBeNull();

    // 6. On DocumentDetail, open inline editor, edit text, wait for autosave, and reload.
    await authorPage.locator('details.edit-section summary').click();
    const editedBody = '1. Objetivo\nRevisão local em andamento que deve sobreviver ao recarregamento.';
    await authorPage.locator('details.edit-section textarea[name="body"]').fill(editedBody);
    await expect(authorPage.locator('details.edit-section').getByText(/Rascunho salvo localmente às/i)).toBeVisible();

    let detailBeforeUnloadFired = false;
    authorPage.once('dialog', async dialog => {
      if (dialog.type() === 'beforeunload') detailBeforeUnloadFired = true;
      await dialog.accept();
    });
    await authorPage.reload();
    expect(detailBeforeUnloadFired).toBe(true);

    // 7. Verify revision-scoped recovery Notice banner and restored text.
    await expect(authorPage.getByText(/Rascunho local da revisão 1 recuperado/i)).toBeVisible();
    await expect(authorPage.locator('details.edit-section textarea[name="body"]')).toHaveValue(editedBody);
    await maybeCapture(authorPage, 'e2e-document-detail-draft-recovery.png');

    // 8. Save revision and verify revision-scoped draft key is cleared.
    await authorPage.getByRole('button', { name: /Salvar revisão/i }).click();
    await expect(authorPage.getByText(/Nova revisão salva/i)).toBeVisible();
    const remainingRev1Draft = await authorPage.evaluate(
      id => window.localStorage.getItem(`arkhe-intra:draft:doc:${id}:rev:1`),
      docId,
    );
    expect(remainingRev1Draft).toBeNull();

    await authorContext.close();
  });
});
