import { test, expect } from '@playwright/test';
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { loadFixture, loginAs, privateKeyPath } from './helpers.mjs';

test.describe('Arkhe GovTech approval and simulator flow', () => {
  test('creates proposal, submits, signs review in browser with Web Crypto Ed25519, and executes in simulator', async ({ page, browserName }) => {
    const pageErrors = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    const uniqueRef = `E2E-${browserName.toUpperCase()}-${Date.now().toString().slice(-6)}`;
    const title = `Equipamentos laboratório ${browserName}`;
    const sourceDigest = createHash('sha256').update(`synthetic-source-${uniqueRef}`).digest('hex');

    // 1. Author logs in and creates + submits a GovTech proposal
    await loginAs(page, 'author');
    await expect(page.locator('.gov-app')).toBeVisible();

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await page.screenshot({ path: '/tmp/e2e-govtech-overview.png', fullPage: true });
    }

    await page.getByRole('button', { name: /Novo processo/i }).first().click();
    await page.locator('input[name="title"]').fill(title);
    await page.locator('input[name="reference"]').fill(uniqueRef);
    await page.locator('textarea[name="body"]').fill(
      'Justificativa sintética para validação cross-browser do fluxo GovTech.',
    );
    await page.locator('.gov-item-edit input').nth(0).fill('Microscópio sintético');
    await page.locator('.gov-item-edit input').nth(1).fill('250,00');
    await page.locator('input[pattern="[a-f0-9]{64}"]').fill(sourceDigest);
    await page.getByRole('button', { name: /Registrar rascunho/i }).click();

    await expect(page.locator('.gov-detail-title')).toContainText(title);
    await page.getByRole('button', { name: /Enviar para revisão/i }).click();
    await expect(page.locator('.gov-message')).toContainText(/Enviado para revisão/i);

    // 2. Reviewer logs in, opens the proposal, and signs approval using Web Crypto Ed25519
    await loginAs(page, 'reviewer');
    await expect(page.locator('.gov-app')).toBeVisible();
    await page.getByRole('button', { name: 'Processos', exact: true }).click();
    await page.getByRole('button', { name: title }).first().click();
    await expect(page.locator('.gov-detail-title')).toContainText(title);

    await page.getByRole('button', { name: /Revisar e assinar/i }).click();
    const dialog = page.locator('dialog.gov-modal');
    await expect(dialog).toBeVisible();
    await dialog.locator('input[type="file"]').setInputFiles(privateKeyPath('reviewer'));
    await dialog.getByRole('button', { name: /Assinar aprovação/i }).click();
    await expect(page.locator('.gov-message')).toContainText(/Revisão assinada/i);

    // 3. Owner logs in, opens the proposal, and executes in simulator
    await loginAs(page, 'owner');
    await expect(page.locator('.gov-app')).toBeVisible();
    await page.getByRole('button', { name: 'Processos', exact: true }).click();
    await page.getByRole('button', { name: title }).first().click();
    await expect(page.locator('.gov-detail-title')).toContainText(title);

    await page.getByRole('button', { name: /Executar no simulador/i }).click();
    const confirmDialog = page.locator('dialog.gov-modal');
    await expect(confirmDialog).toBeVisible();
    await confirmDialog.getByRole('button', { name: /Confirmar/i }).click();

    await expect(page.locator('.gov-proof', { hasText: /Recibo do simulador persistido/i })).toBeVisible();

    // Verify Evidence tab shows chain integrity and local journal entry
    await page.getByRole('button', { name: 'Evidências', exact: true }).click();
    await expect(page.locator('.gov-app')).toContainText(/Cadeia íntegra/i);
    await expect(page.locator('.gov-journal').first()).toBeVisible();

    expect(pageErrors, `Uncaught page errors: ${pageErrors.join('; ')}`).toEqual([]);
  });

  test('uploads source document, signs review with Ed25519, and verifies exported bundle in-app and offline', async ({ browser, browserName }) => {
    const { origin, dataDir } = loadFixture();
    const uniqueRef = `PROC-E2E-${browserName.toUpperCase()}-${Date.now().toString().slice(-6)}`;
    const title = `Aquisição Sintética E2E ${browserName}`;

    // 1. Author creates a structured proposal with uploaded source file
    const authorContext = await browser.newContext();
    const authorPage = await authorContext.newPage();
    await loginAs(authorPage, 'author');
    await expect(authorPage.locator('.gov-app')).toBeVisible();
    await authorPage.getByRole('button', { name: /Novo processo/i }).first().click();

    await authorPage.locator('input[name="title"]').fill(title);
    await authorPage.locator('input[name="reference"]').fill(uniqueRef);
    await authorPage.locator('textarea[name="body"]').fill(
      'Proposta sintética de validação E2E sem efeitos externos ou despacho estatal.',
    );

    await authorPage.locator('label:has-text("Descrição 1") input').fill('Insumo laboratorial sintético');
    await authorPage.locator('label:has-text("Valor (R$)") input').fill('150,00');

    const sourcePath = join(dataDir, `govtech-source-${browserName}.txt`);
    writeFileSync(sourcePath, `fonte-sintetica-e2e-govtech-${uniqueRef}`, 'utf8');
    await authorPage.locator('input[aria-label="Documento-fonte"]').setInputFiles(sourcePath);

    // Wait for browser SHA-256 digest to populate before submitting
    const shaInput = authorPage.locator('label:has-text("SHA-256 da fonte") input');
    await expect(shaInput).toHaveValue(/^[a-f0-9]{64}$/);

    await authorPage.getByRole('button', { name: /Registrar rascunho/i }).click();
    await expect(authorPage.getByText(/Rascunho registrado/i)).toBeVisible();

    // Submit proposal for independent review
    await authorPage.getByRole('button', { name: /Enviar para revisão/i }).click();
    await expect(authorPage.getByText(/Enviado para revisão independente/i)).toBeVisible();
    await authorContext.close();

    // 2. Reviewer signs approval with Ed25519 key and verifies exported bundle
    const reviewerContext = await browser.newContext();
    const reviewerPage = await reviewerContext.newPage();
    await loginAs(reviewerPage, 'reviewer');
    await expect(reviewerPage.locator('.gov-app')).toBeVisible();

    await reviewerPage.getByRole('button', { name: 'Processos', exact: true }).click();
    await reviewerPage.getByRole('button', { name: title, exact: true }).first().click();
    await reviewerPage.getByRole('button', { name: /Revisar e assinar/i }).click();

    const modal = reviewerPage.locator('dialog.gov-modal');
    await expect(modal).toBeVisible();
    await modal.locator('input[type="file"]').setInputFiles(privateKeyPath('reviewer'));
    await modal.getByRole('button', { name: /Assinar aprovação/i }).click();
    await expect(reviewerPage.getByText(/Revisão assinada e autorização local registradas/i)).toBeVisible();

    // Fetch exported GovTech evidence bundle and checkpoint
    const stateRes = await reviewerPage.request.get(`${origin}/api/govtech`);
    expect(stateRes.status()).toBe(200);
    const govState = await stateRes.json();
    const createdCase = govState.cases.find((item) => item.reference === uniqueRef);
    expect(createdCase).toBeTruthy();

    const exportRes = await reviewerPage.request.get(`${origin}/api/govtech/cases/${createdCase.id}/export`);
    expect(exportRes.status()).toBe(200);
    const bundleText = await exportRes.text();
    const bundleJson = JSON.parse(bundleText);
    const bundlePath = join(dataDir, `govtech-bundle-${createdCase.id}.json`);
    writeFileSync(bundlePath, bundleText, 'utf8');

    // Verify inside "Verificar pacote" tab
    await reviewerPage.getByRole('button', { name: /Verificar pacote/i }).click();
    await reviewerPage.locator('input[aria-label="Selecionar pacote de evidências"]').setInputFiles(bundlePath);
    await reviewerPage.locator('input[placeholder="64 caracteres hexadecimais"]').fill(bundleJson.checkpoint);
    await reviewerPage.getByRole('button', { name: /Verificar integridade e assinatura/i }).click();
    await expect(reviewerPage.locator('.gov-proof')).toContainText(/eventos verificados/i);

    // Verify in standalone /govtech/offline.html without network calls
    await reviewerPage.goto('/govtech/offline.html');
    await reviewerPage.locator('#file').setInputFiles(bundlePath);
    await reviewerPage.locator('#checkpoint').fill(bundleJson.checkpoint);
    await reviewerPage.locator('#verify').click();
    await expect(reviewerPage.locator('#result')).toHaveClass(/good/);
    await expect(reviewerPage.locator('#result')).toContainText(/eventos verificados/i);

    await reviewerContext.close();
  });
});
