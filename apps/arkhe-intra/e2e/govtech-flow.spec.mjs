import { test, expect } from '@playwright/test';
import { createHash } from 'node:crypto';
import { loginAs, privateKeyPath } from './helpers.mjs';

test.describe('Arkhe GovTech approval and simulator flow', () => {
  test('creates proposal, submits, signs review in browser with Web Crypto Ed25519, and executes in simulator', async ({ page, browserName }) => {
    const pageErrors = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    const uniqueRef = `E2E-${browserName.toUpperCase()}-${Date.now().toString().slice(-6)}`;
    const title = `Equipamentos laboratório ${browserName}`;
    const sourceDigest = createHash('sha256').update(`synthetic-source-${uniqueRef}`).digest('hex');

    // 1. Author logs in and creates + submits a GovTech proposal
    await loginAs(page, 'author', '/govtech');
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
    await loginAs(page, 'reviewer', '/govtech');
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
    await loginAs(page, 'owner', '/govtech');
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
});
