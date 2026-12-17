import { test, expect } from '@playwright/test';
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { loadFixture, loginAs, privateKeyPath } from './helpers.mjs';

function parseRgb(color) {
  const match = /rgba?\(\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)/.exec(color);
  if (!match) throw new Error(`Unsupported color format: ${color}`);
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

function relativeLuminance([r, g, b]) {
  const toLinear = (c) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b);
}

function contrastRatio(c1, c2) {
  const l1 = relativeLuminance(parseRgb(c1));
  const l2 = relativeLuminance(parseRgb(c2));
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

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
    // SC 1.3.1: GovNewCase must not skip h2 between h1 and section heading
    await expect(page.locator('.gov-create h2')).toContainText(/Itens da despesa/i);
    await expect(page.locator('.gov-create h3')).toHaveCount(0);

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

    // SC 2.5.8: Alert dismiss button must be at least 24x24 CSS px
    const dismissBox = await page.locator('.gov-message button').boundingBox();
    expect(dismissBox).toBeTruthy();
    expect(dismissBox.width).toBeGreaterThanOrEqual(24);
    expect(dismissBox.height).toBeGreaterThanOrEqual(24);

    // 2. Reviewer logs in, opens the proposal, and signs approval using Web Crypto Ed25519
    await loginAs(page, 'reviewer');
    await expect(page.locator('.gov-app')).toBeVisible();
    await page.getByRole('button', { name: 'Processos', exact: true }).click();

    // SC 1.4.11: Filter label and select borders must achieve >= 3:1 non-text contrast
    const filterColors = await page.evaluate(() => {
      const label = document.querySelector('.gov-filters > label');
      const select = document.querySelector('.gov-filters select');
      const ls = getComputedStyle(label);
      const ss = getComputedStyle(select);
      return {
        labelBorder: ls.borderTopColor,
        labelBg: ls.backgroundColor,
        selectBorder: ss.borderTopColor,
        selectBg: ss.backgroundColor,
      };
    });
    expect(contrastRatio(filterColors.labelBorder, filterColors.labelBg)).toBeGreaterThanOrEqual(3);
    expect(contrastRatio(filterColors.selectBorder, filterColors.selectBg)).toBeGreaterThanOrEqual(3);

    // SC 1.3.1: Empty cases state must render h2 when no parent h2 exists in the cases panel
    await page.getByLabel('Buscar processos').fill('__sem-correspondencia-e2e__');
    await expect(page.locator('.gov-empty h2')).toContainText(/Nenhum processo por aqui/i);
    await expect(page.locator('.gov-empty h3')).toHaveCount(0);
    await page.getByRole('button', { name: /Limpar/i }).click();

    await page.getByRole('button', { name: title }).first().click();
    await expect(page.locator('.gov-detail-title')).toContainText(title);

    // SC 2.4.3: GovInspect modal must use unique aria-labelledby and restore focus on close
    const inspectBtn = page.getByRole('button', { name: /Inspecionar dossiê/i });
    await inspectBtn.click();
    const inspectDialog = page.locator('dialog.gov-modal');
    await expect(inspectDialog).toBeVisible();
    const inspectLabelId = await inspectDialog.getAttribute('aria-labelledby');
    expect(inspectLabelId).toBeTruthy();
    expect(inspectLabelId).not.toBe('gov-dialog-title');
    await page.keyboard.press('Escape');
    await expect(inspectDialog).toBeHidden();
    await expect(inspectBtn).toBeFocused();

    // SC 2.4.3: GovReview modal must share GovDialog focus restoration and unique heading ID
    const reviewBtn = page.getByRole('button', { name: /Revisar e assinar/i });
    await reviewBtn.click();
    const dialog = page.locator('dialog.gov-modal');
    await expect(dialog).toBeVisible();
    const reviewLabelId = await dialog.getAttribute('aria-labelledby');
    expect(reviewLabelId).toBeTruthy();
    expect(reviewLabelId).not.toBe('gov-dialog-title');
    await page.keyboard.press('Escape');
    await expect(dialog).toBeHidden();
    await expect(reviewBtn).toBeFocused();

    await reviewBtn.click();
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

    const execBtn = page.getByRole('button', { name: /Executar no simulador/i });
    await execBtn.click();
    const confirmDialog = page.locator('dialog.gov-modal');
    await expect(confirmDialog).toBeVisible();
    const confirmLabelId = await confirmDialog.getAttribute('aria-labelledby');
    expect(confirmLabelId).toBeTruthy();
    expect(confirmLabelId).not.toBe('gov-dialog-title');
    await page.keyboard.press('Escape');
    await expect(confirmDialog).toBeHidden();
    await expect(execBtn).toBeFocused();

    await execBtn.click();
    await expect(confirmDialog).toBeVisible();
    await confirmDialog.getByRole('button', { name: /Confirmar/i }).click();

    await expect(page.locator('.gov-proof', { hasText: /Recibo do simulador persistido/i })).toBeVisible();

    // SC 4.1.2: Pilot progress bar must expose progressbar role and value attributes
    await page.getByRole('button', { name: 'Plano do piloto', exact: true }).click();
    const progressbar = page.locator('.gov-progress');
    await expect(progressbar).toHaveAttribute('role', 'progressbar');
    await expect(progressbar).toHaveAttribute('aria-valuemin', '0');
    await expect(progressbar).toHaveAttribute('aria-valuemax', '5');
    await expect(progressbar).toHaveAttribute('aria-valuenow', /^[0-5]$/);
    await expect(progressbar).toHaveAttribute('aria-label', /de 5 controles documentados/);

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await page.screenshot({ path: '/tmp/e2e-govtech-pilot.png', fullPage: true });
    }

    // SC 1.4.11: Upload dropzone border must achieve >= 3:1 non-text contrast
    await page.getByRole('button', { name: 'Verificar pacote', exact: true }).click();
    const uploadColors = await page.evaluate(() => {
      const el = document.querySelector('.gov-upload');
      const s = getComputedStyle(el);
      return { border: s.borderTopColor, bg: s.backgroundColor };
    });
    expect(contrastRatio(uploadColors.border, uploadColors.bg)).toBeGreaterThanOrEqual(3);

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
