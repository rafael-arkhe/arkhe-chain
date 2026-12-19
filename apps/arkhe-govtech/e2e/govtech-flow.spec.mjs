import { test, expect } from '@playwright/test';
import { createHash, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { loadFixture, loginAs, privateKeyPath } from './helpers.mjs';

function parseRgb(color) {
  const match = /rgba?\(\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)/.exec(String(color));
  if (!match) throw new Error(`Unsupported color format: ${color}`);
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

function relativeLuminance([r, g, b]) {
  const channel = (v) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
}

function contrastRatio(c1, c2) {
  const l1 = relativeLuminance(parseRgb(c1));
  const l2 = relativeLuminance(parseRgb(c2));
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

async function expectNoSkippedHeadings(page, contextLabel) {
  const levels = await page.evaluate(() =>
    Array.from(document.querySelectorAll('main h1, main h2, main h3, main h4, main h5, main h6'))
      .filter((el) => el.getBoundingClientRect().width > 0 || el.getBoundingClientRect().height > 0)
      .map((el) => Number(el.tagName[1])),
  );
  expect(levels.length, `${contextLabel}: expected at least one heading`).toBeGreaterThan(0);
  for (let i = 1; i < levels.length; i += 1) {
    expect(
      levels[i],
      `${contextLabel}: skipped heading level from h${levels[i - 1]} to h${levels[i]} (${levels.join(',')})`,
    ).toBeLessThanOrEqual(levels[i - 1] + 1);
  }
}

async function expectBorderContrastAtLeast(locator, minRatio, label) {
  const { borderColor, backgroundColor } = await locator.evaluate((el) => {
    const cs = getComputedStyle(el);
    return {
      borderColor: cs.borderTopColor,
      backgroundColor: cs.backgroundColor,
    };
  });
  const ratio = contrastRatio(borderColor, backgroundColor);
  expect(
    ratio,
    `${label}: border ${borderColor} on ${backgroundColor} measured ${ratio.toFixed(2)}:1 (expected >= ${minRatio}:1)`,
  ).toBeGreaterThanOrEqual(minRatio);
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
    // WCAG 2.2 SC 1.3.1: GovNewCase must not skip h2 between h1 and section heading
    await expectNoSkippedHeadings(page, 'GovNewCase');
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

    // WCAG 2.2 SC 2.5.8: alert/status dismiss button must be at least 24x24 CSS px
    const dismissBox = await page.locator('.gov-message button').first().boundingBox();
    expect(dismissBox, 'Dismiss button bounding box').toBeTruthy();
    expect(dismissBox.width, 'Dismiss button width >= 24px').toBeGreaterThanOrEqual(24);
    expect(dismissBox.height, 'Dismiss button height >= 24px').toBeGreaterThanOrEqual(24);

    // 2. Reviewer logs in, checks filter contrast + empty state headings, opens proposal, and signs approval
    await loginAs(page, 'reviewer');
    await expect(page.locator('.gov-app')).toBeVisible();
    await page.getByRole('button', { name: 'Processos', exact: true }).click();

    // WCAG 2.2 SC 1.4.11: filter input wrapper and selects must meet 3:1 border contrast
    await expectBorderContrastAtLeast(page.locator('.gov-filters > label').first(), 3.0, '.gov-filters > label');
    await expectBorderContrastAtLeast(page.locator('.gov-filters select').nth(0), 3.0, '.gov-filters select[0]');
    await expectBorderContrastAtLeast(page.locator('.gov-filters select').nth(1), 3.0, '.gov-filters select[1]');

    // WCAG 2.2 SC 1.3.1: empty cases state must not skip h2
    await page.locator('input[aria-label="Buscar processos"]').fill('__sem_resultado_a11y__');
    await expect(page.locator('.gov-empty')).toBeVisible();
    await expect(page.locator('.gov-empty h2')).toContainText(/Nenhum processo por aqui/i);
    await expect(page.locator('.gov-empty h3')).toHaveCount(0);
    await expectNoSkippedHeadings(page, 'Empty cases view');
    await page.getByRole('button', { name: /Limpar/i }).click();

    await page.getByRole('button', { name: title }).first().click();
    await expect(page.locator('.gov-detail-title')).toContainText(title);

    // WCAG 2.2 SC 2.4.3: GovInspect modal must use unique aria-labelledby and restore focus on close
    const inspectBtn = page.getByRole('button', { name: /Inspecionar dossiê/i });
    await inspectBtn.click();
    const inspectDialog = page.locator('dialog.gov-modal');
    await expect(inspectDialog).toBeVisible();
    const inspectLabelId = await inspectDialog.getAttribute('aria-labelledby');
    expect(inspectLabelId, 'GovInspect aria-labelledby').toBeTruthy();
    expect(inspectLabelId).not.toBe('gov-dialog-title');
    await page.keyboard.press('Escape');
    await expect(inspectDialog).toBeHidden();
    await expect(inspectBtn).toBeFocused();

    // WCAG 2.2 SC 2.4.3: GovReview modal dialog must use unique title id and restore focus on close
    const reviewTrigger = page.getByRole('button', { name: /Revisar e assinar/i });
    await reviewTrigger.click();
    const dialog = page.locator('dialog.gov-modal');
    await expect(dialog).toBeVisible();
    const reviewLabelId = await dialog.getAttribute('aria-labelledby');
    expect(reviewLabelId, 'GovReview aria-labelledby').toBeTruthy();
    expect(reviewLabelId).not.toBe('gov-review-title');
    expect(reviewLabelId).not.toBe('gov-dialog-title');
    await expect(dialog.locator(`h2[id="${reviewLabelId}"]`)).toContainText(/Revisar e autorizar/i);
    await dialog.getByRole('button', { name: /Cancelar/i }).click();
    await expect(dialog).toBeHidden();
    await expect(reviewTrigger).toBeFocused();

    await reviewTrigger.click();
    await expect(dialog).toBeVisible();
    await dialog.locator('input[type="file"]').setInputFiles(privateKeyPath('reviewer'));
    await dialog.getByRole('button', { name: /Assinar aprovação/i }).click();
    await expect(page.locator('.gov-message')).toContainText(/Revisão assinada/i);
    const activeAfterReview = await page.evaluate(() => document.activeElement?.tagName || '');
    expect(activeAfterReview, 'Focus after review submission must not fall back to BODY').not.toBe('BODY');

    // 3. Owner logs in, opens the proposal, and executes in simulator
    await loginAs(page, 'owner');
    await expect(page.locator('.gov-app')).toBeVisible();
    await page.getByRole('button', { name: 'Processos', exact: true }).click();
    await page.getByRole('button', { name: title }).first().click();
    await expect(page.locator('.gov-detail-title')).toContainText(title);

    const execTrigger = page.getByRole('button', { name: /Executar no simulador/i });
    await execTrigger.click();
    const confirmDialog = page.locator('dialog.gov-modal');
    await expect(confirmDialog).toBeVisible();
    const confirmLabelId = await confirmDialog.getAttribute('aria-labelledby');
    expect(confirmLabelId, 'GovConfirm aria-labelledby').toBeTruthy();
    expect(confirmLabelId).not.toBe('gov-dialog-title');
    await expect(confirmDialog.locator(`h2[id="${confirmLabelId}"]`)).toContainText(/Confirmar execução local/i);
    await confirmDialog.getByRole('button', { name: /Voltar/i }).click();
    await expect(confirmDialog).toBeHidden();
    await expect(execTrigger).toBeFocused();

    await execTrigger.click();
    await expect(confirmDialog).toBeVisible();
    await confirmDialog.getByRole('button', { name: /Confirmar/i }).click();

    await expect(page.locator('.gov-proof', { hasText: /Recibo do simulador persistido/i })).toBeVisible();
    const activeAfterConfirm = await page.evaluate(() => document.activeElement?.tagName || '');
    expect(activeAfterConfirm, 'Focus after simulator confirmation must not fall back to BODY').not.toBe('BODY');

    // Verify Evidence tab shows chain integrity and local journal entry
    await page.getByRole('button', { name: 'Evidências', exact: true }).click();
    await expect(page.locator('.gov-app')).toContainText(/Cadeia íntegra/i);
    await expect(page.locator('.gov-journal').first()).toBeVisible();

    // WCAG 2.2 SC 4.1.2: pilot progress bar must expose progressbar role and value semantics
    await page.getByRole('button', { name: 'Plano do piloto', exact: true }).click();
    const progressBar = page.locator('.gov-progress[role="progressbar"]');
    await expect(progressBar).toBeVisible();
    await expect(progressBar).toHaveAttribute('aria-valuemin', '0');
    await expect(progressBar).toHaveAttribute('aria-valuemax', '5');
    await expect(progressBar).toHaveAttribute('aria-valuenow', /^[0-5]$/);
    await expect(progressBar).toHaveAttribute('aria-label', /de 5 controles documentados/i);

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await page.screenshot({ path: '/tmp/e2e-govtech-pilot.png', fullPage: true });
    }

    // WCAG 2.2 SC 1.4.11: upload zone border must meet 3:1 contrast
    await page.getByRole('button', { name: 'Verificar pacote', exact: true }).click();
    await expectBorderContrastAtLeast(page.locator('.gov-upload'), 3.0, '.gov-upload');

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await page.screenshot({ path: '/tmp/e2e-govtech-verify.png', fullPage: true });
    }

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

  test('transitions stale cases to revalidation_required and recovers without 409', async ({ browser, browserName }) => {
    const { origin } = loadFixture();
    const stamp = Date.now().toString().slice(-6);
    const sectiRef = `SECTI-REVAL-${browserName.toUpperCase()}-${stamp}`;
    const seadRef = `SEAD-KEEP-${browserName.toUpperCase()}-${stamp}`;
    const sectiTitle = `Revalidação SECTI ${browserName} ${stamp}`;
    const seadTitle = `Mantido SEAD ${browserName} ${stamp}`;

    const postJson = async (page, path, data) => {
      const res = await page.request.post(`${origin}/api/${path}`, {
        headers: { Origin: origin, 'Content-Type': 'application/json' },
        data,
      });
      return { status: res.status(), value: await res.json() };
    };

    const approveViaApi = async (reviewerPage, caseItem) => {
      const chRes = await reviewerPage.request.get(`${origin}/api/govtech/cases/${caseItem.id}/challenge`);
      expect(chRes.status()).toBe(200);
      const { statement } = await chRes.json();
      const signature = sign(null, Buffer.from(statement), readFileSync(privateKeyPath('reviewer'))).toString('base64');
      const approved = await postJson(reviewerPage, `govtech/cases/${caseItem.id}/action`, {
        revision: caseItem.revision,
        action: 'approve',
        statement,
        signature,
      });
      expect(approved.status).toBe(200);
      return approved.value;
    };

    // 1. Author creates and submits one SECTI (inovacao) case and one SEAD (administracao) case
    const authorContext = await browser.newContext();
    const authorPage = await authorContext.newPage();
    await loginAs(authorPage, 'author');
    const makeAndSubmit = async (title, reference, agency) => {
      const created = await postJson(authorPage, 'govtech/cases', {
        title,
        reference,
        agency,
        kind: 'despesa',
        body: 'Justificativa sintética para testar revalidação persistida por órgão.',
        sourceDigest: createHash('sha256').update(reference).digest('hex'),
        items: [{ label: 'Item sintético', amount: 12000 }],
      });
      expect(created.status).toBe(201);
      const submitted = await postJson(authorPage, `govtech/cases/${created.value.id}/action`, {
        revision: created.value.revision,
        action: 'submit',
      });
      expect(submitted.status).toBe(200);
      return submitted.value;
    };
    const sectiSubmitted = await makeAndSubmit(sectiTitle, sectiRef, 'inovacao');
    const seadSubmitted = await makeAndSubmit(seadTitle, seadRef, 'administracao');
    await authorContext.close();

    // 2. Reviewer signs Ed25519 approval for both cases
    const reviewerContext = await browser.newContext();
    const reviewerPage = await reviewerContext.newPage();
    await loginAs(reviewerPage, 'reviewer');
    await approveViaApi(reviewerPage, sectiSubmitted);
    await approveViaApi(reviewerPage, seadSubmitted);

    // 3. Owner updates SECTI policy via UI and verifies server-persisted revalidation_required
    const ownerContext = await browser.newContext();
    const ownerPage = await ownerContext.newPage();
    const pageErrors = [];
    const status409Responses = [];
    ownerPage.on('pageerror', (err) => pageErrors.push(err.message));
    ownerPage.on('response', (res) => {
      if (res.status() === 409) status409Responses.push(`${res.request().method()} ${res.url()}`);
    });

    await loginAs(ownerPage, 'owner');
    await expect(ownerPage.locator('.gov-app')).toBeVisible();

    await ownerPage.getByRole('button', { name: 'Políticas & alçadas', exact: true }).click();
    const sectiForm = ownerPage.locator('.gov-policy-grid form', { hasText: 'Secretaria de Ciência e Tecnologia' });
    await expect(sectiForm).toBeVisible();
    await sectiForm.locator('input[name="limit"]').fill('85000,00');
    await sectiForm.getByRole('button', { name: /Salvar nova versão/i }).click();
    const confirmModal = ownerPage.locator('dialog.gov-modal');
    await expect(confirmModal).toBeVisible();
    await confirmModal.getByRole('button', { name: /Confirmar operação/i }).click();
    await expect(ownerPage.locator('.gov-message')).toContainText(/revalidação necessária/i);

    // Verify Processos status filter shows SECTI case under Revalidação necessária and leaves SEAD unaffected
    await ownerPage.getByRole('button', { name: 'Processos', exact: true }).click();
    await ownerPage.locator('select[aria-label="Filtrar situação"]').selectOption('revalidation_required');
    await expect(ownerPage.locator('.gov-table')).toContainText(sectiTitle);
    await expect(ownerPage.locator('.gov-table .gov-badge.revalidation_required').first()).toContainText('Revalidação necessária');
    await expect(ownerPage.locator('.gov-table')).not.toContainText(seadTitle);

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await ownerPage.screenshot({ path: '/tmp/e2e-govtech-revalidation-filter.png', fullPage: true });
    }

    // Verify GovQueue displays invalidated case in Revalidação necessária stage
    await ownerPage.getByRole('button', { name: 'Aprovações', exact: true }).click();
    const revalColumn = ownerPage.locator('.gov-kanban section', { hasText: 'Revalidação necessária' });
    await expect(revalColumn).toContainText(sectiTitle);
    await expect(revalColumn).toContainText(/Autorização invalidada por política/i);

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await ownerPage.screenshot({ path: '/tmp/e2e-govtech-queue-revalidation.png', fullPage: true });
    }

    // Verify GovExecution ready counter excludes invalidated cases
    const stateRes = await ownerPage.request.get(`${origin}/api/govtech`);
    const govState = await stateRes.json();
    const expectedReadyCount = govState.cases.filter((item) => item.status === 'authorized').length;
    expect(expectedReadyCount).toBeGreaterThanOrEqual(1);
    await ownerPage.getByRole('button', { name: 'Execuções', exact: true }).click();
    const readyMetric = ownerPage.locator('.gov-metric', { hasText: 'Prontas para simular' });
    await expect(readyMetric.locator('strong')).toHaveText(String(expectedReadyCount));
    await expect(readyMetric).toContainText(/aguardando revalidação/i);

    // Owner opens invalidated case, inspects timeline, and recovers via Solicitar nova revisão without 409
    await ownerPage.getByRole('button', { name: 'Processos', exact: true }).click();
    await ownerPage.locator('select[aria-label="Filtrar situação"]').selectOption('revalidation_required');
    await ownerPage.getByRole('button', { name: sectiTitle }).first().click();
    await expect(ownerPage.locator('.gov-detail-title')).toContainText(sectiTitle);
    await expect(ownerPage.locator('.gov-pagehead .gov-badge.revalidation_required')).toContainText('Revalidação necessária');
    await expect(ownerPage.getByRole('button', { name: /Executar no simulador/i })).toHaveCount(0);

    await ownerPage.getByRole('button', { name: /Inspecionar dossiê/i }).click();
    await expect(ownerPage.locator('dialog.gov-modal')).toContainText('Autorização invalidada por política');
    await ownerPage.keyboard.press('Escape');

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await ownerPage.screenshot({ path: '/tmp/e2e-govtech-detail-revalidation.png', fullPage: true });
    }

    await ownerPage.getByRole('button', { name: /Solicitar nova revisão/i }).click();
    await expect(ownerPage.locator('.gov-message')).toContainText(/Nova revisão solicitada/i);
    await expect(ownerPage.locator('.gov-pagehead .gov-badge.review')).toContainText('Em revisão');

    // Reviewer re-signs approval and owner executes in simulator without 409
    const refreshedStateRes = await reviewerPage.request.get(`${origin}/api/govtech`);
    const refreshedSecti = (await refreshedStateRes.json()).cases.find((item) => item.reference === sectiRef);
    expect(refreshedSecti.status).toBe('review');
    await approveViaApi(reviewerPage, refreshedSecti);

    await ownerPage.reload();
    await ownerPage.getByRole('button', { name: 'Processos', exact: true }).click();
    await ownerPage.getByRole('button', { name: sectiTitle }).first().click();
    await ownerPage.getByRole('button', { name: /Executar no simulador/i }).click();
    await ownerPage.locator('dialog.gov-modal').getByRole('button', { name: /Confirmar operação/i }).click();
    await expect(ownerPage.locator('.gov-proof', { hasText: /Recibo do simulador persistido/i })).toBeVisible();

    expect(status409Responses, `Unexpected HTTP 409 responses: ${status409Responses.join(', ')}`).toEqual([]);
    expect(pageErrors, `Uncaught page errors: ${pageErrors.join('; ')}`).toEqual([]);

    await ownerContext.close();
    await reviewerContext.close();
  });

  test('e2e_govtech_deep_link_and_browser_back', async ({ page, browserName }) => {
    const pageErrors = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await loginAs(page, 'owner');
    await expect(page.locator('.gov-app')).toBeVisible();

    // 1. Direct deep link to a valid tab renders the requested section immediately
    await page.goto('/?tab=policies');
    await expect(page).toHaveURL(/\/\?tab=policies$/);
    await expect(page.locator('.gov-pagehead h1')).toContainText(/Regras antes do/i);
    await expect(page.getByRole('button', { name: 'Políticas & alçadas', exact: true })).toHaveAttribute('aria-current', 'page');

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await page.screenshot({ path: '/tmp/e2e-govtech-deeplink-policies.png', fullPage: true });
    }

    // 2. Reload preserves the active tab from the URL
    await page.reload();
    await expect(page).toHaveURL(/\/\?tab=policies$/);
    await expect(page.locator('.gov-pagehead h1')).toContainText(/Regras antes do/i);
    await expect(page.getByRole('button', { name: 'Políticas & alçadas', exact: true })).toHaveAttribute('aria-current', 'page');

    // 3. Navigating between tabs updates URL history
    await page.getByRole('button', { name: 'Evidências', exact: true }).click();
    await expect(page).toHaveURL(/\/\?tab=evidence$/);
    await expect(page.locator('.gov-pagehead h1')).toContainText(/Cada transição/i);
    await expect(page.getByRole('button', { name: 'Evidências', exact: true })).toHaveAttribute('aria-current', 'page');

    await page.getByRole('button', { name: 'Processos', exact: true }).click();
    await expect(page).toHaveURL(/\/\?tab=cases$/);
    await expect(page.locator('.gov-pagehead h1')).toContainText(/Da proposta ao/i);

    // 4. Browser Back and Forward restore previous/next tabs cleanly
    await page.goBack();
    await expect(page).toHaveURL(/\/\?tab=evidence$/);
    await expect(page.locator('.gov-pagehead h1')).toContainText(/Cada transição/i);
    await expect(page.getByRole('button', { name: 'Evidências', exact: true })).toHaveAttribute('aria-current', 'page');

    await page.goBack();
    await expect(page).toHaveURL(/\/\?tab=policies$/);
    await expect(page.locator('.gov-pagehead h1')).toContainText(/Regras antes do/i);
    await expect(page.getByRole('button', { name: 'Políticas & alçadas', exact: true })).toHaveAttribute('aria-current', 'page');

    await page.goForward();
    await expect(page).toHaveURL(/\/\?tab=evidence$/);
    await expect(page.locator('.gov-pagehead h1')).toContainText(/Cada transição/i);

    // 5. Unknown tab parameter falls back cleanly to default overview without hydration errors
    await page.goto('/?tab=invalida');
    await expect(page.locator('.gov-pagehead h1')).toContainText(/O público exige/i);
    await expect(page.getByRole('button', { name: 'Visão geral', exact: true })).toHaveAttribute('aria-current', 'page');

    expect(pageErrors, `Uncaught page errors: ${pageErrors.join('; ')}`).toEqual([]);
  });
});
