import { test, expect } from '@playwright/test';
import { loginAs } from './helpers.mjs';

test.describe('Arkhe-Intra core routes and document flow', () => {
  test('authenticates, navigates core routes, and creates a document draft', async ({ page, browserName }) => {
    const pageErrors = [];
    page.on('pageerror', (err) => {
      if (err.message.includes('127.0.0.1:') && err.message.includes('due to access control checks')) return;
      pageErrors.push(err.message);
    });

    await loginAs(page, 'author');
    await expect(page.locator('main')).toBeVisible();

    const routes = [
      '/',
      '/documentos',
      '/documentos/novo',
      '/juridico',
      '/verificar',
      '/assistente',
    ];
    for (const route of routes) {
      const response = await page.goto(route);
      expect(response?.status(), `Route ${route} returned error`).toBeLessThan(400);
      await expect(page.locator('body')).toBeVisible();
    }

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await page.goto('/');
      await page.waitForLoadState('networkidle');
      await page.screenshot({ path: '/tmp/e2e-intra-home.png', fullPage: true });
    }

    // Create a new document draft through the UI
    await page.goto('/documentos/novo');
    const title = `Minuta E2E ${browserName} ${Date.now()}`;
    await page.locator('input[name="title"]').fill(title);
    await page.locator('textarea[name="body"]').fill(
      'Conteúdo sintético de verificação cross-browser. Sem decisão institucional real.',
    );
    await page.getByRole('button', { name: /Salvar rascunho/i }).click();
    await page.waitForURL(/\/documentos\/[a-zA-Z0-9_-]+/);

    const docUrl = page.url();
    const docId = docUrl.split('/').pop();
    await expect(page.locator('body')).toContainText(title);

    // Verify receipt and certificate routes render for the created document
    for (const subRoute of [`/recibos/${docId}`, `/certificados/${docId}`]) {
      const res = await page.goto(subRoute);
      expect(res?.status(), `Subroute ${subRoute} failed`).toBeLessThan(400);
      await expect(page.locator('body')).toBeVisible();
    }

    // Verify auditoria route as owner
    await loginAs(page, 'owner');
    const auditRes = await page.goto('/auditoria');
    expect(auditRes?.status()).toBeLessThan(400);
    await expect(page.locator('body')).toBeVisible();

    expect(pageErrors, `Uncaught page errors: ${pageErrors.join('; ')}`).toEqual([]);
  });
});
