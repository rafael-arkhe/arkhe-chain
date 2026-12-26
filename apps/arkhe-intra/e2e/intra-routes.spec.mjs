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
      await expect(page.getByRole('main')).toBeVisible();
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

    // Author must not see Evolução sidebar section or owner-only development links
    const sidebar = page.locator('#primary-sidebar');
    await expect(sidebar.getByText('Evolução', { exact: true })).toHaveCount(0);
    await expect(sidebar.locator('a[href="/desenvolvimento"]')).toHaveCount(0);
    await expect(sidebar.locator('a[href="/avaliacoes"]')).toHaveCount(0);
    await expect(sidebar.locator('a[href="/bancada"]')).toHaveCount(0);

    // Verify auditoria and consolidated desenvolvimento workbench as owner
    await loginAs(page, 'owner');
    const auditRes = await page.goto('/auditoria');
    expect(auditRes?.status()).toBeLessThan(400);
    await expect(page.locator('body')).toBeVisible();

    // Owner sees Evolução with /desenvolvimento and /avaliacoes, and no /bancada
    await expect(sidebar.getByText('Evolução', { exact: true })).toBeVisible();
    await expect(sidebar.locator('a[href="/desenvolvimento"]')).toBeVisible();
    await expect(sidebar.locator('a[href="/avaliacoes"]')).toBeVisible();
    await expect(sidebar.locator('a[href="/bancada"]')).toHaveCount(0);

    // Mock development runs to verify redirect handoff, ?run= sync, 8 active layers, and collapsed limits
    const mockRuns = [
      {
        id: 'run-e2e-001',
        moduleId: 'arkhe-agent',
        objective: 'Adicionar teste de regressão determinístico para limite de tokens em sandbox.',
        state: 'passed',
        createdAt: '2026-12-15T12:00:00.000Z',
        testsPassed: 6,
        proposalDigest: '8f4e2a91c0d7b5e34a19f82c6d0e3b7a1c9f4d2e8b0a6c3d5e7f1a2b4c6d8e90',
        evidenceDigest: '3c7d9e1f5a2b8c4d0e6f1a3b5c7d9e0f2a4b6c8d1e3f5a7b9c0d2e4f6a8b1c3d',
        proposal: {
          summary: 'Asserção de regressão adicionada para validar o orçamento por turno.',
          files: [
            {
              path: 'cognition/arkhe-agent/tests/development_regression.rs',
              content: 'fn enforce_sandbox_turn_budget() {\n  assert!(budget <= 4096);\n}',
            },
          ],
        },
        log: 'running 6 tests ... ok',
      },
      {
        id: 'run-e2e-002',
        moduleId: 'arkhe-policy',
        objective: 'Validar rejeição de fonte sem resumo SHA-256.',
        state: 'approved',
        createdAt: '2026-12-14T19:10:00.000Z',
        testsPassed: 4,
      },
    ];
    await page.route('**/api/development', route =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          busy: false,
          policy: { sandboxConfigured: true },
          runs: mockRuns,
        }),
      }),
    );
    await page.route('**/api/development/catalog', route =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        headers: { etag: '"e2e-catalog-v1"', 'cache-control': 'private, no-cache' },
        body: JSON.stringify({
          modules: [
            {
              id: 'arkhe-agent',
              path: 'cognition/arkhe-agent',
              boundary: 'reference',
              criterion: 'Manter contrato determinístico de turnos.',
              test: 'cargo test -p arkhe-agent',
            },
          ],
        }),
      }),
    );
    await page.route('**/api/development/runs/**', route => {
      const url = route.request().url();
      if (url.endsWith('/preview')) {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ configured: true, requestAvailable: true, state: 'AWAITING_REVIEW', attempts: 0 }),
        });
      }
      const id = url.split('/').pop();
      const found = mockRuns.find(r => r.id === id) || mockRuns[0];
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(found),
      });
    });

    // Legacy /bancada/[camada]?run=<id> redirects to /desenvolvimento?run=<id>&layer=<camada>
    await page.goto('/bancada/politica?run=run-e2e-001');
    await page.waitForURL(/\/desenvolvimento\?run=run-e2e-001&layer=politica/);
    await expect(page.getByRole('button', { name: /3\. Política/ })).toHaveAttribute('aria-pressed', 'true');
    await expect(page.getByRole('button', { name: /Parar decisão/ })).toHaveCount(0);
    await expect(page.locator('.development-layer-row')).toHaveCount(8);

    // Unimplemented limits disclosure is collapsed by default
    const disclosure = page.locator('details.development-unimplemented-disclosure');
    await expect(disclosure).toBeVisible();
    await expect(disclosure).not.toHaveAttribute('open', '');

    // Clicking another run updates ?run=<id>
    await page.getByRole('button', { name: /arkhe-policy/ }).click();
    await page.waitForURL(/\/desenvolvimento\?run=run-e2e-002/);

    // Legacy /bancada?run=<id> redirects to /desenvolvimento?run=<id>
    await page.goto('/bancada?run=run-e2e-001');
    await page.waitForURL(/\/desenvolvimento\?run=run-e2e-001/);

    expect(pageErrors, `Uncaught page errors: ${pageErrors.join('; ')}`).toEqual([]);
  });

  test('equipe copies #token invite link and /registro prefills token while clearing URL hash', async ({ page, browserName }) => {
    const pageErrors = [];
    page.on('pageerror', (err) => {
      if (err.message.includes('127.0.0.1:') && err.message.includes('due to access control checks')) return;
      pageErrors.push(err.message);
    });

    await loginAs(page, 'owner');
    await page.goto('/equipe');

    const inviteEmail = `convidado-link-${browserName}-${Date.now()}@empresa.test`;
    await page.getByRole('button', { name: /Convidar em lote/i }).click();
    const batchPanel = page.getByRole('dialog', { name: 'Convidar em lote' });
    await expect(batchPanel).toBeVisible();

    await batchPanel.getByLabel('E-mail do convite 1').fill(inviteEmail);
    await batchPanel.getByRole('button', { name: /Gerar convites em lote/i }).click();

    const issuedList = batchPanel.locator('.equipe-issued-list');
    await expect(issuedList).toBeVisible();
    const issuedItem = issuedList.locator('.equipe-issued-item').filter({ hasText: inviteEmail });
    await expect(issuedItem).toBeVisible();

    const tokenInput = issuedItem.getByLabel(`Código de convite para ${inviteEmail}`);
    const issuedToken = await tokenInput.inputValue();
    expect(issuedToken.length).toBeGreaterThan(10);

    await page.evaluate(() => {
      window.__copiedInviteLinks = [];
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: {
          writeText: async (text) => {
            window.__copiedInviteLinks.push(text);
          },
        },
      });
    });

    const copyLinkBtn = issuedItem.getByRole('button', { name: 'Copiar link' });
    await expect(copyLinkBtn).toBeVisible();
    await copyLinkBtn.click();
    await expect(issuedItem.getByRole('button', { name: 'Link copiado' })).toBeVisible();

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await page.screenshot({ path: '/tmp/equipe-copy-invite-link.png', fullPage: true });
    }

    const copiedLinks = await page.evaluate(() => window.__copiedInviteLinks);
    expect(copiedLinks).toHaveLength(1);
    const copiedLink = copiedLinks[0];
    const parsedLink = new URL(copiedLink);
    expect(parsedLink.pathname).toBe('/registro');
    expect(parsedLink.search).toBe('');
    expect(parsedLink.hash).toBe(`#token=${encodeURIComponent(issuedToken)}`);

    // Open copied invite link and confirm token is prefilled and hash is immediately cleared
    await page.goto(copiedLink);
    const registrationTokenInput = page.locator('#invitation-token');
    await expect(registrationTokenInput).toHaveValue(issuedToken);
    expect(await page.evaluate(() => window.location.hash)).toBe('');
    expect(new URL(page.url()).hash).toBe('');
    expect(new URL(page.url()).pathname).toBe('/registro');

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await page.screenshot({ path: '/tmp/registro-hash-prefill.png', fullPage: true });
    }

    // Confirm user can immediately validate the prefilled invite
    await page.getByRole('button', { name: /Validar meu convite/i }).click();
    await expect(page.locator('.invitation-summary')).toContainText(inviteEmail);

    expect(pageErrors, `Uncaught page errors: ${pageErrors.join('; ')}`).toEqual([]);
  });
});
