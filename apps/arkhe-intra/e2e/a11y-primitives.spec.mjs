import { test, expect } from '@playwright/test';
import { loginAs } from './helpers.mjs';

function parseRgb(color) {
  const match = color.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
  if (!match) return null;
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

function relativeLuminance([r, g, b]) {
  const toLinear = c => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b);
}

function contrastRatio(rgbA, rgbB) {
  const l1 = relativeLuminance(rgbA);
  const l2 = relativeLuminance(rgbB);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

test.describe('WCAG 2.2 accessibility primitives: tokens, focus rings, AppLauncher, and PublicMain', () => {
  test('app launcher supports full keyboard navigation and Escape focus restoration', async ({ page }) => {
    await loginAs(page, 'owner');
    await page.goto('/');

    const trigger = page.locator('.arkhe-launcher-btn');
    await expect(trigger).toBeVisible();
    await expect(trigger).toHaveAttribute('aria-haspopup', 'menu');
    await expect(trigger).toHaveAttribute('aria-expanded', 'false');

    // Open with ArrowDown -> focuses first menuitem
    await trigger.focus();
    await page.keyboard.press('ArrowDown');
    const menu = page.locator('.arkhe-launcher-menu[role="menu"]');
    await expect(menu).toBeVisible();
    await expect(trigger).toHaveAttribute('aria-expanded', 'true');

    const items = menu.locator('[role="menuitem"]');
    await expect(items).toHaveCount(3);
    await expect(items.nth(0)).toBeFocused();
    await expect(items.nth(0)).toHaveAttribute('tabindex', '0');
    await expect(items.nth(1)).toHaveAttribute('tabindex', '-1');

    // ArrowDown -> second item
    await page.keyboard.press('ArrowDown');
    await expect(items.nth(1)).toBeFocused();
    await expect(items.nth(1)).toHaveAttribute('tabindex', '0');

    // End -> last item (Arkhe GovTech)
    await page.keyboard.press('End');
    await expect(items.nth(2)).toBeFocused();

    // Home -> first item (Arkhe Core)
    await page.keyboard.press('Home');
    await expect(items.nth(0)).toBeFocused();

    // ArrowUp wraps to last item
    await page.keyboard.press('ArrowUp');
    await expect(items.nth(2)).toBeFocused();

    // Escape closes menu and restores focus to trigger
    await page.keyboard.press('Escape');
    await expect(menu).toBeHidden();
    await expect(trigger).toHaveAttribute('aria-expanded', 'false');
    await expect(trigger).toBeFocused();
  });

  test('form controls meet >=3:1 border contrast and show two-color focus rings on Core', async ({ page }) => {
    await loginAs(page, 'owner');
    await page.goto('/documentos');

    // Check .global-search border contrast and :focus-within ring
    const globalSearch = page.locator('.global-search');
    await expect(globalSearch).toBeVisible();
    const gsBorder = await globalSearch.evaluate(el => getComputedStyle(el).borderTopColor);
    const gsRgb = parseRgb(gsBorder);
    expect(gsRgb).not.toBeNull();
    expect(contrastRatio(gsRgb, [255, 255, 255])).toBeGreaterThanOrEqual(3);
    expect(contrastRatio(gsRgb, [248, 250, 252])).toBeGreaterThanOrEqual(3);

    await page.locator('.global-search input').focus();
    const gsFocus = await globalSearch.evaluate(el => ({
      outlineStyle: getComputedStyle(el).outlineStyle,
      outlineWidth: parseFloat(getComputedStyle(el).outlineWidth),
      boxShadow: getComputedStyle(el).boxShadow,
    }));
    expect(gsFocus.outlineStyle).toBe('solid');
    expect(gsFocus.outlineWidth).toBeGreaterThanOrEqual(3);
    expect(gsFocus.boxShadow).not.toBe('none');

    // Check .filter border contrast and :focus-within ring
    const filter = page.locator('.filter').first();
    await expect(filter).toBeVisible();
    const filterBorder = await filter.evaluate(el => getComputedStyle(el).borderTopColor);
    expect(contrastRatio(parseRgb(filterBorder), [255, 255, 255])).toBeGreaterThanOrEqual(3);

    await filter.locator('input').focus();
    const filterFocus = await filter.evaluate(el => ({
      outlineStyle: getComputedStyle(el).outlineStyle,
      outlineWidth: parseFloat(getComputedStyle(el).outlineWidth),
      boxShadow: getComputedStyle(el).boxShadow,
    }));
    expect(filterFocus.outlineStyle).toBe('solid');
    expect(filterFocus.outlineWidth).toBeGreaterThanOrEqual(3);
    expect(filterFocus.boxShadow).not.toBe('none');
  });

  test('PIX verifier exposes a single <main> landmark on /verificar/pix', async ({ page }) => {
    expect(
      process.env.ARKHE_PIX_RECEIPTS,
      'ARKHE_PIX_RECEIPTS=1 deve estar propagado pelo contrato E2E',
    ).toBe('1');

    await page.goto('/verificar/pix');
    await expect(page.locator('main#conteudo')).toHaveCount(1);
    await expect(page.locator('main')).toHaveCount(1);
    await expect(page.locator('main#conteudo h1')).toBeVisible();
    await expect(page.locator('main#conteudo section.pix-panel')).toBeVisible();

    const textareaBorder = await page.locator('#pix-receipt').evaluate(el => getComputedStyle(el).borderTopColor);
    expect(contrastRatio(parseRgb(textareaBorder), [255, 255, 255])).toBeGreaterThanOrEqual(3);
  });

  test('credentials tabs use Radix UI Tabs with Arrow, Home, and End navigation and zero hydration warnings', async ({ page }) => {
    const hydrationErrors = [];
    page.on('console', msg => {
      if (msg.type() === 'error' && /hydrat/i.test(msg.text())) {
        hydrationErrors.push(msg.text());
      }
    });

    await loginAs(page, 'owner');
    await page.goto('/credenciais');

    const tablist = page.getByRole('tablist', { name: 'Abas de credenciais' });
    await expect(tablist).toBeVisible();

    const humanTab = page.getByRole('tab', { name: 'Identidade humana' });
    const apiKeysTab = page.getByRole('tab', { name: 'Chaves de API' });

    await expect(humanTab).toHaveAttribute('aria-selected', 'true');
    await expect(apiKeysTab).toHaveAttribute('aria-selected', 'false');

    const humanPanelId = await humanTab.getAttribute('aria-controls');
    expect(humanPanelId).toBeTruthy();
    await expect(page.locator(`#${humanPanelId}[role="tabpanel"]`)).toBeVisible();

    // Focus tab and verify roving tabindex + ArrowRight moves focus & activates second tab
    await humanTab.focus();
    await expect(humanTab).toHaveAttribute('tabindex', '0');
    await expect(apiKeysTab).toHaveAttribute('tabindex', '-1');
    await page.keyboard.press('ArrowRight');
    await expect(apiKeysTab).toBeFocused();
    await expect(apiKeysTab).toHaveAttribute('tabindex', '0');
    await expect(humanTab).toHaveAttribute('tabindex', '-1');
    await expect(apiKeysTab).toHaveAttribute('aria-selected', 'true');
    const apiPanelId = await apiKeysTab.getAttribute('aria-controls');
    expect(apiPanelId).toBeTruthy();
    await expect(page.locator(`#${apiPanelId}[role="tabpanel"]`)).toBeVisible();

    // Home returns to first tab
    await page.keyboard.press('Home');
    await expect(humanTab).toBeFocused();
    await expect(humanTab).toHaveAttribute('aria-selected', 'true');

    // End moves to last tab
    await page.keyboard.press('End');
    await expect(apiKeysTab).toBeFocused();
    await expect(apiKeysTab).toHaveAttribute('aria-selected', 'true');

    // ArrowLeft returns to first tab
    await page.keyboard.press('ArrowLeft');
    await expect(humanTab).toBeFocused();
    await expect(humanTab).toHaveAttribute('aria-selected', 'true');

    expect(hydrationErrors).toEqual([]);
  });

  test('Shell renders #primary-sidebar in a modal drawer on mobile (<=1000px) and as static aside on desktop', async ({ page }) => {
    const hydrationErrors = [];
    page.on('console', msg => {
      if (msg.type() === 'error' && /hydrat/i.test(msg.text())) {
        hydrationErrors.push(msg.text());
      }
    });

    await loginAs(page, 'owner');

    // Desktop viewport (>1000px): static <aside id="primary-sidebar">
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto('/');
    await expect(page.locator('aside#primary-sidebar')).toBeVisible();

    // Mobile viewport (<=1000px): modal dialog drawer with focus trap and focus return
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto('/');
    await expect(page.locator('aside#primary-sidebar')).toHaveCount(0);

    const toggleBtn = page.locator('button.mobile-menu');
    await expect(toggleBtn).toBeVisible();
    await expect(toggleBtn).toHaveAttribute('aria-expanded', 'false');
    await toggleBtn.focus();
    await toggleBtn.click();

    const drawer = page.locator('#primary-sidebar[role="dialog"]');
    await expect(drawer).toBeVisible();
    await expect(toggleBtn).toHaveAttribute('aria-expanded', 'true');

    const focusInsideDrawer = await drawer.evaluate(el => el.contains(document.activeElement));
    expect(focusInsideDrawer).toBe(true);

    // Escape closes drawer and returns focus to the mobile menu toggle button
    await page.keyboard.press('Escape');
    await expect(drawer).toBeHidden();
    await expect(toggleBtn).toHaveAttribute('aria-expanded', 'false');
    await expect(toggleBtn).toBeFocused();

    expect(hydrationErrors).toEqual([]);
  });

  test('sidebar .nav-section labels meet >= 4.5:1 contrast (9.19:1) on desktop sidebar', async ({ page }) => {
    await loginAs(page, 'owner');
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto('/');

    const sidebar = page.locator('aside#primary-sidebar');
    const navSection = sidebar.locator('.nav-section').first();
    await expect(navSection).toBeVisible();

    const sidebarBg = await sidebar.evaluate(el => getComputedStyle(el).backgroundColor);
    const labelColor = await navSection.evaluate(el => getComputedStyle(el).color);
    const bgRgb = parseRgb(sidebarBg);
    const fgRgb = parseRgb(labelColor);
    expect(bgRgb).not.toBeNull();
    expect(fgRgb).not.toBeNull();
    expect(contrastRatio(fgRgb, bgRgb)).toBeGreaterThanOrEqual(4.5);
  });

  test('equipe member drawer and batch dialog trap focus, restore focus on Escape, expose labels/toggles, and announce copies', async ({ page }) => {
    await page.context().grantPermissions(['clipboard-read', 'clipboard-write']);
    await loginAs(page, 'owner');

    const mockMembers = {
      members: [
        {
          id: 'owner',
          name: 'Ana Governança',
          email: 'owner@arkhe.local',
          role: 'owner',
          status: 'active',
          revision: 1,
          publicKey: 'PUB_OWNER',
          fingerprint: '1111111111111111111111111111111111111111111111111111111111111111',
          keyHistory: [],
          roleHistory: [{ role: 'owner', previousRole: null, validFrom: null, validUntil: null, actorId: null, actorName: null, revision: 1 }],
        },
        {
          id: 'author',
          name: 'Bruno Autoria',
          email: 'author@arkhe.local',
          role: 'author',
          status: 'active',
          revision: 1,
          publicKey: 'PUB_AUTHOR',
          fingerprint: '2222222222222222222222222222222222222222222222222222222222222222',
          keyHistory: [],
          roleHistory: [{ role: 'author', previousRole: null, validFrom: null, validUntil: null, actorId: 'owner', actorName: 'Ana Governança', revision: 1 }],
        },
      ],
      total: 2,
      page: 1,
      pageSize: 20,
      totalPages: 1,
      counts: { total: 2, active: 2, revoked: 0, nonOwner: 1, pendingInvitations: 0, pendingActivations: 1, pendingRecoveries: 0 },
      recoveryRequests: [],
    };

    await page.route('**/api/team/members**', route =>
      route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(mockMembers) }),
    );
    await page.route('**/api/team/invitations/batch', route =>
      route.fulfill({
        status: 201,
        contentType: 'application/json',
        body: JSON.stringify({
          issued: [
            {
              id: 'inv-1',
              token: 'ARKHE-INVITE-TOKEN-1234',
              email: 'novo@empresa.com',
              role: 'author',
              status: 'pending',
              expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
            },
          ],
          errors: [],
        }),
      }),
    );
    await page.route('**/api/credentials', route =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          requests: [
            {
              id: 'req-1',
              name: 'Carla Nova',
              email: 'carla@empresa.com',
              role: 'reviewer',
              publicKey: 'PUB_CARLA',
              fingerprint: '3333333333333333333333333333333333333333333333333333333333333333',
              createdAt: new Date().toISOString(),
              status: 'pending',
              reviewedAt: null,
            },
          ],
        }),
      }),
    );

    await page.goto('/equipe');

    // Member row uses native button trigger; drawer is not open on initial load
    const memberTrigger = page.locator('button.equipe-member-trigger', { hasText: 'Bruno Autoria' });
    await expect(memberTrigger).toBeVisible();
    await expect(page.locator('#equipe-member-dialog[role="dialog"]')).toHaveCount(0);

    // Activate via keyboard Enter -> opens modal dialog and moves focus inside
    await memberTrigger.focus();
    await page.keyboard.press('Enter');
    const memberDialog = page.locator('#equipe-member-dialog[role="dialog"]');
    await expect(memberDialog).toBeVisible();
    expect(await memberDialog.evaluate(el => el.contains(document.activeElement))).toBe(true);

    // Escape closes dialog and restores focus to member button
    await page.keyboard.press('Escape');
    await expect(memberDialog).toBeHidden();
    await expect(memberTrigger).toBeFocused();

    // Copy fingerprint announces via LiveAnnouncer without moving focus
    const copyFpBtn = page.getByRole('button', { name: 'Copiar fingerprint de Bruno Autoria' });
    await copyFpBtn.focus();
    await copyFpBtn.click();
    const announcer = page.locator('[data-testid="live-announcer"][role="status"][aria-live="polite"]');
    await expect(announcer).toContainText('Fingerprint de Bruno Autoria copiado.');
    await expect(copyFpBtn).toBeFocused();

    // Batch invite toggle button exposes aria-expanded / aria-controls and visible <label>s
    const batchBtn = page.locator('button', { hasText: 'Convidar em lote' });
    await expect(batchBtn).toHaveAttribute('aria-expanded', 'false');
    await batchBtn.focus();
    await batchBtn.click();
    await expect(batchBtn).toHaveAttribute('aria-expanded', 'true');
    await expect(batchBtn).toHaveAttribute('aria-controls', 'equipe-batch-dialog');

    const batchDialog = page.locator('#equipe-batch-dialog[role="dialog"]');
    await expect(batchDialog).toBeVisible();
    // Background content is hidden from assistive technologies while modal dialog is open
    await expect(page.getByRole('button', { name: 'Convidar em lote' })).toHaveCount(0);
    const emailInput = batchDialog.getByLabel('E-mail do convite 1');
    const roleSelect = batchDialog.getByLabel('Papel do convite 1');
    await expect(emailInput).toBeVisible();
    await expect(roleSelect).toBeVisible();
    await emailInput.fill('novo@empresa.com');
    await batchDialog.getByRole('button', { name: 'Gerar convites em lote' }).click();

    // Token reveal toggle exposes aria-pressed
    const revealBtn = batchDialog.getByRole('button', { name: 'Mostrar código' });
    await expect(revealBtn).toHaveAttribute('aria-pressed', 'false');
    await revealBtn.click();
    const hideBtn = batchDialog.getByRole('button', { name: 'Ocultar código' });
    await expect(hideBtn).toHaveAttribute('aria-pressed', 'true');

    // Escape closes batch dialog and restores focus to batch button
    await page.keyboard.press('Escape');
    await expect(batchDialog).toBeHidden();
    await expect(batchBtn).toHaveAttribute('aria-expanded', 'false');
    await expect(batchBtn).toBeFocused();

    // Activations tab buttons expose aria-pressed
    await page.getByRole('tab', { name: /Ativações/ }).click();
    const activationBtn = page.locator('button.credential-request-item', { hasText: 'Carla Nova' });
    await expect(activationBtn).toHaveAttribute('aria-pressed', 'false');
    await activationBtn.click();
    await expect(activationBtn).toHaveAttribute('aria-pressed', 'true');
  });

  test('credenciais AccountManagement action drawer traps focus and restores focus on Escape', async ({ page }) => {
    await page.context().grantPermissions(['clipboard-read', 'clipboard-write']);
    await loginAs(page, 'owner');

    await page.route('**/api/accounts', route =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          accounts: [
            {
              id: 'author',
              name: 'Bruno Autoria',
              email: 'author@arkhe.local',
              role: 'author',
              status: 'active',
              fingerprint: '2222222222222222222222222222222222222222222222222222222222222222',
              revision: 1,
            },
          ],
          recoveryRequests: [],
        }),
      }),
    );

    await page.goto('/credenciais');
    const revokeBtn = page.getByRole('button', { name: 'Revogar', exact: true });
    await expect(revokeBtn).toBeVisible();
    await revokeBtn.focus();
    await revokeBtn.click();

    const actionDialog = page.locator('#directory-action-dialog[role="dialog"]');
    await expect(actionDialog).toBeVisible();
    expect(await actionDialog.evaluate(el => el.contains(document.activeElement))).toBe(true);

    await page.keyboard.press('Escape');
    await expect(actionDialog).toBeHidden();
    await expect(revokeBtn).toBeFocused();
  });

  test('LiveAnnouncerProvider announces polled status transitions in bancada without moving focus', async ({ page }) => {
    await loginAs(page, 'owner');

    let pollCount = 0;
    const makeRun = state => ({
      id: 'run-1',
      moduleId: 'arkhe-agent',
      objective: 'Acrescentar um teste de plano vazio em arkhe-agent.',
      state,
      createdAt: new Date().toISOString(),
    });

    await page.route('**/api/development', route => {
      pollCount += 1;
      const state = pollCount >= 2 ? 'passed' : 'running';
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          busy: state === 'running',
          policy: { sandboxConfigured: true },
          runs: [makeRun(state)],
        }),
      });
    });
    await page.route('**/api/development/catalog', route =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        headers: { etag: '"e2e-catalog-v1"', 'cache-control': 'private, no-cache' },
        body: JSON.stringify({
          modules: [{ id: 'arkhe-agent', path: 'cognition/arkhe-agent', boundary: 'reference', criterion: 'ok', test: 'cargo test' }],
        }),
      }),
    );
    await page.route('**/api/development/runs/run-1', route => {
      const state = pollCount >= 2 ? 'passed' : 'running';
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(makeRun(state)),
      });
    });
    await page.route('**/api/development/runs/run-1/preview', route =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ state: 'idle', attempts: 0, configured: false }),
      }),
    );

    await page.goto('/bancada');
    const stopBtn = page.getByRole('button', { name: 'Parar decisão' });
    await expect(stopBtn).toBeVisible();
    await stopBtn.focus();

    const announcer = page.locator('[data-testid="live-announcer"][role="status"][aria-live="polite"]');
    await expect(announcer).toContainText('Execução arkhe-agent: Sandbox aprovado.', { timeout: 12_000 });
    await expect(stopBtn).toBeFocused();
  });

  test('PasswordField and SearchFilterField avoid nested <label> controls and preserve label and clear focus behavior', async ({ page }) => {
    // /login: verify no nested button/div inside <label>, label click focuses #login-password, toggle works
    await page.goto('/login');
    await expect(page.locator('#login-password')).toBeVisible();
    await expect(page.locator('label button')).toHaveCount(0);
    await expect(page.locator('label div')).toHaveCount(0);

    await page.locator('label[for="login-password"]').click();
    await expect(page.locator('#login-password')).toBeFocused();

    const showPasswordBtn = page.getByRole('button', { name: 'Mostrar senha' });
    await expect(showPasswordBtn).toHaveAttribute('aria-pressed', 'false');
    await showPasswordBtn.click();
    await expect(page.locator('#login-password')).toHaveAttribute('type', 'text');
    const hidePasswordBtn = page.getByRole('button', { name: 'Ocultar senha' });
    await expect(hidePasswordBtn).toHaveAttribute('aria-pressed', 'true');
    await hidePasswordBtn.click();
    await expect(page.locator('#login-password')).toHaveAttribute('type', 'password');

    // Authenticate as owner to verify /documentos, /juridico, and /desenvolvimento
    await loginAs(page, 'owner');

    for (const route of ['/documentos', '/juridico']) {
      await page.goto(route);
      const searchInput = page.getByRole('textbox', { name: 'Filtrar documentos' });
      await expect(searchInput).toBeVisible();
      await expect(page.locator('label button')).toHaveCount(0);
      await expect(page.locator('label div')).toHaveCount(0);

      await searchInput.fill('arkhe');
      const clearBtn = page.locator('.library-tools .clear-filter');
      await expect(clearBtn).toBeVisible();
      await expect(clearBtn).toHaveAttribute('aria-label', 'Limpar busca');
      await clearBtn.click();
      await expect(searchInput).toHaveValue('');
      await expect(searchInput).toBeFocused();
    }

    await page.goto('/desenvolvimento');
    const catalogInput = page.getByRole('textbox', { name: 'Filtrar catálogo de módulos' });
    await expect(catalogInput).toBeVisible();
    await expect(page.locator('label button')).toHaveCount(0);
    await expect(page.locator('label div')).toHaveCount(0);

    await catalogInput.fill('arkhe-agent');
    const clearCatalogBtn = page.locator('.catalog-search .clear-filter');
    await expect(clearCatalogBtn).toBeVisible();
    await expect(clearCatalogBtn).toHaveAttribute('aria-label', 'Limpar filtro de módulos');
    await clearCatalogBtn.click();
    await expect(catalogInput).toHaveValue('');
    await expect(catalogInput).toBeFocused();
  });
});
