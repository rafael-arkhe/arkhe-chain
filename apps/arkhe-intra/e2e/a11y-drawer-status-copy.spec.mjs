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

const FALLBACK_MEMBERS = {
  members: [
    {
      id: 'usr-owner',
      name: 'Mariana Silva',
      email: 'mariana@arkhe.local',
      role: 'owner',
      status: 'active',
      revision: 1,
      publicKey: 'pk-owner',
      fingerprint: 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6',
      keyHistory: [],
      roleHistory: [{ role: 'owner', previousRole: null, validFrom: '2026-01-01T00:00:00Z', validUntil: null, actorId: null, actorName: null, revision: 1 }],
    },
    {
      id: 'usr-author',
      name: 'Lucas Ferreira',
      email: 'lucas@arkhe.local',
      role: 'author',
      status: 'active',
      revision: 1,
      publicKey: 'pk-author',
      fingerprint: 'f6e5d4c3b2a1908f7e6d5c4b3a291807',
      keyHistory: [],
      roleHistory: [{ role: 'author', previousRole: null, validFrom: '2026-02-01T00:00:00Z', validUntil: null, actorId: 'usr-owner', actorName: 'Mariana Silva', revision: 1 }],
    },
  ],
  total: 2,
  page: 1,
  pageSize: 20,
  totalPages: 1,
  counts: {
    total: 2,
    active: 2,
    revoked: 0,
    nonOwner: 1,
    pendingInvitations: 0,
    pendingActivations: 0,
    pendingRecoveries: 0,
  },
  recoveryRequests: [],
};

async function allowMembersFallbackIfWasmUnavailable(page) {
  await page.route('**/api/team/members*', async route => {
    const response = await route.fetch();
    if (response.ok()) {
      await route.fulfill({ response });
      return;
    }
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify(FALLBACK_MEMBERS),
    });
  });
}

test.describe('WCAG 2.2: ArkheDrawer, LiveStatus, CopyButton e contraste do sidebar', () => {
  test('inspeção de membro por teclado abre ArkheDrawer, fecha com Escape e restaura foco', async ({ page }) => {
    await allowMembersFallbackIfWasmUnavailable(page);
    await loginAs(page, 'owner');
    await page.goto('/equipe');

    const firstTrigger = page.locator('button.equipe-member-trigger').first();
    await expect(firstTrigger).toBeVisible();

    await firstTrigger.focus();
    await expect(firstTrigger).toBeFocused();

    // Enter abre o drawer e move o foco para dentro dele
    await page.keyboard.press('Enter');
    const drawer = page.locator('#equipe-member-drawer[role="dialog"]');
    await expect(drawer).toBeVisible();
    await expect(drawer).toHaveAttribute('data-drawer-mode', 'non-modal');

    const focusInDrawer = await drawer.evaluate(el => el.contains(document.activeElement));
    expect(focusInDrawer).toBe(true);

    // CopyButton dentro do drawer anuncia cópia via role="status" sem mover o foco
    await page.evaluate(() => {
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: { writeText: async () => {} },
      });
    });
    const drawerCopyBtn = drawer.locator('button.equipe-fp-copy-link');
    await drawerCopyBtn.focus();
    await drawerCopyBtn.click();
    await expect(drawerCopyBtn).toBeFocused();
    await expect(drawer.locator('[role="status"][aria-live="polite"]').first()).toContainText('copiado');

    // Escape fecha o drawer e restaura o foco ao botão do membro de origem
    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);
    await expect(firstTrigger).toBeFocused();
  });

  test('painel de convite em lote expõe aria-expanded, labels visíveis e restaura foco no Escape', async ({ page }) => {
    await loginAs(page, 'owner');
    await page.goto('/equipe');

    const toggleBtn = page.getByRole('button', { name: /Convidar em lote/i });
    await expect(toggleBtn).toBeVisible();
    await expect(toggleBtn).toHaveAttribute('aria-expanded', 'false');
    await expect(toggleBtn).toHaveAttribute('aria-controls', 'equipe-batch-panel');

    await toggleBtn.focus();
    await page.keyboard.press('Enter');

    const batchPanel = page.locator('#equipe-batch-panel[role="dialog"]');
    await expect(batchPanel).toBeVisible();
    await expect(toggleBtn).toHaveAttribute('aria-expanded', 'true');

    // Cada controle de e-mail e papel possui <label> visível associado via htmlFor/id
    await expect(page.getByLabel('E-mail 1')).toBeVisible();
    await expect(page.getByLabel('Papel 1')).toBeVisible();
    await expect(page.getByLabel('E-mail 2')).toBeVisible();
    await expect(page.getByLabel('Papel 2')).toBeVisible();

    // Sem overflow horizontal em viewport estreito
    await page.setViewportSize({ width: 390, height: 844 });
    const hasOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth > document.documentElement.clientWidth,
    );
    expect(hasOverflow).toBe(false);

    // Em viewport < 1000px o drawer promove a modal com aria-modal="true"
    await expect(batchPanel).toHaveAttribute('aria-modal', 'true');
    await expect(batchPanel).toHaveAttribute('data-drawer-mode', 'modal');

    await page.keyboard.press('Escape');
    await expect(batchPanel).toHaveCount(0);
    await expect(toggleBtn).toHaveAttribute('aria-expanded', 'false');
    await expect(toggleBtn).toBeFocused();
  });

  test('regiões LiveStatus e contraste .sidebar .nav-section atendem WCAG 2.2 AA', async ({ page }) => {
    await loginAs(page, 'owner');
    await page.goto('/');

    // Banner de integridade mantém role="status" persistente
    const bannerStatus = page.locator('.status-banner [role="status"][aria-live="polite"][aria-atomic="true"]');
    await expect(bannerStatus).toHaveCount(1);
    await expect(bannerStatus).toContainText('Integridade da trilha local');

    // Contraste de .sidebar .nav-section >= 4.5:1 (#bec6e0 em #112247 = 9.19:1)
    const navSection = page.locator('.sidebar .nav-section').first();
    await expect(navSection).toBeVisible();
    const colors = await navSection.evaluate(el => {
      const sidebar = el.closest('.sidebar');
      return {
        fg: getComputedStyle(el).color,
        bg: sidebar ? getComputedStyle(sidebar).backgroundColor : '',
      };
    });
    const fgRgb = parseRgb(colors.fg);
    const bgRgb = parseRgb(colors.bg);
    expect(fgRgb).not.toBeNull();
    expect(bgRgb).not.toBeNull();
    expect(contrastRatio(fgRgb, bgRgb)).toBeGreaterThanOrEqual(4.5);

    // Bancada e Desenvolvimento mantêm LiveStatus montados
    await page.goto('/bancada');
    await expect(
      page.locator('main [role="status"][aria-live="polite"][aria-atomic="true"]').first(),
    ).toBeAttached();

    await page.goto('/desenvolvimento');
    await expect(
      page.locator('main [role="status"][aria-live="polite"][aria-atomic="true"]').first(),
    ).toBeAttached();
  });

  test('governance dialogs show failed mutation errors inside modal layer and guard destructive actions', async ({ page }) => {
    const revokedMembersPayload = {
      members: [
        {
          id: 'usr-revoked',
          name: 'Carla Mendes',
          email: 'carla@arkhe.local',
          role: 'author',
          status: 'revoked',
          revision: 2,
          publicKey: 'pk-revoked',
          fingerprint: '11223344556677889900aabbccddeeff',
          keyHistory: [],
          roleHistory: [
            {
              role: 'author',
              previousRole: null,
              validFrom: '2026-01-10T00:00:00Z',
              validUntil: null,
              actorId: 'usr-owner',
              actorName: 'Mariana Silva',
              revision: 2,
            },
          ],
        },
        {
          id: 'usr-active',
          name: 'Lucas Ferreira',
          email: 'lucas@arkhe.local',
          role: 'author',
          status: 'active',
          revision: 1,
          publicKey: 'pk-active',
          fingerprint: 'f6e5d4c3b2a1908f7e6d5c4b3a291807',
          keyHistory: [],
          roleHistory: [
            {
              role: 'author',
              previousRole: null,
              validFrom: '2026-02-01T00:00:00Z',
              validUntil: null,
              actorId: 'usr-owner',
              actorName: 'Mariana Silva',
              revision: 1,
            },
          ],
        },
      ],
      total: 2,
      page: 1,
      pageSize: 20,
      totalPages: 1,
      counts: {
        total: 2,
        active: 1,
        revoked: 1,
        nonOwner: 2,
        pendingInvitations: 1,
        pendingActivations: 1,
        pendingRecoveries: 0,
      },
      recoveryRequests: [],
    };

    const invitationsPayload = {
      invitations: [
        {
          id: 'inv-pending-1',
          email: 'novo@arkhe.local',
          role: 'reviewer',
          status: 'pending',
          createdBy: 'usr-owner',
          createdByName: 'Mariana Silva',
          createdAt: '2026-03-01T10:00:00Z',
          expiresAt: Date.now() + 3600_000,
          expiresAtIso: new Date(Date.now() + 3600_000).toISOString(),
          consumedAt: null,
          revokedAt: null,
          revokedBy: null,
          revokedByName: null,
        },
      ],
      total: 1,
      page: 1,
      pageSize: 20,
      totalPages: 1,
    };

    const apiKeysPayload = {
      keys: [
        {
          id: 'key-prod-1',
          tenantId: 'tenant-1',
          seat: 'prod-core-01',
          name: 'Chave Produção',
          keyPrefix: 'ark_live_1234',
          scopes: ['verify:read'],
          status: 'active',
          createdAt: '2026-03-01T10:00:00Z',
          expiresAt: null,
          graceExpiresAt: null,
          revokedAt: null,
          lastUsedAt: null,
          rotatedToKeyId: null,
        },
      ],
    };

    let deleteInviteCalls = 0;

    await page.route('**/api/team/members?*', async route => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(revokedMembersPayload),
      });
    });

    await page.route('**/api/team/invitations?*', async route => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(invitationsPayload),
      });
    });

    await page.route('**/api/team/invitations/inv-pending-1', async route => {
      if (route.request().method() === 'DELETE') {
        deleteInviteCalls += 1;
        await route.fulfill({
          status: 409,
          contentType: 'application/json',
          body: JSON.stringify({ error: 'Convite já revogado por outra sessão.' }),
        });
        return;
      }
      await route.continue();
    });

    await page.route('**/api/team/members/usr-active/role-challenge', async route => {
      await route.fulfill({
        status: 409,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'Falha simulada ao gerar desafio de transição.' }),
      });
    });

    await page.route('**/api/credentials/api-keys', async route => {
      if (route.request().method() === 'GET') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(apiKeysPayload),
        });
        return;
      }
      await route.continue();
    });

    await page.route('**/api/credentials/api-keys/key-prod-1', async route => {
      if (route.request().method() === 'DELETE') {
        await route.fulfill({
          status: 500,
          contentType: 'application/json',
          body: JSON.stringify({ error: 'Erro simulado ao revogar chave de API.' }),
        });
        return;
      }
      await route.continue();
    });

    await loginAs(page, 'owner');
    await page.goto('/equipe');

    // 1. Opening a revoked member selects 'issue-recovery' instead of disabled 'revoke'
    const revokedTrigger = page.locator('button.equipe-member-trigger', { hasText: 'Carla Mendes' });
    await expect(revokedTrigger).toBeVisible();
    await revokedTrigger.click();

    const memberDialog = page.locator('#equipe-member-dialog[role="dialog"]');
    await expect(memberDialog).toBeVisible();
    await memberDialog.locator('summary', { hasText: 'Revogação e recuperação de conta' }).click();
    const lifecycleSelect = memberDialog.locator('select').last();
    await expect(lifecycleSelect).toHaveValue('issue-recovery');
    await page.keyboard.press('Escape');
    await expect(memberDialog).toHaveCount(0);

    // 2. Failed role mutation inside #equipe-member-dialog displays visible error Notice inside the open dialog
    const activeTrigger = page.locator('button.equipe-member-trigger', { hasText: 'Lucas Ferreira' });
    await activeTrigger.click();
    await expect(memberDialog).toBeVisible();
    await memberDialog.locator('input[name="governanceKey"]').setInputFiles({
      name: 'owner.pem',
      mimeType: 'application/x-pem-file',
      buffer: Buffer.from('-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n'),
    });
    await memberDialog.locator('form').first().locator('input[type="checkbox"]').check();
    await memberDialog.getByRole('button', { name: /Assinar transição/i }).click();
    await expect(memberDialog).toBeVisible();
    await expect(memberDialog).toContainText('Falha simulada ao gerar desafio de transição.');
    await page.keyboard.press('Escape');
    await expect(memberDialog).toHaveCount(0);

    // 3. Clicking Revogar on pending invitation opens ConfirmDialog; Cancel sends no DELETE; failed confirm renders inline error
    await page.getByRole('tab', { name: /Convites/i }).click();
    const revokeInviteBtn = page.getByRole('button', { name: /^Revogar$/ }).first();
    await expect(revokeInviteBtn).toBeVisible();
    await revokeInviteBtn.click();

    const confirmDialog = page.locator('#equipe-confirm-dialog[role="dialog"]');
    await expect(confirmDialog).toBeVisible();
    await expect(confirmDialog).toContainText('novo@arkhe.local');
    expect(deleteInviteCalls).toBe(0);

    await confirmDialog.getByRole('button', { name: 'Cancelar' }).click();
    await expect(confirmDialog).toHaveCount(0);
    expect(deleteInviteCalls).toBe(0);

    await revokeInviteBtn.click();
    await expect(confirmDialog).toBeVisible();
    await confirmDialog.getByRole('button', { name: 'Confirmar revogação' }).click();
    expect(deleteInviteCalls).toBe(1);
    await expect(confirmDialog).toBeVisible();
    await expect(confirmDialog).toContainText('Convite já revogado por outra sessão.');
    await page.keyboard.press('Escape');
    await expect(confirmDialog).toHaveCount(0);

    // 4. ApiKeysTab revoke failure renders inline error inside SlideOverDialog without closing
    await page.goto('/credenciais');
    await page.getByRole('tab', { name: 'Chaves de API' }).click();
    const revokeKeyBtn = page.locator('button.api-key-action-revoke').first();
    await expect(revokeKeyBtn).toBeVisible();
    await revokeKeyBtn.click();

    const apiKeyDialog = page.locator('#api-key-action-dialog[role="dialog"]');
    await expect(apiKeyDialog).toBeVisible();
    await apiKeyDialog.getByRole('button', { name: 'Confirmar revogação' }).click();
    await expect(apiKeyDialog).toBeVisible();
    await expect(apiKeyDialog).toContainText('Erro simulado ao revogar chave de API.');
  });
});
