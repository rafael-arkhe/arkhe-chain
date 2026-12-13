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

test.describe('WCAG 2.2 native dialogs, keyboard navigation, labels, live regions, and sidebar contrast', () => {
  test('sidebar .nav-section renders #bec6e0 with >= 4.5:1 contrast and shell banner exposes polite live region', async ({ page }) => {
    await loginAs(page, 'owner');
    await page.goto('/');

    const statusBanner = page.locator('.status-banner');
    await expect(statusBanner).toHaveAttribute('role', 'status');
    await expect(statusBanner).toHaveAttribute('aria-live', 'polite');

    const navSection = page.locator('.nav-section').first();
    await expect(navSection).toBeVisible();
    const color = await navSection.evaluate(el => getComputedStyle(el).color);
    const fg = parseRgb(color);
    expect(fg).toEqual([190, 198, 224]); // #bec6e0
    const ratio = contrastRatio(fg, [17, 34, 71]); // #112247
    expect(ratio).toBeGreaterThanOrEqual(4.5);
  });

  test('/equipe supports keyboard member dialog, batch panel Escape/focus restore, and visible batch labels', async ({ page }) => {
    await loginAs(page, 'owner');
    await page.goto('/equipe');

    // Member table uses native <button> inside name cell; pressing Enter opens modal <dialog>
    const firstMemberBtn = page.locator('button.equipe-member-trigger').first();
    await expect(firstMemberBtn).toBeVisible();
    await firstMemberBtn.focus();
    await page.keyboard.press('Enter');

    const memberDialog = page.locator('dialog.equipe-drawer[open]');
    await expect(memberDialog).toBeVisible();
    await expect(memberDialog.getByRole('button', { name: 'Fechar painel' })).toBeFocused();

    // Escape closes dialog and restores focus to the trigger button
    await page.keyboard.press('Escape');
    await expect(memberDialog).toHaveCount(0);
    await expect(firstMemberBtn).toBeFocused();

    // Batch toggle exposes aria-expanded/aria-controls, visible labels, and Escape focus restore
    const batchToggle = page.getByRole('button', { name: 'Convidar em lote' });
    await expect(batchToggle).toHaveAttribute('aria-expanded', 'false');
    await expect(batchToggle).toHaveAttribute('aria-controls', 'equipe-batch-panel');
    await batchToggle.focus();
    await page.keyboard.press('Space');

    const batchPanel = page.locator('#equipe-batch-panel');
    await expect(batchPanel).toBeVisible();
    await expect(batchToggle).toHaveAttribute('aria-expanded', 'true');
    await expect(batchPanel.getByLabel('E-mail 1')).toBeVisible();
    await expect(batchPanel.getByLabel('Papel 1')).toBeVisible();

    await page.keyboard.press('Escape');
    await expect(batchPanel).toHaveCount(0);
    await expect(batchToggle).toHaveAttribute('aria-expanded', 'false');
    await expect(batchToggle).toBeFocused();
  });

  test('/credenciais opens account action drawer as native modal <dialog> and restores focus on Escape', async ({ page }) => {
    await loginAs(page, 'owner');
    await page.goto('/credenciais');

    const actionTrigger = page.locator('.directory-action-btn').first();
    await expect(actionTrigger).toBeVisible();
    await actionTrigger.focus();
    await page.keyboard.press('Enter');

    const actionDialog = page.locator('dialog.directory-action-drawer[open]');
    await expect(actionDialog).toBeVisible();
    await expect(actionDialog.getByRole('button', { name: 'Fechar painel de ação' })).toBeFocused();

    await page.keyboard.press('Escape');
    await expect(actionDialog).toHaveCount(0);
    await expect(actionTrigger).toBeFocused();
  });

  test('/bancada and /desenvolvimento mount polite status live regions outside conditionals', async ({ page }) => {
    await loginAs(page, 'owner');

    await page.goto('/bancada');
    const bancadaStatus = page.locator('section[aria-label="Proposta selecionada"] [role="status"][aria-live="polite"]');
    await expect(bancadaStatus).toHaveCount(1);

    await page.goto('/desenvolvimento');
    const devLiveRegions = page.locator('main#conteudo [role="status"][aria-live="polite"]');
    await expect(devLiveRegions).toHaveCount(2);
  });
});
