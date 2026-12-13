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
    test.skip(process.env.ARKHE_PIX_RECEIPTS !== '1', 'ARKHE_PIX_RECEIPTS=1 not enabled');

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

  test('BenchModal traps focus and restores focus to its trigger on Escape close', async ({ page }) => {
    await loginAs(page, 'owner');
    await page.goto('/bancada/politica');

    const openBtn = page.getByRole('button', { name: 'Abrir função' });
    await expect(openBtn).toBeVisible();
    await openBtn.focus();
    await openBtn.click();

    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    const labelledBy = await dialog.getAttribute('aria-labelledby');
    expect(labelledBy).toBeTruthy();
    await expect(page.locator(`#${labelledBy}`)).toBeVisible();

    // Focus must move inside the dialog
    const focusInsideDialog = await dialog.evaluate(el => el.contains(document.activeElement));
    expect(focusInsideDialog).toBe(true);

    // Escape closes dialog and restores focus to the trigger button
    await page.keyboard.press('Escape');
    await expect(dialog).toBeHidden();
    await expect(openBtn).toBeFocused();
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
});
