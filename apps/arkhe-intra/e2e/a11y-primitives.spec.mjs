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

test.describe('WCAG 2.2 accessibility primitives: tokens, focus rings, MenuButton, and PublicMain', () => {
  test('surface switcher supports full keyboard navigation and Escape focus restoration', async ({ page }) => {
    await loginAs(page, 'owner');
    await page.goto('/');

    const trigger = page.locator('.surface-switcher-trigger');
    await expect(trigger).toBeVisible();
    await expect(trigger).toHaveAttribute('aria-haspopup', 'menu');
    await expect(trigger).toHaveAttribute('aria-expanded', 'false');

    // Open with ArrowDown -> focuses first menuitemradio
    await trigger.focus();
    await page.keyboard.press('ArrowDown');
    const menu = page.locator('.surface-switcher-menu[role="menu"]');
    await expect(menu).toBeVisible();
    await expect(trigger).toHaveAttribute('aria-expanded', 'true');

    const items = menu.locator('[role="menuitemradio"]');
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

    // Enter opens menu, ArrowDown/End selects GovTech, Enter navigates
    await page.keyboard.press('Enter');
    await expect(menu).toBeVisible();
    await page.keyboard.press('End');
    await expect(items.nth(2)).toBeFocused();
    await page.keyboard.press('Enter');
    await page.waitForURL(/\/govtech/);
    await expect(page.locator('[data-surface="govtech"]').first()).toBeVisible();
  });

  test('form controls meet >=3:1 border contrast and show two-color focus rings on Core and GovTech', async ({ page }) => {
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

    // Check GovTech Processos filter bar border contrast and :focus-within ring
    await page.goto('/govtech');
    await page.locator('.gov-toolbar').getByRole('button', { name: 'Processos' }).click();
    const govFilterLabel = page.locator('.gov-filters > label');
    await expect(govFilterLabel).toBeVisible();

    const govLabelBorder = await govFilterLabel.evaluate(el => getComputedStyle(el).borderTopColor);
    const govSelectBorder = await page.locator('.gov-filters select').first().evaluate(el => getComputedStyle(el).borderTopColor);
    expect(contrastRatio(parseRgb(govLabelBorder), [255, 255, 255])).toBeGreaterThanOrEqual(3);
    expect(contrastRatio(parseRgb(govSelectBorder), [255, 255, 255])).toBeGreaterThanOrEqual(3);

    await page.locator('.gov-filters input').focus();
    const govFocus = await govFilterLabel.evaluate(el => ({
      outlineStyle: getComputedStyle(el).outlineStyle,
      outlineWidth: parseFloat(getComputedStyle(el).outlineWidth),
      boxShadow: getComputedStyle(el).boxShadow,
    }));
    expect(govFocus.outlineStyle).toBe('solid');
    expect(govFocus.outlineWidth).toBeGreaterThanOrEqual(3);
    expect(govFocus.boxShadow).not.toBe('none');

    if (process.env.ARKHE_E2E_SCREENSHOTS) {
      await page.screenshot({ path: '/tmp/a11y-govtech-focus-ring.png', fullPage: false });
      const trigger = page.locator('.surface-switcher-trigger');
      await trigger.focus();
      await page.keyboard.press('Enter');
      await expect(page.locator('.surface-switcher-menu[role="menu"]')).toBeVisible();
      await page.screenshot({ path: '/tmp/a11y-surface-switcher-menu.png', fullPage: false });
      await page.keyboard.press('Escape');
    }
  });

  test('PIX verifier exposes a single <main> landmark on /verificar/pix and zero nested <main> on /enterprise/recibos', async ({ page }) => {
    test.skip(process.env.ARKHE_PIX_RECEIPTS !== '1', 'ARKHE_PIX_RECEIPTS=1 not enabled');

    await page.goto('/verificar/pix');
    await expect(page.locator('main#conteudo')).toHaveCount(1);
    await expect(page.locator('main')).toHaveCount(1);
    await expect(page.locator('main#conteudo h1')).toBeVisible();
    await expect(page.locator('main#conteudo section.pix-panel')).toBeVisible();

    const textareaBorder = await page.locator('#pix-receipt').evaluate(el => getComputedStyle(el).borderTopColor);
    expect(contrastRatio(parseRgb(textareaBorder), [255, 255, 255])).toBeGreaterThanOrEqual(3);

    if (process.env.ARKHE_E2E_SCREENSHOTS) {
      await page.screenshot({ path: '/tmp/a11y-verificar-pix.png', fullPage: false });
    }

    await loginAs(page, 'owner');
    await page.goto('/enterprise/recibos');
    await expect(page.locator('main')).toHaveCount(1);
    await expect(page.locator('main main')).toHaveCount(0);
    await expect(page.locator('main section.pix-panel')).toBeVisible();
  });
});
