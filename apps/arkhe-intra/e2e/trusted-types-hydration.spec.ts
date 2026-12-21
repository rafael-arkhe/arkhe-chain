import { test, expect } from '@playwright/test';

const routesToTest = [
  { name: 'Static Route', url: '/' },
  { name: 'Dynamic Data Route', url: '/assistente' },
  { name: 'Audit Route', url: '/auditoria' },
];

for (const route of routesToTest) {
  test(`Hydration: ${route.name} has zero Trusted Types violations`, async ({ page }) => {
    const cspViolations: string[] = [];

    page.on('console', (msg) => {
      if (msg.type() === 'error' && msg.text().includes('Content Security Policy')) {
        cspViolations.push(msg.text());
      }
    });

    // Must use addInitScript so the listener survives navigation and hydration.
    // Never probe policy existence with createPolicy((s) => s) (violates XSS-I5).
    await page.addInitScript(() => {
      const w = window as unknown as { __tt_violations?: string[] };
      w.__tt_violations = [];
      window.addEventListener('securitypolicyviolation', (e) => {
        w.__tt_violations?.push(`${e.violatedDirective} blocked ${e.blockedURI}`);
      });
    });

    await page.goto(route.url, { waitUntil: 'domcontentloaded' });
    await expect(page.getByRole('main')).toBeVisible();

    const domViolations = await page.evaluate(() => {
      const w = window as unknown as { __tt_violations?: string[] };
      return w.__tt_violations ?? [];
    });

    expect(domViolations).toHaveLength(0);
    expect(cspViolations).toHaveLength(0);
  });
}
