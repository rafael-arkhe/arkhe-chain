import { test, expect } from '@playwright/test';
import { createHash, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { credentialFor, loadFixture, privateKeyPath } from './helpers.mjs';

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

async function apiJson(origin, path, cookie, body) {
  const res = await fetch(`${origin}/api/${path}`, {
    method: body === undefined ? 'GET' : 'POST',
    headers: {
      Origin: origin,
      'Content-Type': 'application/json',
      ...(cookie ? { Cookie: cookie } : {}),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const json = await res.json();
  return { status: res.status, cookie: res.headers.get('set-cookie')?.split(';')[0], json };
}

test.describe('GovTech Offline Web Crypto verifier', () => {
  test('/govtech/offline.html verifies valid GovTech bundle via Web Crypto and rejects wrong checkpoint', async ({ page, browserName }) => {
    const { origin } = loadFixture();
    const cookies = {};
    for (const role of ['author', 'reviewer', 'owner']) {
      const login = await apiJson(origin, 'login', null, credentialFor(role));
      expect(login.status).toBe(200);
      cookies[role] = login.cookie;
    }

    const created = await apiJson(origin, 'govtech/cases', cookies.author, {
      title: `GovTech offline ${browserName}`,
      reference: `OFF-${Date.now().toString().slice(-6)}`,
      agency: 'inovacao',
      kind: 'despesa',
      body: 'Verificação offline via Web Crypto SHA-256 + Ed25519.',
      sourceDigest: createHash('sha256').update(`offline-gov-${browserName}`).digest('hex'),
      items: [{ label: 'Item sintético', amount: 15000 }],
    });
    expect(created.status).toBe(201);
    let c = created.json;

    const submitted = await apiJson(origin, `govtech/cases/${c.id}/action`, cookies.author, {
      revision: c.revision,
      action: 'submit',
    });
    expect(submitted.status).toBe(200);
    c = submitted.json;

    const ch = await apiJson(origin, `govtech/cases/${c.id}/challenge`, cookies.reviewer);
    expect(ch.status).toBe(200);
    const sig = sign(
      null,
      Buffer.from(ch.json.statement),
      readFileSync(privateKeyPath('reviewer')),
    ).toString('base64');
    const approved = await apiJson(origin, `govtech/cases/${c.id}/action`, cookies.reviewer, {
      revision: c.revision,
      action: 'approve',
      statement: ch.json.statement,
      signature: sig,
    });
    expect(approved.status).toBe(200);
    c = approved.json;

    const executed = await apiJson(origin, `govtech/cases/${c.id}/action`, cookies.owner, {
      revision: c.revision,
      action: 'execute',
    });
    expect(executed.status).toBe(200);

    const exported = await apiJson(origin, `govtech/cases/${c.id}/export`, cookies.owner);
    expect(exported.status).toBe(200);
    const bundle = exported.json;

    await page.goto('/govtech/offline.html');
    await expect(page.locator('h1')).toContainText(/Verifique a evidência/i);

    // SC 1.4.11: Input borders must achieve >= 3:1 contrast against input and main backgrounds
    const offlineColors = await page.evaluate(() => {
      const mainBg = getComputedStyle(document.querySelector('main')).backgroundColor;
      const fileStyle = getComputedStyle(document.querySelector('#file'));
      const checkpointStyle = getComputedStyle(document.querySelector('#checkpoint'));
      return {
        mainBg,
        fileBorder: fileStyle.borderTopColor,
        fileBg: fileStyle.backgroundColor,
        checkpointBorder: checkpointStyle.borderTopColor,
        checkpointBg: checkpointStyle.backgroundColor,
      };
    });
    expect(contrastRatio(offlineColors.fileBorder, offlineColors.fileBg)).toBeGreaterThanOrEqual(3);
    expect(contrastRatio(offlineColors.fileBorder, offlineColors.mainBg)).toBeGreaterThanOrEqual(3);
    expect(contrastRatio(offlineColors.checkpointBorder, offlineColors.checkpointBg)).toBeGreaterThanOrEqual(3);
    expect(contrastRatio(offlineColors.checkpointBorder, offlineColors.mainBg)).toBeGreaterThanOrEqual(3);

    await page.locator('#file').setInputFiles({
      name: 'govtech-bundle.json',
      mimeType: 'application/json',
      buffer: Buffer.from(JSON.stringify(bundle)),
    });
    await page.locator('#checkpoint').fill(bundle.checkpoint);
    await page.locator('#verify').click();

    await expect(page.locator('#result')).toHaveClass(/good/);
    await expect(page.locator('#result')).toContainText(/eventos verificados/i);

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await page.screenshot({ path: '/tmp/e2e-offline-govtech.png', fullPage: true });
    }

    // Wrong checkpoint must fail closed
    await page.locator('#checkpoint').fill('0'.repeat(64));
    await page.locator('#verify').click();
    await expect(page.locator('#result')).toHaveClass(/bad/);
    await expect(page.locator('#result')).toContainText(/Falha:/i);
  });
});
