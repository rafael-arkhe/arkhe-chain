import { test, expect } from '@playwright/test';
import { sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { credentialFor, loadFixture, privateKeyPath } from './helpers.mjs';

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

test.describe('Offline Web Crypto & WASM verifiers', () => {
  test('/offline/index.html verifies valid Arkhe-Intra bundle and rejects tampered bundle', async ({ page, browserName }) => {
    const { origin } = loadFixture();
    const cookies = {};
    for (const role of ['author', 'reviewer', 'owner']) {
      const login = await apiJson(origin, 'login', null, credentialFor(role));
      expect(login.status).toBe(200);
      cookies[role] = login.cookie;
    }

    const created = await apiJson(origin, 'documents', cookies.author, {
      title: `Pacote offline ${browserName}`,
      department: 'Jurídico & Compliance',
      body: 'Documento sintético para verificação offline BLAKE3 WASM + Web Crypto Ed25519.',
    });
    expect(created.status).toBe(201);
    const docId = created.json.id;

    for (const [role, action] of [['author', 'submit'], ['reviewer', 'review'], ['owner', 'approve']]) {
      const ch = await apiJson(origin, `documents/${docId}/challenge`, cookies[role], { action });
      expect(ch.status).toBe(200);
      const signature = sign(
        null,
        Buffer.from(ch.json.statement),
        readFileSync(privateKeyPath(role)),
      ).toString('base64');
      const tr = await apiJson(origin, `documents/${docId}/transition`, cookies[role], {
        action,
        signature,
        digest: ch.json.digest,
        revision: ch.json.revision,
      });
      expect(tr.status).toBe(200);
    }

    const exported = await apiJson(origin, `documents/${docId}/export`, cookies.owner);
    expect(exported.status).toBe(200);
    const bundleJson = exported.json;
    const trustRoot = await apiJson(origin, 'trust-root', cookies.owner);

    await page.goto('/offline/index.html');
    await expect(page.locator('h1')).toContainText(/evidência/i);

    await page.locator('#evidence').setInputFiles({
      name: 'intra-bundle.json',
      mimeType: 'application/json',
      buffer: Buffer.from(JSON.stringify(bundleJson)),
    });
    if (trustRoot.status === 200) {
      await page.locator('#trust').setInputFiles({
        name: 'trust-root.json',
        mimeType: 'application/json',
        buffer: Buffer.from(JSON.stringify(trustRoot.json)),
      });
    }
    await page.locator('#verify').click();

    await expect(page.locator('#result')).toBeVisible();
    await expect(page.locator('#checks')).toContainText(/PASS/);

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await page.screenshot({ path: '/tmp/e2e-offline-intra.png', fullPage: true });
    }

    // Tamper with document body and verify fail-closed
    const tampered = structuredClone(bundleJson);
    if (tampered.document) tampered.document.body = 'ADULTERADO';
    await page.locator('#evidence').setInputFiles({
      name: 'tampered-bundle.json',
      mimeType: 'application/json',
      buffer: Buffer.from(JSON.stringify(tampered)),
    });
    await page.locator('#verify').click();
    await expect(page.locator('#checks')).toContainText(/FAIL/);
  });
});
