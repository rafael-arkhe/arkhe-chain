import { test, expect } from '@playwright/test';

const govtechOrigin = (
  process.env.NEXT_PUBLIC_ARKHE_GOVTECH_URL ||
  process.env.ARKHE_GOVTECH_ORIGIN ||
  'http://127.0.0.1:3012'
).replace(/\/$/, '');

test.describe('Arkhe-Intra GovTech redirect contract', () => {
  test('redirects /govtech, /govtech/offline.html, and /govtech/:path* with HTTP 307 without requiring GovTech server', async ({ request }) => {
    const rootRes = await request.get('/govtech', { maxRedirects: 0 });
    expect(rootRes.status()).toBe(307);
    expect(rootRes.headers()['location']).toBe(`${govtechOrigin}/`);

    const offlineRes = await request.get('/govtech/offline.html', { maxRedirects: 0 });
    expect(offlineRes.status()).toBe(307);
    expect(offlineRes.headers()['location']).toBe(`${govtechOrigin}/govtech/offline.html`);

    const subPathRes = await request.get('/govtech/processos', { maxRedirects: 0 });
    expect(subPathRes.status()).toBe(307);
    expect(subPathRes.headers()['location']).toBe(`${govtechOrigin}/processos`);
  });
});
