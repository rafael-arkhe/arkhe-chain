import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const appRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');

export function loadFixture() {
  const fixtureFile = process.env.ARKHE_E2E_FIXTURE_FILE || resolve(appRoot, '.e2e-fixture.json');
  return JSON.parse(readFileSync(fixtureFile, 'utf8'));
}

export function credentialFor(role) {
  const { credentials } = loadFixture();
  const entry = credentials.find((row) => row.email.startsWith(`${role}@`));
  if (!entry) throw new Error(`Missing credential for role ${role}`);
  return entry;
}

export function privateKeyPath(role) {
  const { dataDir } = loadFixture();
  return join(dataDir, `${role}.private.pem`);
}

export async function loginAs(page, role, nextPath = null) {
  const cred = credentialFor(role);
  const target = nextPath ? `/login?next=${encodeURIComponent(nextPath)}` : '/login';
  await page.goto(target);
  await page.locator('input[name="email"]').fill(cred.email);
  await page.locator('input[name="password"]').fill(cred.password);
  await page.getByRole('button', { name: /Acessar ambiente/i }).click();
  if (nextPath === '/govtech' || nextPath?.startsWith('/govtech/')) {
    const { govtechOrigin = 'http://127.0.0.1:3012' } = loadFixture();
    const expectedPath = nextPath.slice('/govtech'.length) || '/';
    await page.waitForURL((url) => url.origin === govtechOrigin && url.pathname === expectedPath);
  } else if (nextPath) {
    await page.waitForURL((url) => url.pathname === nextPath);
  } else {
    await page.waitForURL((url) => url.pathname === '/');
  }
}
