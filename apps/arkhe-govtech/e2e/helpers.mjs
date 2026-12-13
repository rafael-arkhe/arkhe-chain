import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const appRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');

export function loadFixture() {
  const fixtureFile =
    process.env.ARKHE_GOVTECH_E2E_FIXTURE_FILE || resolve(appRoot, '.e2e-fixture.json');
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

export async function loginAs(page, role) {
  const { origin } = loadFixture();
  const cred = credentialFor(role);
  const res = await page.request.post(`${origin}/api/login`, {
    headers: {
      Origin: origin,
      'Content-Type': 'application/json',
    },
    data: {
      email: cred.email,
      password: cred.password,
    },
  });
  if (res.status() !== 200) {
    throw new Error(`GovTech E2E login failed for ${role}: HTTP ${res.status()} ${await res.text()}`);
  }
  await page.goto('/');
}
