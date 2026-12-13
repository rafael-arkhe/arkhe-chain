#!/usr/bin/env node
/**
 * Isolated E2E server launcher for Arkhe GovTech Playwright cross-browser suites.
 * Creates a fresh temporary data directory, provisions isolated accounts/keys via
 * the shared @intra setup script, writes fixture metadata to
 * ARKHE_GOVTECH_E2E_FIXTURE_FILE, and starts apps/arkhe-govtech directly.
 */
import { mkdtempSync, readFileSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { spawn, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const cwd = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const intraDir = resolve(cwd, '..', 'arkhe-intra');
const port = Number(process.env.ARKHE_GOVTECH_E2E_PORT || 3112);
const origin = `http://127.0.0.1:${port}`;
const fixtureFile =
  process.env.ARKHE_GOVTECH_E2E_FIXTURE_FILE || resolve(cwd, '.e2e-fixture.json');
const dataDir = mkdtempSync(join(tmpdir(), 'arkhe-govtech-e2e-'));

const env = {
  ...process.env,
  ARKHE_INTRA_DATA_DIR: dataDir,
  ARKHE_GOVTECH_ORIGIN: origin,
  ARKHE_INTRA_ORIGIN: origin,
  ARKHE_REKOR_URL: '',
  ARKHE_REKOR_PUBLIC_KEY_FILE: '',
  NEXT_TELEMETRY_DISABLED: '1',
};

if (!existsSync(join(cwd, '.next', 'BUILD_ID'))) {
  execFileSync(process.execPath, ['scripts/build.mjs'], { cwd, env, stdio: 'inherit' });
}

execFileSync(process.execPath, [join(intraDir, 'scripts', 'setup.mjs')], {
  cwd: intraDir,
  env,
  stdio: 'pipe',
});

const credentials = JSON.parse(readFileSync(join(dataDir, 'credentials.json'), 'utf8'));
writeFileSync(
  fixtureFile,
  JSON.stringify({ origin, dataDir, credentials }, null, 2),
  'utf8',
);

const localNextBin = resolve(cwd, 'node_modules/next/dist/bin/next');
const nextBin = existsSync(localNextBin)
  ? localNextBin
  : resolve(cwd, '../../node_modules/next/dist/bin/next');

const child = spawn(
  process.execPath,
  [nextBin, 'start', '--hostname', '127.0.0.1', '--port', String(port)],
  { cwd, env, stdio: 'inherit' },
);

let cleaned = false;
function cleanup(signal) {
  if (cleaned) return;
  cleaned = true;
  try { child.kill(signal || 'SIGTERM'); } catch {}
  try { rmSync(dataDir, { recursive: true, force: true }); } catch {}
  try { rmSync(fixtureFile, { force: true }); } catch {}
}

process.on('SIGINT', () => { cleanup('SIGINT'); process.exit(0); });
process.on('SIGTERM', () => { cleanup('SIGTERM'); process.exit(0); });
child.on('exit', (code) => {
  cleanup();
  process.exit(code ?? 0);
});
