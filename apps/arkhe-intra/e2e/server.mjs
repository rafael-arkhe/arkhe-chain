#!/usr/bin/env node
/**
 * Isolated dual-app E2E server launcher for Playwright cross-browser suites.
 * Creates a fresh temporary data directory, provisions isolated accounts/keys,
 * writes fixture metadata to ARKHE_E2E_FIXTURE_FILE, and runs both
 * apps/arkhe-govtech and apps/arkhe-intra against the same data directory.
 */
import { mkdtempSync, readFileSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { spawn, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const cwd = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const govtechDir = resolve(cwd, '..', 'arkhe-govtech');
const isMainModule = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);

function resolveNextBin(appDir) {
  const localBin = join(appDir, 'node_modules/next/dist/bin/next');
  return existsSync(localBin) ? localBin : resolve(cwd, '../../node_modules/next/dist/bin/next');
}

/**
 * Deterministic readiness probe for Next.js E2E servers.
 * Verifies HTTP 200 and JSON payload `{ status: 'ok' }` from `/api/health`
 * and fails fast if the child process exits prematurely.
 */
export async function waitForServerReady(
  healthUrl,
  child,
  label,
  { maxAttempts = 120, intervalMs = 500 } = {},
) {
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    try {
      const response = await fetch(healthUrl, {
        headers: { accept: 'application/json' },
      });
      if (response.ok) {
        const body = await response.json().catch(() => null);
        if (body && body.status === 'ok') {
          return body;
        }
      }
    } catch {
      // Wait for server startup.
    }
    if (child && child.exitCode !== null) {
      throw new Error(`${label} exited prematurely with code ${child.exitCode}`);
    }
    await new Promise((resolveWait) => setTimeout(resolveWait, intervalMs));
  }
  throw new Error(`Timed out waiting for ${label} readiness at ${healthUrl}`);
}

export async function startE2eServers() {
  const port = Number(process.env.ARKHE_E2E_PORT || 3103);
  const govtechPort = Number(process.env.ARKHE_E2E_GOVTECH_PORT || 3012);
  const origin = `http://127.0.0.1:${port}`;
  const govtechOrigin = `http://127.0.0.1:${govtechPort}`;
  const fixtureFile = process.env.ARKHE_E2E_FIXTURE_FILE || resolve(cwd, '.e2e-fixture.json');
  const dataDir = mkdtempSync(join(tmpdir(), 'arkhe-intra-e2e-'));
  const pixReceiptsEnabled = (process.env.ARKHE_PIX_RECEIPTS ?? '1') === '1';

  const env = {
    ...process.env,
    ARKHE_INTRA_DATA_DIR: dataDir,
    ARKHE_INTRA_ORIGIN: origin,
    ARKHE_GOVTECH_ORIGIN: govtechOrigin,
    NEXT_PUBLIC_ARKHE_GOVTECH_URL: govtechOrigin,
    ARKHE_PIX_RECEIPTS: pixReceiptsEnabled ? '1' : '0',
    ARKHE_REKOR_URL: '',
    ARKHE_REKOR_PUBLIC_KEY_FILE: '',
    NEXT_TELEMETRY_DISABLED: '1',
  };

  const skipGovtech = process.env.ARKHE_E2E_SKIP_GOVTECH === '1';

  if (!existsSync(join(cwd, '.next', 'BUILD_ID'))) {
    execFileSync(process.execPath, ['scripts/build.mjs'], { cwd, env, stdio: 'inherit' });
  }

  if (!skipGovtech && !existsSync(join(govtechDir, '.next', 'BUILD_ID'))) {
    execFileSync(process.execPath, ['scripts/build.mjs'], { cwd: govtechDir, env, stdio: 'inherit' });
  }

  execFileSync(process.execPath, ['scripts/setup.mjs'], { cwd, env, stdio: 'pipe' });
  const credentials = JSON.parse(readFileSync(join(dataDir, 'credentials.json'), 'utf8'));
  const trustPath = join(dataDir, 'trust.json');
  writeFileSync(
    fixtureFile,
    JSON.stringify(
      {
        origin,
        govtechOrigin,
        dataDir,
        trustPath,
        credentials,
        pixReceiptsEnabled,
      },
      null,
      2,
    ),
    'utf8',
  );

  const children = [];
  let cleaned = false;

  function cleanup(signal) {
    if (cleaned) return;
    cleaned = true;
    for (const child of children) {
      if (child.exitCode === null) {
        try { child.kill(signal || 'SIGTERM'); } catch {}
      }
    }
    try { rmSync(dataDir, { recursive: true, force: true }); } catch {}
    try { rmSync(fixtureFile, { force: true }); } catch {}
  }

  process.on('SIGINT', () => { cleanup('SIGINT'); process.exit(0); });
  process.on('SIGTERM', () => { cleanup('SIGTERM'); process.exit(0); });

  if (!skipGovtech) {
    const govtechChild = spawn(
      process.execPath,
      [resolveNextBin(govtechDir), 'start', '--hostname', '127.0.0.1', '--port', String(govtechPort)],
      { cwd: govtechDir, env, stdio: 'inherit' },
    );
    children.push(govtechChild);

    govtechChild.on('exit', (code) => {
      if (!cleaned) {
        cleanup();
        process.exit(code ?? 1);
      }
    });

    try {
      await waitForServerReady(`${govtechOrigin}/api/health`, govtechChild, 'arkhe-govtech');
    } catch (error) {
      console.error(error instanceof Error ? error.message : String(error));
      cleanup();
      process.exit(1);
    }
  }

  const intraChild = spawn(
    process.execPath,
    [resolveNextBin(cwd), 'start', '--hostname', '127.0.0.1', '--port', String(port)],
    { cwd, env, stdio: 'inherit' },
  );
  children.push(intraChild);

  intraChild.on('exit', (code) => {
    if (!cleaned) {
      cleanup();
      process.exit(code ?? 0);
    }
  });

  try {
    await waitForServerReady(`${origin}/api/health`, intraChild, 'arkhe-intra');
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    cleanup();
    process.exit(1);
  }

  writeFileSync(
    fixtureFile,
    JSON.stringify(
      {
        origin,
        govtechOrigin,
        dataDir,
        trustPath,
        credentials,
        pixReceiptsEnabled,
        readyAt: new Date().toISOString(),
      },
      null,
      2,
    ),
    'utf8',
  );
}

if (isMainModule) {
  await startE2eServers();
}
