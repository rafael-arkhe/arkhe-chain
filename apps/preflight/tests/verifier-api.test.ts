import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import express from 'express';
import { preflightApi } from '../src/preflight-api.ts';
import { VERIFIER_METADATA } from '../src/verifier-metadata.ts';

const preflightDir = resolve(import.meta.dirname, '..');

test('/api/health and /api/script/download match shared verifier metadata', async () => {
  const app = express();
  app.use('/api', preflightApi(VERIFIER_METADATA, preflightDir));
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolveListen) => server.once('listening', resolveListen));
  const baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}/api`;

  try {
    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.deepEqual(health, {
      status: 'ok',
      app: VERIFIER_METADATA.appName,
      version: VERIFIER_METADATA.version,
      releaseDate: VERIFIER_METADATA.releaseDate,
    });

    const downloadRes = await fetch(`${baseUrl}/script/download`);
    assert.equal(downloadRes.status, 200);
    const disposition = downloadRes.headers.get('content-disposition') ?? '';
    assert.match(
      disposition,
      new RegExp(`attachment;\\s*filename="?${VERIFIER_METADATA.scriptFilename.replace('.', '\\.')}"?`),
    );
    const downloadedBody = await downloadRes.text();
    const expectedScript = readFileSync(join(preflightDir, VERIFIER_METADATA.scriptFilename), 'utf8');
    assert.equal(downloadedBody, expectedScript);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
  }
});

test('server.ts wires preflightApi with shared VERIFIER_METADATA', () => {
  const serverSource = readFileSync(join(preflightDir, 'src', 'server.ts'), 'utf8');
  assert.match(serverSource, /import\s+\{\s*preflightApi\s*\}\s+from\s+'\.\/preflight-api'/);
  assert.match(serverSource, /import\s+\{\s*VERIFIER_METADATA\s*\}\s+from\s+'\.\/verifier-metadata'/);
  assert.match(serverSource, /app\.use\('\/api',\s*preflightApi\(VERIFIER_METADATA\)\)/);
});

test('canonical Python verifier --selftest passes', () => {
  const scriptPath = join(preflightDir, VERIFIER_METADATA.scriptFilename);
  const output = execFileSync('python3', [scriptPath, '--selftest'], {
    cwd: preflightDir,
    encoding: 'utf8',
  });
  assert.match(output, new RegExp(`ARKHE PREFLIGHT ${VERIFIER_METADATA.versionTag}`));
  assert.match(output, /RESULTADO: ✓ PASS \(16\/16\)/);
});
