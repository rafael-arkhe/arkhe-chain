import { test } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { preflightApi } from '../src/preflight-api.ts';

const repoRoot = resolve(import.meta.dirname, '..', '..', '..');
const canonicalManifest = JSON.parse(
  readFileSync(resolve(repoRoot, 'verification', 'preflight', 'version.json'), 'utf-8'),
) as { version: string; releaseDate: string; downloadFilename: string };
const canonicalScript = readFileSync(
  resolve(repoRoot, 'verification', 'preflight', 'arkhe_preflight.py'),
  'utf-8',
);

test('preflightApi serves /api/health and /api/script/download from canonical verification/preflight', async () => {
  const app = express();
  app.use('/api', preflightApi({ moduleDir: resolve(import.meta.dirname, '..', 'src') }));
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>(resolveListen => server.once('listening', resolveListen));
  const baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}/api`;

  try {
    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.deepEqual(health, {
      status: 'ok',
      app: `Arkhe Preflight v${canonicalManifest.version} Provenance Engine`,
      version: canonicalManifest.version,
      releaseDate: canonicalManifest.releaseDate,
    });

    const downloadRes = await fetch(`${baseUrl}/script/download`);
    assert.equal(downloadRes.status, 200);
    const disposition = downloadRes.headers.get('content-disposition') ?? '';
    assert.ok(
      disposition.includes(canonicalManifest.downloadFilename),
      `Expected Content-Disposition to include ${canonicalManifest.downloadFilename}, got: ${disposition}`,
    );
    const downloadedBody = await downloadRes.text();
    assert.equal(downloadedBody, canonicalScript);
  } finally {
    server.closeAllConnections();
    await new Promise<void>(resolveClose => server.close(() => resolveClose()));
  }
});
