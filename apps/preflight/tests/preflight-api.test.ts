import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import express from 'express';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { preflightApi } from '../src/preflight-api.ts';
import { OFFLINE_CSP } from '../src/security-headers.ts';

const repoRoot = resolve(import.meta.dirname, '..', '..', '..');
const canonicalManifest = JSON.parse(
  readFileSync(resolve(repoRoot, 'verification', 'preflight', 'version.json'), 'utf-8'),
) as { version: string; releaseDate: string; downloadFilename: string };
const canonicalScriptPath = resolve(repoRoot, 'verification', 'preflight', 'arkhe_preflight.py');
const canonicalScript = readFileSync(canonicalScriptPath, 'utf-8');
const serverSource = readFileSync(resolve(import.meta.dirname, '..', 'src', 'server.ts'), 'utf-8');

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

test('canonical Python verifier --selftest passes', () => {
  const output = execFileSync('python3', [canonicalScriptPath, '--selftest'], {
    cwd: repoRoot,
    encoding: 'utf8',
  });
  assert.match(output, new RegExp(`ARKHE PREFLIGHT v${canonicalManifest.version}`));
  assert.match(output, /RESULTADO: ✓ PASS \(16\/16\)/);
});

test('POST /api/c2pa/inspect streams audio to temp file, returns parsed C2PA metadata, and removes temp file immediately', async () => {
  let capturedFilePath = '';
  let fileExistedDuringInspect = false;

  const app = express();
  app.use('/api', preflightApi({
    moduleDir: resolve(import.meta.dirname, '..', 'src'),
    c2paInspector: async (ctx) => {
      capturedFilePath = ctx.filePath;
      fileExistedDuringInspect = existsSync(ctx.filePath);
      return {
        available: true,
        verifier: 'encypher-c2pa',
        installedVersion: '1.0.0',
        status: {
          integrity: 'valid',
          signature: 'valid',
          hard_binding: 'match',
          trust: 'trusted',
        },
        manifestDetail: {
          claimGenerator: 'Arkhe Mastering Studio',
          title: ctx.filename,
          format: ctx.mimeType,
          hardBindingSha256: ctx.sha256,
          certificate: {
            subject: 'CN=Arkhe Vault',
            issuer: 'DigiCert Content Credentials CA',
            serialNumber: '01:02:03',
            validFrom: '2026-01-01T00:00:00Z',
            validTo: '2028-12-31T23:59:59Z',
            fingerprintSha256: 'ab'.repeat(32),
            status: 'trusted',
          },
          assertions: [],
        },
      };
    },
  }));

  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>(resolveListen => server.once('listening', resolveListen));
  const baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}/api`;

  try {
    const res = await fetch(`${baseUrl}/c2pa/inspect`, {
      method: 'POST',
      headers: {
        'Content-Type': 'audio/wav',
        'X-Arkhe-Filename': encodeURIComponent('vivaldi_master.wav'),
      },
      body: Buffer.from('RIFF\x24\x00\x00\x00WAVEfmt '),
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.available, true);
    assert.equal(body.verifier, 'encypher-c2pa');
    assert.equal(body.installedVersion, '1.0.0');
    assert.deepEqual(body.status, {
      integrity: 'valid',
      signature: 'valid',
      hard_binding: 'match',
      trust: 'trusted',
    });
    assert.equal(body.manifestDetail.certificate.issuer, 'DigiCert Content Credentials CA');
    assert.equal(fileExistedDuringInspect, true);
    assert.ok(capturedFilePath.length > 0);
    assert.equal(existsSync(capturedFilePath), false, 'Temp audio file must be deleted after inspection');
    assert.equal(existsSync(dirname(capturedFilePath)), false, 'Temp directory must be deleted after inspection');
  } finally {
    server.closeAllConnections();
    await new Promise<void>(resolveClose => server.close(() => resolveClose()));
  }
});

test('POST /api/c2pa/inspect deletes temp file even when parser throws and enforces 503, 413, and 415 responses', async () => {
  let failingTempPath = '';
  const app = express();
  app.use('/api/fail', preflightApi({
    moduleDir: resolve(import.meta.dirname, '..', 'src'),
    c2paInspector: async (ctx) => {
      failingTempPath = ctx.filePath;
      assert.equal(existsSync(ctx.filePath), true);
      throw new Error('simulated parser timeout');
    },
  }));
  app.use('/api/unavailable', preflightApi({
    moduleDir: resolve(import.meta.dirname, '..', 'src'),
    maxInspectBytes: 16,
    c2paInspector: async () => ({
      available: false,
      code: 'C2PA_VERIFIER_UNAVAILABLE',
      error: 'Verificador C2PA local indisponível.',
      remediation: 'Execute pip install encypher-c2pa.',
      verifier: null,
      installedVersion: null,
    }),
  }));

  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>(resolveListen => server.once('listening', resolveListen));
  const baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

  try {
    // 1. Parser failure still cleans up temp file
    const failRes = await fetch(`${baseUrl}/api/fail/c2pa/inspect`, {
      method: 'POST',
      headers: {
        'Content-Type': 'audio/wav',
        'X-Arkhe-Filename': 'broken.wav',
      },
      body: Buffer.from('RIFF1234'),
    });
    assert.equal(failRes.status, 500);
    assert.ok(failingTempPath.length > 0);
    assert.equal(existsSync(failingTempPath), false, 'Temp file must be deleted on parser error');
    assert.equal(existsSync(dirname(failingTempPath)), false, 'Temp directory must be deleted on parser error');

    // 2. Structured 503 when local verifier is missing
    const unavailRes = await fetch(`${baseUrl}/api/unavailable/c2pa/inspect`, {
      method: 'POST',
      headers: {
        'Content-Type': 'audio/wav',
        'X-Arkhe-Filename': 'sample.wav',
      },
      body: Buffer.from('RIFF1234'),
    });
    assert.equal(unavailRes.status, 503);
    const unavailBody = await unavailRes.json();
    assert.equal(unavailBody.available, false);
    assert.equal(unavailBody.code, 'C2PA_VERIFIER_UNAVAILABLE');
    assert.match(unavailBody.remediation, /encypher-c2pa/);

    // 3. Explicit 413 when exceeding maxInspectBytes (16 bytes)
    const largeRes = await fetch(`${baseUrl}/api/unavailable/c2pa/inspect`, {
      method: 'POST',
      headers: {
        'Content-Type': 'audio/wav',
        'X-Arkhe-Filename': 'too-large.wav',
      },
      body: Buffer.alloc(64, 0x41),
    });
    assert.equal(largeRes.status, 413);
    const largeBody = await largeRes.json();
    assert.match(largeBody.error, /limite máximo/i);

    // 4. Rejects non-audio MIME type with 415
    const badMimeRes = await fetch(`${baseUrl}/api/unavailable/c2pa/inspect`, {
      method: 'POST',
      headers: {
        'Content-Type': 'text/plain',
        'X-Arkhe-Filename': 'notes.txt',
      },
      body: 'not audio',
    });
    assert.equal(badMimeRes.status, 415);

    // 5. Rejects empty body with 400
    const emptyRes = await fetch(`${baseUrl}/api/unavailable/c2pa/inspect`, {
      method: 'POST',
      headers: {
        'Content-Type': 'audio/wav',
        'X-Arkhe-Filename': 'empty.wav',
      },
      body: Buffer.alloc(0),
    });
    assert.equal(emptyRes.status, 400);
  } finally {
    server.closeAllConnections();
    await new Promise<void>(resolveClose => server.close(() => resolveClose()));
  }
});

test('GET /api/c2pa/status probes local verifier, caches result within TTL, and supports refresh=1', async () => {
  let probeCalls = 0;
  let nextAvailable = true;

  const app = express();
  app.use('/api/cached', preflightApi({
    moduleDir: resolve(import.meta.dirname, '..', 'src'),
    statusCacheTtlMs: 60_000,
    c2paStatusProbe: async () => {
      probeCalls += 1;
      if (nextAvailable) {
        return {
          available: true,
          verifier: 'encypher-c2pa',
          installedVersion: '1.2.3',
          error: null,
          remediation: null,
        };
      }
      return {
        available: false,
        verifier: null,
        installedVersion: null,
        error: 'Verificador C2PA local indisponível.',
        remediation: 'Execute pip install encypher-c2pa ou instale c2patool.',
      };
    },
  }));

  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>(resolveListen => server.once('listening', resolveListen));
  const baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}/api/cached`;

  try {
    // 1. Cold probe returns available status
    const firstRes = await fetch(`${baseUrl}/c2pa/status`);
    assert.equal(firstRes.status, 200);
    const firstBody = await firstRes.json();
    assert.deepEqual(firstBody, {
      available: true,
      verifier: 'encypher-c2pa',
      installedVersion: '1.2.3',
      error: null,
      remediation: null,
    });
    assert.equal(probeCalls, 1);

    // 2. Subsequent call within TTL uses cache
    nextAvailable = false;
    const cachedRes = await fetch(`${baseUrl}/c2pa/status`);
    assert.equal(cachedRes.status, 200);
    const cachedBody = await cachedRes.json();
    assert.equal(cachedBody.available, true);
    assert.equal(probeCalls, 1);

    // 3. Explicit refresh=1 bypasses cache and returns unavailable payload with remediation
    const refreshRes = await fetch(`${baseUrl}/c2pa/status?refresh=1`);
    assert.equal(refreshRes.status, 200);
    const refreshBody = await refreshRes.json();
    assert.equal(refreshBody.available, false);
    assert.equal(refreshBody.verifier, null);
    assert.equal(refreshBody.installedVersion, null);
    assert.match(refreshBody.error, /indisponível/i);
    assert.match(refreshBody.remediation, /encypher-c2pa/);
    assert.equal(probeCalls, 2);
  } finally {
    server.closeAllConnections();
    await new Promise<void>(resolveClose => server.close(() => resolveClose()));
  }
});

test('server.ts registers /api/c2pa/inspect and /api/c2pa/status in Prometheus metrics and preserves strict OFFLINE_CSP', () => {
  assert.match(serverSource, /'\/api\/c2pa\/inspect'/);
  assert.match(serverSource, /'\/api\/c2pa\/status'/);
  assert.doesNotMatch(OFFLINE_CSP, /wasm-unsafe-eval/);
});
