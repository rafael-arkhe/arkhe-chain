import { test } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME, createCsrfGuard } from '../src/analyze-api.ts';
import { reportApi } from '../src/report-api.ts';
import { canonicalJson, reportPreimage } from '../src/app/services/report-integrity.ts';

test('report HTTP persistence, restart, digest, validation, origin, CSRF and corruption', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkhe-reports-'));
  const csrfGuard = createCsrfGuard();
  const csrfToken = csrfGuard.issueToken();
  const app = express();
  app.use(express.json({ limit: '2mb' }));
  app.use('/api/reports', reportApi(directory, { csrfGuard }));
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>(resolve => server.once('listening', resolve));
  const address = server.address() as { port: number };
  const sameOrigin = `http://127.0.0.1:${address.port}`;
  const url = `${sameOrigin}/api/reports`;
  const report = { generated_at: new Date().toISOString(), target_a: { title: 'A' }, target_b: { title: 'B' }, similarity: { melodic: { similarity: { score: 0.5 } } }, report_hash: 'forged' };
  const post = (
    body: unknown,
    opts: { origin?: string | null; csrf?: string | null; cookie?: string | null } = {},
  ) => {
    const originVal = opts.origin === undefined ? sameOrigin : opts.origin;
    const csrfVal = opts.csrf === undefined ? csrfToken : opts.csrf;
    const cookieVal = opts.cookie === undefined ? csrfToken : opts.cookie;
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (originVal !== null) headers['Origin'] = originVal;
    if (csrfVal !== null) headers[CSRF_HEADER_NAME] = csrfVal;
    if (cookieVal !== null) headers['Cookie'] = `${CSRF_COOKIE_NAME}=${cookieVal}`;
    return fetch(url, { method: 'POST', headers, body: JSON.stringify(body) });
  };
  try {
    assert.equal((await post({})).status, 400);
    assert.equal((await post(report, { origin: null })).status, 403);
    assert.equal((await post(report, { origin: 'https://foreign.example' })).status, 403);
    assert.equal((await post(report, { csrf: null })).status, 403);
    assert.equal((await post(report, { csrf: 'f'.repeat(64) })).status, 403);
    assert.equal((await post(report, { cookie: 'f'.repeat(64) })).status, 403);
    const response = await post(report);
    assert.equal(response.status, 201);
    const saved = await response.json();
    assert.equal(saved.id, createHash('sha256').update(reportPreimage(saved.report)).digest('hex'));
    assert.equal(saved.report.storage_provenance, 'client_analysis_unverified');
    assert.equal((await (await fetch(url)).json()).length, 1);
    assert.deepEqual(await (await fetch(url + '/' + saved.id)).json(), saved.report);
    // A fresh router reads the same durable directory.
    app.use('/reopened', reportApi(directory));
    assert.equal((await (await fetch(url.replace('/api/reports', '/reopened'))).json())[0].id, saved.id);
    assert.equal((await fetch(url + '/invalid')).status, 400);
    assert.equal((await fetch(url + '/' + '0'.repeat(64))).status, 404);
    await writeFile(join(directory, saved.id + '.json'), JSON.stringify({ ...saved.report, generated_at: 'tampered' }));
    assert.equal((await fetch(url + '/' + saved.id)).status, 409);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    await rm(directory, { recursive: true, force: true });
  }
});

test('POST /api/reports normalizes NFD/NFC target titles to identical id/report_hash and rejects post-NFC key collisions with 400', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkhe-reports-f01-'));
  const csrfGuard = createCsrfGuard();
  const csrfToken = csrfGuard.issueToken();
  const app = express();
  app.use(express.json({ limit: '2mb' }));
  app.use('/api/reports', reportApi(directory, { csrfGuard }));
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>(resolve => server.once('listening', resolve));
  const address = server.address() as { port: number };
  const sameOrigin = `http://127.0.0.1:${address.port}`;
  const url = `${sameOrigin}/api/reports`;

  const post = (body: unknown) =>
    fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: sameOrigin,
        [CSRF_HEADER_NAME]: csrfToken,
        Cookie: `${CSRF_COOKIE_NAME}=${csrfToken}`,
      },
      body: JSON.stringify(body),
    });

  try {
    const fixedTimestamp = '2026-04-01T12:00:00.000Z';
    const nfdTitle = 'Canc\u0327a\u0303o de Cafe\u0301';
    const nfcTitle = 'Can\u00e7\u00e3o de Caf\u00e9';
    assert.notEqual(nfdTitle, nfcTitle);
    assert.equal(nfdTitle.normalize('NFC'), nfcTitle);

    const nfdReport = {
      generated_at: fixedTimestamp,
      target_a: { title: nfdTitle },
      target_b: { title: 'B' },
      similarity: { melodic: { similarity: { score: 0.75 } } },
    };
    const nfcReport = {
      generated_at: fixedTimestamp,
      target_a: { title: nfcTitle },
      target_b: { title: 'B' },
      similarity: { melodic: { similarity: { score: 0.75 } } },
    };

    const nfdRes = await post(nfdReport);
    assert.equal(nfdRes.status, 201);
    const nfdSaved = await nfdRes.json();

    const nfcRes = await post(nfcReport);
    assert.equal(nfcRes.status, 201);
    const nfcSaved = await nfcRes.json();

    assert.equal(nfdSaved.id, nfcSaved.id);
    assert.equal(nfdSaved.report.report_hash, nfcSaved.report.report_hash);

    const collidingReport = {
      generated_at: fixedTimestamp,
      target_a: { title: nfcTitle },
      target_b: { title: 'B' },
      similarity: { melodic: { similarity: { score: 0.5 } } },
      metadata: {
        ['e\u0301']: 'nfd',
        ['\u00e9']: 'nfc',
      },
    };
    const collisionRes = await post(collidingReport);
    assert.equal(collisionRes.status, 400);
    assert.deepEqual(await collisionRes.json(), {
      error: 'Relatório inválido (contrato F0.1/F0.2).',
    });
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    await rm(directory, { recursive: true, force: true });
  }
});

test('canonicalJson enforces fail-closed F0.1/F0.2 contract (UTF-8 -> NFC -> JCS)', () => {
  assert.throws(() => canonicalJson({ score: Number.NaN }), RangeError);
  assert.throws(() => canonicalJson({ score: Number.POSITIVE_INFINITY }), RangeError);
  assert.throws(() => canonicalJson({ score: Number.NEGATIVE_INFINITY }), RangeError);
  assert.throws(() => canonicalJson({ a: 1, b: undefined }), TypeError);
  assert.throws(() => canonicalJson(undefined), TypeError);
  assert.throws(() => canonicalJson(1n), TypeError);
  assert.throws(() => canonicalJson(Symbol('s')), TypeError);
  assert.throws(() => canonicalJson(() => 1), TypeError);
  assert.throws(() => canonicalJson(new Date()), TypeError);
  assert.throws(() => canonicalJson('\uD800'), RangeError);
  assert.throws(() => canonicalJson('\uDC00'), RangeError);
  assert.throws(() => canonicalJson({ ['e\u0301']: 1, ['\u00e9']: 2 }), RangeError);

  const sparse: unknown[] = [];
  sparse[2] = 'x';
  assert.throws(() => canonicalJson(sparse), TypeError);

  const cyclic: Record<string, unknown> = {};
  cyclic['self'] = cyclic;
  assert.throws(() => canonicalJson(cyclic), TypeError);

  assert.equal(canonicalJson({ z: -0, a: 'Cafe\u0301' }), '{"a":"Caf\u00e9","z":0}');
  assert.equal(canonicalJson({ '\uE000': 1, '\uD834\uDD1E': 2 }), '{"\uD834\uDD1E":2,"\uE000":1}');
});
