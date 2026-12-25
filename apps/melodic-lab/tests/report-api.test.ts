import { test } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME, createCsrfGuard } from '../src/analyze-api.ts';
import { reportApi } from '../src/report-api.ts';
import { reportPreimage } from '../src/app/services/report-integrity.ts';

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
