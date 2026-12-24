import { test } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { OFFLINE_CSP, securityHeadersMiddleware } from '../src/security-headers.ts';
import { verifyOfflinePolicy } from '@arkhe/offline-web-policy';

const appRoot = resolve(import.meta.dirname, '..');
const indexHtml = readFileSync(resolve(appRoot, 'src', 'index.html'), 'utf-8');
const stylesCss = readFileSync(resolve(appRoot, 'src', 'styles.css'), 'utf-8');
const serverTs = readFileSync(resolve(appRoot, 'src', 'server.ts'), 'utf-8');

function parseCsp(header: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const part of header.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const [name, ...values] = trimmed.split(/\s+/);
    directives.set(name.toLowerCase(), values);
  }
  return directives;
}

test('src/index.html and src/styles.css block external font CDNs and use @arkhe/ui offline typography', () => {
  assert.doesNotMatch(indexHtml, /fonts\.googleapis\.com/i);
  assert.doesNotMatch(indexHtml, /fonts\.gstatic\.com/i);
  const nonCanonicalLinks = (indexHtml.match(/<link\b[^>]*>/gi) ?? []).filter(
    (tag) => !/\brel\s*=\s*["']canonical["']/i.test(tag),
  );
  for (const tag of nonCanonicalLinks) {
    assert.doesNotMatch(tag, /\bhref\s*=\s*["']https?:\/\//i);
  }

  assert.doesNotMatch(stylesCss, /fonts\.googleapis\.com/i);
  assert.doesNotMatch(stylesCss, /fonts\.gstatic\.com/i);
  assert.doesNotMatch(stylesCss, /@fontsource\/material-icons/i);
  assert.match(stylesCss, /@import\s+["']@arkhe\/ui\/tokens\.css["'];/);
});

test('Express SSR server wires strict offline Content-Security-Policy headers', async () => {
  assert.match(serverTs, /securityHeadersMiddleware/);

  const app = express();
  app.use(securityHeadersMiddleware);
  app.get('/health-check', (_req, res) => res.json({ ok: true }));

  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>(resolveListen => server.once('listening', resolveListen));
  const port = (server.address() as { port: number }).port;

  try {
    const response = await fetch(`http://127.0.0.1:${port}/health-check`);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    assert.equal(response.headers.get('vary'), 'Cookie, Authorization');
    const cspHeader = response.headers.get('content-security-policy');
    assert.ok(cspHeader, 'Expected Content-Security-Policy header on HTTP response');
    assert.doesNotMatch(cspHeader, /fonts\.googleapis\.com|fonts\.gstatic\.com/i);

    const directives = parseCsp(cspHeader);
    const scriptSrc = directives.get('script-src') ?? [];
    assert.equal(scriptSrc.length, 2);
    assert.equal(scriptSrc[0], "'self'");
    assert.match(scriptSrc[1], /^'nonce-[0-9a-f]{32}'$/);
    assert.ok(
      !scriptSrc.includes("'unsafe-inline'"),
      'script-src must not permit unsafe-inline',
    );
    assert.deepEqual(directives.get('font-src'), ["'self'"]);
    assert.deepEqual(directives.get('style-src'), ["'self'", "'unsafe-inline'"]);
    assert.ok(
      !scriptSrc.includes("'unsafe-eval'"),
      'script-src must not permit unsafe-eval',
    );
    assert.ok(
      directives.get('connect-src')?.includes('http://127.0.0.1:*'),
      'Expected connect-src to allow localhost Solana RPC calls',
    );
  } finally {
    server.closeAllConnections();
    await new Promise<void>(resolveClose => server.close(() => resolveClose()));
  }
});

test('shared @arkhe/offline-web-policy verifier approves preflight assets and OFFLINE_CSP', () => {
  const report = verifyOfflinePolicy({
    rootDir: appRoot,
    cspValue: OFFLINE_CSP,
    cspSource: 'src/security-headers.ts',
  });
  assert.equal(report.ok, true, JSON.stringify(report.violations));
  assert.equal(report.cspChecked, true);
});
