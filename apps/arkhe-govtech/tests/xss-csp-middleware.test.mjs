import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { checkRootLayoutSource } from '../../arkhe-intra/scripts/check-root-layout-dynamic.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_ROOT = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(APP_ROOT, '..', '..');
const require = createRequire(import.meta.url);

async function loadMiddlewareModule() {
  const middlewarePath = path.join(APP_ROOT, 'middleware.ts');
  assert.equal(fs.existsSync(middlewarePath), true, 'apps/arkhe-govtech/middleware.ts deve existir');
  const source = fs.readFileSync(middlewarePath, 'utf8');
  const ts = require(require.resolve('typescript', { paths: [APP_ROOT, REPO_ROOT] }));
  const nextServerUrl = pathToFileURL(
    require.resolve('next/server.js', { paths: [APP_ROOT, REPO_ROOT] }),
  ).href;
  const transpiled = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.ESNext,
      target: ts.ScriptTarget.ES2022,
    },
    fileName: 'middleware.ts',
  }).outputText.replace(/from\s+['"]next\/server['"]/g, `from '${nextServerUrl}'`);
  const dataUrl = `data:text/javascript;base64,${Buffer.from(transpiled, 'utf8').toString('base64')}`;
  return { mod: await import(dataUrl), source, nextServerUrl };
}

test('G4/G10/G11/G14: middleware.ts emite nonce 32-hex distinto, CSP estrito sem unsafe-inline/unsafe-eval, anti-cache-poisoning e Reporting-Endpoints', async () => {
  const { mod, source, nextServerUrl } = await loadMiddlewareModule();
  const { NextRequest } = await import(nextServerUrl);

  assert.equal(typeof mod.middleware, 'function', 'middleware.ts deve exportar middleware()');
  assert.ok(mod.config && Array.isArray(mod.config.matcher), 'middleware.ts deve exportar config.matcher');
  assert.match(
    source,
    /crypto\.getRandomValues\s*\(\s*new Uint8Array\s*\(\s*16\s*\)\s*\)/,
    'nonce deve usar crypto.getRandomValues(new Uint8Array(16))',
  );

  const prevNodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  try {
    const res1 = await mod.middleware(new NextRequest('http://127.0.0.1:3012/'));
    const res2 = await mod.middleware(new NextRequest('http://127.0.0.1:3012/'));

    const csp1 = res1.headers.get('content-security-policy') || '';
    const csp2 = res2.headers.get('content-security-policy') || '';
    const nonceMatch1 = csp1.match(/script-src[^;]*'nonce-([0-9a-f]{32})'/);
    const nonceMatch2 = csp2.match(/script-src[^;]*'nonce-([0-9a-f]{32})'/);
    assert.ok(nonceMatch1, `resposta 1 deve incluir nonce de 32 hex em script-src: ${csp1}`);
    assert.ok(nonceMatch2, `resposta 2 deve incluir nonce de 32 hex em script-src: ${csp2}`);
    assert.match(nonceMatch1[1], /^[0-9a-f]{32}$/);
    assert.match(nonceMatch2[1], /^[0-9a-f]{32}$/);
    assert.notEqual(nonceMatch1[1], nonceMatch2[1], 'requisições consecutivas devem receber nonces distintos');

    const scriptSrc = csp1.split(';').map(d => d.trim()).find(d => d.startsWith('script-src ')) || '';
    assert.match(scriptSrc, /'self'/);
    assert.match(scriptSrc, new RegExp(`'nonce-${nonceMatch1[1]}'`));
    assert.match(scriptSrc, /'strict-dynamic'/);
    assert.equal(scriptSrc.includes("'unsafe-inline'"), false, `script-src não pode conter unsafe-inline: ${scriptSrc}`);
    assert.equal(scriptSrc.includes("'unsafe-eval'"), false, `script-src não pode conter unsafe-eval em produção: ${scriptSrc}`);

    assert.match(csp1, /script-src-attr\s+'none'/);
    assert.match(csp1, /object-src\s+'none'/);
    assert.match(csp1, /base-uri\s+'none'/);
    assert.match(csp1, /form-action\s+'self'/);
    assert.match(csp1, /frame-ancestors\s+'(?:none|self)'/);

    assert.equal(
      res1.headers.get('x-middleware-request-x-nonce'),
      nonceMatch1[1],
      'middleware deve propagar x-nonce nos headers da requisição',
    );
    assert.match(res1.headers.get('cache-control') || '', /\bno-store\b/i);
    assert.match(res1.headers.get('vary') || '', /\bCookie\b/i);
    assert.match(res1.headers.get('vary') || '', /\bAuthorization\b/i);

    assert.equal(
      res1.headers.get('reporting-endpoints'),
      'csp-endpoint="/api/csp-report"',
      'middleware deve emitir Reporting-Endpoints apontando para /api/csp-report',
    );
    const reportOnly = res1.headers.get('content-security-policy-report-only') || '';
    assert.match(reportOnly, /require-trusted-types-for\s+'script'/);
    assert.match(reportOnly, /trusted-types\s+nextjs\s+nextjs#bundler/);
    assert.match(reportOnly, /report-to\s+csp-endpoint/);
  } finally {
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;
  }

  const matcherSources = mod.config.matcher
    .map(entry => (typeof entry === 'string' ? entry : entry.source))
    .join(' ');
  for (const excluded of ['_next/static', '_next/image', 'favicon', 'govtech/offline']) {
    assert.ok(matcherSources.includes(excluded), `config.matcher deve excluir ${excluded}`);
  }
});

test('G4/G11: next.config.mjs remove script-src unsafe-inline, mantém nosniff e configura Reporting-Endpoints', () => {
  const nextConfig = fs.readFileSync(path.join(APP_ROOT, 'next.config.mjs'), 'utf8');
  assert.doesNotMatch(
    nextConfig,
    /script-src[^;'"`]*'unsafe-inline'/,
    'next.config.mjs não deve emitir script-src unsafe-inline em nenhuma rota',
  );
  assert.match(nextConfig, /key:\s*['"]X-Content-Type-Options['"][\s\S]*?value:\s*['"]nosniff['"]/);
  assert.match(
    nextConfig,
    /key:\s*['"]Reporting-Endpoints['"][\s\S]*?value:\s*['"]csp-endpoint="\/api\/csp-report"['"]/,
  );
  assert.match(
    nextConfig,
    /key:\s*['"]Content-Security-Policy-Report-Only['"][\s\S]*?report-to csp-endpoint/,
  );
});

test('G4: public/govtech/offline.html não contém <script> inline não-hasheado nem script-src unsafe-inline', () => {
  const offlinePath = path.join(APP_ROOT, 'public', 'govtech', 'offline.html');
  const html = fs.readFileSync(offlinePath, 'utf8');
  const nextConfig = fs.readFileSync(path.join(APP_ROOT, 'next.config.mjs'), 'utf8');

  const metaMatch = html.match(
    /<meta\s+http-equiv=["']Content-Security-Policy["']\s+content=["']([^"']+)["']/i,
  );
  assert.ok(metaMatch, 'offline.html deve declarar meta http-equiv="Content-Security-Policy"');
  const metaCsp = metaMatch[1];
  assert.doesNotMatch(
    metaCsp,
    /script-src[^;]*'unsafe-inline'/,
    `offline.html meta CSP não pode permitir script-src unsafe-inline: ${metaCsp}`,
  );

  const inlineScripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)]
    .filter(([, attrs]) => !/\bsrc\s*=/i.test(attrs));

  for (const [, , body] of inlineScripts) {
    // HTML standard normalizes CRLF/CR to LF before hashing inline scripts for CSP.
    const normalized = body.replace(/\r\n?/g, '\n');
    const hash = crypto.createHash('sha256').update(normalized, 'utf8').digest('base64');
    const token = `'sha256-${hash}'`;
    assert.ok(
      metaCsp.includes(token),
      `script inline em offline.html deve estar coberto por ${token} no meta CSP`,
    );
    assert.ok(
      nextConfig.includes(token),
      `script inline em offline.html deve estar coberto por ${token} no header /govtech/offline.html em next.config.mjs`,
    );
  }
});

test('G14: app/layout.tsx passa no verificador AST exigindo await headers()', () => {
  const layoutPath = path.join(APP_ROOT, 'app', 'layout.tsx');
  const layoutSource = fs.readFileSync(layoutPath, 'utf8');
  const res = checkRootLayoutSource(layoutSource, 'layout.tsx');
  assert.equal(res.ok, true, res.message || 'app/layout.tsx deve passar em checkRootLayoutSource');
  assert.equal(res.hasAwaitHeaders, true, 'app/layout.tsx deve chamar await headers()');
});
