import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { checkRootLayoutSource } from '../../arkhe-intra/scripts/check-root-layout-dynamic.mjs';
import {
  DAY_MS,
  MAX_CSP_REPORT_BYTES,
  closeCspReportStore,
  flushPendingReports,
  persistSummaryRecord,
  readPersistedSummaries,
} from '../../arkhe-intra/lib/csp-report.mjs';
import { exportTelemetry7d } from '../../arkhe-intra/scripts/xss-gate.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_ROOT = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(APP_ROOT, '..', '..');
const require = createRequire(import.meta.url);

async function loadMiddlewareModule() {
  const middlewarePath = path.join(APP_ROOT, 'middleware.ts');
  assert.equal(fs.existsSync(middlewarePath), true, 'apps/arkhe-enterprise/middleware.ts deve existir');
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
    const res1 = await mod.middleware(new NextRequest('http://127.0.0.1:3004/'));
    const res2 = await mod.middleware(new NextRequest('http://127.0.0.1:3004/'));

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
  for (const excluded of ['_next/static', '_next/image', 'favicon']) {
    assert.ok(matcherSources.includes(excluded), `config.matcher deve excluir ${excluded}`);
  }
});

test('G4/G11: next.config.mjs remove CSP estático e CSP-Report-Only duplicado, mantém nosniff e configura Reporting-Endpoints', () => {
  const nextConfig = fs.readFileSync(path.join(APP_ROOT, 'next.config.mjs'), 'utf8');
  assert.doesNotMatch(
    nextConfig,
    /key:\s*['"]Content-Security-Policy['"]/,
    'next.config.mjs não deve definir cabeçalho estático Content-Security-Policy',
  );
  assert.doesNotMatch(
    nextConfig,
    /key:\s*['"]Content-Security-Policy-Report-Only['"]/,
    'next.config.mjs não deve duplicar Content-Security-Policy-Report-Only (fonte única em middleware.ts)',
  );
  assert.doesNotMatch(
    nextConfig,
    /script-src[^;'"`]*'unsafe-inline'/,
    'next.config.mjs não deve emitir script-src unsafe-inline',
  );
  assert.match(nextConfig, /key:\s*['"]X-Content-Type-Options['"][\s\S]*?value:\s*['"]nosniff['"]/);
  assert.match(
    nextConfig,
    /key:\s*['"]Reporting-Endpoints['"][\s\S]*?value:\s*['"]csp-endpoint="\/api\/csp-report"['"]/,
  );
});

test('G14: app/layout.tsx passa no verificador AST exigindo await headers()', () => {
  const layoutPath = path.join(APP_ROOT, 'app', 'layout.tsx');
  const layoutSource = fs.readFileSync(layoutPath, 'utf8');
  const res = checkRootLayoutSource(layoutSource, 'layout.tsx');
  assert.equal(res.ok, true, res.message || 'app/layout.tsx deve passar em checkRootLayoutSource');
  assert.equal(res.hasAwaitHeaders, true, 'app/layout.tsx deve chamar await headers()');
});

async function loadCspReportRoute() {
  const routePath = path.join(APP_ROOT, 'app', 'api', 'csp-report', 'route.ts');
  assert.equal(
    fs.existsSync(routePath),
    true,
    'apps/arkhe-enterprise/app/api/csp-report/route.ts deve existir para evitar 403 do catch-all',
  );
  const source = fs.readFileSync(routePath, 'utf8');
  const ts = require(require.resolve('typescript', { paths: [APP_ROOT, REPO_ROOT] }));
  const intraRouteUrl = pathToFileURL(
    path.join(REPO_ROOT, 'apps', 'arkhe-intra', 'app', 'api', 'csp-report', 'route.ts'),
  ).href;
  const intraLibUrl = pathToFileURL(
    path.join(REPO_ROOT, 'apps', 'arkhe-intra', 'lib', 'csp-report.mjs'),
  ).href;
  const transpiled = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.ESNext,
      target: ts.ScriptTarget.ES2022,
    },
    fileName: 'route.ts',
  }).outputText
    .replace(/from\s+['"]@intra\/app\/api\/csp-report\/route(?:\.ts)?['"]/g, `from '${intraRouteUrl}'`)
    .replace(/from\s+['"]@intra\/lib\/csp-report\.mjs['"]/g, `from '${intraLibUrl}'`);
  const dataUrl = `data:text/javascript;base64,${Buffer.from(transpiled, 'utf8').toString('base64')}`;
  return await import(dataUrl);
}

test('POST /api/csp-report responde 204 (application/csp-report), 415 (application/json), 413 (> 64 KiB) e persiste via lib/csp-report.mjs', async () => {
  const { POST, runtime, dynamic } = await loadCspReportRoute();
  assert.equal(typeof POST, 'function', 'app/api/csp-report/route.ts deve exportar POST');
  assert.equal(runtime, 'nodejs');
  assert.equal(dynamic, 'force-dynamic');

  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'arkhe-enterprise-csp-'));
  const prevDir = process.env.ARKHE_INTRA_DATA_DIR;
  process.env.ARKHE_INTRA_DATA_DIR = dataDir;

  try {
    const endpoint = 'https://enterprise.arkhe.local/api/csp-report';

    // 1) Content-Type inválido (application/json) -> 415
    const unsupportedRes = await POST(
      new Request(endpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ 'csp-report': {} }),
      }),
    );
    assert.equal(unsupportedRes.status, 415);

    // 2) Payload > 64 KiB -> 413
    const oversizedBody = 'x'.repeat(MAX_CSP_REPORT_BYTES + 1);
    const oversizedRes = await POST(
      new Request(endpoint, {
        method: 'POST',
        headers: {
          'content-type': 'application/csp-report',
          'content-length': String(Buffer.byteLength(oversizedBody)),
        },
        body: oversizedBody,
      }),
    );
    assert.equal(oversizedRes.status, 413);

    // 3) Relatório válido com application/csp-report -> 204 + persistência em SQLite
    const validRes = await POST(
      new Request(endpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/csp-report' },
        body: JSON.stringify({
          'csp-report': {
            'document-uri': 'https://enterprise.arkhe.local/',
            'effective-directive': 'script-src',
            'blocked-uri': 'https://enterprise.arkhe.local/static/blocked.js',
          },
        }),
      }),
    );
    assert.equal(validRes.status, 204);
    await flushPendingReports();

    const summaries = readPersistedSummaries({ dataDir });
    const persisted = summaries.find(
      row =>
        row.directive === 'script-src' &&
        row.documentUri === 'https://enterprise.arkhe.local/',
    );
    assert.ok(persisted, 'relatório CSP enviado ao endpoint enterprise deve ser persistido via lib/csp-report.mjs');
    assert.equal(persisted.classification, 'LEGITIMATE_FIRST_PARTY');
  } finally {
    closeCspReportStore(dataDir);
    if (prevDir === undefined) delete process.env.ARKHE_INTRA_DATA_DIR;
    else process.env.ARKHE_INTRA_DATA_DIR = prevDir;
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('G10/G16 consumidor @arkhe/enterprise: exportTelemetry7d isola appScope arkhe-enterprise de violações de arkhe-intra e emite schema próprio', () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'arkhe-enterprise-telemetry-data-'));
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'arkhe-enterprise-telemetry-out-'));
  const outFile = path.join(outDir, 'trusted-types-telemetry-7d.json');
  const t0 = Date.UTC(2026, 11, 1, 0, 0, 0);
  const tDay7 = t0 + 7 * DAY_MS;

  try {
    // 1) Ruído legítimo de extensão em arkhe-enterprise ao longo de 7 dias
    persistSummaryRecord(
      {
        'effective-directive': 'script-src',
        'blocked-uri': 'inline',
        'source-file': 'chrome-extension://enterprise-ext/content.js',
        'document-uri': 'https://enterprise.arkhe.local/onboarding',
      },
      'https://enterprise.arkhe.local',
      { dataDir, now: t0, appScope: 'arkhe-enterprise' },
    );

    // 2) Violação legítima em arkhe-intra no mesmo banco SQLite não deve contaminar arkhe-enterprise
    persistSummaryRecord(
      {
        'effective-directive': 'require-trusted-types-for',
        'blocked-uri': 'trusted-types-sink',
        'source-file': 'https://intra.arkhe.local/_next/static/chunks/app.js',
        'document-uri': 'https://intra.arkhe.local/assistente',
      },
      'https://intra.arkhe.local',
      { dataDir, now: t0 + 2 * DAY_MS, appScope: 'arkhe-intra' },
    );
    closeCspReportStore(dataDir);

    const exported = exportTelemetry7d({
      dataDir,
      appDir: APP_ROOT,
      appScope: 'arkhe-enterprise',
      outputPath: outFile,
      now: tDay7,
    });
    assert.equal(exported.payload.schema, 'arkhe-enterprise/trusted-types-telemetry-7d/v1');
    assert.equal(exported.payload.app_scope, 'arkhe-enterprise');
    assert.equal(exported.payload.violations_legitimate, 0);
    assert.equal(exported.payload.eligible_for_enforce, true);
    assert.equal(fs.existsSync(outFile), true);
  } finally {
    closeCspReportStore(dataDir);
    fs.rmSync(dataDir, { recursive: true, force: true });
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});
