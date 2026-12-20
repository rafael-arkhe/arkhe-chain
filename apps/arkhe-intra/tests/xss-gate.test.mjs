import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { checkDompurifyVersion } from '../scripts/check-sanitizer-version.mjs';
import { checkRootLayoutSource } from '../scripts/check-root-layout-dynamic.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_ROOT = path.resolve(__dirname, '..');
const XSS_GATE = path.join(APP_ROOT, 'scripts', 'xss-gate.mjs');
const require = createRequire(import.meta.url);

test('G3b rejects dompurify below 3.4.18 with CVE-2026-140391', () => {
  const res = checkDompurifyVersion('3.4.16');
  assert.equal(res.ok, false);
  assert.equal(res.status, 'REJECTED_VULNERABLE_SANITIZER');
  assert.ok(res.hits.some(h => h.cve === 'CVE-2026-140391'));
  assert.ok(res.hits.some(h => h.cve === 'CVE-2026-116802'));
});

test('G3b accepts dompurify 3.4.18 and above', () => {
  const res = checkDompurifyVersion('3.4.18');
  assert.equal(res.ok, true);
  assert.equal(res.status, 'PASS');
  assert.equal(res.hits.length, 0);
});

test('G3b reports not_installed honestly when dompurify is absent', () => {
  const res = checkDompurifyVersion(null);
  assert.equal(res.ok, true);
  assert.equal(res.status, 'not_installed');
});

test('G4 AST checker rejects static root layout', () => {
  const staticLayout = `
    export default function RootLayout({ children }: { children: React.ReactNode }) {
      return <html><body>{children}</body></html>;
    }
  `;
  const res = checkRootLayoutSource(staticLayout);
  assert.equal(res.ok, false);
  assert.equal(res.code, 'REJECTED_STATIC_LAYOUT_NONCE_SKIP');
});

test('G4 AST checker accepts root layout calling await headers()', () => {
  const dynamicLayout = `
    import { headers } from 'next/headers';
    export default async function RootLayout({ children }: { children: React.ReactNode }) {
      await headers();
      return <html><body>{children}</body></html>;
    }
  `;
  const res = checkRootLayoutSource(dynamicLayout);
  assert.equal(res.ok, true);
  assert.equal(res.hasAwaitHeaders, true);
});

test('G4 AST checker accepts root layout exporting force-dynamic', () => {
  const forceDynamicLayout = `
    export const dynamic = 'force-dynamic';
    export default function RootLayout({ children }: { children: React.ReactNode }) {
      return <html><body>{children}</body></html>;
    }
  `;
  const res = checkRootLayoutSource(forceDynamicLayout);
  assert.equal(res.ok, true);
  assert.equal(res.hasForceDynamic, true);
});

test('G10 xss-gate reports PASS_STATIC_ONLY without Playwright artifact and mechanism_present: false', () => {
  const missingArtifact = path.join(APP_ROOT, 'test-results', 'nonexistent-tt-evidence.json');
  execFileSync('node', [XSS_GATE], {
    cwd: APP_ROOT,
    encoding: 'utf8',
    stdio: 'pipe',
    env: { ...process.env, ARKHE_TT_EVIDENCE_PATH: missingArtifact },
  });
  const report = fs.readFileSync(path.join(APP_ROOT, 'xss_audit_report.yaml'), 'utf8');
  assert.match(report, /script_src_attr: "none"/);
  assert.match(report, /object_src_none: true/);
  assert.match(report, /enforced_header: true/);
  assert.match(report, /report_only: false/);
  assert.match(report, /policies_named: \["nextjs","nextjs#bundler","app-html"\]/);
  assert.match(report, /allow_duplicates: false/);
  assert.match(report, /mechanism_present: false/);
  assert.match(report, /verdict: "PASS_STATIC_ONLY"/);
});

test('G15 xss-gate promotes verdict to PASS and mechanism_present: true only with fresh Playwright evidence (without_tt == 0)', () => {
  const tmpEvidence = path.join(APP_ROOT, 'test-results', 'unit-test-tt-pass.json');
  fs.mkdirSync(path.dirname(tmpEvidence), { recursive: true });
  fs.writeFileSync(
    tmpEvidence,
    JSON.stringify({
      schema: 'arkhe-intra/trusted-types-e2e/v1',
      timestamp: new Date().toISOString(),
      browser: 'chromium',
      hydration_violations: 0,
      isolated_worlds: {
        iframe_about_blank_probed: true,
        inner_html_blocked: true,
        script_text_blocked: true,
        worker_plain_string_blocked: true,
        without_tt: 0,
      },
    }),
    'utf8',
  );
  try {
    execFileSync('node', [XSS_GATE], {
      cwd: APP_ROOT,
      encoding: 'utf8',
      stdio: 'pipe',
      env: { ...process.env, ARKHE_TT_EVIDENCE_PATH: tmpEvidence },
    });
    const report = fs.readFileSync(path.join(APP_ROOT, 'xss_audit_report.yaml'), 'utf8');
    assert.match(report, /mechanism_present: true/);
    assert.match(report, /without_tt: 0/);
    assert.match(report, /e2e_playwright: true/);
    assert.match(report, /verdict: "PASS"/);
  } finally {
    fs.rmSync(tmpEvidence, { force: true });
  }
});

test('G15 xss-gate fails closed (FAIL_ISOLATED_WORLDS) when Playwright artifact reports without_tt > 0', () => {
  const tmpEvidence = path.join(APP_ROOT, 'test-results', 'unit-test-tt-fail.json');
  fs.mkdirSync(path.dirname(tmpEvidence), { recursive: true });
  fs.writeFileSync(
    tmpEvidence,
    JSON.stringify({
      schema: 'arkhe-intra/trusted-types-e2e/v1',
      timestamp: new Date().toISOString(),
      browser: 'chromium',
      hydration_violations: 0,
      isolated_worlds: {
        iframe_about_blank_probed: true,
        inner_html_blocked: false,
        script_text_blocked: true,
        worker_plain_string_blocked: true,
        without_tt: 1,
      },
    }),
    'utf8',
  );
  try {
    assert.throws(
      () =>
        execFileSync('node', [XSS_GATE], {
          cwd: APP_ROOT,
          encoding: 'utf8',
          stdio: 'pipe',
          env: { ...process.env, ARKHE_TT_EVIDENCE_PATH: tmpEvidence },
        }),
      'xss-gate must fail closed when without_tt > 0',
    );
    const report = fs.readFileSync(path.join(APP_ROOT, 'xss_audit_report.yaml'), 'utf8');
    assert.match(report, /mechanism_present: false/);
    assert.match(report, /without_tt: 1/);
    assert.match(report, /verdict: "FAIL_ISOLATED_WORLDS"/);
  } finally {
    fs.rmSync(tmpEvidence, { force: true });
  }
});

async function loadMiddlewareModule() {
  const middlewarePath = path.join(APP_ROOT, 'middleware.ts');
  assert.equal(fs.existsSync(middlewarePath), true, 'apps/arkhe-intra/middleware.ts must exist');
  const source = fs.readFileSync(middlewarePath, 'utf8');
  const ts = require(require.resolve('typescript', { paths: [APP_ROOT, path.resolve(APP_ROOT, '..', '..')] }));
  const nextServerUrl = pathToFileURL(
    require.resolve('next/server.js', { paths: [APP_ROOT, path.resolve(APP_ROOT, '..', '..')] }),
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

test('G4/G14: middleware.ts emite nonce ^[0-9a-f]{32}$, remove unsafe-inline e define Cache-Control: no-store + Vary: Cookie, Authorization', async () => {
  const { mod, source, nextServerUrl } = await loadMiddlewareModule();
  const { NextRequest } = await import(nextServerUrl);

  assert.equal(typeof mod.middleware, 'function', 'middleware.ts must export middleware()');
  assert.ok(mod.config && Array.isArray(mod.config.matcher), 'middleware.ts must export config.matcher');
  assert.match(source, /crypto\.getRandomValues\s*\(\s*new Uint8Array\s*\(\s*16\s*\)\s*\)/, 'nonce must use crypto.getRandomValues(new Uint8Array(16))');

  const res1 = await mod.middleware(new NextRequest('http://127.0.0.1:3004/'));
  const res2 = await mod.middleware(new NextRequest('http://127.0.0.1:3004/'));

  const csp1 = res1.headers.get('content-security-policy') || '';
  const csp2 = res2.headers.get('content-security-policy') || '';
  const nonceMatch1 = csp1.match(/script-src[^;]*'nonce-([0-9a-f]{32})'/);
  const nonceMatch2 = csp2.match(/script-src[^;]*'nonce-([0-9a-f]{32})'/);
  assert.ok(nonceMatch1, `middleware response 1 must include 32-hex nonce in script-src: ${csp1}`);
  assert.ok(nonceMatch2, `middleware response 2 must include 32-hex nonce in script-src: ${csp2}`);
  assert.match(nonceMatch1[1], /^[0-9a-f]{32}$/);
  assert.match(nonceMatch2[1], /^[0-9a-f]{32}$/);
  assert.notEqual(nonceMatch1[1], nonceMatch2[1], 'consecutive requests must receive distinct nonces');

  const scriptSrc = csp1.split(';').map(d => d.trim()).find(d => d.startsWith('script-src ')) || '';
  assert.equal(scriptSrc.includes("'unsafe-inline'"), false, `script-src must not contain unsafe-inline: ${scriptSrc}`);
  assert.match(scriptSrc, /'self'/);
  assert.match(scriptSrc, /'strict-dynamic'/);
  assert.match(scriptSrc, /'wasm-unsafe-eval'/);
  assert.match(csp1, /script-src-attr\s+'none'/);
  assert.match(csp1, /object-src\s+'none'/);
  assert.match(csp1, /base-uri\s+'none'/);
  assert.match(csp1, /form-action\s+'self'/);
  assert.match(csp1, /frame-ancestors\s+'(?:none|self)'/);

  assert.equal(
    res1.headers.get('x-middleware-request-x-nonce'),
    nonceMatch1[1],
    'middleware must propagate x-nonce on request headers',
  );
  assert.match(res1.headers.get('cache-control') || '', /\bno-store\b/i);
  assert.match(res1.headers.get('vary') || '', /\bCookie\b/i);
  assert.match(res1.headers.get('vary') || '', /\bAuthorization\b/i);

  const matcherSources = mod.config.matcher.map(entry => (typeof entry === 'string' ? entry : entry.source)).join(' ');
  for (const excluded of ['_next/static', '_next/image', 'favicon', 'offline', 'verifier']) {
    assert.ok(matcherSources.includes(excluded), `config.matcher must exclude ${excluded}`);
  }

  const nextConfig = fs.readFileSync(path.join(APP_ROOT, 'next.config.mjs'), 'utf8');
  assert.doesNotMatch(
    nextConfig,
    /script-src[^;'"`]*'unsafe-inline'/,
    'next.config.mjs must not emit script-src unsafe-inline',
  );
});

test('G4: app/layout.tsx passa no AST checker', () => {
  const layoutPath = path.join(APP_ROOT, 'app', 'layout.tsx');
  const layoutSource = fs.readFileSync(layoutPath, 'utf8');
  const res = checkRootLayoutSource(layoutSource, 'layout.tsx');
  assert.equal(res.ok, true, res.message || 'app/layout.tsx must pass checkRootLayoutSource');
  assert.equal(res.hasAwaitHeaders, true, 'app/layout.tsx must call await headers()');
});
