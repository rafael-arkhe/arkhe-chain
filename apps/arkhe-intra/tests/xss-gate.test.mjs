import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  checkDompurifyVersion,
  checkSanitizerWorkspace,
  extractDompurifyVersionsFromLockfile,
} from '../scripts/check-sanitizer-version.mjs';
import { checkRootLayoutSource } from '../scripts/check-root-layout-dynamic.mjs';
import {
  DEFAULT_APP_SCOPE,
  SUPPORTED_APP_PROFILES,
  SUPPORTED_APP_SCOPES,
  SUPPORTED_FRAMEWORKS,
  TELEMETRY_BACKENDS,
  TELEMETRY_EXPORT_ERROR_CODES,
  TRUSTED_TYPES_PHASES,
  auditAngularSecurityHeaders,
  auditRootServiceWorker,
  auditSecurityHeaders,
  checkAngularServerRenderMode,
  exportTelemetry7d,
  isAllowlistedStaticJsonLd,
  parseCliArgs,
  resolveAppProfile,
  run,
  scanSourceText,
  validateAppProfile,
} from '../scripts/xss-gate.mjs';
import {
  canonicalizeJcs,
  createSqliteCspReportStore,
} from '@arkhe/offline-web-policy';
import { DatabaseSync } from 'node:sqlite';
import {
  DAY_MS,
  closeCspReportStore,
  persistSummaryRecord,
} from '../lib/csp-report.mjs';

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

test('G10/G15 xss-gate fails closed (exit != 0) without Playwright E2E artifact, while --report-only emits audit report', () => {
  const missingArtifact = path.join(APP_ROOT, 'test-results', 'nonexistent-tt-evidence.json');
  const missingTelemetry = path.join(APP_ROOT, 'test-results', 'nonexistent-tt-telemetry.json');
  assert.throws(
    () =>
      execFileSync('node', [XSS_GATE], {
        cwd: APP_ROOT,
        encoding: 'utf8',
        stdio: 'pipe',
        env: {
          ...process.env,
          ARKHE_TT_EVIDENCE_PATH: missingArtifact,
          ARKHE_TT_TELEMETRY_PATH: missingTelemetry,
        },
      }),
    'xss:gate must fail closed (exit != 0) when Playwright E2E evidence is missing',
  );
  const report = fs.readFileSync(path.join(APP_ROOT, 'xss_audit_report.yaml'), 'utf8');
  assert.match(report, /gate_version: "1\.0"/);
  assert.match(report, /script_src_attr: "none"/);
  assert.match(report, /object_src_none: true/);
  assert.match(report, /frame_ancestors_restricted: true/);
  assert.match(report, /x_content_type_options_nosniff: true/);
  assert.match(report, /enforced_header: true/);
  assert.match(report, /report_only: false/);
  assert.match(report, /policies_named: \["nextjs","nextjs#bundler","app-html"\]/);
  assert.match(report, /allow_duplicates: false/);
  assert.match(report, /mechanism_present: false/);
  assert.match(report, /verdict: "FAIL_ISOLATED_WORLDS"/);

  // --report-only permanece disponível apenas como auditoria explícita sem bloquear
  execFileSync('node', [XSS_GATE, '--report-only'], {
    cwd: APP_ROOT,
    encoding: 'utf8',
    stdio: 'pipe',
    env: {
      ...process.env,
      ARKHE_TT_EVIDENCE_PATH: missingArtifact,
      ARKHE_TT_TELEMETRY_PATH: missingTelemetry,
    },
  });
});

test('G16 xss-gate fails closed (exit != 0) when trusted-types-telemetry-7d.json reports violations_legitimate > 0 or invalid schema', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'xss-gate-telemetry-'));
  const tmpEvidence = path.join(tmpDir, 'trusted-types-evidence.json');
  const tmpTelemetryViolation = path.join(tmpDir, 'telemetry-violation.json');
  const tmpTelemetryInvalid = path.join(tmpDir, 'telemetry-invalid.json');
  const tmpTelemetryClean = path.join(tmpDir, 'telemetry-clean.json');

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

  // 1) violations_legitimate > 0 -> fail-closed (exit != 0)
  fs.writeFileSync(
    tmpTelemetryViolation,
    JSON.stringify({
      schema: 'arkhe-intra/trusted-types-telemetry-7d/v1',
      window_days: 7,
      violations_legitimate: 2,
      sources_independent: ['csp_report_sqlite'],
      eligible_for_enforce: false,
    }),
    'utf8',
  );

  // 2) Schema inválido (falta sources_independent e eligible_for_enforce inconsistente) -> fail-closed
  fs.writeFileSync(
    tmpTelemetryInvalid,
    JSON.stringify({
      window_days: 3,
      violations_legitimate: 0,
      eligible_for_enforce: true,
    }),
    'utf8',
  );

  // 3) Telemetria 7d válida e limpa -> PASS com telemetry_7d: true
  fs.writeFileSync(
    tmpTelemetryClean,
    JSON.stringify({
      schema: 'arkhe-intra/trusted-types-telemetry-7d/v1',
      window_days: 7,
      violations_legitimate: 0,
      sources_independent: ['csp_report_sqlite'],
      eligible_for_enforce: true,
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
          env: {
            ...process.env,
            ARKHE_TT_EVIDENCE_PATH: tmpEvidence,
            ARKHE_TT_TELEMETRY_PATH: tmpTelemetryViolation,
          },
        }),
      'xss:gate must fail closed when violations_legitimate > 0',
    );
    const violationReport = fs.readFileSync(path.join(APP_ROOT, 'xss_audit_report.yaml'), 'utf8');
    assert.match(violationReport, /violations_legitimate: 2/);
    assert.match(violationReport, /telemetry_7d: false/);
    assert.match(violationReport, /verdict: "FAIL_TELEMETRY"/);

    assert.throws(
      () =>
        execFileSync('node', [XSS_GATE], {
          cwd: APP_ROOT,
          encoding: 'utf8',
          stdio: 'pipe',
          env: {
            ...process.env,
            ARKHE_TT_EVIDENCE_PATH: tmpEvidence,
            ARKHE_TT_TELEMETRY_PATH: tmpTelemetryInvalid,
          },
        }),
      'xss:gate must fail closed when telemetry schema is invalid or inconsistent',
    );
    const invalidReport = fs.readFileSync(path.join(APP_ROOT, 'xss_audit_report.yaml'), 'utf8');
    assert.match(invalidReport, /telemetry_7d: false/);
    assert.match(invalidReport, /verdict: "FAIL_TELEMETRY"/);

    execFileSync('node', [XSS_GATE], {
      cwd: APP_ROOT,
      encoding: 'utf8',
      stdio: 'pipe',
      env: {
        ...process.env,
        ARKHE_TT_EVIDENCE_PATH: tmpEvidence,
        ARKHE_TT_TELEMETRY_PATH: tmpTelemetryClean,
      },
    });
    const cleanReport = fs.readFileSync(path.join(APP_ROOT, 'xss_audit_report.yaml'), 'utf8');
    assert.match(cleanReport, /telemetry_7d: true/);
    assert.match(cleanReport, /telemetry_window_days: 7/);
    assert.match(cleanReport, /violations_legitimate: 0/);
    assert.match(cleanReport, /verdict: "PASS"/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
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

test('G2/G5 rejects setHTMLUnsafe( and Document.parseHTMLUnsafe( sinks', () => {
  const fixture = `
    export function renderUnsafe(el, html) {
      el.setHTMLUnsafe(html);
      return Document.parseHTMLUnsafe(html);
    }
  `;
  const res = scanSourceText(fixture, 'synthetic/unsafe-html.ts');
  assert.ok(res.violations.some(v => v.code === 'REJECTED_UNSAFE_SINK' && /setHTMLUnsafe/.test(v.match)));
  assert.ok(res.violations.some(v => v.code === 'REJECTED_UNSAFE_SINK' && /parseHTMLUnsafe/.test(v.match)));
  assert.equal(res.sinksMapped, 2);
});

test('G2/G5 rejects insertAdjacentHTML(, createContextualFragment(, and document.writeln(', () => {
  const fixture = `
    export function legacySinks(el, range, html) {
      el.insertAdjacentHTML('beforeend', html);
      range.createContextualFragment(html);
      document.writeln(html);
    }
  `;
  const res = scanSourceText(fixture, 'synthetic/legacy-sinks.ts');
  assert.ok(res.violations.some(v => v.code === 'REJECTED_UNSAFE_SINK' && /insertAdjacentHTML/.test(v.match)));
  assert.ok(res.violations.some(v => v.code === 'REJECTED_UNSAFE_SINK' && /createContextualFragment/.test(v.match)));
  assert.ok(res.violations.some(v => v.code === 'REJECTED_UNSAFE_SINK' && /document\.writeln/.test(v.match)));
  assert.equal(res.sinksMapped, 3);
});

test('G2 rejects trusted-types allow-duplicates directive', () => {
  const badConfig = `
    export default {
      async headers() {
        return [{
          source: '/:path*',
          headers: [
            { key: 'X-Content-Type-Options', value: 'nosniff' },
            {
              key: 'Content-Security-Policy',
              value: "default-src 'self'; script-src-attr 'none'; object-src 'none'; form-action 'self'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types default nextjs nextjs#bundler allow-duplicates",
            },
          ],
        }];
      },
    };
  `;
  const res = auditSecurityHeaders(badConfig);
  assert.equal(res.hasAllowDuplicates, true);
  assert.ok(res.violations.some(v => v.code === 'REJECTED_ALLOW_DUPLICATES'));
});

test('G3b rejects dompurify affected by CVE-2026-0540 and CVE-2026-66010 via package.json and pnpm-lock.yaml', () => {
  const direct = checkDompurifyVersion('3.4.17');
  assert.equal(direct.ok, false);
  assert.equal(direct.status, 'REJECTED_VULNERABLE_SANITIZER');
  assert.ok(direct.hits.some(h => h.cve === 'CVE-2026-0540'));
  assert.ok(direct.hits.some(h => h.cve === 'CVE-2026-66010'));

  const lockSample = `
lockfileVersion: '9.0'
packages:
  '@types/dompurify@3.0.5':
    resolution: {integrity: sha512-types}
  dompurify@3.4.15:
    resolution: {integrity: sha512-vuln}
snapshots:
  some-markdown-lib@1.0.0:
    dependencies:
      dompurify: 3.4.15
`;
  const extracted = extractDompurifyVersionsFromLockfile(lockSample);
  assert.deepEqual(extracted, ['3.4.15']);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'xss-gate-lock-'));
  try {
    fs.writeFileSync(path.join(tmpDir, 'package.json'), JSON.stringify({ name: 'fixture', dependencies: {} }));
    fs.writeFileSync(path.join(tmpDir, 'pnpm-lock.yaml'), lockSample);
    const ws = checkSanitizerWorkspace({ appRoot: tmpDir, lockfilePath: path.join(tmpDir, 'pnpm-lock.yaml') });
    assert.equal(ws.ok, false);
    assert.equal(ws.status, 'REJECTED_VULNERABLE_SANITIZER');
    assert.ok(ws.hits.some(h => h.cve === 'CVE-2026-0540' && h.source === 'pnpm-lock.yaml'));
    assert.ok(ws.hits.some(h => h.cve === 'CVE-2026-66010' && h.source === 'pnpm-lock.yaml'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('G3 rejects DOMPurify IN_PLACE: true and DOMPurify without <template> or DTD/SVG hardening', () => {
  const inPlaceFixture = `
    import DOMPurify from 'dompurify';
    export function clean(node) {
      return DOMPurify.sanitize(node, { IN_PLACE: true });
    }
  `;
  const inPlaceRes = scanSourceText(inPlaceFixture, 'synthetic/dompurify-inplace.ts');
  assert.ok(inPlaceRes.violations.some(v => v.gate === 'G3' && v.code === 'REJECTED_DOMPURIFY_IN_PLACE'));

  const unhardenedFixture = `
    import DOMPurify from 'dompurify';
    export function clean(html) {
      return DOMPurify.sanitize(html, { IN_PLACE: false });
    }
  `;
  const unhardenedRes = scanSourceText(unhardenedFixture, 'synthetic/dompurify-raw.ts');
  assert.ok(unhardenedRes.violations.some(v => v.gate === 'G3' && v.code === 'REJECTED_UNSAFE_DOMPURIFY_CONFIG'));

  const hardenedFixture = `
    import DOMPurify from 'dompurify';
    export function clean(html) {
      const stripped = html.replace(/<!(?:DOCTYPE|ENTITY)[^>]*>/gi, '');
      const tpl = document.createElement('template');
      const frag = DOMPurify.sanitize(stripped, {
        IN_PLACE: false,
        RETURN_DOM_FRAGMENT: true,
        USE_PROFILES: { html: true },
        FORBID_TAGS: ['svg', 'math'],
      });
      tpl.content.appendChild(frag);
      return tpl.content;
    }
  `;
  const hardenedRes = scanSourceText(hardenedFixture, 'synthetic/dompurify-hardened.ts');
  assert.equal(hardenedRes.violations.length, 0);
});

test('G4/G13 rejects missing X-Content-Type-Options: nosniff or frame-ancestors, and G9 rejects DoH/JSONP gadgets', () => {
  const missingHeadersConfig = `
    export default {
      async headers() {
        return [{
          source: '/:path*',
          headers: [
            {
              key: 'Content-Security-Policy',
              value: "default-src 'self'; script-src-attr 'none'; object-src 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types default nextjs nextjs#bundler",
            },
          ],
        }];
      },
    };
  `;
  const hdrRes = auditSecurityHeaders(missingHeadersConfig);
  assert.equal(hdrRes.hasNosniff, false);
  assert.equal(hdrRes.hasFrameAncestors, false);
  assert.ok(hdrRes.violations.some(v => v.gate === 'G13' && v.code === 'REJECTED_MISSING_NOSNIFF'));
  assert.ok(hdrRes.violations.some(v => v.gate === 'G4' && v.code === 'REJECTED_FRAME_ANCESTORS'));

  const dohJsonpFixture = `
    export const endpoints = [
      'https://dns.google/resolve?name=exfil.example',
      'https://cloudflare-dns.com/dns-query',
      'https://api.example.com/feed?callback=steal',
    ];
  `;
  const gadgetRes = scanSourceText(dohJsonpFixture, 'synthetic/exfil.ts');
  assert.equal(gadgetRes.exfilGadgetHits, 3);
  assert.ok(gadgetRes.violations.some(v => v.gate === 'G9' && v.code === 'REJECTED_EXFIL_GADGET' && /dns\.google/i.test(v.match)));
  assert.ok(gadgetRes.violations.some(v => v.gate === 'G9' && v.code === 'REJECTED_EXFIL_GADGET' && /cloudflare-dns\.com/i.test(v.match)));
  assert.ok(gadgetRes.violations.some(v => v.gate === 'G9' && v.code === 'REJECTED_EXFIL_GADGET' && /callback=/i.test(v.match)));
});

test('G0/G2 deterministic calibration: 1 synthetic sink increments sinks_mapped from 0 to 1 and fails the gate', () => {
  const cleanSource = `
    export function renderSafe(el: HTMLElement, text: string) {
      el.textContent = text;
    }
  `;
  const cleanRes = scanSourceText(cleanSource, 'synthetic/clean.ts');
  assert.equal(cleanRes.sinksMapped, 0);
  assert.equal(cleanRes.violations.length, 0);

  const oneSinkSource = `
    export function renderOneSink(el: HTMLElement, html: string) {
      el.setHTMLUnsafe(html);
    }
  `;
  const dirtyRes = scanSourceText(oneSinkSource, 'synthetic/one-sink.ts');
  assert.equal(dirtyRes.sinksMapped, 1);
  assert.ok(dirtyRes.violations.length > 0);
  assert.equal(dirtyRes.violations[0].code, 'REJECTED_UNSAFE_SINK');
});

test('G10/G16: exportTelemetry7d filtra por appScope e não vaza violações de arkhe-enterprise para arkhe-intra', () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'xss-gate-scope-data-'));
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'xss-gate-scope-out-'));
  const intraOut = path.join(outDir, 'intra-telemetry.json');
  const enterpriseOut = path.join(outDir, 'enterprise-telemetry.json');
  const originOut = path.join(outDir, 'origin-telemetry.json');
  const t0 = Date.UTC(2026, 11, 1, 0, 0, 0);
  const tDay7 = t0 + 7 * DAY_MS;
  const intraOrigin = 'https://intra.arkhe.local';
  const enterpriseOrigin = 'https://enterprise.arkhe.local';

  try {
    // 1) Ruído legítimo de extensão em arkhe-intra ao longo de 7 dias
    persistSummaryRecord(
      {
        'effective-directive': 'script-src',
        'blocked-uri': 'inline',
        'source-file': 'chrome-extension://intra-ext/content.js',
        'document-uri': `${intraOrigin}/assistente`,
      },
      intraOrigin,
      { dataDir, now: t0, appScope: 'arkhe-intra' },
    );

    // 2) Violação LEGITIMATE_FIRST_PARTY em arkhe-enterprise no mesmo SQLite
    persistSummaryRecord(
      {
        'effective-directive': 'require-trusted-types-for',
        'blocked-uri': 'trusted-types-sink',
        'source-file': `${enterpriseOrigin}/_next/static/chunks/app.js`,
        'document-uri': `${enterpriseOrigin}/onboarding`,
      },
      enterpriseOrigin,
      { dataDir, now: t0 + 2 * DAY_MS, appScope: 'arkhe-enterprise' },
    );
    closeCspReportStore(dataDir);

    // Export padrão (default appScope = 'arkhe-intra') NÃO pode vazar violação de arkhe-enterprise
    const intraExport = exportTelemetry7d({
      dataDir,
      outputPath: intraOut,
      now: tDay7,
    });
    assert.equal(intraExport.payload.app_scope, 'arkhe-intra');
    assert.equal(intraExport.payload.violations_legitimate, 0);
    assert.equal(intraExport.payload.eligible_for_enforce, true);

    // Export explícito para arkhe-enterprise via CLI (--app-scope) captura a violação isoladamente
    execFileSync(
      'node',
      [
        XSS_GATE,
        '--export-telemetry',
        '--data-dir',
        dataDir,
        '--out',
        enterpriseOut,
        '--now',
        String(tDay7),
        '--app-scope',
        'arkhe-enterprise',
      ],
      { cwd: APP_ROOT, encoding: 'utf8', stdio: 'pipe' },
    );
    const enterprisePayload = JSON.parse(fs.readFileSync(enterpriseOut, 'utf8'));
    assert.equal(enterprisePayload.app_scope, 'arkhe-enterprise');
    assert.equal(enterprisePayload.violations_legitimate, 1);
    assert.equal(enterprisePayload.eligible_for_enforce, false);

    // Export via CLI com --origin filtra pela origem especificada
    execFileSync(
      'node',
      [
        XSS_GATE,
        '--export-telemetry',
        '--data-dir',
        dataDir,
        '--out',
        originOut,
        '--now',
        String(tDay7),
        '--app-scope',
        'arkhe-intra',
        '--origin',
        intraOrigin,
      ],
      { cwd: APP_ROOT, encoding: 'utf8', stdio: 'pipe' },
    );
    const originPayload = JSON.parse(fs.readFileSync(originOut, 'utf8'));
    assert.equal(originPayload.app_scope, 'arkhe-intra');
    assert.equal(originPayload.origin_filter, intraOrigin);
    assert.equal(originPayload.violations_legitimate, 0);
    assert.equal(originPayload.eligible_for_enforce, true);
  } finally {
    closeCspReportStore(dataDir);
    fs.rmSync(dataDir, { recursive: true, force: true });
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test("G4/G14: auditSecurityHeaders rejeita base-uri ausente ou base-uri 'self', e run() falha fechado sem Cache-Control: no-store ou Vary: Cookie, Authorization", () => {
  const makeConfig = (baseUriDirective) => `
    export default {
      async headers() {
        return [{
          source: '/:path*',
          headers: [
            { key: 'X-Content-Type-Options', value: 'nosniff' },
            {
              key: 'Content-Security-Policy',
              value: "default-src 'self'; script-src-attr 'none'; object-src 'none'; form-action 'self'; frame-ancestors 'none'; ${baseUriDirective} require-trusted-types-for 'script'; trusted-types nextjs nextjs#bundler app-html",
            },
          ],
        }];
      },
    };
  `;

  // 1) base-uri ausente -> fail-closed
  const missingBaseUri = auditSecurityHeaders(makeConfig(''));
  assert.equal(missingBaseUri.hasBaseUri, false);
  assert.ok(
    missingBaseUri.violations.some(v => v.gate === 'G4' && v.code === 'REJECTED_BASE_URI'),
    'auditSecurityHeaders must emit G4 REJECTED_BASE_URI when base-uri is missing',
  );

  // 2) base-uri 'self' -> fail-closed (apenas base-uri 'none' é aceito)
  const selfBaseUri = auditSecurityHeaders(makeConfig("base-uri 'self';"));
  assert.equal(selfBaseUri.hasBaseUri, false);
  assert.ok(
    selfBaseUri.violations.some(v => v.gate === 'G4' && v.code === 'REJECTED_BASE_URI'),
    "auditSecurityHeaders must reject base-uri 'self' with G4 REJECTED_BASE_URI",
  );

  // 3) base-uri 'none' -> aceito sem violação
  const noneBaseUri = auditSecurityHeaders(makeConfig("base-uri 'none';"));
  assert.equal(noneBaseUri.hasBaseUri, true);
  assert.equal(noneBaseUri.violations.length, 0);

  // 4) run() falha fechado sem Cache-Control: no-store ou sem Vary: Cookie, Authorization
  const tmpApp = fs.mkdtempSync(path.join(os.tmpdir(), 'xss-gate-g14-'));
  const tmpEvidence = path.join(tmpApp, 'tt-evidence.json');
  const prevEvidence = process.env.ARKHE_TT_EVIDENCE_PATH;
  const prevTelemetry = process.env.ARKHE_TT_TELEMETRY_PATH;
  try {
    fs.mkdirSync(path.join(tmpApp, 'app'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpApp, 'package.json'),
      JSON.stringify({ name: 'fixture-g14', dependencies: { next: '15.5.28', react: '19.3.0' } }),
      'utf8',
    );
    fs.writeFileSync(
      path.join(tmpApp, 'app', 'layout.tsx'),
      `import { headers } from 'next/headers';\nexport default async function RootLayout({ children }: { children: React.ReactNode }) { await headers(); return <html><body>{children}</body></html>; }\n`,
      'utf8',
    );
    fs.writeFileSync(path.join(tmpApp, 'next.config.mjs'), makeConfig("base-uri 'none';"), 'utf8');
    fs.writeFileSync(
      tmpEvidence,
      JSON.stringify({
        schema: 'arkhe-intra/trusted-types-e2e/v1',
        timestamp: new Date().toISOString(),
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
    process.env.ARKHE_TT_EVIDENCE_PATH = tmpEvidence;
    process.env.ARKHE_TT_TELEMETRY_PATH = path.join(tmpApp, 'no-telemetry.json');

    // Sem Cache-Control: no-store
    fs.writeFileSync(
      path.join(tmpApp, 'middleware.ts'),
      `export function middleware(res) { res.headers.set('Vary', 'Cookie, Authorization'); }\n`,
      'utf8',
    );
    const noCacheRes = run({ appRoot: tmpApp, exitOnFail: false });
    assert.ok(
      noCacheRes.violations.some(v => v.gate === 'G14' && v.code === 'REJECTED_MISSING_CACHE_CONTROL_NO_STORE'),
      'run() must fail closed when Cache-Control: no-store is absent',
    );
    assert.equal(noCacheRes.verdict, 'FAIL_HEADERS');

    // Sem Vary: Cookie, Authorization
    fs.writeFileSync(
      path.join(tmpApp, 'middleware.ts'),
      `export function middleware(res) { res.headers.set('Cache-Control', 'no-store'); }\n`,
      'utf8',
    );
    const noVaryRes = run({ appRoot: tmpApp, exitOnFail: false });
    assert.ok(
      noVaryRes.violations.some(v => v.gate === 'G14' && v.code === 'REJECTED_MISSING_VARY_COOKIE_AUTH'),
      'run() must fail closed when Vary: Cookie, Authorization is absent',
    );
    assert.equal(noVaryRes.verdict, 'FAIL_HEADERS');
  } finally {
    if (prevEvidence === undefined) delete process.env.ARKHE_TT_EVIDENCE_PATH;
    else process.env.ARKHE_TT_EVIDENCE_PATH = prevEvidence;
    if (prevTelemetry === undefined) delete process.env.ARKHE_TT_TELEMETRY_PATH;
    else process.env.ARKHE_TT_TELEMETRY_PATH = prevTelemetry;
    fs.rmSync(tmpApp, { recursive: true, force: true });
  }
});

test('G0/G2: xss-gate varre public/offline/*.mjs e falha ao detectar sink bruto ou serviceWorker.register sem política nomeada', () => {
  const tmpApp = fs.mkdtempSync(path.join(os.tmpdir(), 'xss-gate-offline-'));
  const tmpEvidence = path.join(tmpApp, 'tt-evidence.json');
  const prevEvidence = process.env.ARKHE_TT_EVIDENCE_PATH;
  const prevTelemetry = process.env.ARKHE_TT_TELEMETRY_PATH;

  try {
    fs.mkdirSync(path.join(tmpApp, 'app'), { recursive: true });
    fs.mkdirSync(path.join(tmpApp, 'public', 'offline'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpApp, 'package.json'),
      JSON.stringify({ name: 'fixture-offline', dependencies: { next: '15.5.28', react: '19.3.0' } }),
      'utf8',
    );
    fs.writeFileSync(
      path.join(tmpApp, 'app', 'layout.tsx'),
      `import { headers } from 'next/headers';\nexport default async function RootLayout({ children }: { children: React.ReactNode }) { await headers(); return <html><body>{children}</body></html>; }\n`,
      'utf8',
    );
    fs.writeFileSync(
      path.join(tmpApp, 'next.config.mjs'),
      `export default { async headers() { return [{ source: '/:path*', headers: [{ key: 'X-Content-Type-Options', value: 'nosniff' }, { key: 'Content-Security-Policy', value: "default-src 'self'; script-src-attr 'none'; object-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'; trusted-types nextjs nextjs#bundler app-html" }] }]; } };\n`,
      'utf8',
    );
    fs.writeFileSync(
      path.join(tmpApp, 'middleware.ts'),
      `export function middleware(res) { res.headers.set('Cache-Control', 'no-store'); res.headers.set('Vary', 'Cookie, Authorization'); }\n`,
      'utf8',
    );
    fs.writeFileSync(
      tmpEvidence,
      JSON.stringify({
        schema: 'arkhe-intra/trusted-types-e2e/v1',
        timestamp: new Date().toISOString(),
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
    process.env.ARKHE_TT_EVIDENCE_PATH = tmpEvidence;
    process.env.ARKHE_TT_TELEMETRY_PATH = path.join(tmpApp, 'no-telemetry.json');

    // 1) Sink bruto em public/offline/app.mjs -> detectado e falha fechado (FAIL_SINK)
    fs.writeFileSync(
      path.join(tmpApp, 'public', 'offline', 'app.mjs'),
      `export function render(el, html) { el.innerHTML = html; }\n`,
      'utf8',
    );
    const sinkRes = run({ appRoot: tmpApp, exitOnFail: false });
    assert.ok(
      sinkRes.violations.some(
        v => v.gate === 'G2' && v.code === 'REJECTED_UNSAFE_SINK' && v.file === 'public/offline/app.mjs',
      ),
      'run() must scan public/offline/*.mjs and reject raw DOM sinks',
    );
    assert.equal(sinkRes.verdict, 'FAIL_SINK');

    // 2) serviceWorker.register sem política nomeada em public/offline/app.mjs -> detectado e falha fechado
    fs.writeFileSync(
      path.join(tmpApp, 'public', 'offline', 'app.mjs'),
      `export async function registerSw() { return navigator.serviceWorker.register('/offline/sw.js', { scope: '/offline/' }); }\n`,
      'utf8',
    );
    const swRes = run({ appRoot: tmpApp, exitOnFail: false });
    assert.ok(
      swRes.violations.some(
        v => v.gate === 'G2' && v.code === 'REJECTED_UNSAFE_SW_REGISTER' && v.file === 'public/offline/app.mjs',
      ),
      'run() must reject serviceWorker.register without a named Trusted Types policy in public/offline/*.mjs',
    );
    assert.equal(swRes.verdict, 'FAIL_SINK');

    // 3) serviceWorker.register com política nomeada (createScriptURL) -> PASS
    fs.writeFileSync(
      path.join(tmpApp, 'public', 'offline', 'app.mjs'),
      `const policy = window.trustedTypes.createPolicy('app-html', { createScriptURL: (u) => u });\nexport async function registerSw() { return navigator.serviceWorker.register(policy.createScriptURL('/offline/sw.js')); }\n`,
      'utf8',
    );
    const safeRes = run({ appRoot: tmpApp, exitOnFail: false });
    assert.equal(safeRes.violations.length, 0);
    assert.equal(safeRes.verdict, 'PASS');
  } finally {
    if (prevEvidence === undefined) delete process.env.ARKHE_TT_EVIDENCE_PATH;
    else process.env.ARKHE_TT_EVIDENCE_PATH = prevEvidence;
    if (prevTelemetry === undefined) delete process.env.ARKHE_TT_TELEMETRY_PATH;
    else process.env.ARKHE_TT_TELEMETRY_PATH = prevTelemetry;
    fs.rmSync(tmpApp, { recursive: true, force: true });
  }
});

test('Contrato multi-app (AACA/F0.1): SUPPORTED_APP_PROFILES define enum fechado e resolveAppProfile/parseCliArgs falham fechado para appScope desconhecido', () => {
  assert.equal(DEFAULT_APP_SCOPE, 'arkhe-intra');
  assert.deepEqual(SUPPORTED_APP_SCOPES, [
    'arkhe-intra',
    'arkhe-enterprise',
    'arkhe-govtech',
    'melodic-lab',
    'preflight',
  ]);
  assert.deepEqual(SUPPORTED_FRAMEWORKS, ['nextjs', 'angular-ssr']);
  assert.deepEqual(TELEMETRY_BACKENDS, ['intra-sqlite', 'offline-web-policy-sqlite']);
  assert.deepEqual(TRUSTED_TYPES_PHASES, ['enforce', 'report-only']);
  assert.equal(Object.isFrozen(SUPPORTED_APP_PROFILES), true);
  assert.equal(Object.isFrozen(SUPPORTED_FRAMEWORKS), true);
  assert.equal(Object.isFrozen(TELEMETRY_BACKENDS), true);
  assert.equal(Object.isFrozen(TELEMETRY_EXPORT_ERROR_CODES), true);
  assert.equal(Object.isFrozen(TRUSTED_TYPES_PHASES), true);

  const expectedPhaseByScope = {
    'arkhe-intra': 'enforce',
    'arkhe-enterprise': 'report-only',
    'arkhe-govtech': 'report-only',
    'melodic-lab': 'report-only',
    'preflight': 'report-only',
  };
  const expectedFrameworkByScope = {
    'arkhe-intra': 'nextjs',
    'arkhe-enterprise': 'nextjs',
    'arkhe-govtech': 'nextjs',
    'melodic-lab': 'angular-ssr',
    'preflight': 'angular-ssr',
  };
  const expectedTelemetryBackendByScope = {
    'arkhe-intra': 'intra-sqlite',
    'arkhe-enterprise': 'intra-sqlite',
    'arkhe-govtech': 'intra-sqlite',
    'melodic-lab': 'offline-web-policy-sqlite',
    'preflight': 'offline-web-policy-sqlite',
  };

  for (const slug of ['arkhe-intra', 'arkhe-enterprise', 'arkhe-govtech', 'melodic-lab', 'preflight']) {
    const profile = resolveAppProfile(slug);
    assert.equal(profile.appScope, slug);
    assert.equal(profile.framework, expectedFrameworkByScope[slug]);
    assert.equal(profile.telemetryBackend, expectedTelemetryBackendByScope[slug]);
    if (profile.telemetryBackend === 'offline-web-policy-sqlite') {
      assert.equal(
        profile.defaultTelemetryDbRelPath,
        path.join('.data', `${slug}-csp-reports.sqlite`),
      );
    }
    assert.equal(profile.trustedTypesPhase, expectedPhaseByScope[slug]);
    assert.ok(Array.isArray(profile.scanDirs) && profile.scanDirs.length > 0);
    assert.equal(Object.isFrozen(profile.scanDirs), true);
    assert.equal(profile.e2eSchema, `${slug}/trusted-types-e2e/v1`);
    assert.equal(profile.telemetrySchema, `${slug}/trusted-types-telemetry-7d/v1`);
    assert.equal(profile.reportFile, 'xss_audit_report.yaml');
    assert.equal(Object.isFrozen(profile), true);
  }

  // Validação fail-closed do discriminador framework e telemetryBackend
  assert.throws(
    () =>
      validateAppProfile({
        ...resolveAppProfile('melodic-lab'),
        framework: 'sveltekit',
      }),
    /FAIL_CLOSED: framework inválido/,
    'validateAppProfile deve rejeitar framework fora do enum fechado',
  );
  assert.throws(
    () =>
      validateAppProfile({
        ...resolveAppProfile('melodic-lab'),
        telemetryBackend: 'postgres-ad-hoc',
      }),
    new RegExp(`FAIL_CLOSED \\[${TELEMETRY_EXPORT_ERROR_CODES.INVALID_BACKEND}\\]`),
    'validateAppProfile deve rejeitar telemetryBackend fora do enum fechado',
  );
  assert.throws(
    () =>
      validateAppProfile({
        ...resolveAppProfile('melodic-lab'),
        defaultTelemetryDbRelPath: '../escape.sqlite',
      }),
    new RegExp(`FAIL_CLOSED \\[${TELEMETRY_EXPORT_ERROR_CODES.STORE_PATH_MISSING}\\]`),
    'validateAppProfile deve rejeitar defaultTelemetryDbRelPath com path traversal',
  );

  assert.ok(
    resolveAppProfile('arkhe-govtech').scanDirs.includes('public/govtech'),
    'perfil arkhe-govtech deve incluir public/govtech em scanDirs',
  );

  // Validação fail-closed do schema de perfil
  assert.throws(
    () =>
      validateAppProfile({
        ...resolveAppProfile('arkhe-govtech'),
        trustedTypesPhase: 'disabled',
      }),
    /FAIL_CLOSED: trustedTypesPhase inválido/,
    'validateAppProfile deve rejeitar trustedTypesPhase fora do enum fechado',
  );
  assert.throws(
    () =>
      validateAppProfile({
        ...resolveAppProfile('arkhe-govtech'),
        scanDirs: ['../escape'],
      }),
    /FAIL_CLOSED: scanDirs inválido/,
    'validateAppProfile deve rejeitar scanDirs com path traversal',
  );
  assert.throws(
    () =>
      auditSecurityHeaders('', 'next.config.mjs', '', {
        trustedTypesPhase: 'invalid-phase',
      }),
    /FAIL_CLOSED: trustedTypesPhase inválido/,
    'auditSecurityHeaders deve falhar fechado para trustedTypesPhase inválido',
  );

  for (const invalidScope of ['', '   ', 'arkhe-unknown', 'enterprise', null, undefined]) {
    assert.throws(
      () => resolveAppProfile(invalidScope),
      /FAIL_CLOSED:/,
      `resolveAppProfile deve falhar fechado para appScope inválido: ${String(invalidScope)}`,
    );
  }

  const parsedEnterprise = parseCliArgs(
    ['--app-dir', '.', '--app-scope', 'arkhe-enterprise', '--report-only'],
    path.resolve(APP_ROOT, '..', 'arkhe-enterprise'),
  );
  assert.equal(parsedEnterprise.mode, 'gate');
  assert.equal(parsedEnterprise.appScope, 'arkhe-enterprise');
  assert.equal(parsedEnterprise.profile.e2eSchema, 'arkhe-enterprise/trusted-types-e2e/v1');
  assert.equal(parsedEnterprise.appDir, path.resolve(APP_ROOT, '..', 'arkhe-enterprise'));
  assert.equal(parsedEnterprise.reportOnly, true);

  const parsedGovtechExport = parseCliArgs([
    '--export-telemetry',
    '--app-scope',
    'arkhe-govtech',
    '--now',
    '1700000000000',
  ]);
  assert.equal(parsedGovtechExport.mode, 'export-telemetry');
  assert.equal(parsedGovtechExport.appScope, 'arkhe-govtech');
  assert.equal(parsedGovtechExport.now, 1700000000000);

  assert.throws(
    () => parseCliArgs(['--app-scope', 'arkhe-inexistente']),
    /FAIL_CLOSED:/,
    'parseCliArgs deve rejeitar appScope desconhecido',
  );
  assert.throws(
    () => parseCliArgs(['--app-scope']),
    /FAIL_CLOSED:/,
    'parseCliArgs deve rejeitar --app-scope sem valor',
  );
  assert.throws(
    () => parseCliArgs(['--app-dir']),
    /FAIL_CLOSED:/,
    'parseCliArgs deve rejeitar --app-dir sem valor',
  );
});

test('Multi-app G10/G15/G16: run() e CLI --app-dir/--app-scope validam schemas arkhe-enterprise e arkhe-govtech e bloqueiam cross-app schema spoofing e appScope desconhecido', () => {
  const prevEvidence = process.env.ARKHE_TT_EVIDENCE_PATH;
  const prevTelemetry = process.env.ARKHE_TT_TELEMETRY_PATH;
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'xss-gate-multiapp-'));

  const makeFixtureApp = (slug) => {
    const dir = path.join(tmpBase, slug);
    fs.mkdirSync(path.join(dir, 'app'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'test-results'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: `@arkhe/${slug}`, dependencies: { next: '15.5.28', react: '19.3.0' } }),
      'utf8',
    );
    fs.writeFileSync(
      path.join(dir, 'app', 'layout.tsx'),
      `import { headers } from 'next/headers';\nexport default async function RootLayout({ children }: { children: React.ReactNode }) { await headers(); return <html><body>{children}</body></html>; }\n`,
      'utf8',
    );
    fs.writeFileSync(
      path.join(dir, 'next.config.mjs'),
      `export default { async headers() { return [{ source: '/:path*', headers: [{ key: 'X-Content-Type-Options', value: 'nosniff' }] }]; } };\n`,
      'utf8',
    );
    fs.writeFileSync(
      path.join(dir, 'middleware.ts'),
      `export function middleware(res) {\n` +
        `  res.headers.set('Content-Security-Policy', "default-src 'self'; script-src 'self' 'strict-dynamic'; script-src-attr 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types nextjs nextjs#bundler");\n` +
        `  res.headers.set('Cache-Control', 'no-store');\n` +
        `  res.headers.set('Vary', 'Cookie, Authorization');\n` +
        `}\n`,
      'utf8',
    );
    return dir;
  };

  const makeEvidence = (schema, app) =>
    JSON.stringify({
      schema,
      app,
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
    });

  const makeTelemetry = (schema, appScope) =>
    JSON.stringify({
      schema,
      app_scope: appScope,
      window_days: 7,
      violations_legitimate: 0,
      sources_independent: ['csp_report_sqlite'],
      eligible_for_enforce: true,
    });

  try {
    delete process.env.ARKHE_TT_EVIDENCE_PATH;
    delete process.env.ARKHE_TT_TELEMETRY_PATH;

    for (const slug of ['arkhe-enterprise', 'arkhe-govtech']) {
      const appDir = makeFixtureApp(slug);
      const evidenceFile = path.join(appDir, 'test-results', 'trusted-types-evidence.json');
      const telemetryFile = path.join(appDir, 'test-results', 'trusted-types-telemetry-7d.json');

      // 1) Artefatos válidos do próprio app -> PASS via CLI (--app-dir + --app-scope)
      fs.writeFileSync(evidenceFile, makeEvidence(`${slug}/trusted-types-e2e/v1`, slug), 'utf8');
      fs.writeFileSync(telemetryFile, makeTelemetry(`${slug}/trusted-types-telemetry-7d/v1`, slug), 'utf8');

      execFileSync('node', [XSS_GATE, '--app-dir', appDir, '--app-scope', slug], {
        cwd: appDir,
        encoding: 'utf8',
        stdio: 'pipe',
      });
      const report = fs.readFileSync(path.join(appDir, 'xss_audit_report.yaml'), 'utf8');
      assert.match(report, new RegExp(`app_scope: "${slug}"`));
      assert.match(report, /static_gate: true/);
      assert.match(report, /e2e_playwright: true/);
      assert.match(report, /telemetry_7d: true/);
      assert.match(report, /verdict: "PASS"/);

      // 2) Cross-app E2E schema spoofing (artefato de arkhe-intra submetido sob enterprise/govtech) -> fail-closed
      fs.writeFileSync(
        evidenceFile,
        makeEvidence('arkhe-intra/trusted-types-e2e/v1', 'arkhe-intra'),
        'utf8',
      );
      const spoofedE2e = run({ appDir, appScope: slug, exitOnFail: false });
      assert.equal(spoofedE2e.verdict, 'FAIL_ISOLATED_WORLDS');
      assert.ok(
        spoofedE2e.violations.some(
          (v) => v.gate === 'G15' && v.code === 'REJECTED_MISSING_E2E_EVIDENCE' && /invalid_schema/.test(v.match),
        ),
        `xss-gate deve rejeitar artefato E2E de arkhe-intra sob --app-scope ${slug}`,
      );

      // 3) Cross-app telemetry spoofing (telemetria de arkhe-intra submetida sob enterprise/govtech) -> fail-closed
      fs.writeFileSync(evidenceFile, makeEvidence(`${slug}/trusted-types-e2e/v1`, slug), 'utf8');
      fs.writeFileSync(
        telemetryFile,
        makeTelemetry('arkhe-intra/trusted-types-telemetry-7d/v1', 'arkhe-intra'),
        'utf8',
      );
      const spoofedTelemetry = run({ appDir, appScope: slug, exitOnFail: false });
      assert.equal(spoofedTelemetry.verdict, 'FAIL_TELEMETRY');
      assert.ok(
        spoofedTelemetry.violations.some(
          (v) => v.gate === 'G16' && v.code === 'REJECTED_INVALID_TELEMETRY_SCHEMA',
        ),
        `xss-gate deve rejeitar telemetria 7d de arkhe-intra sob --app-scope ${slug}`,
      );
    }

    // 4) appScope desconhecido via CLI -> exit != 0 (fail-closed)
    assert.throws(
      () =>
        execFileSync('node', [XSS_GATE, '--app-dir', tmpBase, '--app-scope', 'arkhe-unknown'], {
          cwd: APP_ROOT,
          encoding: 'utf8',
          stdio: 'pipe',
        }),
      'CLI deve falhar fechado (exit != 0) para --app-scope desconhecido',
    );
  } finally {
    if (prevEvidence === undefined) delete process.env.ARKHE_TT_EVIDENCE_PATH;
    else process.env.ARKHE_TT_EVIDENCE_PATH = prevEvidence;
    if (prevTelemetry === undefined) delete process.env.ARKHE_TT_TELEMETRY_PATH;
    else process.env.ARKHE_TT_TELEMETRY_PATH = prevTelemetry;
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});

test('G10/G15 consumidor multi-app real (arkhe-enterprise e arkhe-govtech): run() aceita Report-Only apenas em perfis report-only, falha fechado (G10 REJECTED_REPORT_ONLY_ONLY) em regressão de perfil enforce e varre public/govtech/verify.mjs', () => {
  const prevEvidence = process.env.ARKHE_TT_EVIDENCE_PATH;
  const prevTelemetry = process.env.ARKHE_TT_TELEMETRY_PATH;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'xss-gate-real-apps-'));

  const makeEvidence = (slug) =>
    JSON.stringify({
      schema: `${slug}/trusted-types-e2e/v1`,
      app: slug,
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
    });

  const makeTelemetry = (slug) =>
    JSON.stringify({
      schema: `${slug}/trusted-types-telemetry-7d/v1`,
      app_scope: slug,
      window_days: 7,
      violations_legitimate: 0,
      sources_independent: ['csp_report_sqlite'],
      eligible_for_enforce: true,
    });

  try {
    // 1) Execução real-app em ../arkhe-enterprise e ../arkhe-govtech (perfis trustedTypesPhase: 'report-only')
    for (const slug of ['arkhe-enterprise', 'arkhe-govtech']) {
      const realAppDir = path.resolve(APP_ROOT, '..', slug);
      const evidencePath = path.join(tmpDir, `${slug}-evidence.json`);
      const telemetryPath = path.join(tmpDir, `${slug}-telemetry.json`);
      const reportPath = path.join(tmpDir, `${slug}-report.yaml`);
      fs.writeFileSync(evidencePath, makeEvidence(slug), 'utf8');
      fs.writeFileSync(telemetryPath, makeTelemetry(slug), 'utf8');
      process.env.ARKHE_TT_EVIDENCE_PATH = evidencePath;
      process.env.ARKHE_TT_TELEMETRY_PATH = telemetryPath;

      const res = run({
        appDir: realAppDir,
        appScope: slug,
        reportPath,
        exitOnFail: false,
      });
      assert.equal(
        res.violations.some((v) => v.gate === 'G10' && v.code === 'REJECTED_REPORT_ONLY_ONLY'),
        false,
        `${slug} (trustedTypesPhase: report-only) não deve falhar com G10 REJECTED_REPORT_ONLY_ONLY`,
      );
      assert.equal(res.violations.length, 0, `${slug} deve passar sem violações: ${JSON.stringify(res.violations)}`);
      assert.equal(res.verdict, 'PASS');
      assert.match(res.yaml, /phase: "report-only"/);
      assert.match(res.yaml, /enforced_header: false/);
      assert.match(res.yaml, /report_only: true/);

      if (slug === 'arkhe-govtech') {
        assert.ok(
          res.filesScanned >= 17,
          `arkhe-govtech deve incluir public/govtech na varredura (esperado >= 17, obtido ${res.filesScanned})`,
        );
      }

      // 2) Se o mesmo app real fosse auditado sob perfil enforce (como arkhe-intra), DEVE falhar fechado com G10: REJECTED_REPORT_ONLY_ONLY
      const nextConfigSrc = fs.readFileSync(path.join(realAppDir, 'next.config.mjs'), 'utf8');
      const middlewareSrc = fs.readFileSync(path.join(realAppDir, 'middleware.ts'), 'utf8');
      const enforceAudit = auditSecurityHeaders(nextConfigSrc, 'next.config.mjs', middlewareSrc, {
        requiredTrustedTypesPolicies: resolveAppProfile(slug).requiredTrustedTypesPolicies,
        trustedTypesPhase: 'enforce',
      });
      assert.ok(
        enforceAudit.violations.some(
          (v) => v.gate === 'G10' && v.code === 'REJECTED_REPORT_ONLY_ONLY',
        ),
        `regressão de perfil enforce para Report-Only em ${slug} deve falhar fechado com G10 REJECTED_REPORT_ONLY_ONLY`,
      );
    }

    // 3) Mesmo em perfil report-only, remover completamente require-trusted-types-for 'script' continua fail-closed (G2)
    const noTtNextConfig = `export default { async headers() { return [{ source: '/:path*', headers: [{ key: 'X-Content-Type-Options', value: 'nosniff' }] }]; } };`;
    const noTtMiddleware = `export function middleware(res) { res.headers.set('Content-Security-Policy', "default-src 'self'; script-src 'self' 'strict-dynamic'; script-src-attr 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; trusted-types nextjs nextjs#bundler"); }`;
    const noTtAudit = auditSecurityHeaders(noTtNextConfig, 'next.config.mjs', noTtMiddleware, {
      requiredTrustedTypesPolicies: ['nextjs', 'nextjs#bundler'],
      trustedTypesPhase: 'report-only',
    });
    assert.ok(
      noTtAudit.violations.some((v) => v.gate === 'G2' && v.code === 'REJECTED_TRUSTED_TYPES_DISABLED'),
      'ausência total de require-trusted-types-for deve falhar com G2 mesmo em trustedTypesPhase: report-only',
    );

    // 4) Teste negativo: sink bruto em public/govtech/verify.mjs temporário deve ser capturado pela varredura scanDirs
    const tmpGovtech = path.join(tmpDir, 'fixture-govtech-public-scan');
    fs.mkdirSync(path.join(tmpGovtech, 'app'), { recursive: true });
    fs.mkdirSync(path.join(tmpGovtech, 'public', 'govtech'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpGovtech, 'package.json'),
      JSON.stringify({ name: '@arkhe/govtech', dependencies: { next: '15.5.28', react: '19.3.0' } }),
      'utf8',
    );
    fs.writeFileSync(
      path.join(tmpGovtech, 'app', 'layout.tsx'),
      `import { headers } from 'next/headers';\nexport default async function RootLayout({ children }: { children: React.ReactNode }) { await headers(); return <html><body>{children}</body></html>; }\n`,
      'utf8',
    );
    fs.writeFileSync(
      path.join(tmpGovtech, 'next.config.mjs'),
      fs.readFileSync(path.resolve(APP_ROOT, '..', 'arkhe-govtech', 'next.config.mjs'), 'utf8'),
      'utf8',
    );
    fs.writeFileSync(
      path.join(tmpGovtech, 'middleware.ts'),
      fs.readFileSync(path.resolve(APP_ROOT, '..', 'arkhe-govtech', 'middleware.ts'), 'utf8'),
      'utf8',
    );
    fs.writeFileSync(
      path.join(tmpGovtech, 'public', 'govtech', 'verify.mjs'),
      `export function unsafeGovRender(el, html) { el.innerHTML = html; }\n`,
      'utf8',
    );

    const govEvidence = path.join(tmpDir, 'govtech-neg-evidence.json');
    const govTelemetry = path.join(tmpDir, 'govtech-neg-telemetry.json');
    fs.writeFileSync(govEvidence, makeEvidence('arkhe-govtech'), 'utf8');
    fs.writeFileSync(govTelemetry, makeTelemetry('arkhe-govtech'), 'utf8');
    process.env.ARKHE_TT_EVIDENCE_PATH = govEvidence;
    process.env.ARKHE_TT_TELEMETRY_PATH = govTelemetry;

    const govSinkRes = run({
      appDir: tmpGovtech,
      appScope: 'arkhe-govtech',
      reportPath: path.join(tmpDir, 'govtech-neg-report.yaml'),
      exitOnFail: false,
    });
    assert.ok(
      govSinkRes.violations.some(
        (v) => v.gate === 'G2' && v.code === 'REJECTED_UNSAFE_SINK' && v.file === 'public/govtech/verify.mjs',
      ),
      'run() deve varrer public/govtech/verify.mjs e rejeitar sink DOM bruto com G2 REJECTED_UNSAFE_SINK',
    );
    assert.equal(govSinkRes.verdict, 'FAIL_SINK');
  } finally {
    if (prevEvidence === undefined) delete process.env.ARKHE_TT_EVIDENCE_PATH;
    else process.env.ARKHE_TT_EVIDENCE_PATH = prevEvidence;
    if (prevTelemetry === undefined) delete process.env.ARKHE_TT_TELEMETRY_PATH;
    else process.env.ARKHE_TT_TELEMETRY_PATH = prevTelemetry;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Angular SSR (--app melodic-lab e --app preflight): falha fechado sem e2e_playwright ou csp_report_7d, valida RenderMode.Server + securityHeadersMiddleware e passa com evidências válidas', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'xss-gate-angular-ssr-'));

  const makeEvidence = (slug) =>
    JSON.stringify({
      schema: `${slug}/trusted-types-e2e/v1`,
      app: slug,
      timestamp: new Date().toISOString(),
      browser: 'chromium',
      mode: 'report-only',
      routes_checked: ['/'],
      hydration_violations: 0,
      isolated_worlds: {
        iframe_about_blank_probed: true,
        inner_html_blocked: true,
        script_text_blocked: true,
        worker_plain_string_blocked: true,
        without_tt: 0,
      },
    });

  const makeTelemetry = (slug) =>
    JSON.stringify({
      schema: `${slug}/trusted-types-telemetry-7d/v1`,
      app_scope: slug,
      window_days: 7,
      violations_legitimate: 0,
      sources_independent: ['csp_report_sqlite'],
      eligible_for_enforce: true,
    });

  try {
    // Validação direta do contrato CLI --app e conflito --app vs --app-scope
    const parsedMelodic = parseCliArgs(['--app', 'melodic-lab']);
    assert.equal(parsedMelodic.appScope, 'melodic-lab');
    assert.equal(parsedMelodic.profile.framework, 'angular-ssr');
    const parsedPreflight = parseCliArgs(['--app', 'preflight']);
    assert.equal(parsedPreflight.appScope, 'preflight');
    assert.equal(parsedPreflight.profile.framework, 'angular-ssr');
    assert.throws(
      () => parseCliArgs(['--app', 'melodic-lab', '--app-scope', 'preflight']),
      /FAIL_CLOSED: flags conflitantes/,
    );

    // Validação negativa: RenderMode.Prerender e ausência de securityHeadersMiddleware falham fechado
    const prerenderCheck = checkAngularServerRenderMode(
      `export const serverRoutes = [{ path: '**', renderMode: RenderMode.Prerender }];`,
    );
    assert.equal(prerenderCheck.ok, false);
    assert.equal(prerenderCheck.code, 'REJECTED_STATIC_LAYOUT_NONCE_SKIP');

    const missingMiddlewareAudit = auditAngularSecurityHeaders(
      `export const x = 1;`,
      `app.get('/', () => {});`,
      { trustedTypesPhase: 'report-only' },
    );
    assert.ok(
      missingMiddlewareAudit.violations.some(
        (v) => v.gate === 'G4' && v.code === 'REJECTED_MISSING_SECURITY_HEADERS_MIDDLEWARE',
      ),
    );

    for (const slug of ['melodic-lab', 'preflight']) {
      const realAppDir = path.resolve(APP_ROOT, '..', slug);
      const evidencePath = path.join(tmpDir, `${slug}-evidence.json`);
      const telemetryPath = path.join(tmpDir, `${slug}-telemetry.json`);
      const missingEvidencePath = path.join(tmpDir, `${slug}-missing-evidence.json`);
      const missingTelemetryPath = path.join(tmpDir, `${slug}-missing-telemetry.json`);

      fs.writeFileSync(evidencePath, makeEvidence(slug), 'utf8');
      fs.writeFileSync(telemetryPath, makeTelemetry(slug), 'utf8');

      // 1) Sem e2e_playwright -> CLI --app <slug> falha fechado (exit != 0)
      assert.throws(
        () =>
          execFileSync('node', [XSS_GATE, '--app', slug], {
            cwd: APP_ROOT,
            encoding: 'utf8',
            stdio: 'pipe',
            env: {
              ...process.env,
              ARKHE_TT_EVIDENCE_PATH: missingEvidencePath,
              ARKHE_TT_TELEMETRY_PATH: telemetryPath,
            },
          }),
        `--app ${slug} deve falhar fechado quando e2e_playwright estiver ausente`,
      );
      const reportNoE2e = fs.readFileSync(path.join(realAppDir, 'xss_audit_report.yaml'), 'utf8');
      assert.match(reportNoE2e, /type: "angular-ssr"/);
      assert.match(reportNoE2e, /e2e_playwright: false/);
      assert.match(reportNoE2e, /verdict: "FAIL_ISOLATED_WORLDS"/);

      // 2) Sem csp_report_7d (trusted-types-telemetry-7d.json) -> CLI --app <slug> falha fechado (exit != 0)
      assert.throws(
        () =>
          execFileSync('node', [XSS_GATE, '--app', slug], {
            cwd: APP_ROOT,
            encoding: 'utf8',
            stdio: 'pipe',
            env: {
              ...process.env,
              ARKHE_TT_EVIDENCE_PATH: evidencePath,
              ARKHE_TT_TELEMETRY_PATH: missingTelemetryPath,
            },
          }),
        `--app ${slug} deve falhar fechado quando csp_report_7d estiver ausente`,
      );
      const reportNoTel = fs.readFileSync(path.join(realAppDir, 'xss_audit_report.yaml'), 'utf8');
      assert.match(reportNoTel, /telemetry_7d: false/);
      assert.match(reportNoTel, /verdict: "FAIL_TELEMETRY"/);

      // 3) Com ambas as evidências válidas -> CLI --app <slug> aprova (PASS)
      execFileSync('node', [XSS_GATE, '--app', slug], {
        cwd: APP_ROOT,
        encoding: 'utf8',
        stdio: 'pipe',
        env: {
          ...process.env,
          ARKHE_TT_EVIDENCE_PATH: evidencePath,
          ARKHE_TT_TELEMETRY_PATH: telemetryPath,
        },
      });
      const passReport = fs.readFileSync(path.join(realAppDir, 'xss_audit_report.yaml'), 'utf8');
      assert.match(passReport, new RegExp(`app_scope: "${slug}"`));
      assert.match(passReport, /type: "angular-ssr"/);
      assert.match(passReport, /render_mode_server: true/);
      assert.match(passReport, /static_gate: true/);
      assert.match(passReport, /e2e_playwright: true/);
      assert.match(passReport, /telemetry_7d: true/);
      assert.match(
        passReport,
        /policies_named: \["angular","angular#bundler","arkhe-worker","angular#components"\]/,
      );
      assert.match(passReport, /verdict: "PASS"/);

      // Limpa relatório gerado no diretório real do app após a asserção
      fs.rmSync(path.join(realAppDir, 'xss_audit_report.yaml'), { force: true });
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('exportTelemetry7d lê store SQLite de @arkhe/offline-web-policy para melodic-lab e preflight (fail-closed com 1 violação legitimate)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'xss-gate-owp-telemetry-'));
  const t0 = Date.UTC(2026, 11, 1, 0, 0, 0);
  const tDay8 = t0 + 8 * DAY_MS;

  try {
    for (const slug of ['melodic-lab', 'preflight']) {
      const dbPath = path.join(tmpDir, `${slug}-csp-reports.sqlite`);
      const outPath = path.join(tmpDir, `${slug}-telemetry.json`);
      const cliOutPath = path.join(tmpDir, `${slug}-telemetry-cli.json`);

      const store = createSqliteCspReportStore(slug, dbPath);
      try {
        const persisted = store.recordIfNotDuplicate(
          {
            appScope: slug,
            fingerprint: `fp-legit-${slug}-1`,
            category: 'legitimate',
            receivedAt: new Date(t0 + DAY_MS).toISOString(),
            violation: {
              documentUri: `https://${slug}.arkhe.local/`,
              violatedDirective: 'require-trusted-types-for',
              effectiveDirective: 'require-trusted-types-for',
              blockedUri: 'trusted-types-sink',
              scriptSample: 'el.innerHTML = payload',
              sourceFile: `https://${slug}.arkhe.local/main.js`,
              lineNumber: 42,
              columnNumber: 7,
              disposition: 'report',
            },
          },
          t0 + DAY_MS,
          10 * 60 * 1000,
        );
        assert.equal(persisted, true, `violação legitimate deve ser persistida em ${slug}`);
      } finally {
        store.close();
      }

      // 1) Chamada programática via storePath
      const exported = exportTelemetry7d({
        appScope: slug,
        storePath: dbPath,
        outputPath: outPath,
        now: tDay8,
      });
      assert.equal(exported.outputPath, outPath);
      assert.equal(exported.payload.schema, `${slug}/trusted-types-telemetry-7d/v1`);
      assert.equal(exported.payload.app_scope, slug);
      assert.equal(exported.payload.violations_legitimate, 1);
      assert.equal(exported.payload.eligible_for_enforce, false);
      assert.deepEqual(exported.payload.sources_independent, ['csp_report_sqlite']);
      assert.equal(
        fs.readFileSync(outPath, 'utf8'),
        `${canonicalizeJcs(exported.payload)}\n`,
        'artefato trusted-types-telemetry-7d.json deve preservar serialização determinística UTF-8 -> NFC -> RFC 8785 JCS',
      );

      // 2) Chamada via CLI lendo ARKHE_CSP_REPORT_DB_PATH
      execFileSync(
        'node',
        [
          XSS_GATE,
          '--export-telemetry',
          '--app-scope',
          slug,
          '--out',
          cliOutPath,
          '--now',
          String(tDay8),
        ],
        {
          cwd: APP_ROOT,
          encoding: 'utf8',
          stdio: 'pipe',
          env: {
            ...process.env,
            ARKHE_CSP_REPORT_DB_PATH: dbPath,
          },
        },
      );
      const cliRaw = fs.readFileSync(cliOutPath, 'utf8');
      const cliPayload = JSON.parse(cliRaw);
      assert.equal(cliPayload.schema, `${slug}/trusted-types-telemetry-7d/v1`);
      assert.equal(cliPayload.app_scope, slug);
      assert.equal(cliPayload.violations_legitimate, 1);
      assert.equal(cliPayload.eligible_for_enforce, false);
      assert.equal(cliRaw, `${canonicalizeJcs(cliPayload)}\n`);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('exportTelemetry7d falha fechado quando ARKHE_CSP_REPORT_DB_PATH aponta para banco inexistente ou schema incompatível', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'xss-gate-owp-neg-'));
  const prevDbPath = process.env.ARKHE_CSP_REPORT_DB_PATH;
  const t0 = Date.UTC(2026, 11, 1, 0, 0, 0);

  try {
    // 1) Banco inexistente via ARKHE_CSP_REPORT_DB_PATH -> falha fechado e NÃO cria o arquivo
    const missingDbPath = path.join(tmpDir, 'nao-existe.sqlite');
    const outMissing = path.join(tmpDir, 'out-missing.json');
    process.env.ARKHE_CSP_REPORT_DB_PATH = missingDbPath;
    assert.throws(
      () =>
        exportTelemetry7d({
          appScope: 'melodic-lab',
          outputPath: outMissing,
          now: t0,
        }),
      new RegExp(`FAIL_CLOSED \\[${TELEMETRY_EXPORT_ERROR_CODES.STORE_NOT_FOUND}\\]`),
      'exportTelemetry7d deve falhar fechado quando ARKHE_CSP_REPORT_DB_PATH não existir',
    );
    assert.equal(
      fs.existsSync(missingDbPath),
      false,
      'exportTelemetry7d não pode criar silenciosamente um SQLite vazio ao falhar fechado',
    );
    assert.equal(fs.existsSync(outMissing), false);

    // 2) Banco SQLite com schema incompatível (tabelas de outro schema) -> falha fechado
    const wrongSchemaDb = path.join(tmpDir, 'wrong-schema.sqlite');
    const db = new DatabaseSync(wrongSchemaDb);
    try {
      db.exec('CREATE TABLE unrelated_events (id INTEGER PRIMARY KEY, note TEXT);');
    } finally {
      db.close();
    }
    assert.throws(
      () =>
        exportTelemetry7d({
          appScope: 'preflight',
          storePath: wrongSchemaDb,
          outputPath: path.join(tmpDir, 'out-wrong-schema.json'),
          now: t0,
        }),
      new RegExp(`FAIL_CLOSED \\[${TELEMETRY_EXPORT_ERROR_CODES.STORE_INCOMPATIBLE_SCHEMA}\\]`),
      'exportTelemetry7d deve falhar fechado para banco SQLite com schema incompatível',
    );

    // 3) Arquivo corrompido / não-SQLite -> falha fechado
    const corruptFile = path.join(tmpDir, 'corrupt.sqlite');
    fs.writeFileSync(corruptFile, 'nao-e-um-banco-sqlite-valido', 'utf8');
    assert.throws(
      () =>
        exportTelemetry7d({
          appScope: 'melodic-lab',
          storePath: corruptFile,
          outputPath: path.join(tmpDir, 'out-corrupt.json'),
          now: t0,
        }),
      new RegExp(`FAIL_CLOSED \\[${TELEMETRY_EXPORT_ERROR_CODES.STORE_INCOMPATIBLE_SCHEMA}\\]`),
      'exportTelemetry7d deve falhar fechado para arquivo não-SQLite corrompido',
    );

    // 4) Banco válido de outro appScope (preflight lido como melodic-lab) -> falha fechado
    const preflightDb = path.join(tmpDir, 'preflight-only.sqlite');
    const preflightStore = createSqliteCspReportStore('preflight', preflightDb);
    try {
      preflightStore.recordIfNotDuplicate(
        {
          appScope: 'preflight',
          fingerprint: 'fp-preflight-only',
          category: 'legitimate',
          receivedAt: new Date(t0).toISOString(),
          violation: {
            documentUri: 'https://preflight.arkhe.local/',
            violatedDirective: 'require-trusted-types-for',
            effectiveDirective: 'require-trusted-types-for',
            blockedUri: 'trusted-types-sink',
            scriptSample: 'sink',
            sourceFile: 'https://preflight.arkhe.local/main.js',
            lineNumber: 1,
            columnNumber: 1,
            disposition: 'report',
          },
        },
        t0,
        10 * 60 * 1000,
      );
    } finally {
      preflightStore.close();
    }
    assert.throws(
      () =>
        exportTelemetry7d({
          appScope: 'melodic-lab',
          storePath: preflightDb,
          outputPath: path.join(tmpDir, 'out-cross-scope.json'),
          now: t0 + DAY_MS,
        }),
      new RegExp(`FAIL_CLOSED \\[${TELEMETRY_EXPORT_ERROR_CODES.STORE_SCOPE_MISMATCH}\\]`),
      'exportTelemetry7d deve falhar fechado quando o banco pertence a outro appScope',
    );
  } finally {
    if (prevDbPath === undefined) delete process.env.ARKHE_CSP_REPORT_DB_PATH;
    else process.env.ARKHE_CSP_REPORT_DB_PATH = prevDbPath;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('G2/G4: auditRootServiceWorker audita public/sw.js real e rejeita importScripts, falta de network-only em /api/* ou cache fora de /_next/static/*', () => {
  const realSwSrc = fs.readFileSync(path.join(APP_ROOT, 'public', 'sw.js'), 'utf8');
  const realAudit = auditRootServiceWorker(realSwSrc, 'public/sw.js');
  assert.equal(realAudit.ok, true, `public/sw.js real deve passar na auditoria: ${JSON.stringify(realAudit.violations)}`);
  assert.equal(realAudit.violations.length, 0);

  const realScan = scanSourceText(realSwSrc, 'public/sw.js');
  assert.equal(realScan.violations.length, 0, 'public/sw.js real não pode conter sinks ou atributos inline inseguros');

  const unsafeExec = auditRootServiceWorker(
    `importScripts('/evil.js'); if (url.pathname.startsWith('/api/')) fetch(req, { cache: 'no-store' });`,
  );
  assert.equal(unsafeExec.ok, false);
  assert.ok(unsafeExec.violations.some(v => v.code === 'REJECTED_SW_UNSAFE_EXEC'));

  const missingApiGuard = auditRootServiceWorker(
    `if (url.pathname.startsWith('/_next/static/')) { cache.put(req, res); }`,
  );
  assert.equal(missingApiGuard.ok, false);
  assert.ok(missingApiGuard.violations.some(v => v.code === 'REJECTED_SW_API_NOT_NETWORK_ONLY'));

  const unscopedCache = auditRootServiceWorker(
    `if (url.pathname.startsWith('/api/')) { fetch(req, { cache: 'no-store' }); } cache.put(req, res);`,
  );
  assert.equal(unscopedCache.ok, false);
  assert.ok(unscopedCache.violations.some(v => v.code === 'REJECTED_SW_UNSCOPED_CACHE'));

  const realRegisterSrc = fs.readFileSync(path.join(APP_ROOT, 'lib', 'service-worker.ts'), 'utf8');
  const realRegisterScan = scanSourceText(realRegisterSrc, 'lib/service-worker.ts');
  assert.equal(
    realRegisterScan.violations.length,
    0,
    `lib/service-worker.ts deve passar no G2 de serviceWorker.register: ${JSON.stringify(realRegisterScan.violations)}`,
  );
});

test('G5 StaticJsonLd: aceita apenas componente Server-only allowlisted com objeto JSON estático validado e falha fechado em bypasses', () => {
  const nextAppDirs = [
    path.resolve(APP_ROOT, 'components', 'static-json-ld.tsx'),
    path.resolve(APP_ROOT, '..', 'arkhe-enterprise', 'components', 'static-json-ld.tsx'),
    path.resolve(APP_ROOT, '..', 'arkhe-govtech', 'components', 'static-json-ld.tsx'),
  ];

  for (const filePath of nextAppDirs) {
    assert.ok(fs.existsSync(filePath), `StaticJsonLd ausente em ${filePath}`);
    const src = fs.readFileSync(filePath, 'utf8');
    assert.equal(
      isAllowlistedStaticJsonLd(src),
      true,
      `isAllowlistedStaticJsonLd deve aceitar o componente Server-only canônico em ${filePath}`,
    );

    const allowedScan = scanSourceText(src, 'components/static-json-ld.tsx', {
      allowStaticJsonLd: true,
    });
    assert.equal(
      allowedScan.violations.length,
      0,
      `scanSourceText com allowStaticJsonLd=true não deve reportar violações em ${filePath}: ${JSON.stringify(allowedScan.violations)}`,
    );

    const nonAllowlistedScan = scanSourceText(src, 'components/outro-arquivo.tsx', {
      allowStaticJsonLd: false,
    });
    assert.ok(
      nonAllowlistedScan.violations.some((v) => v.gate === 'G5' && v.code === 'REJECTED_ESCAPE_HATCH'),
      'scanSourceText deve falhar fechado quando allowStaticJsonLd=false (arquivo fora da allowlist)',
    );
  }

  const validSrc = fs.readFileSync(nextAppDirs[0], 'utf8');

  // 1) 'use client' -> falha fechado
  const clientVariant = `'use client';\n${validSrc}`;
  assert.equal(isAllowlistedStaticJsonLd(clientVariant), false);
  assert.ok(
    scanSourceText(clientVariant, 'components/static-json-ld.tsx', { allowStaticJsonLd: true }).violations.some(
      (v) => v.gate === 'G5' && v.code === 'REJECTED_ESCAPE_HATCH',
    ),
    'StaticJsonLd com "use client" deve ser rejeitado em modo fail-closed',
  );

  // 2) String crua de usuário passada direto em dangerouslySetInnerHTML -> falha fechado
  const rawStringVariant = validSrc.replace(
    'dangerouslySetInnerHTML={{ __html: serialized }}',
    'dangerouslySetInnerHTML={{ __html: String(data) }}',
  );
  assert.equal(isAllowlistedStaticJsonLd(rawStringVariant), false);
  assert.ok(
    scanSourceText(rawStringVariant, 'components/static-json-ld.tsx', { allowStaticJsonLd: true }).violations.some(
      (v) => v.gate === 'G5' && v.code === 'REJECTED_ESCAPE_HATCH',
    ),
    'StaticJsonLd que injeta string crua sem serializeStaticJsonLd deve ser rejeitado',
  );

  // 3) Tag diferente de <script type="application/ld+json"> -> falha fechado
  const wrongTagVariant = validSrc.replace(
    'type="application/ld+json"',
    'type="text/javascript"',
  );
  assert.equal(isAllowlistedStaticJsonLd(wrongTagVariant), false);

  // 4) Remoção do escape de `<` (\u003c) -> falha fechado
  const unescapedVariant = validSrc.replace(".replace(/</g, '\\\\u003c')", '');
  assert.equal(isAllowlistedStaticJsonLd(unescapedVariant), false);

  // 5) Remoção do guard server-only (`typeof window !== 'undefined'`) -> falha fechado
  const noServerGuardVariant = validSrc.replace(
    "typeof window !== 'undefined'",
    'false',
  );
  assert.equal(isAllowlistedStaticJsonLd(noServerGuardVariant), false);

  // 6) Múltiplos dangerouslySetInnerHTML no mesmo arquivo -> falha fechado
  const doubleSinkVariant = `${validSrc}\nexport function Extra({ html }: { html: string }) { return <div dangerouslySetInnerHTML={{ __html: html }} />; }`;
  assert.equal(isAllowlistedStaticJsonLd(doubleSinkVariant), false);
});

