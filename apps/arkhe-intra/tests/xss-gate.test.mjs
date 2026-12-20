import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkDompurifyVersion } from '../scripts/check-sanitizer-version.mjs';
import { checkRootLayoutSource } from '../scripts/check-root-layout-dynamic.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_ROOT = path.resolve(__dirname, '..');
const XSS_GATE = path.join(APP_ROOT, 'scripts', 'xss-gate.mjs');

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
