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

test('G10 xss-gate exits non-zero on current Report-Only Trusted Types config', () => {
  assert.throws(
    () => execFileSync('node', [XSS_GATE], { cwd: APP_ROOT, encoding: 'utf8', stdio: 'pipe' }),
    'xss-gate without --report-only must fail closed while Trusted Types is Report-Only',
  );
  const report = fs.readFileSync(path.join(APP_ROOT, 'xss_audit_report.yaml'), 'utf8');
  assert.match(report, /script_src_attr: "none"/);
  assert.match(report, /object_src_none: true/);
  assert.match(report, /enforced_header: false/);
  assert.match(report, /report_only: true/);
  assert.match(report, /verdict: "FAIL_REPORT_ONLY"/);
});
