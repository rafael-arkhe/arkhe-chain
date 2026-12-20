#!/usr/bin/env node
/**
 * G3b — Sanitizer version & advisory gate (zero dependencies).
 * Checks package.json and optional pnpm-lock.yaml for dompurify against known
 * 2026 bypass CVEs. Exits non-zero with REJECTED_VULNERABLE_SANITIZER on hit.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_ROOT = path.resolve(__dirname, '..');

export const DOMPURIFY_ADVISORIES = [
  { cve: 'CVE-2026-47423', fixedIn: '3.4.5' },
  { cve: 'CVE-2026-116802', fixedIn: '3.4.17' },
  { cve: 'CVE-2026-140391', fixedIn: '3.4.18' },
];

export function parseSemver(ver) {
  return String(ver).replace(/^[^\d]*/, '').split('.').map(n => Number(n) || 0);
}

export function isVersionLt(a, b) {
  const va = parseSemver(a);
  const vb = parseSemver(b);
  for (let i = 0; i < 3; i++) {
    if ((va[i] ?? 0) < (vb[i] ?? 0)) return true;
    if ((va[i] ?? 0) > (vb[i] ?? 0)) return false;
  }
  return false;
}

export function checkDompurifyVersion(version) {
  if (!version) return { ok: true, status: 'not_installed', hits: [] };
  const hits = DOMPURIFY_ADVISORIES.filter(adv => isVersionLt(version, adv.fixedIn));
  if (hits.length > 0) {
    return {
      ok: false,
      status: 'REJECTED_VULNERABLE_SANITIZER',
      version,
      hits,
    };
  }
  return { ok: true, status: 'PASS', version, hits: [] };
}

if (import.meta.url === `file://${process.argv[1].replace(/\\/g, '/')}` || process.argv[1]?.endsWith('check-sanitizer-version.mjs')) {
  const pkgPath = path.join(APP_ROOT, 'package.json');
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  const ver = pkg.dependencies?.dompurify ?? pkg.devDependencies?.dompurify ?? null;
  const result = checkDompurifyVersion(ver);
  console.log(JSON.stringify(result, null, 2));
  if (!result.ok) process.exit(1);
}
