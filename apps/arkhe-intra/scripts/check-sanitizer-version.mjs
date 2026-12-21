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
  { cve: 'CVE-2026-0540', fixedIn: '3.4.18' },
  { cve: 'CVE-2026-66010', fixedIn: '3.4.18' },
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

export function extractDompurifyVersionsFromLockfile(lockfileContent) {
  if (!lockfileContent) return [];
  const versions = new Set();

  // 1. packages / snapshots keys: `dompurify@3.4.15:`, `'dompurify@3.4.15':`, `/dompurify@3.4.15:`
  for (const m of lockfileContent.matchAll(/^\s+['"]?\/?dompurify@(\d+\.\d+\.\d+(?:-[^'":(\s]+)?)/gm)) {
    versions.add(m[1]);
  }
  // 2. importers block:
  //    dompurify:
  //      specifier: ^3.4.15
  //      version: 3.4.15
  for (const m of lockfileContent.matchAll(/^\s+['"]?dompurify['"]?:\s*\r?\n(?:\s+specifier:[^\r\n]*\r?\n)?\s+version:\s*['"]?(\d+\.\d+\.\d+(?:-[^'":(\s]+)?)/gm)) {
    versions.add(m[1]);
  }
  // 3. inline dependency map entries under snapshots: `dompurify: 3.4.15`
  for (const m of lockfileContent.matchAll(/^\s+['"]?dompurify['"]?:\s*['"]?(\d+\.\d+\.\d+(?:-[^'":(\s]+)?)/gm)) {
    versions.add(m[1]);
  }

  return [...versions];
}

function resolveLockfilePath(appRoot, explicitLockfilePath) {
  if (explicitLockfilePath) {
    return fs.existsSync(explicitLockfilePath) ? explicitLockfilePath : null;
  }
  const candidates = [
    path.join(appRoot, 'pnpm-lock.yaml'),
    path.resolve(appRoot, '..', '..', 'pnpm-lock.yaml'),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

export function checkSanitizerWorkspace({ appRoot = APP_ROOT, lockfilePath } = {}) {
  const pkgPath = path.join(appRoot, 'package.json');
  const pkg = fs.existsSync(pkgPath) ? JSON.parse(fs.readFileSync(pkgPath, 'utf8')) : {};
  const pkgVer = pkg.dependencies?.dompurify ?? pkg.devDependencies?.dompurify ?? null;

  const resolvedLockfile = resolveLockfilePath(appRoot, lockfilePath);
  const lockVersions = resolvedLockfile
    ? extractDompurifyVersionsFromLockfile(fs.readFileSync(resolvedLockfile, 'utf8'))
    : [];

  const entries = [];
  if (pkgVer) entries.push({ version: pkgVer, source: 'package.json' });
  for (const ver of lockVersions) {
    entries.push({ version: ver, source: 'pnpm-lock.yaml' });
  }

  if (entries.length === 0) {
    return {
      ok: true,
      status: 'not_installed',
      versions: [],
      hits: [],
      sources: { packageJson: null, lockfile: [], lockfileChecked: Boolean(resolvedLockfile) },
    };
  }

  const hits = [];
  for (const entry of entries) {
    const res = checkDompurifyVersion(entry.version);
    if (!res.ok) {
      for (const h of res.hits) {
        hits.push({ ...h, version: entry.version, source: entry.source });
      }
    }
  }

  const versions = [...new Set(entries.map(e => e.version))];
  if (hits.length > 0) {
    return {
      ok: false,
      status: 'REJECTED_VULNERABLE_SANITIZER',
      versions,
      hits,
      sources: { packageJson: pkgVer, lockfile: lockVersions, lockfileChecked: Boolean(resolvedLockfile) },
    };
  }

  return {
    ok: true,
    status: 'PASS',
    versions,
    hits: [],
    sources: { packageJson: pkgVer, lockfile: lockVersions, lockfileChecked: Boolean(resolvedLockfile) },
  };
}

if (
  process.argv[1]
  && (import.meta.url === `file://${process.argv[1].replace(/\\/g, '/')}`
    || process.argv[1].endsWith('check-sanitizer-version.mjs'))
) {
  const result = checkSanitizerWorkspace();
  console.log(JSON.stringify(result, null, 2));
  if (!result.ok) process.exit(1);
}
