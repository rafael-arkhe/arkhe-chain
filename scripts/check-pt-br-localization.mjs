#!/usr/bin/env node
/**
 * CI guardrail for pt-BR localization across arkhe-chain web surfaces:
 * 1. Rejects `<html lang="en">` in active web app HTML/layout/server HTML files.
 * 2. Rejects European Portuguese (pt-PT) terms in active UI source files.
 * 3. Verifies 100% key coverage for Aegis Console `pt-br.json` via `generate-locale.mjs --check`.
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const ROOT = process.cwd();

const HTML_LANG_TARGETS = [
  'aegis-main/aegis-main/apps/console/index.html',
  'aegis-main/aegis-main/apps/console/enterprise/server/workspace-access.ts',
  'site/index.html',
  'agi-coder/crates/agi-coder-cli/ui/index.html',
  'apps/melodic-lab/src/index.html',
  'apps/preflight/src/index.html',
  'apps/arkhe-intra/app/layout.tsx',
  'apps/arkhe-enterprise/app/layout.tsx',
  'apps/arkhe-govtech/app/layout.tsx',
];

const PT_PT_SCAN_ROOTS = [
  'aegis-main/aegis-main/apps/console/src/locales/pt-br.json',
  'aegis-main/aegis-main/apps/console/enterprise/server/workspace-access.ts',
  'site/index.html',
  'site/src',
  'agi-coder/crates/agi-coder-cli/ui',
  'apps/melodic-lab/src',
  'apps/preflight/src',
  'apps/arkhe-intra/app',
  'apps/arkhe-intra/components',
  'apps/arkhe-intra/lib',
  'apps/arkhe-enterprise/app',
  'apps/arkhe-enterprise/components',
  'apps/arkhe-govtech/app',
  'apps/arkhe-govtech/components',
  'packages/design-system/src',
  'scripts/e02_verify.mjs',
];

const FORBIDDEN_PT_PT = [
  { label: 'ficheiro(s)', regex: /\bficheiros?\b/gi },
  { label: 'artefacto(s)', regex: /\bartefactos?\b/gi },
  { label: 'descarregar', regex: /\bdescarregar\b/gi },
  { label: 'registado(a)(s)', regex: /\bregistad[oa]s?\b/gi },
  { label: 'a verificar', regex: /\ba verificar\b/gi },
];

const ALLOWED_EXTS = new Set(['.html', '.ts', '.tsx', '.js', '.mjs', '.json']);
const IGNORE_DIRS = new Set(['node_modules', 'dist', '.next', '.angular', 'pkg']);

function collectFiles(relPath) {
  const full = path.join(ROOT, relPath);
  if (!fs.existsSync(full)) return [];
  const stat = fs.statSync(full);
  if (stat.isFile()) return [full];
  const results = [];
  for (const entry of fs.readdirSync(full, { withFileTypes: true })) {
    if (IGNORE_DIRS.has(entry.name)) continue;
    const child = path.join(full, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectFiles(path.relative(ROOT, child)));
    } else if (ALLOWED_EXTS.has(path.extname(entry.name))) {
      results.push(child);
    }
  }
  return results;
}

const errors = [];

// 1. Check <html lang="...">
for (const rel of HTML_LANG_TARGETS) {
  const full = path.join(ROOT, rel);
  if (!fs.existsSync(full)) {
    errors.push(`[missing] ${rel}`);
    continue;
  }
  const content = fs.readFileSync(full, 'utf8');
  if (/<html\b[^>]*\blang\s*=\s*["']en(?:-[^"']*)?["']/i.test(content)) {
    errors.push(`[lang=en] ${rel} still declares <html lang="en">`);
  }
  if (!/<html\b[^>]*\blang\s*=\s*["']pt-BR["']/i.test(content)) {
    errors.push(`[lang!=pt-BR] ${rel} does not declare <html lang="pt-BR">`);
  }
}

// 2. Check forbidden pt-PT terms
for (const scanRoot of PT_PT_SCAN_ROOTS) {
  for (const file of collectFiles(scanRoot)) {
    const content = fs.readFileSync(file, 'utf8');
    const lines = content.split(/\r?\n/);
    const rel = path.relative(ROOT, file);
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      for (const rule of FORBIDDEN_PT_PT) {
        rule.regex.lastIndex = 0;
        if (rule.regex.test(line)) {
          errors.push(`[pt-PT:${rule.label}] ${rel}:${i + 1}: ${line.trim()}`);
        }
      }
    }
  }
}

// 3. Check Aegis Console pt-br.json completeness
const consoleDir = path.join(ROOT, 'aegis-main/aegis-main/apps/console');
const enPath = path.join(consoleDir, 'src/locales/en.json');
const ptBrPath = path.join(consoleDir, 'src/locales/pt-br.json');

if (fs.existsSync(enPath) && fs.existsSync(ptBrPath)) {
  const enKeys = Object.keys(JSON.parse(fs.readFileSync(enPath, 'utf8')));
  const ptBrCatalog = JSON.parse(fs.readFileSync(ptBrPath, 'utf8'));
  const missing = enKeys.filter((k) => !(k in ptBrCatalog) || ptBrCatalog[k] === '');
  if (missing.length > 0) {
    errors.push(`[aegis-console] pt-br.json is missing ${missing.length} key(s) (e.g. ${missing.slice(0, 5).join(', ')})`);
  }
  try {
    execFileSync(process.execPath, ['scripts/generate-locale.mjs', '--check'], {
      cwd: consoleDir,
      stdio: 'pipe',
    });
  } catch (err) {
    const out = `${err.stdout?.toString() ?? ''}${err.stderr?.toString() ?? ''}`.trim();
    errors.push(`[aegis-console] generate-locale.mjs --check failed:\n${out}`);
  }
} else {
  errors.push('[aegis-console] Missing en.json or pt-br.json locale catalog');
}

if (errors.length > 0) {
  console.error(`pt-BR localization check failed with ${errors.length} issue(s):\n`);
  for (const msg of errors) {
    console.error(`  - ${msg}`);
  }
  process.exit(1);
}

console.log('pt-BR localization check passed (arkhe-chain).');
