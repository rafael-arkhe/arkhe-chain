import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

function collectTsx(dir) {
  const files = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) files.push(...collectTsx(full));
    else if (full.endsWith('.tsx')) files.push(full);
  }
  return files;
}

test('UI surfaces: panel classes, isolated signing keys, surface switcher, token consumption and offline CSP', () => {
  const tsxFiles = [...collectTsx(join(root, 'app')), ...collectTsx(join(root, 'components'))];
  for (const file of tsxFiles) {
    const text = readFileSync(file, 'utf8');
    assert.equal(
      /className="[^"]*(?:^|\s)card(?:\s|")/.test(text),
      false,
      `orphan .card class found in ${file}; Intra uses .panel`,
    );
  }

  const devPage = readFileSync(join(root, 'app/desenvolvimento/page.tsx'), 'utf8');
  assert.match(devPage, /governancePem/);
  assert.match(devPage, /reviewerPem/);
  assert.equal(/\bconst \[pem,/.test(devPage), false, 'PEM state must be isolated per role');

  const layout = readFileSync(join(root, 'app/layout.tsx'), 'utf8');
  assert.ok(layout.includes('@arkhe/ui-tokens/tokens.css'), 'Root layout must import @arkhe/ui-tokens/tokens.css');
  assert.equal(layout.includes('./cockpit.css'), false, 'Root layout must not load dark cockpit.css globally');

  const shell = readFileSync(join(root, 'components/shell.tsx'), 'utf8');
  assert.ok(shell.includes('@arkhe/ui-tokens'), 'Shell must consume @arkhe/ui-tokens');
  assert.ok(shell.includes('data-surface={activeSurface}'), 'Shell must scope data-surface attribute');
  assert.ok(shell.includes('surface-switcher'), 'Shell must render the Surface Switcher');
  assert.equal(shell.includes('gov-account-bar'), false, 'Shell must not break /govtech out into .gov-account-bar');
  assert.match(shell, /Escape/);

  // Verify each surface defines <= 6 top-level links in the sidebar
  const coreMatch = shell.match(/const CORE_LINKS = \[([\s\S]*?)\] as const;/);
  const entMatch = shell.match(/const ENTERPRISE_LINKS = \[([\s\S]*?)\] as const;/);
  const govMatch = shell.match(/const GOVTECH_GROUPS[\s\S]*?= \[([\s\S]*?)\];/);
  assert.ok(coreMatch && entMatch && govMatch, 'Shell must define CORE_LINKS, ENTERPRISE_LINKS, and GOVTECH_GROUPS');
  const coreCount = (coreMatch[1].match(/\['\//g) || []).length;
  const entCount = (entMatch[1].match(/\['\//g) || []).length;
  const govCount = (govMatch[1].match(/tab:\s*'/g) || []).length;
  assert.ok(coreCount >= 1 && coreCount <= 6, `Core sidebar links (${coreCount}) must be <= 6`);
  assert.ok(entCount >= 1 && entCount <= 6, `Enterprise sidebar links (${entCount}) must be <= 6`);
  assert.ok(govCount >= 1 && govCount <= 6, `GovTech sidebar links (${govCount}) must be <= 6`);

  // Verify /cockpit is gated behind dev flag and omitted from production menus
  assert.ok(shell.includes('SHOW_COCKPIT_DEV'), 'Shell must gate /cockpit behind a development flag');
  assert.equal(coreMatch[1].includes('/cockpit'), false, '/cockpit must not be in CORE_LINKS');
  assert.equal(entMatch[1].includes('/cockpit'), false, '/cockpit must not be in ENTERPRISE_LINKS');

  // Verify Enterprise nested header and duplicate nav are removed
  const enterpriseCtx = readFileSync(join(root, 'components/enterprise-context.tsx'), 'utf8');
  assert.equal(enterpriseCtx.includes('ent-header'), false, 'EnterpriseProvider must not render .ent-header');
  assert.equal(enterpriseCtx.includes('ent-nav'), false, 'EnterpriseProvider must not render .ent-nav');

  const benchResult = readFileSync(join(root, 'components/bench-result.tsx'), 'utf8');
  assert.equal(benchResult.includes("'pass'"), false, 'Bancada must not define a pass tone');

  const offlineGov = readFileSync(join(root, 'public/govtech/offline.html'), 'utf8');
  assert.ok(offlineGov.includes("connect-src 'none'"));
  assert.ok(offlineGov.includes('focus-visible'));
});
