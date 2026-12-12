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
  assert.equal(shell.includes('gov-account-bar'), false, 'Shell must not break /govtech out into .gov-account-bar');
  assert.match(shell, /NODE_ENV\s*!==\s*'production'/, 'Shell must hide /cockpit from production sidebar');

  const rootLayout = readFileSync(join(root, 'app/layout.tsx'), 'utf8');
  assert.equal(rootLayout.includes('cockpit.css'), false, 'Root layout must not import cockpit.css globally');

  const cockpitLayout = readFileSync(join(root, 'app/cockpit/layout.tsx'), 'utf8');
  assert.ok(cockpitLayout.includes('cockpit.css'), 'Cockpit layout must scope cockpit.css');
  assert.match(cockpitLayout, /NODE_ENV\s*===\s*'production'/, 'Cockpit route must block production access');
  assert.ok(cockpitLayout.includes('notFound()'), 'Cockpit route must return 404 in production');

  const enterpriseCtx = readFileSync(join(root, 'components/enterprise-context.tsx'), 'utf8');
  assert.equal(enterpriseCtx.includes('ent-header'), false, 'Enterprise context must not render nested .ent-header');
  assert.equal(enterpriseCtx.includes('ent-nav'), false, 'Enterprise context must not render nested .ent-nav');
  assert.ok(enterpriseCtx.includes('ent-subbar'), 'Enterprise context must render inline .ent-subbar');

  const enterpriseCss = readFileSync(join(root, 'app/enterprise.css'), 'utf8');
  assert.equal(enterpriseCss.includes('#0f131c'), false, 'Enterprise CSS must not override with dark #0f131c theme');
  assert.ok(enterpriseCss.includes('var(--color-surface)'), 'Enterprise CSS must consume shared semantic surface tokens');

  const govtechCss = readFileSync(join(root, 'app/govtech/govtech.css'), 'utf8');
  assert.equal(govtechCss.includes('#f6f7f2'), false, 'GovTech CSS must not override with cream #f6f7f2 theme');
  assert.equal(govtechCss.includes('gov-account-bar'), false, 'GovTech CSS must not keep .gov-account-bar rules');
  assert.ok(govtechCss.includes('var(--color-surface)'), 'GovTech CSS must consume shared semantic surface tokens');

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
