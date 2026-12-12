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

test('UI surfaces: panel classes, isolated signing keys, navigation and offline CSP', () => {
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

  const shell = readFileSync(join(root, 'components/shell.tsx'), 'utf8');
  for (const route of ['/govtech', '/enterprise', '/desenvolvimento', '/bancada', '/avaliacoes', '/cockpit']) {
    assert.ok(shell.includes(`'${route}'`), `Shell navigation missing ${route}`);
  }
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

  const benchResult = readFileSync(join(root, 'components/bench-result.tsx'), 'utf8');
  assert.equal(benchResult.includes("'pass'"), false, 'Bancada must not define a pass tone');

  const offlineGov = readFileSync(join(root, 'public/govtech/offline.html'), 'utf8');
  assert.ok(offlineGov.includes("connect-src 'none'"));
  assert.ok(offlineGov.includes('focus-visible'));
});
