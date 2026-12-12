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

  const benchResult = readFileSync(join(root, 'components/bench-result.tsx'), 'utf8');
  assert.equal(benchResult.includes("'pass'"), false, 'Bancada must not define a pass tone');

  const offlineGov = readFileSync(join(root, 'public/govtech/offline.html'), 'utf8');
  assert.ok(offlineGov.includes("connect-src 'none'"));
  assert.ok(offlineGov.includes('focus-visible'));
});

test('WCAG 2.2: high-contrast input borders, visible focus rings, Shell menu keys, and PIX main landmark', () => {
  const globalsCss = readFileSync(join(root, 'app/globals.css'), 'utf8');
  assert.ok(globalsCss.includes('--color-border-strong:#64748b'), 'globals.css must set --color-border-strong to #64748b');
  assert.ok(globalsCss.includes('--color-border:#e2e8f0'), 'globals.css must preserve decorative --color-border');
  assert.match(globalsCss, /input:not\(\[type=checkbox\]\),select,textarea\{[^}]*border:1px solid #64748b/);
  assert.match(globalsCss, /\.global-search\{[^}]*border:1px solid #64748b/);
  assert.match(globalsCss, /\.filter\{[^}]*border:1px solid #64748b/);

  const refinementsCss = readFileSync(join(root, 'app/refinements.css'), 'utf8');
  assert.ok(refinementsCss.includes('--color-border-strong:#64748b'), 'refinements.css must set --color-border-strong to #64748b');
  assert.equal(
    /\.global-search input:focus-visible,\.filter input:focus-visible\{outline:0\}/.test(refinementsCss),
    false,
    'refinements.css must not strip focus outlines from search and filter inputs',
  );
  assert.ok(
    refinementsCss.includes('.global-search:focus-within,.filter:focus-within{outline:3px solid #7c3aed;outline-offset:2px}'),
    'refinements.css must render a 3px #7c3aed focus-within outline on search and filter wrappers',
  );
  assert.match(refinementsCss, /\.library-tools \.filter\{[^}]*border-color:#64748b/);
  assert.match(refinementsCss, /\.compact-label select\{[^}]*border-color:#64748b/);
  assert.match(refinementsCss, /\.chat textarea\{[^}]*border-color:#64748b/);
  assert.match(refinementsCss, /\.login-form input\{[^}]*border-color:#64748b/);

  const govtechCss = readFileSync(join(root, 'app/govtech/govtech.css'), 'utf8');
  assert.equal(
    /\.gov-filters input\s*\{[^}]*outline:\s*none/.test(govtechCss),
    false,
    'govtech.css must not set outline: none on .gov-filters input',
  );
  assert.match(
    govtechCss,
    /\.gov-filters\s*>\s*label:focus-within\s*\{[^}]*outline:\s*3px solid #7c3aed;[^}]*outline-offset:\s*2px;/,
    'govtech.css must render a 3px #7c3aed focus-within outline on .gov-filters > label',
  );

  const shell = readFileSync(join(root, 'components/shell.tsx'), 'utf8');
  assert.ok(shell.includes('triggerRef'), 'Shell must maintain triggerRef for surface switcher');
  assert.ok(shell.includes('switcherItemRefs'), 'Shell must maintain item refs for surface switcher options');
  for (const key of ['ArrowDown', 'ArrowUp', 'Home', 'End', 'Escape']) {
    assert.ok(shell.includes(`'${key}'`), `Shell surface switcher must handle ${key}`);
  }
  assert.ok(shell.includes('triggerRef.current?.focus()'), 'Shell must restore focus to triggerRef on Escape');

  const pixPage = readFileSync(join(root, 'app/verificar/pix/page.tsx'), 'utf8');
  assert.ok(pixPage.includes('<main id="conteudo" className="e02-page">'), '/verificar/pix must render a single <main id="conteudo" className="e02-page"> landmark');
  assert.equal((pixPage.match(/<main\b/g) || []).length, 1, '/verificar/pix must render exactly one <main>');

  const pixVerifier = readFileSync(join(root, 'components/pix-verifier.tsx'), 'utf8');
  assert.equal(pixVerifier.includes('<main'), false, 'PixVerifier must not render <main> to avoid nested landmarks');

  const enterpriseRecibos = readFileSync(join(root, 'app/enterprise/recibos/page.tsx'), 'utf8');
  assert.equal(enterpriseRecibos.includes('<main'), false, '/enterprise/recibos must not render a nested <main> inside Shell');
});
