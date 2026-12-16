import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const repoRoot = fileURLToPath(new URL('../../..', import.meta.url));

/**
 * Mirrors resolveMenuFocusIndex from components/menu-button.tsx so we can test
 * roving-tabIndex transitions directly in Node without a TypeScript transpiler.
 */
function loadResolveMenuFocusIndex() {
  const source = readFileSync(join(root, 'components/menu-button.tsx'), 'utf8');
  const match = source.match(
    /export function resolveMenuFocusIndex\([\s\S]*?\n\}/,
  );
  assert.ok(match, 'menu-button.tsx must export resolveMenuFocusIndex');
  const jsBody = match[0]
    .replace(/^export function resolveMenuFocusIndex\([\s\S]*?\)\s*:\s*number\s*\{/, 'return function resolveMenuFocusIndex(currentIndex, key, itemCount) {');
  return new Function(jsBody)();
}

test('MenuButton keyboard navigation helper cycles focus across items with ArrowDown, ArrowUp, Home, and End', () => {
  const resolveMenuFocusIndex = loadResolveMenuFocusIndex();

  assert.equal(resolveMenuFocusIndex(0, 'ArrowDown', 3), 1);
  assert.equal(resolveMenuFocusIndex(1, 'ArrowDown', 3), 2);
  assert.equal(resolveMenuFocusIndex(2, 'ArrowDown', 3), 0);

  assert.equal(resolveMenuFocusIndex(0, 'ArrowUp', 3), 2);
  assert.equal(resolveMenuFocusIndex(2, 'ArrowUp', 3), 1);
  assert.equal(resolveMenuFocusIndex(1, 'ArrowUp', 3), 0);

  assert.equal(resolveMenuFocusIndex(2, 'Home', 3), 0);
  assert.equal(resolveMenuFocusIndex(0, 'End', 3), 2);

  assert.equal(resolveMenuFocusIndex(0, 'Escape', 3), -1);
  assert.equal(resolveMenuFocusIndex(0, 'ArrowDown', 0), -1);
});

test('MenuButton implements WAI-ARIA menu roles, roving tabIndex, and Escape focus restoration', () => {
  const menuButton = readFileSync(join(root, 'components/menu-button.tsx'), 'utf8');
  assert.ok(menuButton.includes('aria-haspopup="menu"'), 'Trigger must set aria-haspopup="menu"');
  assert.ok(menuButton.includes('aria-expanded={open}'), 'Trigger must expose aria-expanded');
  assert.ok(menuButton.includes('role="menu"'), 'Menu container must set role="menu"');
  assert.ok(menuButton.includes('role="menuitemradio"'), 'Menu items must set role="menuitemradio"');
  assert.ok(menuButton.includes('aria-checked={selected}'), 'Menu items must expose aria-checked');
  assert.ok(menuButton.includes('tabIndex={index === activeIndex ? 0 : -1}'), 'Menu items must use roving tabIndex');
  assert.ok(menuButton.includes("event.key === 'Escape'"), 'MenuButton must handle Escape');
  assert.ok(menuButton.includes('triggerRef.current?.focus()'), 'MenuButton must restore focus to the trigger button');
  assert.ok(menuButton.includes("event.key === 'Enter' || event.key === ' '"), 'MenuButton must handle Enter and Space');
});

test('PublicMain landmark wraps /verificar/pix without nesting <main> on arkhe-enterprise /recibos', () => {
  const dsUi = readFileSync(join(repoRoot, 'packages/design-system/src/ui.tsx'), 'utf8');
  assert.match(dsUi, /export function PublicMain\b/, 'design-system ui.tsx must export PublicMain');
  assert.ok(dsUi.includes('<main id="conteudo"'), 'PublicMain must render <main id="conteudo">');

  const intraUi = readFileSync(join(root, 'components/ui.tsx'), 'utf8');
  assert.ok(intraUi.includes('PublicMain'), 'intra ui.tsx must re-export PublicMain');

  const publicPix = readFileSync(join(root, 'app/verificar/pix/page.tsx'), 'utf8');
  assert.match(publicPix, /<PublicMain>[\s\S]*<PageTitle[\s\S]*<PixVerifier\s*\/>[\s\S]*<\/PublicMain>/);

  const enterpriseRecibos = readFileSync(join(repoRoot, 'apps/arkhe-enterprise/app/recibos/page.tsx'), 'utf8');
  assert.equal(enterpriseRecibos.includes('<main'), false, 'enterprise /recibos must not render its own <main>');
  assert.equal(enterpriseRecibos.includes('PublicMain'), false, 'enterprise /recibos must use Shell <main> instead of PublicMain');

  const pixVerifier = readFileSync(join(root, 'components/pix-verifier.tsx'), 'utf8');
  assert.ok(pixVerifier.includes('<section className="panel pix-panel">'), 'PixVerifier must render a <section> root');
  assert.equal(pixVerifier.includes('<main'), false, 'PixVerifier must never render <main>');
});

test('AppLauncher implements WAI-ARIA keyboard navigation and Escape focus restoration', () => {
  const appLauncher = readFileSync(join(repoRoot, 'packages/design-system/src/app-launcher.tsx'), 'utf8');
  assert.ok(appLauncher.includes('aria-haspopup="menu"'), 'AppLauncher trigger must set aria-haspopup="menu"');
  assert.ok(appLauncher.includes('aria-expanded={open}'), 'AppLauncher trigger must expose aria-expanded');
  assert.ok(appLauncher.includes('aria-controls={open ? menuId : undefined}'), 'AppLauncher trigger must expose aria-controls');
  assert.ok(appLauncher.includes('role="menu"'), 'AppLauncher container must set role="menu"');
  assert.ok(appLauncher.includes('tabIndex={index === activeIndex ? 0 : -1}'), 'AppLauncher items must use roving tabIndex');
  assert.ok(appLauncher.includes("event.key === 'Escape'"), 'AppLauncher must handle Escape');
  assert.ok(appLauncher.includes('triggerRef.current?.focus()'), 'AppLauncher must restore focus to the trigger button');
});

test('Shared accessibility tokens and stylesheets remove duplicate border overrides and focus suppression', () => {
  const dsTokensCss = readFileSync(join(repoRoot, 'packages/design-system/styles/tokens.css'), 'utf8');
  assert.ok(dsTokensCss.includes('--arkhe-input-border: #64748b;'));
  assert.ok(dsTokensCss.includes('--arkhe-focus-ring: #7c3aed;'));
  assert.ok(dsTokensCss.includes('--arkhe-focus-halo: #ffffff;'));

  const baseCss = readFileSync(join(repoRoot, 'packages/design-system/styles/base.css'), 'utf8');
  const enterpriseCss = readFileSync(join(repoRoot, 'packages/design-system/styles/enterprise.css'), 'utf8');
  const govtechCss = readFileSync(join(repoRoot, 'packages/design-system/styles/govtech.css'), 'utf8');

  assert.equal(baseCss.includes('--color-border:'), false, 'base.css must not duplicate --color-border override');
  assert.equal(baseCss.includes('--color-border-strong:'), false, 'base.css must not duplicate --color-border-strong override');

  assert.equal(/outline\s*:\s*(?:0|none)\b/.test(baseCss), false, 'base.css must not contain outline: 0 or outline: none');
  assert.equal(/outline\s*:\s*(?:0|none)\b/.test(enterpriseCss), false, 'enterprise.css must not contain outline: 0 or outline: none');
  assert.equal(/outline\s*:\s*(?:0|none)\b/.test(govtechCss), false, 'govtech.css must not contain outline: 0 or outline: none');

  assert.ok(baseCss.includes('.global-search:focus-within'), 'base.css must style .global-search:focus-within');
  assert.ok(baseCss.includes('.filter:focus-within'), 'base.css must style .filter:focus-within');
  assert.ok(govtechCss.includes('.gov-filters > label:focus-within'), 'govtech.css must style .gov-filters > label:focus-within');
});

test('Arkhe-Intra adopts Radix UI Tabs in credenciais and Radix UI Dialog in Shell', () => {
  const credenciais = readFileSync(join(root, 'app/credenciais/page.tsx'), 'utf8');
  assert.ok(credenciais.includes('@radix-ui/react-tabs'), 'credenciais must import @radix-ui/react-tabs');
  assert.ok(credenciais.includes('<Tabs.Root'), 'credenciais must render Tabs.Root');
  assert.ok(credenciais.includes('<Tabs.List'), 'credenciais must render Tabs.List');
  assert.ok(credenciais.includes('<Tabs.Trigger'), 'credenciais must render Tabs.Trigger');
  assert.ok(credenciais.includes('<Tabs.Content'), 'credenciais must render Tabs.Content');
  const activeTabDecls = credenciais.match(/const\s+\[activeTab\s*,\s*setActiveTab\]/g) ?? [];
  assert.equal(activeTabDecls.length, 1, 'credenciais must declare activeTab state exactly once');

  const shell = readFileSync(join(root, 'components/shell.tsx'), 'utf8');
  assert.ok(shell.includes('@radix-ui/react-dialog'), 'Shell must import @radix-ui/react-dialog');
  assert.ok(shell.includes("window.matchMedia('(max-width: 1000px)')"), 'Shell must gate mobile drawer on <=1000px media query');
  assert.ok(shell.includes('<Dialog.Content'), 'Shell must render mobile #primary-sidebar inside Dialog.Content');
  assert.ok(shell.includes('<aside id="primary-sidebar"'), 'Shell must keep static <aside> on desktop viewports');
});

test('Auth and filter views do not nest <button> or <div> inside <label> and hide decorative icons', () => {
  const targetFiles = [
    'app/login/login-form.tsx',
    'app/registro/page.tsx',
    'components/document-list.tsx',
    'app/desenvolvimento/page.tsx',
  ];

  for (const relPath of targetFiles) {
    const source = readFileSync(join(root, relPath), 'utf8');
    const labelBlocks = source.match(/<label\b[^>]*>[\s\S]*?<\/label>/g) ?? [];
    for (const block of labelBlocks) {
      assert.equal(
        /<(?:button|div)\b/i.test(block),
        false,
        `${relPath} must not nest <button> or <div> inside <label>: ${block.slice(0, 120)}`,
      );
    }
  }

  const loginForm = readFileSync(join(root, 'app/login/login-form.tsx'), 'utf8');
  assert.ok(loginForm.includes('<label htmlFor="login-password">Senha</label>'), 'login-form.tsx must render sibling password label');
  assert.match(loginForm, /<EyeOff\b[^>]*aria-hidden="true"/, 'login-form.tsx must hide <EyeOff> from assistive technology');
  assert.match(loginForm, /<Eye\b[^>]*aria-hidden="true"/, 'login-form.tsx must hide <Eye> from assistive technology');

  const registro = readFileSync(join(root, 'app/registro/page.tsx'), 'utf8');
  assert.ok(registro.includes('<label htmlFor="registration-password">Crie uma senha</label>'), 'registro/page.tsx must render sibling password label');
  assert.match(registro, /<EyeOff\b[^>]*aria-hidden="true"/, 'registro/page.tsx must hide <EyeOff> from assistive technology');
  assert.match(registro, /<Eye\b[^>]*aria-hidden="true"/, 'registro/page.tsx must hide <Eye> from assistive technology');

  const documentList = readFileSync(join(root, 'components/document-list.tsx'), 'utf8');
  assert.ok(documentList.includes('<div className="filter">'), 'document-list.tsx must wrap filter controls in <div className="filter">');
  assert.match(documentList, /<Search\b[^>]*aria-hidden="true"/, 'document-list.tsx must hide <Search> from assistive technology');
  assert.match(documentList, /<X\b[^>]*aria-hidden="true"/, 'document-list.tsx must hide <X> from assistive technology');

  const desenvolvimento = readFileSync(join(root, 'app/desenvolvimento/page.tsx'), 'utf8');
  assert.ok(desenvolvimento.includes('<div className="filter catalog-search">'), 'desenvolvimento/page.tsx must wrap catalog search in <div className="filter catalog-search">');
  assert.match(desenvolvimento, /<Search\b[^>]*aria-hidden="true"/, 'desenvolvimento/page.tsx must hide <Search> from assistive technology');
  assert.match(desenvolvimento, /<X\b[^>]*aria-hidden="true"/, 'desenvolvimento/page.tsx must hide <X> from assistive technology');
});

