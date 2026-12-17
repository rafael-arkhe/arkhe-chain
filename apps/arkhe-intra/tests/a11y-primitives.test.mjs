import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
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

function collectTsxFiles(dir) {
  const results = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.next') continue;
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectTsxFiles(fullPath));
    } else if (entry.name.endsWith('.tsx')) {
      results.push(fullPath);
    }
  }
  return results;
}

function stripComments(source) {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:\\])\/\/.*$/gm, '$1');
}

test('PasswordField and SearchFilterField primitives are exported from ui.tsx and enforce WCAG 2.2 markup', () => {
  const intraUi = readFileSync(join(root, 'components/ui.tsx'), 'utf8');
  assert.match(intraUi, /export\s*\{\s*PasswordField\s*\}\s*from\s*'\.\/password-field'/);
  assert.match(intraUi, /export\s+type\s*\{\s*PasswordFieldProps\s*\}\s*from\s*'\.\/password-field'/);
  assert.match(intraUi, /export\s*\{\s*SearchFilterField\s*\}\s*from\s*'\.\/search-filter-field'/);
  assert.match(intraUi, /export\s+type\s*\{\s*SearchFilterFieldProps\s*\}\s*from\s*'\.\/search-filter-field'/);

  const passwordField = readFileSync(join(root, 'components/password-field.tsx'), 'utf8');
  assert.ok(passwordField.includes('password-field-group'), 'PasswordField must render .password-field-group wrapper');
  assert.ok(passwordField.includes('<label htmlFor={id}>{label}</label>'), 'PasswordField must render explicit sibling <label htmlFor={id}>');
  assert.ok(passwordField.includes('<div className="password-field">'), 'PasswordField must render sibling .password-field container');
  assert.ok(passwordField.includes('aria-pressed={visible}'), 'PasswordField toggle must expose aria-pressed');
  assert.ok(passwordField.includes('<EyeOff size={iconSize} aria-hidden="true" />'), 'EyeOff icon must be aria-hidden');
  assert.ok(passwordField.includes('<Eye size={iconSize} aria-hidden="true" />'), 'Eye icon must be aria-hidden');

  const searchFilter = stripComments(readFileSync(join(root, 'components/search-filter-field.tsx'), 'utf8'));
  assert.equal(searchFilter.includes('<label'), false, 'SearchFilterField must not wrap controls in <label>');
  assert.ok(searchFilter.includes('<Search size={searchIconSize} aria-hidden="true" />'), 'Search icon must be aria-hidden');
  assert.ok(searchFilter.includes('<X size={clearIconSize} aria-hidden="true" />'), 'Clear icon must be aria-hidden');
  assert.ok(searchFilter.includes('aria-label={ariaLabel}'), 'SearchFilterField input must declare explicit aria-label');
  assert.ok(searchFilter.includes('className="clear-filter"'), 'SearchFilterField must render .clear-filter button');
  assert.ok(searchFilter.includes('inputRef.current?.focus()'), 'SearchFilterField must restore focus to input when cleared');

  const credentialsCss = readFileSync(join(root, 'app/credentials.css'), 'utf8');
  assert.ok(credentialsCss.includes('.password-field-group'), 'credentials.css must style .password-field-group spacing');
});

test('No <label> in apps/arkhe-intra/**/*.tsx nests <button> or <div> and all four views adopt shared primitives', () => {
  const tsxFiles = collectTsxFiles(root);
  assert.ok(tsxFiles.length > 0, 'Expected .tsx files in apps/arkhe-intra');

  const violations = [];
  for (const filePath of tsxFiles) {
    const source = stripComments(readFileSync(filePath, 'utf8'));
    const labels = source.match(/<label\b[\s\S]*?<\/label>/g) ?? [];
    for (const labelBlock of labels) {
      if (/<(?:button|div)\b/.test(labelBlock)) {
        violations.push(`${filePath}: ${labelBlock.slice(0, 120).replace(/\s+/g, ' ')}`);
      }
    }
  }
  assert.deepEqual(violations, [], `Nested <button> or <div> inside <label> found:\n${violations.join('\n')}`);

  const loginForm = readFileSync(join(root, 'app/login/login-form.tsx'), 'utf8');
  assert.ok(loginForm.includes('<PasswordField'), 'login-form.tsx must use PasswordField');

  const registroPage = readFileSync(join(root, 'app/registro/page.tsx'), 'utf8');
  assert.ok(registroPage.includes('<PasswordField'), 'registro/page.tsx must use PasswordField');

  const documentList = readFileSync(join(root, 'components/document-list.tsx'), 'utf8');
  assert.ok(documentList.includes('<SearchFilterField'), 'document-list.tsx must use SearchFilterField');

  const desenvolvimentoPage = readFileSync(join(root, 'app/desenvolvimento/page.tsx'), 'utf8');
  assert.ok(desenvolvimentoPage.includes('<SearchFilterField'), 'desenvolvimento/page.tsx must use SearchFilterField');
});

function extractOpeningTags(source, tagName) {
  const tags = [];
  const pattern = new RegExp(`<${tagName}(?=[\\s/>])`, 'g');
  let match;
  while ((match = pattern.exec(source)) !== null) {
    let i = match.index;
    let braceDepth = 0;
    let quote = null;
    while (i < source.length) {
      const ch = source[i];
      if (quote) {
        if (ch === '\\') {
          i += 2;
          continue;
        }
        if (ch === quote) quote = null;
      } else if (ch === '"' || ch === "'" || ch === '`') {
        quote = ch;
      } else if (ch === '{') {
        braceDepth += 1;
      } else if (ch === '}') {
        braceDepth = Math.max(0, braceDepth - 1);
      } else if (ch === '>' && braceDepth === 0) {
        tags.push(source.slice(match.index, i + 1));
        break;
      }
      i += 1;
    }
  }
  return tags;
}

test('No generic <div> in apps/arkhe-intra/**/*.tsx applies aria-label without an explicit role', () => {
  const tsxFiles = collectTsxFiles(root);
  assert.ok(tsxFiles.length > 0, 'Expected .tsx files in apps/arkhe-intra');

  const violations = [];
  for (const filePath of tsxFiles) {
    const source = stripComments(readFileSync(filePath, 'utf8'));
    for (const tag of extractOpeningTags(source, 'div')) {
      if (/\baria-label\s*=/.test(tag) && !/\brole\s*=/.test(tag)) {
        violations.push(`${filePath}: ${tag.replace(/\s+/g, ' ')}`);
      }
    }
  }
  assert.deepEqual(
    violations,
    [],
    `Generic <div> elements with aria-label and no explicit role found:\n${violations.join('\n')}`,
  );

  const desenvolvimentoPage = readFileSync(join(root, 'app/desenvolvimento/page.tsx'), 'utf8');
  assert.ok(
    desenvolvimentoPage.includes(
      '<section className="development-inspector-col" aria-labelledby="development-active-layers-heading">',
    ),
    'desenvolvimento/page.tsx must render .development-inspector-col as a named <section>',
  );
  assert.ok(
    desenvolvimentoPage.includes('<h3 id="development-active-layers-heading">'),
    'desenvolvimento/page.tsx must bind id="development-active-layers-heading" to the active layers heading',
  );
  assert.ok(
    desenvolvimentoPage.includes('<section className="development-layer-detail" aria-label={`Limite: ${selectedLayerView.title}`}>'),
    'desenvolvimento/page.tsx must render .development-layer-detail as a named <section>',
  );

  const equipePage = readFileSync(join(root, 'app/equipe/page.tsx'), 'utf8');
  assert.ok(
    equipePage.includes('<ul className="equipe-issued-list" aria-label="Códigos de convite emitidos">'),
    'equipe/page.tsx must render .equipe-issued-list as a semantic <ul>',
  );
  assert.ok(
    equipePage.includes('<li className="equipe-issued-item" key={item.id}>'),
    'equipe/page.tsx must render .equipe-issued-item as a semantic <li>',
  );

  const equipeCss = readFileSync(join(root, 'app/equipe.css'), 'utf8');
  assert.match(
    equipeCss,
    /\.equipe-issued-list\s*\{[^}]*list-style\s*:\s*none/,
    'equipe.css must reset list-style on .equipe-issued-list',
  );
  assert.match(
    equipeCss,
    /\.equipe-issued-list\s*\{[^}]*padding\s*:\s*0/,
    'equipe.css must reset padding on .equipe-issued-list',
  );
});
