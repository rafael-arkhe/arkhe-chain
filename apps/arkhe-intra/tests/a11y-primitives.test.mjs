import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const repoRoot = fileURLToPath(new URL('../../..', import.meta.url));
const uiTarball = join(repoRoot, 'vendor', 'arkhe-ui-0.1.0.tgz');

function readFromUiTarball(memberPath) {
  return execFileSync('tar', ['-xOzf', uiTarball, memberPath], { encoding: 'utf8' });
}

function findUiTarballEntry(pattern) {
  const entries = execFileSync('tar', ['-tzf', uiTarball], { encoding: 'utf8' }).split('\n');
  const match = entries.find((entry) => pattern.test(entry));
  assert.ok(match, `vendored @arkhe/ui tarball missing entry matching ${pattern}`);
  return match;
}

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
  const primitivesChunk = findUiTarballEntry(/^package\/dist\/primitives-[^/]+\.js$/);
  const uiPrimitives = readFromUiTarball(primitivesChunk);
  assert.match(uiPrimitives, /id:\s*"conteudo"/, 'vendored @arkhe/ui PublicMain must render id="conteudo"');
  assert.match(uiPrimitives, /"main",\s*\{[\s\S]*?id:\s*"conteudo"/, 'vendored @arkhe/ui PublicMain must render <main id="conteudo">');

  const intraUi = readFileSync(join(root, 'components/ui.tsx'), 'utf8');
  assert.ok(intraUi.includes("from '@arkhe/ui'"), 'intra ui.tsx must consume @arkhe/ui');

  const publicPix = readFileSync(join(root, 'app/verificar/pix/page.tsx'), 'utf8');
  assert.match(
    publicPix,
    /<main id="conteudo" tabIndex=\{-1\}[^>]*>[\s\S]*<PageTitle[\s\S]*<PixVerifier\s*\/>[\s\S]*<\/main>/,
    '/verificar/pix <main id="conteudo"> must set tabIndex={-1} for programmatic skip-link focus (WCAG 2.2 SC 2.4.1)',
  );
  assert.equal((publicPix.match(/<main\b/g) || []).length, 1, '/verificar/pix must render exactly one <main>');

  const enterpriseRecibos = readFileSync(join(repoRoot, 'apps/arkhe-enterprise/app/recibos/page.tsx'), 'utf8');
  assert.equal(enterpriseRecibos.includes('<main'), false, 'enterprise /recibos must not render its own <main>');
  assert.equal(enterpriseRecibos.includes('PublicMain'), false, 'enterprise /recibos must use Shell <main> instead of PublicMain');

  const pixVerifier = readFileSync(join(root, 'components/pix-verifier.tsx'), 'utf8');
  assert.ok(pixVerifier.includes('<section className="panel pix-panel">'), 'PixVerifier must render a <section> root');
  assert.equal(pixVerifier.includes('<main'), false, 'PixVerifier must never render <main>');
});

test('AppLauncher implements WAI-ARIA keyboard navigation and Escape focus restoration', () => {
  const shellChunk = findUiTarballEntry(/^package\/dist\/shell-[^/]+\.js$/);
  const appLauncher = readFromUiTarball(shellChunk);
  assert.ok(appLauncher.includes('"aria-haspopup": "menu"'), 'AppLauncher trigger must set aria-haspopup="menu"');
  assert.match(appLauncher, /"aria-expanded":/, 'AppLauncher trigger must expose aria-expanded');
  assert.match(appLauncher, /"aria-controls":/, 'AppLauncher trigger must expose aria-controls');
  assert.ok(appLauncher.includes('role: "menu"'), 'AppLauncher container must set role="menu"');
  assert.match(appLauncher, /role:\s*"presentation"/, 'AppLauncher heading must set role="presentation"');
  assert.match(appLauncher, /role:\s*"group",\s*"aria-labelledby":/, 'AppLauncher items must be grouped with role="group"');
  assert.match(appLauncher, /tabIndex:\s*\w+\s*===\s*\w+\s*\?\s*0\s*:\s*-1/, 'AppLauncher items must use roving tabIndex');
  assert.ok(appLauncher.includes('"Escape"'), 'AppLauncher must handle Escape');
  assert.match(appLauncher, /\.current\?\.focus\(\)/, 'AppLauncher must restore focus to the trigger button');
});

test('Shared accessibility tokens and stylesheets remove duplicate border overrides and focus suppression', () => {
  const canonicalTokensCss = readFileSync(join(repoRoot, 'packages/tokens/dist/tokens.css'), 'utf8');
  const uiTokensCss = readFromUiTarball('package/dist/tokens.css');
  const combinedTokensCss = `${canonicalTokensCss}\n${uiTokensCss}`;
  assert.ok(combinedTokensCss.includes('--arkhe-input-border: var(--border-control);'));
  assert.ok(combinedTokensCss.includes('--arkhe-focus-ring: var(--focus-ring);'));
  assert.ok(combinedTokensCss.includes('--arkhe-focus-halo: var(--panel);'));
  assert.ok(combinedTokensCss.includes('--arkhe-accent-tint: var(--accent-tint-bg);'));

  const baseCss = readFromUiTarball('package/dist/styles/base.css');
  const enterpriseCss = readFromUiTarball('package/dist/styles/enterprise.css');
  const govtechCss = readFromUiTarball('package/dist/styles/govtech.css');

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

test('RevisionComparator exposes sr-only diff labels, live VerificationPill status, group roles, and thead/th column headers', () => {
  const comparator = readFileSync(join(root, 'components/revision-comparator.tsx'), 'utf8');

  assert.match(
    comparator,
    /<div className="comparator-verify-item" role="status" aria-live="polite">/,
    'VerificationPill must expose role="status" aria-live="polite" for async BLAKE3 updates (SC 4.1.3)',
  );
  assert.ok(
    comparator.includes('<div className="comparator-verify-bar" role="group" aria-label="Integridade BLAKE3 das revisões selecionadas">'),
    'comparator-verify-bar must declare role="group" with its aria-label (SC 4.1.2)',
  );
  assert.ok(
    comparator.includes('<div className="comparator-meta-diffs" role="group" aria-label="Alterações de metadados">'),
    'comparator-meta-diffs must declare role="group" with its aria-label (SC 4.1.2)',
  );
  assert.ok(
    comparator.includes('<span className="sr-only">Removido: </span>'),
    'changedMeta removed line must provide sr-only equivalent alongside aria-hidden "-" marker (SC 1.4.1 / 1.3.1)',
  );
  assert.ok(
    comparator.includes('<span className="sr-only">Adicionado: </span>'),
    'changedMeta added line must provide sr-only equivalent alongside aria-hidden "+" marker (SC 1.4.1 / 1.3.1)',
  );
  assert.match(
    comparator,
    /<table className="comparator-table">[\s\S]*?<thead>\s*<tr>\s*<th scope="col">Linha base<\/th>\s*<th scope="col">Linha alvo<\/th>\s*<th scope="col">Alteração<\/th>\s*<th scope="col">Conteúdo<\/th>\s*<\/tr>\s*<\/thead>/,
    '.comparator-table must define <thead> with <th scope="col"> headers for Linha base, Linha alvo, Alteração, and Conteúdo (SC 1.3.1)',
  );
});

test('Draft autosave status uses role="status" aria-live="polite" and moves focus on discard or closing .draft-confirm-prompt', () => {
  const novo = readFileSync(join(root, 'app/documentos/novo/page.tsx'), 'utf8');
  assert.match(
    novo,
    /<span className="field-help">\s*<span role="status" aria-live="polite">/,
    'novo/page.tsx autosave indicator must expose role="status" aria-live="polite" (SC 4.1.3)',
  );
  assert.match(
    novo,
    /function handleDiscardDraft\(\)[\s\S]*?titleInputRef\.current\?\.focus\(\)/,
    'novo/page.tsx handleDiscardDraft must restore focus to titleInputRef (SC 2.4.3)',
  );
  assert.match(
    novo,
    /function handleCancelPendingTemplate\(\)[\s\S]*?templateButtonRefs\.current\[templateId\]\?\.focus\(\)/,
    'novo/page.tsx cancelling .draft-confirm-prompt must restore focus to the template pill button (SC 2.4.3)',
  );
  assert.match(
    novo,
    /onClick=\{\(\) => applyTemplate\(pendingTemplate, true\)\}/,
    'novo/page.tsx confirming .draft-confirm-prompt must move focus to the editor field (SC 2.4.3)',
  );

  const detail = readFileSync(join(root, 'components/document-detail.tsx'), 'utf8');
  assert.match(
    detail,
    /<span className="field-help">\s*<span role="status" aria-live="polite">/,
    'document-detail.tsx autosave indicator must expose role="status" aria-live="polite" (SC 4.1.3)',
  );
  assert.match(
    detail,
    /function handleDiscardDraft\(\)[\s\S]*?titleInputRef\.current\?\.focus\(\)/,
    'document-detail.tsx handleDiscardDraft must restore focus to titleInputRef (SC 2.4.3)',
  );
});

test('ConfirmDialog restores focus via fallbackFocusRef when trigger unmounts and credenciais/equipe wire fallback targets', () => {
  const dialogSrc = readFileSync(join(root, 'components/confirm-dialog.tsx'), 'utf8');
  assert.match(
    dialogSrc,
    /fallbackFocusRef\?:\s*RefObject<HTMLElement \| null>/,
    'ConfirmDialogProps must declare optional fallbackFocusRef',
  );
  assert.match(
    dialogSrc,
    /onCloseAutoFocus=\{event => \{[\s\S]*?returnFocusTo\?\.current[\s\S]*?fallbackFocusRef\?\.current[\s\S]*?fallback\.focus\(\)/,
    'ConfirmDialog onCloseAutoFocus must fall back to fallbackFocusRef.current when returnFocusTo is disconnected',
  );

  // Verify runtime focus-restoration logic keeps document.activeElement !== document.body after trigger unmount
  const body = { tagName: 'BODY', isConnected: true };
  const fakeDocument = { body, activeElement: body };
  const triggerBtn = {
    isConnected: false,
    disabled: false,
    focus() {
      fakeDocument.activeElement = this;
    },
  };
  const fallbackEl = {
    isConnected: true,
    focus() {
      fakeDocument.activeElement = this;
    },
  };
  let prevented = false;
  const fakeEvent = {
    preventDefault() {
      prevented = true;
    },
  };
  const handlerMatch = dialogSrc.match(/onCloseAutoFocus=\{(event => \{[\s\S]*?\})\}/);
  assert.ok(handlerMatch, 'ConfirmDialog must define onCloseAutoFocus handler');
  const runnableBody = handlerMatch[1]
    .replace(/\(target as HTMLButtonElement\)/g, 'target');
  const runHandler = new Function(
    'returnFocusTo',
    'fallbackFocusRef',
    `return (${runnableBody});`,
  )({ current: triggerBtn }, { current: fallbackEl });

  runHandler(fakeEvent);
  assert.equal(prevented, true, 'onCloseAutoFocus must prevent default body fallback when fallbackFocusRef is connected');
  assert.notEqual(
    fakeDocument.activeElement,
    fakeDocument.body,
    'document.activeElement must not fall back to document.body after destructive trigger unmount (SC 2.4.3)',
  );
  assert.equal(fakeDocument.activeElement, fallbackEl, 'Focus must move to fallbackFocusRef.current');

  for (const [label, relPath] of [
    ['credenciais/page.tsx', 'app/credenciais/page.tsx'],
    ['equipe/page.tsx', 'app/equipe/page.tsx'],
  ]) {
    const pageSrc = readFileSync(join(root, relPath), 'utf8');
    assert.match(
      pageSrc,
      /<ConfirmDialog[\s\S]*?returnFocusTo=\{confirmTriggerRef\}[\s\S]*?fallbackFocusRef=\{confirmFallbackRef\}/,
      `${label} must pass fallbackFocusRef={confirmFallbackRef} to ConfirmDialog`,
    );
  }
});

test('Skip-link targets in shell.tsx, verificar/pix/page.tsx, and registro/page.tsx expose tabIndex={-1} (WCAG 2.2 SC 2.4.1)', () => {
  const targets = [
    {
      relPath: 'components/shell.tsx',
      tagName: 'main',
      id: 'conteudo',
      skipHref: '#conteudo',
    },
    {
      relPath: 'app/verificar/pix/page.tsx',
      tagName: 'main',
      id: 'conteudo',
      skipHref: null,
    },
    {
      relPath: 'app/registro/page.tsx',
      tagName: 'section',
      id: 'registration-content',
      skipHref: '#registration-content',
    },
  ];

  for (const { relPath, tagName, id, skipHref } of targets) {
    const source = stripComments(readFileSync(join(root, relPath), 'utf8'));
    if (skipHref) {
      assert.ok(
        source.includes(`href="${skipHref}"`),
        `${relPath} must render a skip-link pointing to ${skipHref} (SC 2.4.1)`,
      );
    }
    const matchingTags = extractOpeningTags(source, tagName).filter((tag) =>
      new RegExp(`\\bid\\s*=\\s*["']${id}["']`).test(tag),
    );
    assert.equal(
      matchingTags.length,
      1,
      `${relPath} must render exactly one <${tagName} id="${id}"> skip-link target (SC 2.4.1)`,
    );
    assert.match(
      matchingTags[0],
      /\btabIndex\s*=\s*\{\s*-1\s*\}/,
      `${relPath} <${tagName} id="${id}"> skip-link target must declare tabIndex={-1} so focus moves programmatically on skip-link activation (WCAG 2.2 SC 2.4.1)`,
    );
  }
});

function collectSourceFiles(dir, extensions) {
  const results = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (
      entry.name === 'node_modules' ||
      entry.name === '.next' ||
      entry.name === 'dist' ||
      entry.name === 'tests'
    ) {
      continue;
    }
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectSourceFiles(fullPath, extensions));
    } else if (
      extensions.some((ext) => entry.name.endsWith(ext)) &&
      !entry.name.endsWith('.spec.ts') &&
      !entry.name.endsWith('.test.ts') &&
      !entry.name.endsWith('.test.tsx')
    ) {
      results.push(fullPath);
    }
  }
  return results;
}

test('Every <th> across arkhe-intra, arkhe-govtech, preflight, and melodic-lab declares explicit scope (WCAG 2.2 SC 1.3.1)', () => {
  const scanRoots = [
    { dir: join(repoRoot, 'apps/arkhe-intra'), extensions: ['.tsx'] },
    { dir: join(repoRoot, 'apps/arkhe-govtech'), extensions: ['.tsx'] },
    { dir: join(repoRoot, 'apps/preflight/src'), extensions: ['.ts', '.html'] },
    { dir: join(repoRoot, 'apps/melodic-lab/src'), extensions: ['.ts', '.html'] },
  ];

  const violations = [];
  let totalThCount = 0;

  for (const { dir, extensions } of scanRoots) {
    for (const filePath of collectSourceFiles(dir, extensions)) {
      const source = stripComments(readFileSync(filePath, 'utf8'));
      const thTags = extractOpeningTags(source, 'th');
      for (const tag of thTags) {
        totalThCount += 1;
        const relPath = filePath.slice(repoRoot.length + 1);
        const normalized = tag.replace(/\s+/g, ' ');
        const hasColSpan = /\bcolSpan\s*=|\bcolspan\s*=/i.test(tag);
        if (hasColSpan) {
          if (!/\bscope\s*=\s*["']colgroup["']/.test(tag)) {
            violations.push(`${relPath}: missing scope="colgroup" on ${normalized}`);
          }
        } else if (!/\bscope\s*=\s*["'](?:col|colgroup|row)["']/.test(tag)) {
          violations.push(`${relPath}: missing scope="col|colgroup|row" on ${normalized}`);
        }
      }
    }
  }

  assert.ok(totalThCount >= 50, `Expected at least 50 <th> headers across the four apps, found ${totalThCount}`);
  assert.deepEqual(
    violations,
    [],
    `Found <th> elements missing explicit WCAG 2.2 SC 1.3.1 scope attribute:\n${violations.join('\n')}`,
  );

  const comparator = stripComments(readFileSync(join(root, 'components/revision-comparator.tsx'), 'utf8'));
  const colgroupHeaders = extractOpeningTags(comparator, 'th').filter(
    (tag) => /\bcolSpan\s*=\s*\{\s*3\s*\}/.test(tag) && /\bscope\s*=\s*["']colgroup["']/.test(tag),
  );
  assert.equal(
    colgroupHeaders.length,
    2,
    'revision-comparator.tsx side-by-side table must declare scope="colgroup" on both <th colSpan={3}> headers (SC 1.3.1)',
  );
});

test('Every publicAccess route in shell.tsx that renders <main> provides a skip-link and focusable target (WCAG 2.2 SC 2.4.1)', () => {
  const shell = stripComments(readFileSync(join(root, 'components/shell.tsx'), 'utf8'));
  const publicAccessMatch = shell.match(/const\s+publicAccess\s*=([\s\S]*?);/);
  assert.ok(publicAccessMatch, 'shell.tsx must define publicAccess routes');

  const routes = [...publicAccessMatch[1].matchAll(/pathname\s*===\s*['"](\/[^'"]+)['"]/g)].map(
    (match) => match[1],
  );
  assert.ok(routes.includes('/recuperar'), 'publicAccess must include /recuperar');
  assert.ok(routes.includes('/verificar/e02'), 'publicAccess must include /verificar/e02');
  assert.ok(routes.includes('/registro'), 'publicAccess must include /registro');

  for (const route of routes) {
    const relPath = `app${route}/page.tsx`;
    const source = stripComments(readFileSync(join(root, relPath), 'utf8'));
    const mainTags = extractOpeningTags(source, 'main');
    if (mainTags.length === 0) {
      assert.notEqual(route, '/recuperar', '/recuperar/page.tsx must render <main>');
      assert.notEqual(route, '/verificar/e02', '/verificar/e02/page.tsx must render <main>');
      continue;
    }

    assert.equal(mainTags.length, 1, `${relPath} must render exactly one <main> landmark`);

    if (route === '/registro') {
      assert.match(
        source,
        /<a\b[^>]*\bclassName\s*=\s*["']skip["'][^>]*\bhref\s*=\s*["']#registration-content["']/,
        `${relPath} must render <a className="skip" href="#registration-content"> (SC 2.4.1)`,
      );
      const targets = extractOpeningTags(source, 'section').filter((tag) =>
        /\bid\s*=\s*["']registration-content["']/.test(tag),
      );
      assert.equal(targets.length, 1, `${relPath} must render #registration-content target`);
      assert.match(
        targets[0],
        /\btabIndex\s*=\s*\{\s*-1\s*\}/,
        `${relPath} #registration-content target must declare tabIndex={-1} (SC 2.4.1)`,
      );
      continue;
    }

    assert.match(
      source,
      /<a\b[^>]*\bclassName\s*=\s*["']skip["'][^>]*\bhref\s*=\s*["']#conteudo["']/,
      `${relPath} must render <a className="skip" href="#conteudo"> (SC 2.4.1)`,
    );
    assert.match(
      mainTags[0],
      /\bid\s*=\s*["']conteudo["']/,
      `${relPath} <main> must declare id="conteudo" (SC 2.4.1)`,
    );
    assert.match(
      mainTags[0],
      /\btabIndex\s*=\s*\{\s*-1\s*\}/,
      `${relPath} <main id="conteudo"> must declare tabIndex={-1} (SC 2.4.1)`,
    );
  }
});

test('Expandable aria-expanded triggers bind aria-controls to controlled panel/dialog id (WCAG 2.2 SC 4.1.2 / 1.3.1)', () => {
  // 1. apps/arkhe-intra/app/auditoria/page.tsx — manual Ed25519 sign box
  const auditoriaSrc = stripComments(readFileSync(join(root, 'app/auditoria/page.tsx'), 'utf8'));
  const auditoriaSignButtons = extractOpeningTags(auditoriaSrc, 'button').filter((tag) =>
    tag.includes('aria-expanded={manualSignJobId === job.id}'),
  );
  assert.equal(
    auditoriaSignButtons.length,
    1,
    'auditoria/page.tsx must render manual sign button with aria-expanded={manualSignJobId === job.id}',
  );
  assert.match(
    auditoriaSignButtons[0],
    /aria-controls=\{\s*manualSignJobId === job\.id \? `auditoria-sign-box-\$\{job\.id\}` : undefined\s*\}/,
    'auditoria/page.tsx manual sign button must bind aria-controls to auditoria-sign-box-${job.id} when expanded',
  );
  const auditoriaSignBoxes = extractOpeningTags(auditoriaSrc, 'div').filter(
    (tag) =>
      tag.includes('className="auditoria-sign-box"') &&
      tag.includes('id={`auditoria-sign-box-${job.id}`}'),
  );
  assert.equal(
    auditoriaSignBoxes.length,
    1,
    'auditoria/page.tsx manual sign .auditoria-sign-box must declare id={`auditoria-sign-box-${job.id}`}',
  );

  // 2. apps/arkhe-intra/app/equipe/page.tsx — member slide-over dialog trigger
  const equipeSrc = stripComments(readFileSync(join(root, 'app/equipe/page.tsx'), 'utf8'));
  const equipeTriggers = extractOpeningTags(equipeSrc, 'button').filter((tag) =>
    tag.includes('className="equipe-member-trigger"'),
  );
  assert.equal(equipeTriggers.length, 1, 'equipe/page.tsx must render .equipe-member-trigger button');
  assert.ok(
    equipeTriggers[0].includes('aria-expanded={isSelected}'),
    'equipe/page.tsx .equipe-member-trigger must declare aria-expanded={isSelected}',
  );
  assert.ok(
    equipeTriggers[0].includes("aria-controls={isSelected ? 'equipe-member-dialog' : undefined}"),
    'equipe/page.tsx .equipe-member-trigger must bind aria-controls to equipe-member-dialog when selected',
  );
  assert.match(
    equipeSrc,
    /<SlideOverDialog[\s\S]*?id="equipe-member-dialog"/,
    'equipe/page.tsx must bind id="equipe-member-dialog" on SlideOverDialog',
  );

  // 3. apps/arkhe-enterprise/components/enterprise-dashboard.tsx — technical JSON toggle
  const enterpriseSrc = stripComments(
    readFileSync(join(repoRoot, 'apps/arkhe-enterprise/components/enterprise-dashboard.tsx'), 'utf8'),
  );
  const enterpriseButtons = extractOpeningTags(enterpriseSrc, 'button').filter((tag) =>
    tag.includes('aria-expanded={technical}'),
  );
  assert.equal(
    enterpriseButtons.length,
    1,
    'enterprise-dashboard.tsx must render technical JSON button with aria-expanded={technical}',
  );
  assert.ok(
    enterpriseButtons[0].includes(
      'aria-controls={technical ? `ent-technical-json-${document.id}` : undefined}',
    ),
    'enterprise-dashboard.tsx button must bind aria-controls to ent-technical-json-${document.id} when expanded',
  );
  const enterprisePreTags = extractOpeningTags(enterpriseSrc, 'pre').filter((tag) =>
    tag.includes('aria-label="Resultado da verificação"'),
  );
  assert.equal(
    enterprisePreTags.length,
    1,
    'enterprise-dashboard.tsx must render <pre aria-label="Resultado da verificação">',
  );
  assert.ok(
    enterprisePreTags[0].includes('id={`ent-technical-json-${document.id}`}'),
    'enterprise-dashboard.tsx <pre> must declare id={`ent-technical-json-${document.id}`}',
  );

  // 4. apps/preflight/src/app/components/c2pa-tab.component.ts — C2PA assertions accordion
  const preflightSrc = readFileSync(
    join(repoRoot, 'apps/preflight/src/app/components/c2pa-tab.component.ts'),
    'utf8',
  );
  const preflightButtons = extractOpeningTags(preflightSrc, 'button').filter((tag) =>
    tag.includes('[attr.aria-expanded]="card.assertionsExpanded"'),
  );
  assert.equal(
    preflightButtons.length,
    1,
    'c2pa-tab.component.ts must render assertions toggle with [attr.aria-expanded]="card.assertionsExpanded"',
  );
  assert.ok(
    preflightButtons[0].includes(
      "[attr.aria-controls]=\"card.assertionsExpanded ? 'c2pa-assertions-panel-' + card.target : null\"",
    ),
    'c2pa-tab.component.ts assertions toggle must bind [attr.aria-controls] to c2pa-assertions-panel- + card.target when expanded',
  );
  const preflightPanels = extractOpeningTags(preflightSrc, 'div').filter((tag) =>
    tag.includes("[attr.data-testid]=\"'c2pa-assertions-list-' + card.target\""),
  );
  assert.equal(
    preflightPanels.length,
    1,
    'c2pa-tab.component.ts must render c2pa-assertions-list panel <div>',
  );
  assert.ok(
    preflightPanels[0].includes("[id]=\"'c2pa-assertions-panel-' + card.target\""),
    'c2pa-tab.component.ts assertions panel must declare [id]="\'c2pa-assertions-panel-\' + card.target"',
  );
});
