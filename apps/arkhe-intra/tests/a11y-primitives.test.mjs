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

test('PublicMain landmark wraps /verificar/pix without nesting <main> on /enterprise/recibos', () => {
  const ui = readFileSync(join(root, 'components/ui.tsx'), 'utf8');
  assert.match(ui, /export function PublicMain\b/, 'ui.tsx must export PublicMain');
  assert.ok(ui.includes('<main id="conteudo"'), 'PublicMain must render <main id="conteudo">');

  const publicPix = readFileSync(join(root, 'app/verificar/pix/page.tsx'), 'utf8');
  assert.match(publicPix, /<PublicMain>[\s\S]*<PageTitle[\s\S]*<PixVerifier\s*\/>[\s\S]*<\/PublicMain>/);

  const enterpriseRecibos = readFileSync(join(root, 'app/enterprise/recibos/page.tsx'), 'utf8');
  assert.equal(enterpriseRecibos.includes('<main'), false, '/enterprise/recibos must not render its own <main>');
  assert.equal(enterpriseRecibos.includes('PublicMain'), false, '/enterprise/recibos must use Shell <main> instead of PublicMain');

  const pixVerifier = readFileSync(join(root, 'components/pix-verifier.tsx'), 'utf8');
  assert.ok(pixVerifier.includes('<section className="panel pix-panel">'), 'PixVerifier must render a <section> root');
  assert.equal(pixVerifier.includes('<main'), false, 'PixVerifier must never render <main>');
});

test('Shared accessibility tokens and stylesheets remove duplicate border overrides and focus suppression', () => {
  const tokensCss = readFileSync(join(repoRoot, 'packages/ui-tokens/src/tokens.css'), 'utf8');
  assert.ok(tokensCss.includes('--arkhe-input-border: #64748b;'));
  assert.ok(tokensCss.includes('--arkhe-focus-ring: #7c3aed;'));
  assert.ok(tokensCss.includes('--arkhe-focus-halo: #ffffff;'));

  const globalsCss = readFileSync(join(root, 'app/globals.css'), 'utf8');
  const refinementsCss = readFileSync(join(root, 'app/refinements.css'), 'utf8');
  const govtechCss = readFileSync(join(root, 'app/govtech/govtech.css'), 'utf8');

  assert.equal(globalsCss.includes('--color-border:'), false, 'globals.css must not duplicate --color-border override');
  assert.equal(globalsCss.includes('--color-border-strong:'), false, 'globals.css must not duplicate --color-border-strong override');
  assert.equal(refinementsCss.includes('--color-border:'), false, 'refinements.css must not duplicate --color-border override');
  assert.equal(refinementsCss.includes('--color-border-strong:'), false, 'refinements.css must not duplicate --color-border-strong override');

  assert.equal(/outline\s*:\s*(?:0|none)\b/.test(refinementsCss), false, 'refinements.css must not contain outline: 0 or outline: none');
  assert.equal(/outline\s*:\s*(?:0|none)\b/.test(govtechCss), false, 'govtech.css must not contain outline: 0 or outline: none');

  assert.ok(refinementsCss.includes('.global-search:focus-within'), 'refinements.css must style .global-search:focus-within');
  assert.ok(refinementsCss.includes('.filter:focus-within'), 'refinements.css must style .filter:focus-within');
  assert.ok(govtechCss.includes('.gov-filters > label:focus-within'), 'govtech.css must style .gov-filters > label:focus-within');
});
