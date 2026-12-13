import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import test from 'node:test';

const pkgRoot = resolve(import.meta.dirname, '..');
const distDir = resolve(pkgRoot, 'dist');
const srcPath = resolve(pkgRoot, 'src', 'lib', 'tabs', 'arkhe-tabs.directives.ts');

/**
 * Carrega resolveArkheTabKeyIndex diretamente do bundle FESM compilado sem depender de DOM.
 */
function loadResolveArkheTabKeyIndex() {
  const source = readFileSync(srcPath, 'utf8');
  const match = source.match(
    /export function resolveArkheTabKeyIndex\([\s\S]*?\n\}/,
  );
  assert.ok(match, 'arkhe-tabs.directives.ts deve exportar resolveArkheTabKeyIndex');
  const jsBody = match[0].replace(
    /^export function resolveArkheTabKeyIndex\([\s\S]*?\):\s*number\s*\{/,
    'return function resolveArkheTabKeyIndex(currentIndex, key, itemCount) {',
  );
  return new Function(jsBody)();
}

test('resolveArkheTabKeyIndex navega ArrowRight, ArrowLeft, Home e End com wrap-around', () => {
  const resolveIndex = loadResolveArkheTabKeyIndex();

  assert.equal(resolveIndex(0, 'ArrowRight', 4), 1);
  assert.equal(resolveIndex(2, 'ArrowRight', 4), 3);
  assert.equal(resolveIndex(3, 'ArrowRight', 4), 0);

  assert.equal(resolveIndex(0, 'ArrowLeft', 4), 3);
  assert.equal(resolveIndex(3, 'ArrowLeft', 4), 2);
  assert.equal(resolveIndex(1, 'ArrowLeft', 4), 0);

  assert.equal(resolveIndex(2, 'Home', 4), 0);
  assert.equal(resolveIndex(0, 'End', 4), 3);

  assert.equal(resolveIndex(-1, 'ArrowRight', 4), 1);
  assert.equal(resolveIndex(1, 'Enter', 4), -1);
  assert.equal(resolveIndex(1, 'ArrowDown', 4), -1);
  assert.equal(resolveIndex(0, 'ArrowRight', 0), -1);
});

test('bundle FESM de @arkhe/preflight-a11y exporta diretivas ARIA de abas com FocusKeyManager e roving tabindex', () => {
  const bundlePath = resolve(distDir, 'fesm2022', 'arkhe-preflight-a11y.mjs');
  assert.ok(existsSync(bundlePath), 'Bundle FESM2022 precisa existir após build');

  const bundle = readFileSync(bundlePath, 'utf8');
  assert.match(bundle, /ArkheTabListDirective/);
  assert.match(bundle, /ArkheTabDirective/);
  assert.match(bundle, /ArkheTabPanelDirective/);
  assert.match(bundle, /ARKHE_TABS_DIRECTIVES/);
  assert.match(bundle, /FocusKeyManager/);
  assert.match(bundle, /withHorizontalOrientation/);
  assert.match(bundle, /withHomeAndEnd/);
  assert.match(bundle, /withWrap/);
  assert.match(bundle, /role["']?\s*[:=]\s*["']tablist["']/);
  assert.match(bundle, /role["']?\s*[:=]\s*["']tab["']/);
  assert.match(bundle, /role["']?\s*[:=]\s*["']tabpanel["']/);
  assert.match(bundle, /aria-selected/);
  assert.match(bundle, /aria-controls/);
  assert.match(bundle, /aria-labelledby/);
  assert.match(bundle, /tabindex/);
});

test('declarações TypeScript de @arkhe/preflight-a11y expõem diretivas de abas e auxiliares puros', () => {
  const dtsPath = resolve(distDir, 'types', 'arkhe-preflight-a11y.d.ts');
  assert.ok(existsSync(dtsPath), 'Arquivo .d.ts precisa existir após build');

  const dts = readFileSync(dtsPath, 'utf8');
  assert.match(dts, /ArkheTabListDirective/);
  assert.match(dts, /ArkheTabDirective/);
  assert.match(dts, /ArkheTabPanelDirective/);
  assert.match(dts, /resolveArkheTabKeyIndex/);
});
