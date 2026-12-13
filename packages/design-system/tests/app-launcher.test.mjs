import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { AppLauncher, resolveLauncherFocusIndex } from '../dist/app-launcher.js';
import * as publicApi from '../dist/index.js';
import { getArkheSurfaces } from '../dist/surfaces.js';

const PKG_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');

test('resolveLauncherFocusIndex navigates across all three Arkhe surfaces with wrap-around', () => {
  const count = getArkheSurfaces().length;
  assert.equal(count, 3);

  // ArrowDown advances and wraps from last item back to first
  assert.equal(resolveLauncherFocusIndex(0, 'ArrowDown', count), 1);
  assert.equal(resolveLauncherFocusIndex(1, 'ArrowDown', count), 2);
  assert.equal(resolveLauncherFocusIndex(2, 'ArrowDown', count), 0);

  // ArrowUp moves backward and wraps from first item to last
  assert.equal(resolveLauncherFocusIndex(2, 'ArrowUp', count), 1);
  assert.equal(resolveLauncherFocusIndex(1, 'ArrowUp', count), 0);
  assert.equal(resolveLauncherFocusIndex(0, 'ArrowUp', count), 2);

  // Home / End jump directly to boundaries
  assert.equal(resolveLauncherFocusIndex(1, 'Home', count), 0);
  assert.equal(resolveLauncherFocusIndex(0, 'End', count), 2);

  // Non-navigation keys and empty lists return -1
  assert.equal(resolveLauncherFocusIndex(1, 'Enter', count), -1);
  assert.equal(resolveLauncherFocusIndex(1, 'Escape', count), -1);
  assert.equal(resolveLauncherFocusIndex(0, 'ArrowDown', 0), -1);
});

test('AppLauncher avoids duplicate surfaces declarations and focus-trap effects', () => {
  const source = readFileSync(join(PKG_DIR, 'src/app-launcher.tsx'), 'utf8');

  const surfacesDeclarations = source.match(/\bconst\s+surfaces\s*=/g) ?? [];
  assert.equal(
    surfacesDeclarations.length,
    1,
    'AppLauncher must declare `const surfaces` exactly once',
  );
  assert.match(
    source,
    /const surfaces = useMemo\(\s*\(\) => getArkheSurfaces\(urls\)/,
    'AppLauncher must memoize getArkheSurfaces(urls)',
  );

  // Pending focus ref must be used consistently and only trigger focus on [open]
  assert.match(source, /const pendingFocusIndex = useRef<number \| null>\(null\);/);
  assert.doesNotMatch(source, /\bpendingFocusIndex\s*=\s*\d+/);
  assert.match(
    source,
    /itemRefs\.current\[targetIndex\]\?\.focus\(\);\s*\}, \[open\]\);/,
    'Initial focus effect must depend only on [open] so arrow navigation cannot snap back to current surface',
  );

  // Roving tabindex and keyboard handlers are wired to trigger and menu
  assert.match(source, /tabIndex=\{index === activeIndex \? 0 : -1\}/);
  assert.match(source, /onKeyDown=\{handleTriggerKeyDown\}/);
  assert.match(source, /onKeyDown=\{handleMenuKeyDown\}/);
  assert.match(source, /if \(event\.key === 'Escape'\)/);
  assert.match(source, /closeMenu\(true\)/);
});

test('AppLauncher preserves @arkhe/design-system public API surface', () => {
  assert.equal(typeof AppLauncher, 'function');
  assert.equal(publicApi.AppLauncher, AppLauncher);
  assert.equal('resolveLauncherFocusIndex' in publicApi, false);
});
