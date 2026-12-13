import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  AppLauncher,
  ArkheErrorView,
  ArkheLoadingSkeleton,
  ArkheNotFoundView,
  getArkheSurfaces,
  resolveLauncherFocusIndex,
  resolveMenuKeyTransition,
  resolveTriggerKeyTransition,
} from '../dist/index.js';

const PKG_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');

test('resolveLauncherFocusIndex navigates ArrowDown, ArrowUp, Home, and End with wrap-around', () => {
  const count = getArkheSurfaces().length;
  assert.equal(count, 3);

  assert.equal(resolveLauncherFocusIndex(0, 'ArrowDown', count), 1);
  assert.equal(resolveLauncherFocusIndex(1, 'ArrowDown', count), 2);
  assert.equal(resolveLauncherFocusIndex(2, 'ArrowDown', count), 0);

  assert.equal(resolveLauncherFocusIndex(0, 'ArrowUp', count), 2);
  assert.equal(resolveLauncherFocusIndex(2, 'ArrowUp', count), 1);
  assert.equal(resolveLauncherFocusIndex(1, 'ArrowUp', count), 0);

  assert.equal(resolveLauncherFocusIndex(2, 'Home', count), 0);
  assert.equal(resolveLauncherFocusIndex(0, 'End', count), 2);

  assert.equal(resolveLauncherFocusIndex(1, 'Enter', count), -1);
  assert.equal(resolveLauncherFocusIndex(1, 'Escape', count), -1);
  assert.equal(resolveLauncherFocusIndex(0, 'ArrowDown', 0), -1);
});

test('resolveTriggerKeyTransition opens on ArrowDown, ArrowUp, Enter, and Space and closes on Escape', () => {
  assert.deepEqual(resolveTriggerKeyTransition(false, 1, 'ArrowDown', 3), {
    open: true,
    activeIndex: 0,
    focusTarget: 'item',
    preventDefault: true,
    stopPropagation: false,
  });

  assert.deepEqual(resolveTriggerKeyTransition(false, 1, 'ArrowUp', 3), {
    open: true,
    activeIndex: 2,
    focusTarget: 'item',
    preventDefault: true,
    stopPropagation: false,
  });

  assert.deepEqual(resolveTriggerKeyTransition(false, 1, 'Enter', 3), {
    open: true,
    activeIndex: 1,
    focusTarget: 'item',
    preventDefault: true,
    stopPropagation: false,
  });

  assert.deepEqual(resolveTriggerKeyTransition(false, 1, ' ', 3), {
    open: true,
    activeIndex: 1,
    focusTarget: 'item',
    preventDefault: true,
    stopPropagation: false,
  });

  assert.deepEqual(resolveTriggerKeyTransition(true, 1, 'Enter', 3), {
    open: false,
    activeIndex: 1,
    focusTarget: 'trigger',
    preventDefault: true,
    stopPropagation: false,
  });

  assert.deepEqual(resolveTriggerKeyTransition(true, 1, 'Escape', 3), {
    open: false,
    activeIndex: 1,
    focusTarget: 'trigger',
    preventDefault: true,
    stopPropagation: true,
  });

  assert.equal(resolveTriggerKeyTransition(false, 1, 'Escape', 3), null);
  assert.equal(resolveTriggerKeyTransition(false, 1, 'Tab', 3), null);
});

test('resolveMenuKeyTransition moves focus across surfaces without snapping back and restores trigger focus on Escape', () => {
  // Start on Enterprise (index 1) -> ArrowDown moves to GovTech (index 2)
  const toGovtech = resolveMenuKeyTransition(1, 'ArrowDown', 3);
  assert.deepEqual(toGovtech, {
    open: true,
    activeIndex: 2,
    focusTarget: 'item',
    preventDefault: true,
    stopPropagation: false,
  });

  // ArrowDown wraps from GovTech (index 2) to Core (index 0)
  const toCore = resolveMenuKeyTransition(toGovtech.activeIndex, 'ArrowDown', 3);
  assert.equal(toCore.activeIndex, 0);
  assert.equal(toCore.focusTarget, 'item');

  // ArrowUp wraps from Core (index 0) back to GovTech (index 2)
  const backToGovtech = resolveMenuKeyTransition(toCore.activeIndex, 'ArrowUp', 3);
  assert.equal(backToGovtech.activeIndex, 2);

  // Home / End jump directly to first and last items
  assert.equal(resolveMenuKeyTransition(2, 'Home', 3).activeIndex, 0);
  assert.equal(resolveMenuKeyTransition(0, 'End', 3).activeIndex, 2);

  // Escape closes the menu and restores focus to the trigger button
  assert.deepEqual(resolveMenuKeyTransition(2, 'Escape', 3), {
    open: false,
    activeIndex: 2,
    focusTarget: 'trigger',
    preventDefault: true,
    stopPropagation: true,
  });

  // Tab closes the menu without stealing focus back to the trigger
  assert.deepEqual(resolveMenuKeyTransition(2, 'Tab', 3), {
    open: false,
    activeIndex: 2,
    focusTarget: 'none',
    preventDefault: false,
    stopPropagation: false,
  });

  // Enter lets the browser follow the focused anchor href without interception
  assert.equal(resolveMenuKeyTransition(2, 'Enter', 3), null);
});

test('AppLauncher source preserves memoized surfaces, aria-controls, and roving tabindex without duplicate declarations', () => {
  const source = readFileSync(join(PKG_DIR, 'src', 'app-launcher.tsx'), 'utf8');
  const surfacesDeclarations = source.match(/\bconst\s+surfaces\s*=/g) ?? [];
  assert.equal(surfacesDeclarations.length, 1, 'Expected exactly one const surfaces declaration');
  assert.match(
    source,
    /const surfaces = useMemo\(\s*\(\) => getArkheSurfaces\(urls\)/,
    'surfaces must be memoized with useMemo',
  );
  assert.match(source, /const pendingFocusIndex = useRef<number \| null>\(null\);/);
  assert.doesNotMatch(source, /\bpendingFocusIndex\s*=\s*\d+/);
  assert.match(
    source,
    /itemRefs\.current\[targetIndex\]\?\.focus\(\);\s*\}, \[open\]\);/,
    'Initial focus effect must depend only on [open]',
  );
  assert.match(source, /aria-controls=\{open \? menuId : undefined\}/);
  assert.match(source, /tabIndex=\{index === activeIndex \? 0 : -1\}/);
  assert.match(source, /onKeyDown=\{handleTriggerKeyDown\}/);
  assert.match(source, /onKeyDown=\{handleMenuKeyDown\}/);
  assert.match(source, /pendingFocusIndex\.current/);
  assert.equal(typeof AppLauncher, 'function');
});

test('design system exports shared recovery views with accessible landmarks', () => {
  assert.equal(typeof ArkheErrorView, 'function');
  assert.equal(typeof ArkheNotFoundView, 'function');
  assert.equal(typeof ArkheLoadingSkeleton, 'function');

  const recoverySource = readFileSync(join(PKG_DIR, 'src', 'recovery.tsx'), 'utf8');
  assert.match(recoverySource, /role="alert"/);
  assert.match(recoverySource, /role="status"/);
  assert.match(recoverySource, /aria-live="polite"/);
  assert.match(recoverySource, /aria-busy="true"/);
});
