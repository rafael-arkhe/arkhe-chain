import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

test('SlideOverDialog wraps @radix-ui/react-dialog with portal, overlay, title, and focus return', () => {
  const src = readFileSync(join(root, 'components/slide-over-dialog.tsx'), 'utf8');
  assert.ok(src.includes("import * as Dialog from '@radix-ui/react-dialog'"));
  assert.ok(src.includes('<Dialog.Root'));
  assert.ok(src.includes('<Dialog.Portal>'));
  assert.ok(src.includes('<Dialog.Overlay'));
  assert.ok(src.includes('<Dialog.Content'));
  assert.ok(src.includes('<Dialog.Title'));
  assert.ok(src.includes('onCloseAutoFocus'));
});

test('LiveAnnouncerProvider renders one persistent polite status region and exports useAnnounce', () => {
  const src = readFileSync(join(root, 'components/providers.tsx'), 'utf8');
  assert.match(src, /export function LiveAnnouncerProvider\b/);
  assert.match(src, /export function useAnnounce\b/);
  assert.ok(src.includes('role="status"'));
  assert.ok(src.includes('aria-live="polite"'));
  assert.ok(src.includes('<LiveAnnouncerProvider>{children}</LiveAnnouncerProvider>'));
});

test('bancada, desenvolvimento, and shell announce polled status transitions via useAnnounce', () => {
  const bancada = readFileSync(join(root, 'app/bancada/page.tsx'), 'utf8');
  const dev = readFileSync(join(root, 'app/desenvolvimento/page.tsx'), 'utf8');
  const shell = readFileSync(join(root, 'components/shell.tsx'), 'utf8');

  assert.ok(bancada.includes('useAnnounce'));
  assert.ok(bancada.includes('announce('));
  assert.ok(dev.includes('useAnnounce'));
  assert.ok(dev.includes('announce('));
  assert.ok(shell.includes('useAnnounce'));
  assert.ok(shell.includes('announce('));
});

test('.nav-section uses --arkhe-sidebar-muted for >= 4.5:1 contrast against .sidebar', () => {
  const css = readFileSync(join(root, 'app/development.css'), 'utf8');
  assert.match(css, /\.nav-section\{[^}]*color:var\(--arkhe-sidebar-muted\)/);
  assert.equal(
    /\.nav-section\{[^}]*color:var\(--arkhe-text-muted\)/.test(css),
    false,
    '.nav-section must not use --arkhe-text-muted',
  );
});
