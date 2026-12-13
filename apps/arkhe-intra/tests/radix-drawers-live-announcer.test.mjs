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

test('equipe/page.tsx uses ArkheDrawer, CopyButton, native row buttons, visible batch labels, ARIA toggles, and useAnnounce', () => {
  const src = readFileSync(join(root, 'app/equipe/page.tsx'), 'utf8');
  assert.ok(src.includes('ArkheDrawer'));
  assert.ok(src.includes('CopyButton'));
  assert.ok(src.includes("import { useAnnounce } from '@/components/providers'"));
  assert.equal(src.includes("window.addEventListener('keydown'"), false, 'manual Escape listener must be removed');
  assert.equal(src.includes("className={'clickable'"), false, 'clickable <tr> must be removed');
  assert.ok(src.includes('className="equipe-member-trigger"'), 'member row must use a native button trigger');
  assert.ok(src.includes('aria-expanded={showBatchForm}'), 'batch button must expose aria-expanded');
  assert.ok(src.includes('aria-controls="equipe-batch-panel"'), 'batch button must expose aria-controls');
  assert.ok(src.includes('<label htmlFor={`batch-email-${idx}`}>'), 'batch email input must have visible <label htmlFor>');
  assert.ok(src.includes('<label htmlFor={`batch-role-${idx}`}>'), 'batch role select must have visible <label htmlFor>');
  assert.ok(src.includes('aria-pressed={visible}'), 'code reveal button must expose aria-pressed');
  assert.ok(src.includes('aria-pressed={selectedActivationId === row.id}'), 'activation button must expose aria-pressed');
  assert.ok(src.includes('announce('), 'copy actions must announce via useAnnounce');
});

test('account-management.tsx migrates action drawer to ArkheDrawer and announces copy feedback', () => {
  const src = readFileSync(join(root, 'components/account-management.tsx'), 'utf8');
  assert.ok(src.includes('ArkheDrawer'));
  assert.ok(src.includes('CopyButton'));
  assert.ok(src.includes("import { useAnnounce } from './providers'"));
  assert.equal(src.includes('scrollIntoView'), false, 'scrollIntoView workaround must be removed');
  assert.ok(src.includes('<ArkheDrawer'), 'action drawer must render inside ArkheDrawer');
  assert.ok(src.includes('returnFocusRef={actionTriggerRef}'), 'action drawer must restore focus to trigger');
  assert.ok(src.includes('announce('), 'copy actions must announce via useAnnounce');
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
