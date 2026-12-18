import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  armDestructiveConfirm,
  describePendingConfirm,
  disarmDestructiveConfirm,
  isConfirmArmed,
  resolveDefaultAccountAction,
} from '../lib/governance-confirm.ts';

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

test('equipe/page.tsx uses SlideOverDialog, native row buttons, visible batch labels, ARIA toggles, and CopyButton', () => {
  const src = readFileSync(join(root, 'app/equipe/page.tsx'), 'utf8');
  assert.ok(src.includes("import { SlideOverDialog } from '@/components/slide-over-dialog'"));
  assert.ok(src.includes('<CopyButton'), 'clipboard actions must use CopyButton');
  assert.equal(src.includes('useAnnounce'), false, 'equipe must not duplicate CopyButton announcements with useAnnounce');
  assert.equal(src.includes("window.addEventListener('keydown'"), false, 'manual Escape listener must be removed');
  assert.equal(src.includes("className={'clickable'"), false, 'clickable <tr> must be removed');
  assert.ok(src.includes('className="equipe-member-trigger"'), 'member row must use a native button trigger');
  assert.ok(src.includes('aria-expanded={showBatchForm}'), 'batch button must expose aria-expanded');
  assert.ok(src.includes("aria-controls={showBatchForm ? 'equipe-batch-dialog' : undefined}"), 'batch button must expose aria-controls');
  assert.ok(src.includes('<label htmlFor={emailId}>'), 'batch email input must have visible <label htmlFor>');
  assert.ok(src.includes('<label htmlFor={roleId}>'), 'batch role select must have visible <label htmlFor>');
  assert.ok(src.includes('aria-pressed={visible}'), 'code reveal button must expose aria-pressed');
  assert.ok(src.includes('aria-pressed={selectedActivationId === row.id}'), 'activation button must expose aria-pressed');
});

test('account-management.tsx migrates action drawer to SlideOverDialog and uses CopyButton for copy feedback', () => {
  const src = readFileSync(join(root, 'components/account-management.tsx'), 'utf8');
  assert.ok(src.includes("import { SlideOverDialog } from './slide-over-dialog'"));
  assert.ok(src.includes('<CopyButton'), 'copy actions must use CopyButton');
  assert.equal(src.includes('useAnnounce'), false, 'account-management must not duplicate CopyButton announcements with useAnnounce');
  assert.equal(src.includes('scrollIntoView'), false, 'scrollIntoView workaround must be removed');
  assert.ok(src.includes('<SlideOverDialog'), 'action drawer must render inside SlideOverDialog');
  assert.ok(src.includes('returnFocusTo={actionTriggerRef}'), 'action drawer must restore focus to trigger');
});

test('bancada, desenvolvimento, and shell announce polled status transitions via LiveStatus without duplicate useAnnounce', () => {
  const bancada = readFileSync(join(root, 'app/bancada/page.tsx'), 'utf8');
  const dev = readFileSync(join(root, 'app/desenvolvimento/page.tsx'), 'utf8');
  const shell = readFileSync(join(root, 'components/shell.tsx'), 'utf8');

  assert.ok(bancada.includes('<LiveStatus'));
  assert.equal(bancada.includes('useAnnounce'), false);
  assert.ok(dev.includes('<LiveStatus'));
  assert.equal(dev.includes('useAnnounce'), false);
  assert.ok(shell.includes('<LiveStatus'));
  assert.equal(shell.includes('useAnnounce'), false);
});

test('desenvolvimento announces selected layer title and status via LiveStatus', () => {
  const dev = readFileSync(join(root, 'app/desenvolvimento/page.tsx'), 'utf8');

  assert.match(
    dev,
    /<LiveStatus[\s\S]*?visuallyHidden[\s\S]*?selectedLayerView\s*\?\s*`Limite \$\{selectedLayerView\.title\}: \$\{selectedLayerView\.line\}`\s*:\s*''/,
    'desenvolvimento/page.tsx must mount a persistent visuallyHidden LiveStatus announcing selectedLayerView.title and selectedLayerView.line',
  );

  assert.equal(
    /<span[^>]*className="bench-status"[^>]*role="status"|<span[^>]*role="status"[^>]*className="bench-status"/.test(
      dev,
    ),
    false,
    'desenvolvimento/page.tsx must remove inline role="status" from .bench-status badge to prevent duplicate or missed announcements',
  );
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

test('governance-confirm helpers resolve revoked account defaults and arm/disarm inline confirmations', () => {
  assert.equal(resolveDefaultAccountAction('active', 0), 'revoke');
  assert.equal(resolveDefaultAccountAction('active', 2), 'revoke');
  assert.equal(resolveDefaultAccountAction('revoked', 0), 'issue-recovery');
  assert.equal(resolveDefaultAccountAction('revoked', 1), 'approve-recovery');
  assert.equal(resolveDefaultAccountAction('revoked', 3), 'approve-recovery');

  const armedInvite = armDestructiveConfirm('revoke-invitation', 'inv-1', 'ana@empresa.com');
  assert.equal(isConfirmArmed(armedInvite, 'revoke-invitation', 'inv-1'), true);
  assert.equal(isConfirmArmed(armedInvite, 'revoke-invitation', 'inv-2'), false);
  assert.equal(isConfirmArmed(armedInvite, 'reject-activation', 'inv-1'), false);
  assert.match(describePendingConfirm(armedInvite), /ana@empresa\.com/);
  assert.match(describePendingConfirm(armedInvite), /Escape/);

  const armedReject = armDestructiveConfirm('reject-activation', 'req-9', 'Bruno Silva');
  assert.equal(isConfirmArmed(armedReject, 'reject-activation', 'req-9'), true);
  assert.match(describePendingConfirm(armedReject), /Bruno Silva/);

  const disarmed = disarmDestructiveConfirm();
  assert.equal(disarmed, null);
  assert.equal(isConfirmArmed(disarmed, 'revoke-invitation', 'inv-1'), false);
  assert.equal(describePendingConfirm(disarmed), '');
});

test('equipe member drawer renders inline notices, syncs revoked action, and guards destructive buttons', () => {
  const equipe = readFileSync(join(root, 'app/equipe/page.tsx'), 'utf8');
  const credenciais = readFileSync(join(root, 'app/credenciais/page.tsx'), 'utf8');

  // Requirement 1: #equipe-member-dialog renders error and success <Notice> at the top of its body
  const memberDialogStart = equipe.indexOf('id="equipe-member-dialog"');
  assert.notEqual(memberDialogStart, -1, 'equipe/page.tsx must render #equipe-member-dialog');
  const memberDialogEnd = equipe.indexOf('</SlideOverDialog>', memberDialogStart);
  const memberDialogSlice = equipe.slice(memberDialogStart, memberDialogEnd);
  assert.ok(
    memberDialogSlice.includes('{error ? <Notice error>{error}</Notice> : null}'),
    '#equipe-member-dialog must render error <Notice> inside the drawer body',
  );
  assert.ok(
    memberDialogSlice.includes('{success ? <Notice>{success}</Notice> : null}'),
    '#equipe-member-dialog must render success <Notice> inside the drawer body',
  );

  // Requirement 3: accountAction synchronized via resolveDefaultAccountAction on selection & revoked transition
  assert.ok(
    equipe.includes("from '@/lib/governance-confirm'"),
    'equipe/page.tsx must import helpers from @/lib/governance-confirm',
  );
  assert.match(
    equipe,
    /setAccountAction\(\s*resolveDefaultAccountAction\(member\.status,\s*nextRecoveryCount\)/,
    'equipe/page.tsx must sync accountAction via resolveDefaultAccountAction on member selection',
  );
  assert.match(
    equipe,
    /selectedMember\.status === 'revoked' && accountAction === 'revoke'[\s\S]*?resolveDefaultAccountAction\(selectedMember\.status,\s*memberRecoveries\.length\)/,
    'equipe/page.tsx must sync accountAction when selectedMember.status transitions to revoked',
  );

  // Requirements 4 & 5: two-step inline confirmation guards in both equipe and credenciais
  for (const [label, src] of [
    ['equipe/page.tsx', equipe],
    ['credenciais/page.tsx', credenciais],
  ]) {
    assert.ok(
      src.includes("isConfirmArmed(pendingConfirm, 'revoke-invitation'"),
      `${label} must guard invitation revocation with pendingConfirm`,
    );
    assert.ok(
      src.includes("isConfirmArmed(pendingConfirm, 'reject-activation'"),
      `${label} must guard activation rejection with pendingConfirm`,
    );
    assert.ok(
      src.includes("armDestructiveConfirm('revoke-invitation'"),
      `${label} must arm inline confirmation on first Revogar click`,
    );
    assert.ok(
      src.includes("armDestructiveConfirm(\n") || src.includes("armDestructiveConfirm('reject-activation'"),
      `${label} must arm inline confirmation on first Rejeitar solicitação click`,
    );
    assert.ok(
      src.includes("event.key === 'Escape'") && src.includes('setPendingConfirm(disarmDestructiveConfirm())'),
      `${label} must disarm pendingConfirm on Escape and Cancelar`,
    );
    assert.ok(
      src.includes('role="group"') && src.includes('Confirmar') && src.includes('Cancelar'),
      `${label} must render accessible inline Confirmar/Cancelar confirmation groups`,
    );
    assert.equal(
      /onClick=\{\(\) =>[\s\S]{0,180}api\(`(?:team|credentials)\/invitations\/\$\{[^}]+\}`, undefined, 'DELETE'\)[\s\S]{0,120}>\s*Revogar\s*<\/button>/.test(
        src,
      ),
      false,
      `${label} must not fire DELETE directly from the initial Revogar button`,
    );
    assert.equal(
      /onClick=\{\(\) =>[\s\S]{0,180}\/reject`[\s\S]{0,180}Rejeitar solicitação\s*<\/button>/.test(src),
      false,
      `${label} must not fire /reject directly from the initial Rejeitar solicitação button`,
    );
  }
});
