import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveDefaultAccountAction } from '../lib/governance-action.ts';
import { buildBancadaRedirectUrl } from '../lib/bench.mjs';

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
  assert.equal(src.includes('navigator.clipboard'), false, 'clipboard copy must be delegated exclusively to CopyButton');
  const csvExportMatch = src.match(/async function handleExportMembersCsv\([\s\S]*?\n  \}/);
  assert.ok(csvExportMatch, 'equipe/page.tsx must define handleExportMembersCsv');
  const allAnnounceCalls = src.match(/\bannounce\(/g) ?? [];
  const csvAnnounceCalls = csvExportMatch[0].match(/\bannounce\(/g) ?? [];
  assert.ok(csvAnnounceCalls.length > 0, 'equipe/page.tsx must announce CSV export outcomes via useAnnounce()');
  assert.equal(
    allAnnounceCalls.length,
    csvAnnounceCalls.length,
    'equipe/page.tsx must restrict useAnnounce() to CSV export without duplicating CopyButton announcements',
  );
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

test('bancada redirects to desenvolvimento, and desenvolvimento + shell announce polled status transitions via LiveStatus without duplicate useAnnounce', () => {
  const bancada = readFileSync(join(root, 'app/bancada/page.tsx'), 'utf8');
  const dev = readFileSync(join(root, 'app/desenvolvimento/page.tsx'), 'utf8');
  const shell = readFileSync(join(root, 'components/shell.tsx'), 'utf8');

  assert.ok(
    bancada.includes("import { redirect } from 'next/navigation'"),
    'bancada/page.tsx must perform a server-side redirect to /desenvolvimento',
  );
  assert.match(
    bancada,
    /redirect\(\s*buildBancadaRedirectUrl\(/,
    'bancada/page.tsx must redirect via buildBancadaRedirectUrl',
  );
  assert.equal(
    buildBancadaRedirectUrl({}),
    '/desenvolvimento',
    'buildBancadaRedirectUrl must resolve to /desenvolvimento',
  );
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

test('governance modals render inline feedback, sync revoked account action, and confirm destructive clicks', () => {
  const slideOver = readFileSync(join(root, 'components/slide-over-dialog.tsx'), 'utf8');
  const confirmDialog = readFileSync(join(root, 'components/confirm-dialog.tsx'), 'utf8');
  const equipe = readFileSync(join(root, 'app/equipe/page.tsx'), 'utf8');
  const credenciais = readFileSync(join(root, 'app/credenciais/page.tsx'), 'utf8');
  const accountMgmt = readFileSync(join(root, 'components/account-management.tsx'), 'utf8');
  const apiKeysTab = readFileSync(join(root, 'components/api-keys-tab.tsx'), 'utf8');

  // 1. SlideOverDialog renders error & success notices at the top of .slide-over-body inside Dialog.Portal
  assert.match(
    slideOver,
    /<div className="slide-over-body">\s*\{error \? <Notice error>\{error\}<\/Notice> : null\}\s*\{success \? <Notice>\{success\}<\/Notice> : null\}/,
    'SlideOverDialog must render error and success Notice banners at the top of .slide-over-body',
  );

  // 2. #equipe-member-dialog and #equipe-batch-dialog pass modal-scoped feedback props without duplicate inline Notices
  assert.match(
    equipe,
    /id="equipe-member-dialog"[\s\S]*?error=\{memberDrawerError\}[\s\S]*?success=\{memberDrawerSuccess\}/,
    '#equipe-member-dialog must pass modal-scoped error and success props to SlideOverDialog',
  );
  assert.match(
    equipe,
    /id="equipe-batch-dialog"[\s\S]*?error=\{batchDrawerError\}[\s\S]*?success=\{batchDrawerSuccess\}/,
    '#equipe-batch-dialog must pass modal-scoped error and success props to SlideOverDialog',
  );
  const batchDialogBlock = equipe.slice(
    equipe.indexOf('id="equipe-batch-dialog"'),
    equipe.indexOf('</SlideOverDialog>', equipe.indexOf('id="equipe-batch-dialog"')),
  );
  assert.equal(
    batchDialogBlock.includes('{error ? <Notice error>{error}</Notice> : null}'),
    false,
    '#equipe-batch-dialog must remove redundant inline error Notice',
  );

  // 3. AccountManagement passes feedback props to SlideOverDialog and removes redundant inline Notices
  assert.match(
    accountMgmt,
    /id="directory-action-dialog"[\s\S]*?error=\{error\}[\s\S]*?success=\{success\}/,
    'AccountManagement must pass error and success props to SlideOverDialog',
  );
  const accountDialogBlock = accountMgmt.slice(
    accountMgmt.indexOf('id="directory-action-dialog"'),
    accountMgmt.indexOf('</SlideOverDialog>', accountMgmt.indexOf('id="directory-action-dialog"')),
  );
  assert.equal(
    accountDialogBlock.includes('{error ? <Notice error>{error}</Notice> : null}'),
    false,
    'AccountManagement must remove redundant inline error Notice inside SlideOverDialog',
  );

  // 4. ApiKeysTab replaces native <dialog> and showModal() with SlideOverDialog and modal-scoped actionError
  assert.equal(apiKeysTab.includes('<dialog'), false, 'ApiKeysTab must delete native <dialog>');
  assert.equal(apiKeysTab.includes('showModal('), false, 'ApiKeysTab must delete imperative showModal()');
  assert.ok(
    apiKeysTab.includes("import { SlideOverDialog } from '@/components/slide-over-dialog'"),
    'ApiKeysTab must import SlideOverDialog',
  );
  assert.match(
    apiKeysTab,
    /<SlideOverDialog[\s\S]*?id="api-key-action-dialog"[\s\S]*?error=\{actionError\}[\s\S]*?returnFocusTo=\{actionTriggerRef\}/,
    'ApiKeysTab must pass actionError and returnFocusTo to SlideOverDialog',
  );

  // 5. Revoked member accountAction sync via resolveDefaultAccountAction
  assert.equal(resolveDefaultAccountAction('active', 0), 'revoke');
  assert.equal(resolveDefaultAccountAction('revoked', 0), 'issue-recovery');
  assert.equal(resolveDefaultAccountAction('revoked', 2), 'approve-recovery');
  assert.ok(
    equipe.includes("import { resolveDefaultAccountAction } from '@/lib/governance-action'"),
    'equipe/page.tsx must import resolveDefaultAccountAction',
  );
  assert.ok(
    equipe.includes('resolveDefaultAccountAction(member.status, memberRecoveryCount)'),
    'equipe/page.tsx must sync accountAction via resolveDefaultAccountAction on member selection',
  );
  assert.ok(
    equipe.includes('resolveDefaultAccountAction(selectedMember.status, memberRecoveries.length)'),
    'equipe/page.tsx must sync accountAction when selectedMember transitions to revoked',
  );

  // 6. Shared ConfirmDialog gates destructive invitation revocation & activation rejection on /equipe and /credenciais
  assert.ok(confirmDialog.includes('<Dialog.Portal>'));
  assert.ok(confirmDialog.includes('{error ? <Notice error>{error}</Notice> : null}'));

  for (const [label, src, deletePath] of [
    ['equipe/page.tsx', equipe, 'team/invitations/'],
    ['credenciais/page.tsx', credenciais, 'credentials/invitations/'],
  ]) {
    assert.ok(
      src.includes("import { ConfirmDialog } from '@/components/confirm-dialog'"),
      `${label} must import ConfirmDialog`,
    );
    assert.match(
      src,
      /<ConfirmDialog[\s\S]*?error=\{confirmError\}[\s\S]*?returnFocusTo=\{confirmTriggerRef\}[\s\S]*?onConfirm=\{executeConfirmAction\}/,
      `${label} must mount ConfirmDialog with confirmError, returnFocusTo, and executeConfirmAction`,
    );
    assert.equal(
      new RegExp(`onClick=\\{[^}]*api\\(\`${deletePath}`).test(src),
      false,
      `${label} must not fire DELETE ${deletePath} directly on button click`,
    );
    assert.equal(
      /onClick=\{[^}]*\/reject`/.test(src),
      false,
      `${label} must not fire POST .../reject directly on button click`,
    );
  }
});

test('SlideOverDialog blocks Escape, backdrop click, and close button while busy', () => {
  const slideOver = readFileSync(join(root, 'components/slide-over-dialog.tsx'), 'utf8');
  const equipe = readFileSync(join(root, 'app/equipe/page.tsx'), 'utf8');
  const apiKeysTab = readFileSync(join(root, 'components/api-keys-tab.tsx'), 'utf8');

  // Contract + guard in SlideOverDialog (mirrors ConfirmDialog)
  assert.match(slideOver, /\bbusy\?:\s*boolean;/, 'SlideOverDialogProps must declare optional busy?: boolean');
  assert.match(slideOver, /\bbusy\s*=\s*false\b/, 'SlideOverDialog must default busy to false');
  assert.match(
    slideOver,
    /function handleOpenChange\(nextOpen:\s*boolean\)\s*\{\s*if\s*\(!nextOpen && busy\)\s*return;\s*onOpenChange\(nextOpen\);\s*\}/,
    'SlideOverDialog must ignore onOpenChange(false) while busy',
  );
  assert.ok(
    slideOver.includes('<Dialog.Root open={open} onOpenChange={handleOpenChange}>'),
    'Dialog.Root must delegate onOpenChange to handleOpenChange',
  );
  assert.match(
    slideOver,
    /onEscapeKeyDown=\{event => \{\s*if \(busy\) event\.preventDefault\(\);\s*\}\}/,
    'SlideOverDialog must intercept onEscapeKeyDown while busy',
  );
  assert.match(
    slideOver,
    /onPointerDownOutside=\{event => \{\s*if \(busy\) event\.preventDefault\(\);\s*\}\}/,
    'SlideOverDialog must intercept onPointerDownOutside while busy',
  );
  assert.match(
    slideOver,
    /<Dialog\.Close asChild>[\s\S]*?<button[\s\S]*?disabled=\{busy\}[\s\S]*?<\/Dialog\.Close>/,
    'SlideOverDialog must disable the <Dialog.Close> button while busy',
  );

  // Consumer propagation in equipe/page.tsx and api-keys-tab.tsx
  assert.match(
    equipe,
    /<SlideOverDialog[\s\S]*?id="equipe-batch-dialog"[\s\S]*?busy=\{busy\}/,
    '#equipe-batch-dialog must propagate busy={busy} to SlideOverDialog',
  );
  assert.match(
    equipe,
    /<SlideOverDialog[\s\S]*?id="equipe-member-dialog"[\s\S]*?busy=\{busy\}/,
    '#equipe-member-dialog must propagate busy={busy} to SlideOverDialog',
  );
  assert.match(
    apiKeysTab,
    /<SlideOverDialog[\s\S]*?id="api-key-action-dialog"[\s\S]*?busy=\{busy\}/,
    '#api-key-action-dialog must propagate busy={busy} to SlideOverDialog',
  );
  const apiKeyDialogOpenTag = apiKeysTab.slice(
    apiKeysTab.indexOf('id="api-key-action-dialog"') - 40,
    apiKeysTab.indexOf('returnFocusTo={actionTriggerRef}', apiKeysTab.indexOf('id="api-key-action-dialog"')),
  );
  assert.equal(
    /if\s*\(\s*!open\s*&&\s*!busy\s*\)/.test(apiKeyDialogOpenTag),
    false,
    'ApiKeysTab must remove the duplicate ad-hoc !open && !busy guard in favor of SlideOverDialog busy prop',
  );
});

test('SlideOverDialog captura document.activeElement ao abrir com returnFocusTo como fallback e /assistente remove evidenceTriggerRef', () => {
  const slideOver = readFileSync(join(root, 'components/slide-over-dialog.tsx'), 'utf8');
  const assistente = readFileSync(join(root, 'app/assistente/page.tsx'), 'utf8');

  assert.match(
    slideOver,
    /onOpenAutoFocus=\{/,
    'SlideOverDialog deve capturar document.activeElement em onOpenAutoFocus ao abrir',
  );
  assert.ok(
    slideOver.includes('document.activeElement'),
    'SlideOverDialog deve ler document.activeElement como alvo padrão de retorno de foco',
  );
  assert.ok(
    slideOver.includes('returnFocusTo?.current'),
    'SlideOverDialog deve preservar returnFocusTo como fallback opcional quando o invocador foi desmontado',
  );
  assert.equal(
    assistente.includes('evidenceTriggerRef'),
    false,
    'app/assistente/page.tsx não deve reutilizar evidenceTriggerRef em message.citations.map(...)',
  );
});

