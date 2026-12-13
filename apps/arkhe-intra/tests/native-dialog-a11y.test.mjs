import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

test('equipe uses native modal <dialog>, keyboard row triggers, visible batch labels, ARIA states, and copy live region', () => {
  const equipe = readFileSync(join(root, 'app/equipe/page.tsx'), 'utf8');

  // Requirement 1: Native <dialog> with showModal(), onCancel, focus restoration, and batch Escape handling
  assert.ok(equipe.includes('<dialog'), 'equipe must render a native <dialog> for member inspection');
  assert.ok(equipe.includes('element.showModal()'), 'equipe dialog must open via showModal()');
  assert.ok(equipe.includes('onCancel={event => {'), 'equipe dialog must handle Escape via onCancel');
  assert.ok(equipe.includes('aria-labelledby="equipe-member-dialog-title"'), 'equipe dialog must expose aria-labelledby');
  assert.ok(equipe.includes('previous.focus()'), 'equipe dialog must restore focus on close');
  assert.ok(equipe.includes("event.key === 'Escape'"), 'equipe batch panel must handle Escape');
  assert.ok(equipe.includes('restoreTarget?.focus()'), 'equipe batch panel must restore focus on close');

  // Requirement 2: Native <button type="button"> inside member name cell instead of clickable <tr>
  assert.equal(equipe.includes("className={'clickable'"), false, 'equipe must not use clickable <tr> rows');
  assert.ok(equipe.includes('className="equipe-member-trigger"'), 'equipe must use a native button trigger in the member name cell');

  // Requirement 3: Visible <label htmlFor=...> linked to batch invitation email and role inputs
  assert.ok(equipe.includes('htmlFor={`batch-email-${idx}`}'), 'batch email input must have linked visible <label>');
  assert.ok(equipe.includes('id={`batch-email-${idx}`}'), 'batch email input must define matching id');
  assert.ok(equipe.includes('htmlFor={`batch-role-${idx}`}'), 'batch role select must have linked visible <label>');
  assert.ok(equipe.includes('id={`batch-role-${idx}`}'), 'batch role select must define matching id');

  // Requirement 4: aria-expanded/aria-controls on batch toggle and aria-pressed on reveal + activation buttons
  assert.ok(equipe.includes('aria-expanded={showBatchForm}'), 'batch toggle must expose aria-expanded');
  assert.ok(equipe.includes('aria-controls="equipe-batch-panel"'), 'batch toggle must expose aria-controls');
  assert.ok(equipe.includes('aria-pressed={visible}'), 'code reveal button must expose aria-pressed');
  assert.ok(equipe.includes('aria-pressed={selectedActivationId === row.id}'), 'activation buttons must expose aria-pressed');

  // Requirement 5: Visually-hidden role="status" live region for copy feedback
  assert.ok(
    equipe.includes('<span className="sr-only" role="status" aria-live="polite">'),
    'equipe must mount a visually-hidden role="status" span for copy feedback',
  );
});

test('account-management uses native modal <dialog> with focus restoration and visually-hidden copy live region', () => {
  const accountMgmt = readFileSync(join(root, 'components/account-management.tsx'), 'utf8');

  assert.ok(accountMgmt.includes('<dialog'), 'account-management must render a native <dialog>');
  assert.ok(accountMgmt.includes('element.showModal()'), 'account-management dialog must open via showModal()');
  assert.ok(accountMgmt.includes('onCancel={event => {'), 'account-management dialog must handle Escape via onCancel');
  assert.ok(accountMgmt.includes('aria-labelledby="account-action-dialog-title"'), 'account-management dialog must expose aria-labelledby');
  assert.ok(accountMgmt.includes('previous.focus()'), 'account-management dialog must restore focus on close');
  assert.ok(
    accountMgmt.includes('<span className="sr-only" role="status" aria-live="polite">'),
    'account-management must mount a visually-hidden role="status" span for copy feedback',
  );
});

test('polled status regions in bancada, desenvolvimento, and shell mount role="status" aria-live="polite" outside conditionals', () => {
  const bancada = readFileSync(join(root, 'app/bancada/page.tsx'), 'utf8');
  assert.match(
    bancada,
    /<div role="status" aria-live="polite">\s*\{activeRun \?/,
    'bancada must hoist role="status" aria-live="polite" outside the activeRun conditional',
  );

  const dev = readFileSync(join(root, 'app/desenvolvimento/page.tsx'), 'utf8');
  assert.match(
    dev,
    /<div role="status" aria-live="polite">\s*\{detail\.data \?/,
    'desenvolvimento must hoist role="status" aria-live="polite" outside the detail.data conditional',
  );
  assert.match(
    dev,
    /<div role="status" aria-live="polite">\s*\{selected && !preview\.error \?/,
    'desenvolvimento must hoist role="status" aria-live="polite" outside the preview conditional',
  );

  const shell = readFileSync(join(root, 'components/shell.tsx'), 'utf8');
  assert.ok(
    shell.includes('<div className="status-banner" role="status" aria-live="polite">'),
    'shell status-banner must include role="status" aria-live="polite"',
  );
});

test('.nav-section uses --arkhe-sidebar-muted for >= 4.5:1 contrast on #112247', () => {
  const devCss = readFileSync(join(root, 'app/development.css'), 'utf8');
  assert.match(
    devCss,
    /\.nav-section\{[^}]*color:var\(--arkhe-sidebar-muted\)/,
    '.nav-section must use var(--arkhe-sidebar-muted)',
  );
  assert.ok(devCss.includes('.sr-only{'), 'development.css must define .sr-only for visually-hidden status spans');
});
