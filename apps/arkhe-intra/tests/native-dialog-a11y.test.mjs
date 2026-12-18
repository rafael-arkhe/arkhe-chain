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

test('api-keys-tab guards revoke and rotate with native modal <dialog>, selectable grace window, and curl quickstart snippet', () => {
  const apiKeysTab = readFileSync(join(root, 'components/api-keys-tab.tsx'), 'utf8');

  // Direct single-click destructive/rotation handlers must not be wired to row buttons
  assert.equal(
    apiKeysTab.includes('onClick={() => void handleRevoke(item)}'),
    false,
    'api-keys-tab must not call handleRevoke(item) directly from row buttons',
  );
  assert.equal(
    apiKeysTab.includes('onClick={() => void handleRotate(item)}'),
    false,
    'api-keys-tab must not call handleRotate(item) directly from row buttons',
  );

  // Native modal <dialog> with showModal(), onCancel, aria-labelledby, and focus restoration
  assert.ok(apiKeysTab.includes('<dialog'), 'api-keys-tab must render a native <dialog>');
  assert.ok(apiKeysTab.includes('element.showModal()'), 'api-keys-tab dialog must open via showModal()');
  assert.ok(apiKeysTab.includes('onCancel={event => {'), 'api-keys-tab dialog must handle Escape via onCancel');
  assert.ok(
    apiKeysTab.includes('aria-labelledby="api-key-action-dialog-title"'),
    'api-keys-tab dialog must expose aria-labelledby',
  );
  assert.ok(apiKeysTab.includes('previous.focus()'), 'api-keys-tab dialog must restore focus on close');

  // Selectable grace presets up to 7 days (604800s) in pt-BR
  for (const preset of [
    'value: 0',
    'Expirar imediatamente',
    'value: 900',
    '15 minutos',
    'value: 3600',
    '1 hora',
    'value: 86400',
    '24 horas',
    'value: 259200',
    '3 dias',
    'value: 604800',
    '7 dias',
  ]) {
    assert.ok(apiKeysTab.includes(preset), `api-keys-tab must define grace window preset: ${preset}`);
  }

  // Copyable curl quickstart snippet inside api-key-reveal-banner + visually-hidden status live region
  assert.ok(apiKeysTab.includes('POST /v1/verify'), 'api-keys-tab must show POST /v1/verify guidance');
  assert.ok(apiKeysTab.includes('Authorization: Bearer'), 'api-keys-tab must include Authorization: Bearer curl snippet');
  assert.ok(apiKeysTab.includes('className="mono"'), 'api-keys-tab must render monospace curl preview');
  assert.ok(apiKeysTab.includes('Copiar curl'), 'api-keys-tab must provide a Copiar curl button');
  assert.match(
    apiKeysTab,
    /<span[\s\S]*?className="sr-only"[\s\S]*?role="status"[\s\S]*?aria-live="polite"/,
    'api-keys-tab must mount a visually-hidden role="status" span for copy feedback',
  );

  // WCAG 2.2 SC 1.3.1 / 3.3.2: Scope checkboxes must be grouped with <fieldset> and <legend>
  assert.ok(
    apiKeysTab.includes('<fieldset className="api-key-scopes-fieldset">'),
    'api-keys-tab must wrap authorized scopes in <fieldset className="api-key-scopes-fieldset">',
  );
  assert.ok(
    apiKeysTab.includes('<legend className="api-key-scopes-label">Escopos autorizados</legend>'),
    'api-keys-tab must label authorized scopes with <legend className="api-key-scopes-label">',
  );
  assert.equal(
    apiKeysTab.includes('<div className="api-key-scopes-fieldset">'),
    false,
    'api-keys-tab must not wrap authorized scopes in a plain <div>',
  );

  // WCAG 2.2 SC 4.1.3: Reveal banner must not carry role="status" or aria-live
  const bannerTagMatch = apiKeysTab.match(/<section\b[^>]*className="api-key-reveal-banner"[^>]*>/);
  assert.ok(bannerTagMatch, 'api-keys-tab must render <section className="api-key-reveal-banner">');
  assert.equal(
    /role=["']status["']|aria-live=/.test(bannerTagMatch[0]),
    false,
    'api-key-reveal-banner must not carry role="status" or aria-live attributes',
  );
  assert.ok(
    bannerTagMatch[0].includes('aria-labelledby="api-key-reveal-title"'),
    'api-key-reveal-banner must reference its heading via aria-labelledby="api-key-reveal-title"',
  );
  assert.ok(
    apiKeysTab.includes('<h2 id="api-key-reveal-title">'),
    'api-key-reveal-banner heading must define id="api-key-reveal-title"',
  );

  // WCAG 2.2 SC 2.4.3: Dialog cleanup must guard previous.focus() and handleRevoke must restore focus to newKeyButtonRef
  assert.ok(
    apiKeysTab.includes('previous.isConnected'),
    'api-keys-tab dialog cleanup must check previous.isConnected before restoring focus',
  );
  assert.ok(
    apiKeysTab.includes('previous.disabled'),
    'api-keys-tab dialog cleanup must not restore focus to a disabled button',
  );
  assert.ok(
    apiKeysTab.includes('ref={newKeyButtonRef}'),
    'api-keys-tab must attach newKeyButtonRef to the + Nova chave de API button',
  );
  const revokeMatch = apiKeysTab.match(/async function handleRevoke\([\s\S]*?\n  \}/);
  assert.ok(revokeMatch, 'api-keys-tab must define handleRevoke');
  assert.match(
    revokeMatch[0],
    /await refresh\(\);[\s\S]*newKeyButtonRef\.current\?\.focus\(\)/,
    'handleRevoke must await refresh() and restore focus to newKeyButtonRef.current',
  );
  assert.ok(
    revokeMatch[0].includes('setCopyAnnouncement('),
    'handleRevoke must announce revocation via the .sr-only status region',
  );
});

test('api-keys-tab renders error notice inside native dialog when pendingAction is open', () => {
  const apiKeysTab = readFileSync(join(root, 'components/api-keys-tab.tsx'), 'utf8');

  // Suppress duplicate page-level error banner while the native modal <dialog> is active
  assert.ok(
    apiKeysTab.includes('{error && !pendingAction ? <Notice error>{error}</Notice> : null}'),
    'api-keys-tab must suppress page-level error Notice while pendingAction dialog is open',
  );

  // Render error Notice inside the native <dialog> body above the backdrop
  const dialogStart = apiKeysTab.indexOf('<dialog');
  assert.notEqual(dialogStart, -1, 'api-keys-tab must render a native <dialog>');
  const dialogEnd = apiKeysTab.indexOf('</dialog>', dialogStart);
  const dialogSlice = apiKeysTab.slice(dialogStart, dialogEnd);
  assert.ok(
    dialogSlice.includes('{error ? <Notice error>{error}</Notice> : null}'),
    'api-keys-tab must render {error ? <Notice error>{error}</Notice> : null} inside the native <dialog>',
  );
});
