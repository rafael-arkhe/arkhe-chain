import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import {
  SHORTCUTS_STORAGE_KEY,
  SUBSTRATES,
  SUBSTRATE_LIST,
  resolveShortcutAction,
  stepSubstrateIndex,
  formatSparklineSummary,
  formatMmrSummary,
  MODAL_IDS,
  SHORTCUT_HELP_ITEMS,
  requiresControlConfirmation,
  isShortcutsHelpKey,
  formatEventPayloadJson,
  ModalManager,
} from '../public/a11y.js';
import {
  requestControlExecution,
  confirmPendingControl,
  openShortcutsHelpModal,
  openEventInspectModal,
  copyEventInspectPayload,
  closeActiveModal,
  getModalState,
} from '../public/dashboard.js';

const require = createRequire(import.meta.url);
const { createDashboardServer } = require('../dashboard-http.cjs');

const html = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
const css = readFileSync(new URL('../public/dashboard.css', import.meta.url), 'utf8');
const i18n = JSON.parse(readFileSync(new URL('../public/i18n/pt-BR.json', import.meta.url), 'utf8'));

function parseHexColor(hex) {
  const clean = hex.trim().replace(/^#/, '');
  assert.match(clean, /^[0-9a-fA-F]{6}$/, `Expected 6-digit hex color, got: ${hex}`);
  return [
    parseInt(clean.slice(0, 2), 16),
    parseInt(clean.slice(2, 4), 16),
    parseInt(clean.slice(4, 6), 16),
  ];
}

function relativeLuminance([r, g, b]) {
  const [rs, gs, bs] = [r, g, b].map((c) => {
    const s = c / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * rs + 0.7152 * gs + 0.0722 * bs;
}

function contrastRatio(fgHex, bgHex) {
  const l1 = relativeLuminance(parseHexColor(fgHex));
  const l2 = relativeLuminance(parseHexColor(bgHex));
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

function extractCssTokens(source, selectorRegex) {
  const match = source.match(selectorRegex);
  assert.ok(match, `Missing CSS block matching ${selectorRegex}`);
  const tokens = {};
  for (const [, name, value] of match[1].matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
    tokens[name.trim()] = value.trim();
  }
  return tokens;
}

test('semantic landmarks, skip link, live regions, and accessible names exist in index.html', () => {
  // Skip link & <main> landmark (WCAG 1.3.1 / ARIA11)
  assert.match(html, /<a href="#main-content" class="skip-link">/);
  assert.match(html, /<main id="main-content" class="container" tabindex="-1">/);

  // Section landmarks with aria-labelledby
  for (const id of ['section-evidence', 'section-telemetry', 'section-cathedral', 'section-attestation', 'section-controls']) {
    assert.ok(html.includes(`aria-labelledby="${id}"`), `Missing section aria-labelledby="${id}"`);
    assert.ok(html.includes(`id="${id}"`), `Missing heading id="${id}"`);
  }

  // Shortcut toggle button (WCAG 2.1.4)
  assert.match(html, /<button id="shortcutToggle"[^>]*aria-pressed="false"/);
  assert.ok(html.includes('<body class="shortcuts-disabled">'));

  // Keyboard substrate inspector & focusable Chladni canvas (WCAG 2.1.1 / 1.1.1)
  assert.match(html, /<canvas class="chladni-canvas" id="chladniCanvas"[^>]*tabindex="0"[^>]*role="img"[^>]*aria-label="[^"]+"/);
  assert.ok(html.includes('id="substratePrev"'));
  assert.ok(html.includes('id="substrateNext"'));
  assert.match(html, /id="substrateReadout"[^>]*role="status"[^>]*aria-live="polite"/);

  // MMR canvas and all four sparkline SVGs have role="img", aria-label, and <title> (WCAG 1.1.1)
  assert.match(html, /<canvas id="mmr-canvas"[^>]*role="img"[^>]*aria-label="[^"]+"/);
  for (const svgId of ['phiSparkline', 'dsaSparkline', 'confSparkline', 'latencySparkline']) {
    const svgMatch = html.match(new RegExp(`<svg[^>]*id="${svgId}"[^>]*>[\\s\\S]*?<\\/svg>`));
    assert.ok(svgMatch, `Missing SVG #${svgId}`);
    assert.match(svgMatch[0], /role="img"/, `SVG #${svgId} missing role="img"`);
    assert.match(svgMatch[0], /aria-label="[^"]+"/, `SVG #${svgId} missing aria-label`);
    assert.match(svgMatch[0], /<title>[^<]+<\/title>/, `SVG #${svgId} missing <title>`);
  }

  // Live regions (WCAG 4.1.3 / ARIA22 / ARIA23)
  assert.match(html, /<div id="connStatus"[^>]*role="status"[^>]*aria-live="polite"[^>]*aria-atomic="true"/);
  assert.match(html, /<div id="controlResponse"[^>]*role="status"[^>]*aria-live="polite"/);
  assert.match(html, /<div id="event-log"[^>]*role="log"[^>]*aria-live="polite"[^>]*aria-relevant="additions text"/);

  // No legacy hardcoded dark surfaces or failing inline colors
  assert.ok(!html.includes('background:#111'), 'Hardcoded #111 background still present');
  assert.ok(!html.includes('rgba(5,5,16'), 'Hardcoded dark tooltip rgba background still present');
  assert.ok(!html.includes('#8a6d3b'), 'Low-contrast inline #8a6d3b color still present');
});

test('character key shortcuts are gated when disabled and work with Alt+Shift or when enabled (WCAG 2.1.4)', () => {
  assert.equal(SHORTCUTS_STORAGE_KEY, 'arkhe-shortcuts-enabled');
  const plainTarget = { closest: () => null };
  const inputTarget = { closest: (sel) => (sel.includes('input') ? {} : null) };
  const buttonTarget = { closest: (sel) => (sel.includes('button') ? {} : null) };

  const singleKeyCases = [
    { key: ' ', code: 'Space', expected: { type: 'control', metric: 'start_loop', preventDefault: true } },
    { key: 'c', code: 'KeyC', expected: { type: 'control', metric: 'cycle', value: { count: 1 } } },
    { key: 'R', code: 'KeyR', shiftKey: true, expected: { type: 'control', metric: 'reset' } },
    { key: 'a', code: 'KeyA', expected: { type: 'control', metric: 'audit' } },
    { key: 'i', code: 'KeyI', expected: { type: 'control', metric: 'attest_identity' } },
    { key: 's', code: 'KeyS', expected: { type: 'control', metric: 'status' } },
    { key: 'e', code: 'KeyE', expected: { type: 'ui', action: 'exportState' } },
    { key: 't', code: 'KeyT', expected: { type: 'ui', action: 'toggleTheme' } },
  ];

  for (const tc of singleKeyCases) {
    const evt = {
      key: tc.key,
      code: tc.code,
      shiftKey: Boolean(tc.shiftKey),
      altKey: false,
      ctrlKey: false,
      metaKey: false,
      repeat: false,
      target: plainTarget,
    };
    // Shortcuts OFF: single-key must do nothing
    assert.equal(resolveShortcutAction(evt, false), null, `Key ${tc.code} must be blocked when shortcuts are off`);

    // Shortcuts OFF + Alt+Shift: modifier fallback works (G217)
    const modEvt = { ...evt, altKey: true, shiftKey: true };
    assert.deepEqual(resolveShortcutAction(modEvt, false), tc.expected, `Alt+Shift+${tc.code} should work when shortcuts are off`);

    // Shortcuts ON: single-key works on non-interactive target
    assert.deepEqual(resolveShortcutAction(evt, true), tc.expected, `Key ${tc.code} should work when shortcuts are on`);

    // Shortcuts ON: ignored inside interactive or editable targets
    assert.equal(resolveShortcutAction({ ...evt, target: inputTarget }, true), null);
    assert.equal(resolveShortcutAction({ ...evt, target: buttonTarget }, true), null);
    assert.equal(resolveShortcutAction({ ...evt, repeat: true }, true), null);
    assert.equal(resolveShortcutAction({ ...evt, ctrlKey: true }, true), null);
    assert.equal(resolveShortcutAction({ ...evt, metaKey: true }, true), null);
  }

  // Plain 'r' without Shift must not trigger reset even when shortcuts are on
  assert.equal(
    resolveShortcutAction({ key: 'r', code: 'KeyR', shiftKey: false, altKey: false, ctrlKey: false, metaKey: false, repeat: false, target: plainTarget }, true),
    null
  );
});

test('keyboard substrate inspector cycles through all 15 substrates and supports Home/End/Escape (WCAG 2.1.1)', () => {
  assert.equal(Object.keys(SUBSTRATES).length, 15);
  assert.equal(SUBSTRATE_LIST.length, 15);
  assert.equal(SUBSTRATE_LIST[0].name, '227-F Verifier');
  assert.equal(SUBSTRATE_LIST[14].name, 'KSM680-Torus');

  // Cycle forward through all 15 substrates and wrap around
  let idx = 0;
  const visited = new Set([SUBSTRATE_LIST[idx].name]);
  for (let i = 0; i < 15; i++) {
    const res = stepSubstrateIndex(idx, 'ArrowRight', SUBSTRATE_LIST.length);
    assert.equal(res.handled, true);
    assert.equal(res.dismissed, false);
    idx = res.index;
    visited.add(SUBSTRATE_LIST[idx].name);
  }
  assert.equal(visited.size, 15);
  assert.equal(idx, 0);

  // Wrap backward from 0 to 14
  const prevRes = stepSubstrateIndex(0, 'ArrowLeft', SUBSTRATE_LIST.length);
  assert.equal(prevRes.index, 14);
  assert.equal(stepSubstrateIndex(0, 'prev', SUBSTRATE_LIST.length).index, 14);
  assert.equal(stepSubstrateIndex(14, 'next', SUBSTRATE_LIST.length).index, 0);

  // Home / End / Escape
  assert.equal(stepSubstrateIndex(7, 'Home', SUBSTRATE_LIST.length).index, 0);
  assert.equal(stepSubstrateIndex(7, 'End', SUBSTRATE_LIST.length).index, 14);
  const esc = stepSubstrateIndex(5, 'Escape', SUBSTRATE_LIST.length);
  assert.deepEqual(esc, { index: 5, dismissed: true, handled: true });
  assert.equal(stepSubstrateIndex(5, 'Enter', SUBSTRATE_LIST.length).handled, false);
});

test('accessible name builders produce concise non-empty summaries for sparklines and MMR canvas', () => {
  const waiting = formatSparklineSummary('Tendência de Φ_interop', []);
  assert.ok(waiting.includes('Φ_interop'));
  const summary = formatSparklineSummary('Tendência de latência', [20, 45, 30], { decimals: 0, unit: 'ms' });
  assert.ok(summary.includes('30ms'));
  assert.ok(summary.includes('20ms'));
  assert.ok(summary.includes('45ms'));
  assert.ok(summary.includes('3'));

  assert.ok(formatMmrSummary(0, 0).includes('vazia'));
  const mmrText = formatMmrSummary(7, 3);
  assert.ok(mmrText.includes('7'));
  assert.ok(mmrText.includes('3'));
});

test('all dark and light semantic theme token pairs meet or exceed WCAG 2.2 AA 4.5:1 contrast (SC 1.4.3 / G18)', () => {
  const dark = extractCssTokens(css, /:root\s*\{([\s\S]*?)\}/);
  const light = extractCssTokens(css, /body\.light\s*\{([\s\S]*?)\}/);

  const pairs = [
    // Primary text & labels on page, card, deep, and header surfaces
    ['--text', '--bg'],
    ['--text', '--bg-card'],
    ['--text', '--bg-deep'],
    ['--text-dim', '--bg'],
    ['--text-dim', '--bg-card'],
    ['--text-dim', '--bg-deep'],
    ['--text-dim', '--bg-header-start'],
    ['--text-dim', '--bg-header-end'],
    ['--text-faint', '--bg-card'],
    ['--text-faint', '--bg-deep'],
    ['--text-faint', '--bg-header-start'],
    ['--text-faint', '--bg-header-end'],

    // Semantic metric & heading colors on card, page, and deep surfaces
    ['--accent', '--bg'],
    ['--accent', '--bg-card'],
    ['--accent', '--bg-header-start'],
    ['--accent', '--bg-header-end'],
    ['--accent-2', '--bg'],
    ['--accent-2', '--bg-card'],
    ['--success', '--bg-card'],
    ['--success', '--bg-deep'],
    ['--warning', '--bg'],
    ['--warning', '--bg-card'],
    ['--warning', '--bg-deep'],
    ['--danger', '--bg-card'],
    ['--danger', '--bg-deep'],
    ['--orange', '--bg-card'],
    ['--gold', '--bg-card'],
    ['--evidence', '--bg'],
    ['--evidence', '--bg-card'],

    // Header controls
    ['--fg-header-ctrl', '--surface-header-ctrl'],
    ['--fg-header-ctrl', '--surface-header-ctrl-hover'],
    ['--fg-header-ctrl-active', '--surface-header-ctrl-active'],

    // Buttons & hover states
    ['--fg-btn', '--surface-btn'],
    ['--fg-btn', '--surface-btn-hover'],
    ['--fg-btn-success', '--surface-btn-success'],
    ['--fg-btn-success', '--surface-btn-success-hover'],
    ['--fg-btn-danger', '--surface-btn-danger'],
    ['--fg-btn-danger', '--surface-btn-danger-hover'],
    ['--fg-btn-evidence', '--surface-btn-evidence'],
    ['--fg-btn-evidence', '--surface-btn-evidence-hover'],

    // Keyboard hints, badges, tooltip, skip link
    ['--fg-kbd', '--surface-kbd'],
    ['--fg-badge-neutral', '--surface-badge-neutral'],
    ['--fg-badge-success', '--surface-badge-success'],
    ['--fg-badge-warning', '--surface-badge-warning'],
    ['--fg-badge-danger', '--surface-badge-danger'],
    ['--fg-tooltip', '--surface-tooltip'],
    ['--fg-skip', '--surface-skip'],
  ];

  for (const [themeName, tokens] of [['dark', dark], ['light', light]]) {
    for (const [fg, bg] of pairs) {
      assert.ok(tokens[fg], `Missing ${themeName} token ${fg}`);
      assert.ok(tokens[bg], `Missing ${themeName} token ${bg}`);
      const ratio = contrastRatio(tokens[fg], tokens[bg]);
      assert.ok(
        ratio >= 4.5,
        `${themeName} contrast failure for ${fg} (${tokens[fg]}) on ${bg} (${tokens[bg]}): ${ratio.toFixed(2)}:1 < 4.5:1`
      );
    }
  }

  // WCAG 2.2 SC 1.4.11: non-text contrast for light-theme button border against #ffffff (>= 3:1)
  const lightBtnMatch = css.match(/body\.light\s+\.btn\s*\{[^}]*border-color\s*:\s*(#[0-9a-fA-F]{6})/);
  assert.ok(lightBtnMatch, 'Missing hex border-color on body.light .btn');
  const lightBtnBorderRatio = contrastRatio(lightBtnMatch[1], '#ffffff');
  assert.ok(
    lightBtnBorderRatio >= 3.0,
    `body.light .btn border-color (${lightBtnMatch[1]}) on #ffffff contrast ${lightBtnBorderRatio.toFixed(2)}:1 < 3.0:1 (WCAG 2.2 SC 1.4.11)`
  );

  // Ensure reduced-motion and focus-visible rules remain intact
  assert.match(css, /@media\s*\(prefers-reduced-motion:\s*reduce\)/);
  assert.match(css, /button:focus-visible/);
  assert.match(css, /#chladniCanvas:focus-visible|\.chladni-canvas:focus-visible/);
});

test('all dark and light interactive control border tokens meet or exceed WCAG 2.2 AA 3:1 non-text contrast (SC 1.4.11)', () => {
  const dark = extractCssTokens(css, /:root\s*\{([\s\S]*?)\}/);
  const light = extractCssTokens(css, /body\.light\s*\{([\s\S]*?)\}/);

  const borderPairs = [
    ['--border-btn', '--bg-card'],
    ['--border-btn', '--surface-btn'],
    ['--border-btn-danger', '--bg-card'],
    ['--border-btn-danger', '--surface-btn-danger'],
    ['--border-btn-success', '--bg-card'],
    ['--border-btn-success', '--surface-btn-success'],
    ['--border-btn-evidence', '--bg-card'],
    ['--border-btn-evidence', '--surface-btn-evidence'],
    ['--border-header-ctrl', '--bg-header-start'],
    ['--border-hi', '--bg-card'],
    ['--border-hi', '--bg-deep'],
  ];

  for (const [themeName, tokens] of [['dark', dark], ['light', light]]) {
    const buttonBorderTokens = Object.keys(tokens).filter((name) => /^--border-btn(?:-[a-z0-9-]+)?$/.test(name));
    assert.ok(buttonBorderTokens.length >= 4, `Expected at least 4 --border-btn* tokens in ${themeName} theme`);
    for (const borderToken of buttonBorderTokens) {
      const surfaceToken = borderToken.replace(/^--border-btn/, '--surface-btn');
      for (const bgToken of [surfaceToken, '--bg-card']) {
        assert.ok(tokens[bgToken], `Missing ${themeName} surface token ${bgToken} for ${borderToken}`);
        const ratio = contrastRatio(tokens[borderToken], tokens[bgToken]);
        assert.ok(
          ratio >= 3.0,
          `${themeName} non-text contrast failure for ${borderToken} (${tokens[borderToken]}) on ${bgToken} (${tokens[bgToken]}): ${ratio.toFixed(2)}:1 < 3.0:1 (WCAG 2.2 SC 1.4.11)`
        );
      }
    }

    for (const [borderToken, surfaceToken] of borderPairs) {
      assert.ok(tokens[borderToken], `Missing ${themeName} border token ${borderToken}`);
      assert.ok(tokens[surfaceToken], `Missing ${themeName} surface token ${surfaceToken}`);
      const ratio = contrastRatio(tokens[borderToken], tokens[surfaceToken]);
      assert.ok(
        ratio >= 3.0,
        `${themeName} non-text contrast failure for ${borderToken} (${tokens[borderToken]}) on ${surfaceToken} (${tokens[surfaceToken]}): ${ratio.toFixed(2)}:1 < 3.0:1 (WCAG 2.2 SC 1.4.11)`
      );
    }
  }
});

test('pt-BR i18n bundle includes all new accessibility keys and HTTP server serves /a11y.js', async (t) => {
  for (const key of [
    'chladni.a11y.skip_to_main',
    'chladni.a11y.shortcuts_off',
    'chladni.a11y.shortcuts_on',
    'chladni.a11y.inspector_prev',
    'chladni.a11y.inspector_next',
    'chladni.a11y.inspector_readout',
    'chladni.a11y.chladni_aria_active',
    'chladni.a11y.mmr_aria_summary',
    'chladni.a11y.sparkline_summary',
  ]) {
    assert.equal(typeof i18n.messages[key], 'string', `Missing i18n key ${key}`);
    assert.ok(i18n.messages[key].length > 0, `Empty i18n key ${key}`);
  }

  const server = createDashboardServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const url = `http://127.0.0.1:${server.address().port}`;
  const res = await fetch(`${url}/a11y.js`);
  assert.equal(res.status, 200);
});

function createModalTestDom() {
  const byId = new Map();
  let activeElement = null;

  const makeEl = (tag, id = '') => {
    const attrs = new Map();
    const children = [];
    const el = {
      tagName: tag.toUpperCase(),
      id,
      className: '',
      textContent: '',
      innerHTML: '',
      style: {},
      open: false,
      hidden: false,
      disabled: false,
      children,
      focusCalls: 0,
      get firstElementChild() { return children[0] || null; },
      focus() {
        this.focusCalls += 1;
        activeElement = el;
      },
      showModal() {
        this.open = true;
        this.hidden = false;
        attrs.set('open', '');
      },
      close() {
        this.open = false;
        attrs.delete('open');
      },
      setAttribute(k, v) { attrs.set(k, String(v)); },
      getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
      removeAttribute(k) { attrs.delete(k); },
      appendChild(child) {
        children.push(child);
        return child;
      },
      append(...nodes) {
        for (const n of nodes) {
          if (typeof n === 'object' && n !== null) children.push(n);
        }
      },
      replaceChildren(...nodes) {
        children.length = 0;
        this.append(...nodes);
      },
      remove() {},
      querySelectorAll(selector) {
        const results = [];
        const walk = (node) => {
          for (const child of node.children || []) {
            if (selector.includes('button') && child.tagName === 'BUTTON' && !child.disabled) {
              results.push(child);
            }
            walk(child);
          }
        };
        walk(el);
        return results;
      },
    };
    if (id) byId.set(id, el);
    return el;
  };

  // Confirmation modal
  const confirmModal = makeEl('dialog', MODAL_IDS.CONFIRM_CONTROL);
  confirmModal.append(
    makeEl('h2', 'confirmControlTitle'),
    makeEl('p', 'confirmControlImpact'),
    makeEl('code', 'confirmControlCommand'),
    makeEl('button', 'confirmControlClose'),
    makeEl('button', 'confirmControlCancel'),
    makeEl('button', 'confirmControlConfirm'),
  );

  // Shortcuts help modal
  const shortcutsModal = makeEl('dialog', MODAL_IDS.SHORTCUTS_HELP);
  shortcutsModal.append(
    makeEl('h2', 'shortcutsHelpTitle'),
    makeEl('p', 'shortcutsHelpNote'),
    makeEl('tbody', 'shortcutsHelpBody'),
    makeEl('button', 'shortcutsHelpClose'),
    makeEl('button', 'shortcutsHelpDone'),
  );

  // Event inspect modal
  const eventModal = makeEl('dialog', MODAL_IDS.EVENT_INSPECT);
  eventModal.append(
    makeEl('h2', 'eventInspectTitle'),
    makeEl('dd', 'eventInspectTimestamp'),
    makeEl('dd', 'eventInspectType'),
    makeEl('dd', 'eventInspectTopic'),
    makeEl('dd', 'eventInspectSource'),
    makeEl('dd', 'eventInspectMetric'),
    makeEl('p', 'eventInspectMessage'),
    makeEl('pre', 'eventInspectPayload'),
    makeEl('button', 'eventInspectClose'),
    makeEl('button', 'eventInspectCopy'),
    makeEl('button', 'eventInspectDone'),
  );

  const toastContainer = makeEl('div', 'toast-container');
  const shortcutHelpBtn = makeEl('button', 'shortcutHelpBtn');
  const resetBtn = makeEl('button', 'resetTriggerBtn');
  const stopLoopBtn = makeEl('button', 'stopLoopTriggerBtn');
  const eventEntryBtn = makeEl('button', 'eventEntryTriggerBtn');
  const body = makeEl('body', 'docBody');

  const doc = {
    body,
    get activeElement() { return activeElement; },
    set activeElement(el) { activeElement = el; },
    getElementById(id) { return byId.get(id) || null; },
    createElement(tag) { return makeEl(tag); },
  };
  for (const el of byId.values()) el.ownerDocument = doc;

  return {
    doc,
    byId,
    confirmModal,
    shortcutsModal,
    eventModal,
    toastContainer,
    shortcutHelpBtn,
    resetBtn,
    stopLoopBtn,
    eventEntryBtn,
  };
}

test('accessible modals markup, header shortcuts help trigger, and pt-BR i18n keys exist', () => {
  const js = readFileSync(new URL('../public/dashboard.js', import.meta.url), 'utf8');

  // Header shortcuts help trigger button next to #shortcutToggle
  assert.match(html, /<button id="shortcutHelpBtn"[^>]*aria-haspopup="dialog"[^>]*aria-controls="shortcutsHelpModal"/);

  // Native <dialog> elements with accessible semantics and zero inline handlers
  for (const modalId of Object.values(MODAL_IDS)) {
    const dialogRe = new RegExp(`<dialog[^>]*id="${modalId}"[^>]*role="dialog"[^>]*aria-modal="true"[^>]*aria-labelledby="[^"]+"`);
    assert.match(html, dialogRe, `Missing accessible <dialog id="${modalId}">`);
  }
  assert.match(html, /id="confirmControlModal"[^>]*aria-describedby="confirmControlImpact"/);
  assert.ok(!html.includes('onclick='), 'Inline onclick handlers are forbidden by CSP');

  // Alt+Shift+R and [data-control] clicks must route through requestControlExecution
  assert.ok(js.includes("requestControlExecution('reset'"), 'Alt+Shift+R must route through requestControlExecution');
  assert.ok(js.includes('requestControlExecution(button.dataset.control'), '[data-control] click must route through requestControlExecution');

  // CSS defines >= 24px interactive targets for header button, modal close button, and event log entries
  assert.match(css, /#shortcutHelpBtn[\s\S]*?min-height:\s*24px/);
  assert.match(css, /\.modal-close-btn[\s\S]*?min-height:\s*28px/);
  assert.match(css, /#event-log\s+\.entry-btn[\s\S]*?min-height:\s*24px/);

  // Required pt-BR translation keys exist and are non-empty
  const modalKeys = [
    'chladni.a11y.shortcuts_help_aria',
    'chladni.a11y.shortcuts_help_label',
    'chladni.a11y.shortcuts_help_title',
    'chladni.modal.close_aria',
    'chladni.modal.confirm_cancel',
    'chladni.modal.confirm_confirm',
    'chladni.modal.confirm_reset_action',
    'chladni.modal.confirm_reset_impact',
    'chladni.modal.confirm_reset_title',
    'chladni.modal.confirm_stop_loop_action',
    'chladni.modal.confirm_stop_loop_impact',
    'chladni.modal.confirm_stop_loop_title',
    'chladni.modal.event_copy_json',
    'chladni.modal.event_inspect_aria',
    'chladni.modal.event_title',
    'chladni.modal.shortcuts_col_action',
    'chladni.modal.shortcuts_col_keys',
    'chladni.modal.shortcuts_note',
    'chladni.modal.shortcuts_title',
  ];
  for (const key of modalKeys) {
    assert.equal(typeof i18n.messages[key], 'string', `Missing i18n key ${key}`);
    assert.ok(i18n.messages[key].length > 0, `Empty i18n key ${key}`);
  }
});

test('critical controls reset and stop_loop require confirmation modal before sendControl', () => {
  const { doc, byId, confirmModal, resetBtn, stopLoopBtn } = createModalTestDom();
  const sent = [];
  const fakeSendControl = (metric, value) => sent.push({ metric, value });

  assert.equal(requiresControlConfirmation('reset'), true);
  assert.equal(requiresControlConfirmation('stop_loop'), true);
  assert.equal(requiresControlConfirmation('status'), false);

  // Non-critical control bypasses modal and executes directly
  const statusRes = requestControlExecution('status', {}, null, { doc, executeControl: fakeSendControl });
  assert.deepEqual(statusRes, { confirmed: true, modalOpened: false });
  assert.equal(sent.length, 1);
  assert.equal(sent[0].metric, 'status');

  // 1. reset opens confirmation modal, does NOT call sendControl immediately, focuses Cancel
  resetBtn.focus();
  const resetRes = requestControlExecution('reset', {}, resetBtn, { doc, executeControl: fakeSendControl });
  assert.deepEqual(resetRes, { confirmed: false, modalOpened: true });
  assert.equal(sent.length, 1, 'reset must not invoke sendControl before confirmation');
  assert.equal(confirmModal.open, true);
  assert.equal(getModalState().activeModalId, MODAL_IDS.CONFIRM_CONTROL);
  assert.equal(byId.get('confirmControlCommand').textContent, 'reset');
  assert.ok(byId.get('confirmControlImpact').textContent.includes('reset'));
  assert.equal(doc.activeElement, byId.get('confirmControlCancel'));

  // Cancel / close aborts without sending and restores focus to trigger
  closeActiveModal({ restoreFocus: true });
  assert.equal(confirmModal.open, false);
  assert.equal(sent.length, 1, 'canceling reset modal must not invoke sendControl');
  assert.equal(doc.activeElement, resetBtn, 'closing confirmation modal must restore focus to trigger');

  // 2. stop_loop opens confirmation modal and executes sendControl ONLY after confirmPendingControl()
  stopLoopBtn.focus();
  const stopRes = requestControlExecution('stop_loop', {}, stopLoopBtn, { doc, executeControl: fakeSendControl });
  assert.deepEqual(stopRes, { confirmed: false, modalOpened: true });
  assert.equal(sent.length, 1, 'stop_loop must not invoke sendControl before confirmation');
  assert.equal(byId.get('confirmControlCommand').textContent, 'stop_loop');
  assert.ok(byId.get('confirmControlImpact').textContent.includes('stop_loop'));

  const confirmed = confirmPendingControl();
  assert.equal(confirmed, true);
  assert.equal(confirmModal.open, false);
  assert.equal(sent.length, 2);
  assert.deepEqual(sent[1], { metric: 'stop_loop', value: {} });
  assert.equal(doc.activeElement, stopLoopBtn, 'confirming modal must restore focus to trigger');
});

test('shortcuts help modal opens via button or ? shortcut, traps focus, closes on Escape, and restores focus', () => {
  const { doc, byId, shortcutsModal, shortcutHelpBtn } = createModalTestDom();

  // `?` shortcut is accepted on plain targets and blocked inside editable fields
  const plainTarget = { closest: () => null };
  const inputTarget = { closest: (sel) => (sel.includes('input') ? {} : null) };
  const textareaTarget = { closest: (sel) => (sel.includes('textarea') ? {} : null) };
  assert.equal(isShortcutsHelpKey({ key: '?', target: plainTarget }), true);
  assert.equal(isShortcutsHelpKey({ key: '?', target: inputTarget }), false);
  assert.equal(isShortcutsHelpKey({ key: '?', target: textareaTarget }), false);
  assert.equal(isShortcutsHelpKey({ key: '?', ctrlKey: true, target: plainTarget }), false);
  assert.equal(isShortcutsHelpKey({ key: '?', altKey: true, target: plainTarget }), false);

  // Open shortcuts modal via dashboard helper and verify rendered rows + initial focus
  shortcutHelpBtn.focus();
  const opened = openShortcutsHelpModal(shortcutHelpBtn, doc);
  assert.equal(opened, true);
  assert.equal(shortcutsModal.open, true);
  assert.equal(getModalState().activeModalId, MODAL_IDS.SHORTCUTS_HELP);
  assert.equal(byId.get('shortcutsHelpBody').children.length, SHORTCUT_HELP_ITEMS.length);
  assert.equal(doc.activeElement, byId.get('shortcutsHelpClose'));

  // Close restores focus to #shortcutHelpBtn
  closeActiveModal({ restoreFocus: true });
  assert.equal(shortcutsModal.open, false);
  assert.equal(doc.activeElement, shortcutHelpBtn);

  // Verify ModalManager Tab/Shift+Tab focus trap and Escape dismissal
  const manager = new ModalManager({ doc });
  const closeBtn = byId.get('shortcutsHelpClose');
  const doneBtn = byId.get('shortcutsHelpDone');
  manager.open(shortcutsModal, { modalId: MODAL_IDS.SHORTCUTS_HELP, trigger: shortcutHelpBtn, initialFocus: closeBtn });
  assert.equal(doc.activeElement, closeBtn);

  // Shift+Tab on first focusable wraps to last focusable
  let prevented = false;
  manager.handleKeydown({ key: 'Tab', shiftKey: true, target: closeBtn, preventDefault() { prevented = true; } });
  assert.equal(prevented, true);
  assert.equal(doc.activeElement, doneBtn);

  // Tab on last focusable wraps to first focusable
  prevented = false;
  manager.handleKeydown({ key: 'Tab', shiftKey: false, target: doneBtn, preventDefault() { prevented = true; } });
  assert.equal(prevented, true);
  assert.equal(doc.activeElement, closeBtn);

  // Escape closes modal and restores focus to trigger
  prevented = false;
  manager.handleKeydown({ key: 'Escape', preventDefault() { prevented = true; } });
  assert.equal(prevented, true);
  assert.equal(shortcutsModal.open, false);
  assert.equal(manager.isOpen, false);
  assert.equal(doc.activeElement, shortcutHelpBtn);
});

test('event inspection modal safely renders XSS payload as textContent and copies JSON with honest clipboard fallback', async () => {
  const originalDoc = Object.getOwnPropertyDescriptor(globalThis, 'document');
  const originalNav = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const originalSetTimeout = globalThis.setTimeout;
  globalThis.setTimeout = () => 0;

  const { doc, byId, eventModal, toastContainer, eventEntryBtn } = createModalTestDom();
  const xssString = '<img src=x onerror=alert(1)><script>evil()</script>';
  const circular = { label: xssString };
  circular.self = circular;

  const eventRecord = {
    timestamp: '12:34:56',
    eventType: 'warn',
    kind: 'warn',
    topic: '/cathedral/events',
    source: 'orchestrator',
    metric: 'security_event',
    message: `Alerta: ${xssString}`,
    payload: circular,
  };

  try {
    globalThis.document = doc;
    eventEntryBtn.focus();

    const opened = openEventInspectModal(eventRecord, eventEntryBtn, doc);
    assert.equal(opened, true);
    assert.equal(eventModal.open, true);
    assert.equal(doc.activeElement, byId.get('eventInspectClose'));

    // Safe textContent rendering: innerHTML remains untouched and XSS payload is literal JSON text
    const payloadEl = byId.get('eventInspectPayload');
    assert.equal(payloadEl.innerHTML, '', 'Event inspect payload must not use innerHTML');
    assert.ok(payloadEl.textContent.includes(xssString), 'Payload textContent must preserve literal XSS string safely');
    assert.ok(payloadEl.textContent.includes('[Circular]'), 'Circular references must be safely formatted');
    assert.equal(byId.get('eventInspectTopic').textContent, '/cathedral/events');
    assert.equal(byId.get('eventInspectMessage').textContent, `Alerta: ${xssString}`);

    // Pure formatter handles circular & bigint safely
    const formattedBigInt = formatEventPayloadJson({ n: 42n });
    assert.ok(formattedBigInt.includes('"42"'));

    // Honest clipboard fallback when navigator.clipboard is missing
    Object.defineProperty(globalThis, 'navigator', { value: { clipboard: undefined }, configurable: true, writable: true });
    assert.doesNotThrow(() => copyEventInspectPayload(doc));
    assert.equal(toastContainer.children.length, 1);
    assert.equal(toastContainer.children[0].className, 'toast error');
    assert.equal(toastContainer.children[0].textContent, 'chladni.runtime.copy_failed');

    // Successful clipboard copy copies the exact formatted JSON
    toastContainer.children.length = 0;
    const copied = [];
    Object.defineProperty(globalThis, 'navigator', {
      value: {
        clipboard: {
          writeText(text) {
            copied.push(text);
            return Promise.resolve();
          },
        },
      },
      configurable: true,
      writable: true,
    });
    copyEventInspectPayload(doc);
    await Promise.resolve();
    await Promise.resolve();
    assert.equal(copied.length, 1);
    assert.equal(copied[0], payloadEl.textContent);
    assert.equal(toastContainer.children.length, 1);
    assert.equal(toastContainer.children[0].className, 'toast success');
    assert.equal(toastContainer.children[0].textContent, 'chladni.runtime.copy_success');

    // Close restores focus to triggering event entry button
    closeActiveModal({ restoreFocus: true });
    assert.equal(eventModal.open, false);
    assert.equal(doc.activeElement, eventEntryBtn);
  } finally {
    closeActiveModal({ restoreFocus: false });
    globalThis.setTimeout = originalSetTimeout;
    if (originalDoc) Object.defineProperty(globalThis, 'document', originalDoc);
    else delete globalThis.document;
    if (originalNav) Object.defineProperty(globalThis, 'navigator', originalNav);
    else delete globalThis.navigator;
  }
});

test('no generic <div>/<span> with aria-label or aria-labelledby without explicit role (WCAG 2.2 SC 4.1.2)', () => {
  const violations = [];
  const tagStartRe = /<(div|span)(?=[\s/>])/gi;
  let match;
  while ((match = tagStartRe.exec(html)) !== null) {
    const startIdx = match.index;
    let i = startIdx + match[0].length;
    let quote = null;
    while (i < html.length) {
      const ch = html[i];
      if (quote) {
        if (ch === quote) quote = null;
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === '>') {
        break;
      }
      i += 1;
    }
    const openTag = html.slice(startIdx, i + 1);
    const hasAriaName = /\baria-label(?:ledby)?\s*=/i.test(openTag);
    const hasRole = /\brole\s*=/i.test(openTag);
    if (hasAriaName && !hasRole) {
      const line = html.slice(0, startIdx).split('\n').length;
      violations.push(`public/index.html:${line}: ${openTag.replace(/\s+/g, ' ').trim()}`);
    }
  }

  assert.deepEqual(
    violations,
    [],
    `Found generic <div>/<span> elements with aria-label or aria-labelledby without an explicit role (WAI-ARIA 1.2 #generic / WCAG 2.2 SC 4.1.2):\n${violations.join('\n')}`,
  );
});
