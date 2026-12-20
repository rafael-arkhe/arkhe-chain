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
} from '../public/a11y.js';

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
