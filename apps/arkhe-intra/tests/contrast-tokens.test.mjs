import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';

const root = fileURLToPath(new URL('..', import.meta.url));
const repoRoot = fileURLToPath(new URL('../../..', import.meta.url));

/**
 * Extracts a single UTF-8 file from a .tgz archive using only Node built-ins.
 */
function readFileFromTgz(tgzPath, targetEntry) {
  const tarBuffer = gunzipSync(readFileSync(tgzPath));
  let offset = 0;

  while (offset + 512 <= tarBuffer.length) {
    const header = tarBuffer.subarray(offset, offset + 512);
    if (header.every(byte => byte === 0)) {
      break;
    }

    const nameRaw = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
    const prefixRaw = header.subarray(345, 500).toString('utf8').replace(/\0.*$/, '');
    const fullName = prefixRaw ? `${prefixRaw}/${nameRaw}` : nameRaw;
    const sizeOctal = header.subarray(124, 136).toString('utf8').replace(/\0.*$/, '').trim();
    const size = sizeOctal ? parseInt(sizeOctal, 8) : 0;

    const dataStart = offset + 512;
    const dataEnd = dataStart + size;

    if (fullName === targetEntry || fullName === `./${targetEntry}`) {
      return tarBuffer.subarray(dataStart, dataEnd).toString('utf8');
    }

    const paddedSize = Math.ceil(size / 512) * 512;
    offset = dataStart + paddedSize;
  }

  throw new Error(`Entry "${targetEntry}" not found in ${tgzPath}`);
}

function stripCssComments(css) {
  return css.replace(/\/\*[\s\S]*?\*\//g, '');
}

/**
 * Parses top-level CSS rule blocks (skipping @-rules) into a map of
 * normalized selector -> declaration map.
 */
function parseTopLevelRules(css) {
  const clean = stripCssComments(css);
  const rules = new Map();
  let i = 0;

  while (i < clean.length) {
    while (i < clean.length && /\s/.test(clean[i])) i += 1;
    if (i >= clean.length) break;

    if (clean[i] === '@') {
      let depth = 0;
      while (i < clean.length) {
        if (clean[i] === '{') {
          depth += 1;
        } else if (clean[i] === '}') {
          depth -= 1;
          if (depth === 0) {
            i += 1;
            break;
          }
        } else if (clean[i] === ';' && depth === 0) {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }

    const braceIndex = clean.indexOf('{', i);
    if (braceIndex === -1) break;
    const selectorText = clean.slice(i, braceIndex).trim();
    const closeIndex = clean.indexOf('}', braceIndex + 1);
    if (closeIndex === -1) break;
    const bodyText = clean.slice(braceIndex + 1, closeIndex);
    i = closeIndex + 1;

    const declarations = parseDeclarations(bodyText);
    for (const rawSelector of selectorText.split(',')) {
      const selector = normalizeSelector(rawSelector);
      if (!selector) continue;
      const existing = rules.get(selector) ?? new Map();
      for (const [prop, value] of declarations.entries()) {
        existing.set(prop, value);
      }
      rules.set(selector, existing);
    }
  }

  return rules;
}

function normalizeSelector(selector) {
  return selector.trim().replace(/\s+/g, ' ');
}

function parseDeclarations(body) {
  const map = new Map();
  for (const part of body.split(';')) {
    const colonIndex = part.indexOf(':');
    if (colonIndex === -1) continue;
    const prop = part.slice(0, colonIndex).trim().toLowerCase();
    const value = part.slice(colonIndex + 1).trim();
    if (prop && value) {
      map.set(prop, value);
    }
  }
  return map;
}

function loadThemeTokens(tokensCss, themeSelector) {
  const rules = parseTopLevelRules(tokensCss);
  const rootDecls = rules.get(':root') ?? new Map();
  const themeDecls = rules.get(themeSelector) ?? new Map();

  const merged = new Map();
  for (const [prop, value] of rootDecls.entries()) {
    if (prop.startsWith('--')) merged.set(prop, value);
  }
  for (const [prop, value] of themeDecls.entries()) {
    if (prop.startsWith('--')) merged.set(prop, value);
  }
  return merged;
}

function normalizeHex(value) {
  const trimmed = value.trim().toLowerCase();
  const shortMatch = trimmed.match(/^#([0-9a-f]{3})$/);
  if (shortMatch) {
    const [r, g, b] = shortMatch[1];
    return `#${r}${r}${g}${g}${b}${b}`;
  }
  if (/^#[0-9a-f]{6}$/.test(trimmed)) {
    return trimmed;
  }
  return null;
}

function resolveColor(rawValue, tokens, seen = new Set()) {
  assert.ok(rawValue, 'Expected a non-empty CSS color value');
  const trimmed = rawValue.trim();

  const directHex = normalizeHex(trimmed);
  if (directHex) return directHex;

  const varMatch = trimmed.match(/^var\(\s*(--[a-z0-9-]+)\s*(?:,\s*([^)]+))?\)$/i);
  if (varMatch) {
    const [, tokenName, fallback] = varMatch;
    assert.equal(seen.has(tokenName), false, `Circular CSS custom property reference: ${tokenName}`);
    const nextSeen = new Set(seen);
    nextSeen.add(tokenName);

    const tokenValue = tokens.get(tokenName);
    if (tokenValue) {
      return resolveColor(tokenValue, tokens, nextSeen);
    }
    if (fallback) {
      return resolveColor(fallback, tokens, nextSeen);
    }
    assert.fail(`Unable to resolve CSS custom property ${tokenName}`);
  }

  assert.fail(`Unsupported color value: "${rawValue}"`);
}

function extractBorderColor(borderValue) {
  assert.ok(borderValue, 'Expected a non-empty border declaration');
  const trimmed = borderValue.trim();
  assert.equal(/^(?:0|none)$/i.test(trimmed), false, `Border must be visible, got "${borderValue}"`);

  const varMatch = trimmed.match(/var\([^)]+\)/);
  if (varMatch) return varMatch[0];

  const hexMatch = trimmed.match(/#[0-9a-f]{3,6}\b/i);
  if (hexMatch) return hexMatch[0];

  assert.fail(`Could not extract border color from "${borderValue}"`);
}

/**
 * WCAG 2.2 relative luminance and contrast ratio calculation.
 * https://www.w3.org/TR/WCAG22/#dfn-relative-luminance
 */
function relativeLuminance(hex) {
  const normalized = normalizeHex(hex);
  assert.ok(normalized, `Invalid hex color: ${hex}`);
  const channels = [
    parseInt(normalized.slice(1, 3), 16) / 255,
    parseInt(normalized.slice(3, 5), 16) / 255,
    parseInt(normalized.slice(5, 7), 16) / 255,
  ].map(c => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));

  return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
}

function contrastRatio(hexA, hexB) {
  const l1 = relativeLuminance(hexA);
  const l2 = relativeLuminance(hexB);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

const canonicalTokensCss = readFileSync(
  join(repoRoot, 'packages/tokens/dist/tokens.css'),
  'utf8',
);
const { resolveVendoredUiTarball } = await import('../../../scripts/verify_arkhe_ui_tarball.mjs');
const uiTokensCss = readFileFromTgz(
  resolveVendoredUiTarball(repoRoot),
  'package/dist/tokens.css',
);
const tokensCss = `${canonicalTokensCss}\n${uiTokensCss}`;
const lightTokens = loadThemeTokens(tokensCss, '[data-theme="light"]');
const darkTokens = loadThemeTokens(tokensCss, '[data-theme="dark"]');

const credentialsRules = parseTopLevelRules(
  readFileSync(join(root, 'app/credentials.css'), 'utf8'),
);
const billingRules = parseTopLevelRules(
  readFileSync(join(root, 'app/billing.css'), 'utf8'),
);
const developmentRules = parseTopLevelRules(
  readFileSync(join(root, 'app/development.css'), 'utf8'),
);
const baseRules = parseTopLevelRules(
  readFileSync(join(root, 'app/base.css'), 'utf8'),
);

function parsePx(rawValue) {
  assert.ok(rawValue, 'Expected a non-empty CSS pixel value');
  const match = rawValue.trim().match(/^(\d+(?:\.\d+)?)px$/i);
  assert.ok(match, `Expected a px value, got "${rawValue}"`);
  return Number(match[1]);
}

test('vendored @arkhe/ui tokens.css exposes expected light-theme semantic contrast tokens', () => {
  assert.equal(resolveColor('var(--arkhe-on-surface-variant)', lightTokens), '#3f3f46');
  assert.equal(resolveColor('var(--arkhe-surface-low)', lightTokens), '#f4f4f5');
  assert.equal(resolveColor('var(--arkhe-text-muted)', lightTokens), '#52525b');
  assert.equal(resolveColor('var(--arkhe-surface-container)', lightTokens), '#f4f4f5');
  assert.equal(resolveColor('var(--arkhe-input-border)', lightTokens), '#71717a');
  assert.equal(resolveColor('var(--arkhe-on-primary)', lightTokens), '#ffffff');
});

test('WCAG 2.2 SC 1.4.3: .registration-form input[readonly] uses semantic tokens and meets >= 4.5:1 in light and dark themes', () => {
  const rule = credentialsRules.get('.registration-form input[readonly]');
  assert.ok(rule, 'credentials.css must define .registration-form input[readonly]');

  const fgDecl = rule.get('color');
  const bgDecl = rule.get('background');
  assert.equal(fgDecl, 'var(--arkhe-on-surface-variant)');
  assert.equal(bgDecl, 'var(--arkhe-surface-low)');

  const lightFg = resolveColor(fgDecl, lightTokens);
  const lightBg = resolveColor(bgDecl, lightTokens);
  const lightRatio = contrastRatio(lightFg, lightBg);
  assert.ok(
    lightRatio >= 4.5,
    `.registration-form input[readonly] light contrast (${lightFg} on ${lightBg}) must be >= 4.5:1, got ${lightRatio.toFixed(2)}:1`,
  );

  const darkFg = resolveColor(fgDecl, darkTokens);
  const darkBg = resolveColor(bgDecl, darkTokens);
  const darkRatio = contrastRatio(darkFg, darkBg);
  assert.ok(
    darkRatio >= 4.5,
    `.registration-form input[readonly] dark contrast (${darkFg} on ${darkBg}) must be >= 4.5:1, got ${darkRatio.toFixed(2)}:1`,
  );
});

test('WCAG 2.2 SC 1.4.3: .directory-muted uses var(--arkhe-text-muted) and meets >= 4.5:1 on default and selected rows', () => {
  const mutedRule = credentialsRules.get('.directory-muted');
  assert.ok(mutedRule, 'credentials.css must define .directory-muted');

  const fgDecl = mutedRule.get('color');
  assert.equal(fgDecl, 'var(--arkhe-text-muted)');

  const selectedRowRule = credentialsRules.get('.directory-table tr.is-selected');
  assert.ok(selectedRowRule, 'credentials.css must define .directory-table tr.is-selected');

  const fg = resolveColor(fgDecl, lightTokens);
  const defaultBg = '#ffffff';
  const selectedBg = resolveColor(selectedRowRule.get('background'), lightTokens);

  const defaultRatio = contrastRatio(fg, defaultBg);
  assert.ok(
    defaultRatio >= 4.5,
    `.directory-muted on white (${fg} on ${defaultBg}) must be >= 4.5:1, got ${defaultRatio.toFixed(2)}:1`,
  );

  const selectedRatio = contrastRatio(fg, selectedBg);
  assert.ok(
    selectedRatio >= 4.5,
    `.directory-muted on selected row (${fg} on ${selectedBg}) must be >= 4.5:1, got ${selectedRatio.toFixed(2)}:1`,
  );
});

test('WCAG 2.2 SC 1.4.11: .billing-progress-track border and fill bars meet >= 3:1 against adjacent colors', () => {
  const panelRule = billingRules.get('.billing-panel');
  const trackRule = billingRules.get('.billing-progress-track');
  const baseRule = billingRules.get('.billing-progress-base');
  const warnRule = billingRules.get('.billing-progress-warn');
  const overRule = billingRules.get('.billing-progress-over');

  assert.ok(panelRule, 'billing.css must define .billing-panel');
  assert.ok(trackRule, 'billing.css must define .billing-progress-track');
  assert.ok(baseRule, 'billing.css must define .billing-progress-base');
  assert.ok(warnRule, 'billing.css must define .billing-progress-warn');
  assert.ok(overRule, 'billing.css must define .billing-progress-over');

  assert.equal(trackRule.get('background'), 'var(--arkhe-surface-container)');
  assert.match(
    trackRule.get('border') ?? '',
    /^1px\s+solid\s+var\(--arkhe-input-border\)$/,
    '.billing-progress-track must define a 1px solid var(--arkhe-input-border) boundary',
  );

  const panelBg = resolveColor(panelRule.get('background'), lightTokens);
  const trackBg = resolveColor(trackRule.get('background'), lightTokens);
  const trackBorder = resolveColor(extractBorderColor(trackRule.get('border')), lightTokens);

  const borderToPanel = contrastRatio(trackBorder, panelBg);
  assert.ok(
    borderToPanel >= 3.0,
    `.billing-progress-track border vs panel (${trackBorder} on ${panelBg}) must be >= 3:1, got ${borderToPanel.toFixed(2)}:1`,
  );

  const borderToTrack = contrastRatio(trackBorder, trackBg);
  assert.ok(
    borderToTrack >= 3.0,
    `.billing-progress-track border vs track (${trackBorder} on ${trackBg}) must be >= 3:1, got ${borderToTrack.toFixed(2)}:1`,
  );

  for (const [name, rule] of [
    ['.billing-progress-base', baseRule],
    ['.billing-progress-warn', warnRule],
    ['.billing-progress-over', overRule],
  ]) {
    const fillColor = resolveColor(rule.get('background'), lightTokens);
    const ratio = contrastRatio(fillColor, trackBg);
    assert.ok(
      ratio >= 3.0,
      `${name} vs track (${fillColor} on ${trackBg}) must be >= 3:1, got ${ratio.toFixed(2)}:1`,
    );
  }
});

test('WCAG 2.2 SC 1.4.11: .billing-toggle unchecked/checked tracks and thumb meet >= 3:1 and preserve focus ring', () => {
  const panelRule = billingRules.get('.billing-panel');
  const toggleRule = billingRules.get('.billing-toggle input');
  const thumbRule = billingRules.get('.billing-toggle input::after');
  const checkedRule = billingRules.get('.billing-toggle input:checked');
  const focusRule = billingRules.get('.billing-toggle input:focus-visible');

  assert.ok(panelRule, 'billing.css must define .billing-panel');
  assert.ok(toggleRule, 'billing.css must define .billing-toggle input');
  assert.ok(thumbRule, 'billing.css must define .billing-toggle input::after');
  assert.ok(checkedRule, 'billing.css must define .billing-toggle input:checked');
  assert.ok(focusRule, 'billing.css must preserve .billing-toggle input:focus-visible');

  assert.equal(toggleRule.get('background'), 'var(--arkhe-input-border)');
  assert.equal(thumbRule.get('background'), 'var(--arkhe-on-primary)');

  const panelBg = resolveColor(panelRule.get('background'), lightTokens);
  const uncheckedTrack = resolveColor(toggleRule.get('background'), lightTokens);
  const thumb = resolveColor(thumbRule.get('background'), lightTokens);
  const checkedTrack = resolveColor(checkedRule.get('background'), lightTokens);

  const trackToPanel = contrastRatio(uncheckedTrack, panelBg);
  assert.ok(
    trackToPanel >= 3.0,
    `.billing-toggle unchecked track vs panel (${uncheckedTrack} on ${panelBg}) must be >= 3:1, got ${trackToPanel.toFixed(2)}:1`,
  );

  const thumbToUnchecked = contrastRatio(thumb, uncheckedTrack);
  assert.ok(
    thumbToUnchecked >= 3.0,
    `.billing-toggle thumb vs unchecked track (${thumb} on ${uncheckedTrack}) must be >= 3:1, got ${thumbToUnchecked.toFixed(2)}:1`,
  );

  const thumbToChecked = contrastRatio(thumb, checkedTrack);
  assert.ok(
    thumbToChecked >= 3.0,
    `.billing-toggle thumb vs checked track (${thumb} on ${checkedTrack}) must be >= 3:1, got ${thumbToChecked.toFixed(2)}:1`,
  );

  assert.match(focusRule.get('outline') ?? '', /var\(--arkhe-focus-ring\)/);
  assert.match(focusRule.get('box-shadow') ?? '', /var\(--arkhe-focus-halo\)/);
});

test('WCAG 2.2 SC 1.4.11: development.css interactive selectors meet >= 3:1 in light and dark themes', () => {
  const developmentRules = parseTopLevelRules(
    readFileSync(join(root, 'app/development.css'), 'utf8'),
  );

  const controlBorderCases = [
    {
      selector: '.development-run',
      prop: 'border',
      expectedToken: 'var(--border-control)',
      adjacentSurfaces: ['var(--arkhe-surface-lowest)'],
    },
    {
      selector: '.catalog-pill',
      prop: 'border',
      expectedToken: 'var(--border-control)',
      adjacentSurfaces: ['var(--arkhe-surface-lowest)'],
    },
    {
      selector: '.bench-thread',
      prop: 'border',
      expectedToken: 'var(--border-control)',
      adjacentSurfaces: ['var(--arkhe-surface-lowest)', 'var(--arkhe-bg)'],
    },
    {
      selector: '.bench-row',
      prop: 'border',
      expectedToken: 'var(--border-control)',
      adjacentSurfaces: ['var(--arkhe-surface-lowest)', 'var(--arkhe-bg)'],
    },
    {
      selector: '.bench-preset',
      prop: 'border',
      expectedToken: 'var(--border-control)',
      adjacentSurfaces: ['var(--arkhe-bg)', 'var(--arkhe-surface-lowest)'],
    },
    {
      selector: '.development-layer-row',
      prop: 'border',
      expectedToken: 'var(--border-control)',
      adjacentSurfaces: ['var(--arkhe-surface-lowest)', 'var(--arkhe-bg)'],
    },
    {
      selector: '.development-layer-row:hover',
      prop: 'border-color',
      expectedToken: 'var(--border-control)',
      adjacentSurfaces: ['var(--arkhe-bg)', 'var(--arkhe-surface-lowest)'],
    },
    {
      selector: '.development-layer-row[aria-pressed=true]',
      prop: 'border-color',
      expectedToken: 'var(--arkhe-primary)',
      adjacentSurfaces: ['var(--arkhe-primary-fixed)', 'var(--arkhe-surface-lowest)'],
    },
  ];

  const themes = [
    ['light', lightTokens],
    ['dark', darkTokens],
  ];

  for (const item of controlBorderCases) {
    const rule = developmentRules.get(item.selector);
    assert.ok(rule, `development.css must define ${item.selector}`);

    const rawDecl = rule.get(item.prop);
    assert.ok(rawDecl, `${item.selector} must declare ${item.prop}`);

    const borderColorDecl =
      item.prop === 'border' ? extractBorderColor(rawDecl) : rawDecl.trim();
    assert.equal(
      borderColorDecl,
      item.expectedToken,
      `${item.selector} ${item.prop} must use ${item.expectedToken}, got "${rawDecl}"`,
    );

    for (const [themeName, tokens] of themes) {
      const borderHex = resolveColor(borderColorDecl, tokens);
      for (const surfaceToken of item.adjacentSurfaces) {
        const surfaceHex = resolveColor(surfaceToken, tokens);
        const ratio = contrastRatio(borderHex, surfaceHex);
        assert.ok(
          ratio >= 3.0,
          `${item.selector} (${themeName}) border ${borderHex} vs ${surfaceToken} (${surfaceHex}) must be >= 3:1, got ${ratio.toFixed(2)}:1`,
        );
      }
    }
  }
});

test('WCAG 2.2 SC 1.4.11: API keys input and directory modal button borders meet >= 3:1 in light and dark themes', () => {
  const borderCases = [
    {
      selector: '.api-key-secret-box input',
      prop: 'border',
      expectedToken: 'var(--arkhe-input-border)',
      lightSurfaces: ['#ffffff', '#ecfdf5'],
      darkSurfaces: ['var(--arkhe-surface-lowest)', 'var(--arkhe-pass-bg)'],
    },
    {
      selector: '.directory-action-btn.secondary',
      prop: 'border-color',
      expectedToken: 'var(--arkhe-input-border)',
      lightSurfaces: ['#ffffff', '#f9fbff'],
      darkSurfaces: ['var(--arkhe-surface-lowest)'],
    },
    {
      selector: '.directory-action-btn.primary',
      prop: 'border-color',
      expectedToken: 'var(--arkhe-input-border)',
      lightSurfaces: ['#ffffff', '#f9fbff'],
      darkSurfaces: ['var(--arkhe-surface-lowest)'],
    },
    {
      selector: '.directory-close-btn',
      prop: 'border',
      expectedToken: 'var(--arkhe-input-border)',
      lightSurfaces: ['#ffffff', '#f9fbff'],
      darkSurfaces: ['var(--arkhe-surface-lowest)'],
    },
    {
      selector: '.directory-action-btn.danger-soft',
      prop: 'border-color',
      expectedToken: 'var(--arkhe-fail)',
      lightSurfaces: ['#fff0ee', '#f9fbff'],
      darkSurfaces: ['var(--arkhe-fail-bg)', 'var(--arkhe-surface-lowest)'],
    },
  ];

  for (const item of borderCases) {
    const rule = credentialsRules.get(item.selector);
    assert.ok(rule, `credentials.css must define ${item.selector}`);

    const rawDecl = rule.get(item.prop);
    assert.ok(rawDecl, `${item.selector} must declare ${item.prop}`);

    const borderColorDecl =
      item.prop === 'border' ? extractBorderColor(rawDecl) : rawDecl.trim();
    assert.equal(
      borderColorDecl,
      item.expectedToken,
      `${item.selector} ${item.prop} must use ${item.expectedToken}, got "${rawDecl}"`,
    );

    const lightBorderHex = resolveColor(borderColorDecl, lightTokens);
    for (const surface of item.lightSurfaces) {
      const surfaceHex = resolveColor(surface, lightTokens);
      const ratio = contrastRatio(lightBorderHex, surfaceHex);
      assert.ok(
        ratio >= 3.0,
        `${item.selector} (light) border ${lightBorderHex} vs ${surface} (${surfaceHex}) must be >= 3:1, got ${ratio.toFixed(2)}:1`,
      );
    }

    const darkBorderHex = resolveColor(borderColorDecl, darkTokens);
    for (const surface of item.darkSurfaces) {
      const surfaceHex = resolveColor(surface, darkTokens);
      const ratio = contrastRatio(darkBorderHex, surfaceHex);
      assert.ok(
        ratio >= 3.0,
        `${item.selector} (dark) border ${darkBorderHex} vs ${surface} (${surfaceHex}) must be >= 3:1, got ${ratio.toFixed(2)}:1`,
      );
    }
  }
});

test('WCAG 2.2 SC 1.4.11: .draft-template-pill and .billing-segmented borders use var(--border-control) and meet >= 3:1', () => {
  const editorDraftsRules = parseTopLevelRules(
    readFileSync(join(root, 'app/editor-drafts.css'), 'utf8'),
  );

  const cases = [
    {
      file: 'editor-drafts.css',
      rules: editorDraftsRules,
      selector: '.draft-template-pill',
      lightSurfaces: ['#ffffff'],
    },
    {
      file: 'billing.css',
      rules: billingRules,
      selector: '.billing-segmented',
      lightSurfaces: ['#ffffff', '#f8fafc'],
    },
  ];

  for (const item of cases) {
    const rule = item.rules.get(item.selector);
    assert.ok(rule, `${item.file} must define ${item.selector}`);

    const rawBorder = rule.get('border');
    assert.ok(rawBorder, `${item.selector} must declare border`);

    const borderColorDecl = extractBorderColor(rawBorder);
    assert.equal(
      borderColorDecl,
      'var(--border-control)',
      `${item.selector} border must use var(--border-control), got "${rawBorder}"`,
    );

    const lightBorderHex = resolveColor(borderColorDecl, lightTokens);
    for (const surface of item.lightSurfaces) {
      const surfaceHex = resolveColor(surface, lightTokens);
      const ratio = contrastRatio(lightBorderHex, surfaceHex);
      assert.ok(
        ratio >= 3.0,
        `${item.selector} (light) border ${lightBorderHex} vs ${surface} (${surfaceHex}) must be >= 3:1, got ${ratio.toFixed(2)}:1`,
      );
    }

    const darkBorderHex = resolveColor(borderColorDecl, darkTokens);
    const darkSurfaceHex = resolveColor('var(--arkhe-surface-lowest)', darkTokens);
    const darkRatio = contrastRatio(darkBorderHex, darkSurfaceHex);
    assert.ok(
      darkRatio >= 3.0,
      `${item.selector} (dark) border ${darkBorderHex} vs var(--arkhe-surface-lowest) (${darkSurfaceHex}) must be >= 3:1, got ${darkRatio.toFixed(2)}:1`,
    );
  }
});

test('WCAG 2.2 SC 1.4.11 & 2.5.8: base.css defines contracted .arkhe-control-btn and .arkhe-control-btn--danger primitives', () => {
  const layoutSrc = readFileSync(join(root, 'app/layout.tsx'), 'utf8');
  assert.ok(
    layoutSrc.includes("import './base.css';"),
    'app/layout.tsx must import ./base.css so shared control primitives are loaded globally',
  );

  const btnRule = baseRules.get('.arkhe-control-btn');
  const btnHoverRule = baseRules.get('.arkhe-control-btn:hover:not(:disabled)');
  const btnFocusRule = baseRules.get('.arkhe-control-btn:focus-visible');
  const iconRule = baseRules.get('.arkhe-control-btn--icon');
  const dangerRule = baseRules.get('.arkhe-control-btn--danger');
  const dangerHoverRule = baseRules.get('.arkhe-control-btn--danger:hover:not(:disabled)');

  assert.ok(btnRule, 'base.css must define .arkhe-control-btn');
  assert.ok(btnHoverRule, 'base.css must define .arkhe-control-btn:hover:not(:disabled)');
  assert.ok(btnFocusRule, 'base.css must define .arkhe-control-btn:focus-visible');
  assert.ok(iconRule, 'base.css must define .arkhe-control-btn--icon');
  assert.ok(dangerRule, 'base.css must define .arkhe-control-btn--danger');
  assert.ok(dangerHoverRule, 'base.css must define .arkhe-control-btn--danger:hover:not(:disabled)');

  // SC 2.5.8 target size >= 24px (contracted >= 32px for buttons)
  assert.ok(
    parsePx(btnRule.get('min-height')) >= 32,
    `.arkhe-control-btn min-height must be >= 32px, got "${btnRule.get('min-height')}"`,
  );
  assert.ok(
    parsePx(btnRule.get('min-width')) >= 32,
    `.arkhe-control-btn min-width must be >= 32px, got "${btnRule.get('min-width')}"`,
  );
  assert.ok(
    parsePx(iconRule.get('width')) >= 32 && parsePx(iconRule.get('height')) >= 32,
    '.arkhe-control-btn--icon must be >= 32x32px',
  );

  // SC 1.4.11 contracted border tokens
  assert.equal(
    extractBorderColor(btnRule.get('border')),
    'var(--arkhe-input-border)',
    '.arkhe-control-btn border must use var(--arkhe-input-border)',
  );
  assert.equal(
    btnHoverRule.get('border-color'),
    'var(--arkhe-input-border)',
    '.arkhe-control-btn:hover:not(:disabled) border-color must preserve var(--arkhe-input-border)',
  );
  assert.equal(
    dangerRule.get('border-color'),
    'var(--arkhe-fail)',
    '.arkhe-control-btn--danger border-color must use var(--arkhe-fail)',
  );
  assert.equal(
    dangerHoverRule.get('border-color'),
    'var(--arkhe-fail)',
    '.arkhe-control-btn--danger:hover:not(:disabled) border-color must preserve var(--arkhe-fail)',
  );

  // Focus ring preservation
  assert.match(btnFocusRule.get('outline') ?? '', /var\(--arkhe-focus-ring\)/);
  assert.match(btnFocusRule.get('box-shadow') ?? '', /var\(--arkhe-focus-halo\)/);

  const themes = [
    ['light', lightTokens],
    ['dark', darkTokens],
  ];

  for (const [themeName, tokens] of themes) {
    const borderHex = resolveColor('var(--arkhe-input-border)', tokens);
    const bgHex = resolveColor(btnRule.get('background'), tokens);
    const hoverBgHex = resolveColor(btnHoverRule.get('background'), tokens);
    const fgHex = resolveColor(btnRule.get('color'), tokens);

    assert.ok(
      contrastRatio(borderHex, bgHex) >= 3.0,
      `.arkhe-control-btn (${themeName}) border ${borderHex} vs bg ${bgHex} must be >= 3:1`,
    );
    assert.ok(
      contrastRatio(borderHex, hoverBgHex) >= 3.0,
      `.arkhe-control-btn:hover (${themeName}) border ${borderHex} vs hover bg ${hoverBgHex} must be >= 3:1`,
    );
    assert.ok(
      contrastRatio(fgHex, bgHex) >= 4.5,
      `.arkhe-control-btn (${themeName}) text ${fgHex} vs bg ${bgHex} must be >= 4.5:1`,
    );
    assert.ok(
      contrastRatio(fgHex, hoverBgHex) >= 4.5,
      `.arkhe-control-btn:hover (${themeName}) text ${fgHex} vs hover bg ${hoverBgHex} must be >= 4.5:1`,
    );

    const dangerBorderHex = resolveColor(dangerRule.get('border-color'), tokens);
    const dangerFgHex = resolveColor(dangerRule.get('color'), tokens);
    const dangerHoverBgHex = resolveColor(dangerHoverRule.get('background'), tokens);

    assert.ok(
      contrastRatio(dangerBorderHex, bgHex) >= 3.0,
      `.arkhe-control-btn--danger (${themeName}) border ${dangerBorderHex} vs bg ${bgHex} must be >= 3:1`,
    );
    assert.ok(
      contrastRatio(dangerBorderHex, dangerHoverBgHex) >= 3.0,
      `.arkhe-control-btn--danger:hover (${themeName}) border ${dangerBorderHex} vs hover bg ${dangerHoverBgHex} must be >= 3:1`,
    );
    assert.ok(
      contrastRatio(dangerFgHex, bgHex) >= 4.5,
      `.arkhe-control-btn--danger (${themeName}) text ${dangerFgHex} vs bg ${bgHex} must be >= 4.5:1`,
    );
    assert.ok(
      contrastRatio(dangerFgHex, dangerHoverBgHex) >= 4.5,
      `.arkhe-control-btn--danger:hover (${themeName}) text ${dangerFgHex} vs hover bg ${dangerHoverBgHex} must be >= 4.5:1`,
    );
  }
});

test('WCAG 2.2 SC 1.4.11 & 2.5.8: page CSS removes duplicate button rules, fixes .auditoria-format-option border, and enforces >= 24px on .billing-toggle', () => {
  const auditoriaRules = parseTopLevelRules(
    readFileSync(join(root, 'app/auditoria.css'), 'utf8'),
  );
  const equipeRules = parseTopLevelRules(
    readFileSync(join(root, 'app/equipe.css'), 'utf8'),
  );

  // Duplicated per-page button rules must be deleted (consolidated onto .arkhe-control-btn)
  for (const [file, rules, prefix] of [
    ['billing.css', billingRules, '.billing-alert-remove-btn'],
    ['equipe.css', equipeRules, '.equipe-action-btn'],
    ['credentials.css', credentialsRules, '.directory-copy-btn'],
  ]) {
    const leftover = [...rules.keys()].filter(sel => sel.includes(prefix));
    assert.deepEqual(
      leftover,
      [],
      `${file} must not retain duplicated ${prefix} rules (found: ${leftover.join(', ')})`,
    );
  }

  // SC 1.4.11: .auditoria-format-option uses var(--arkhe-input-border) and meets >= 3:1
  const formatOptionRule = auditoriaRules.get('.auditoria-format-option');
  assert.ok(formatOptionRule, 'auditoria.css must define .auditoria-format-option');
  const formatBorderDecl = extractBorderColor(formatOptionRule.get('border'));
  assert.equal(
    formatBorderDecl,
    'var(--arkhe-input-border)',
    `.auditoria-format-option border must use var(--arkhe-input-border), got "${formatOptionRule.get('border')}"`,
  );
  const lightFormatBorder = resolveColor(formatBorderDecl, lightTokens);
  for (const surface of ['#ffffff', '#f5f8ff']) {
    const ratio = contrastRatio(lightFormatBorder, surface);
    assert.ok(
      ratio >= 3.0,
      `.auditoria-format-option (light) border ${lightFormatBorder} vs ${surface} must be >= 3:1, got ${ratio.toFixed(2)}:1`,
    );
  }
  const darkFormatBorder = resolveColor(formatBorderDecl, darkTokens);
  const darkSurface = resolveColor('var(--arkhe-surface-lowest)', darkTokens);
  assert.ok(
    contrastRatio(darkFormatBorder, darkSurface) >= 3.0,
    `.auditoria-format-option (dark) border ${darkFormatBorder} vs ${darkSurface} must be >= 3:1`,
  );

  // SC 2.5.8: .billing-toggle and .billing-toggle input must be >= 24x24 CSS px
  const toggleWrapRule = billingRules.get('.billing-toggle');
  const toggleInputRule = billingRules.get('.billing-toggle input');
  const toggleThumbRule = billingRules.get('.billing-toggle input::after');
  assert.ok(toggleWrapRule, 'billing.css must define .billing-toggle');
  assert.ok(toggleInputRule, 'billing.css must define .billing-toggle input');
  assert.ok(toggleThumbRule, 'billing.css must define .billing-toggle input::after');

  const toggleInputHeight = parsePx(toggleInputRule.get('height'));
  assert.ok(
    parsePx(toggleWrapRule.get('min-height')) >= 24,
    `.billing-toggle min-height must be >= 24px (SC 2.5.8), got "${toggleWrapRule.get('min-height')}"`,
  );
  assert.ok(
    toggleInputHeight >= 24,
    `.billing-toggle input height must be >= 24px (SC 2.5.8), got "${toggleInputRule.get('height')}"`,
  );
  assert.ok(
    parsePx(toggleInputRule.get('width')) >= 24,
    `.billing-toggle input width must be >= 24px (SC 2.5.8), got "${toggleInputRule.get('width')}"`,
  );

  const thumbHeight = parsePx(toggleThumbRule.get('height'));
  const thumbTop = parsePx(toggleThumbRule.get('top'));
  const expectedTop = (toggleInputHeight - 2 - thumbHeight) / 2;
  assert.equal(
    thumbTop,
    expectedTop,
    `.billing-toggle input::after top must vertically center ${thumbHeight}px thumb in ${toggleInputHeight}px track (expected ${expectedTop}px, got ${thumbTop}px)`,
  );

  // Consumer TSX files must adopt .arkhe-control-btn primitives and drop legacy class names
  const faturamentoSrc = readFileSync(join(root, 'app/faturamento/page.tsx'), 'utf8');
  assert.equal(faturamentoSrc.includes('billing-alert-remove-btn'), false, 'faturamento/page.tsx must not reference billing-alert-remove-btn');
  assert.ok(faturamentoSrc.includes('arkhe-control-btn arkhe-control-btn--danger'), 'faturamento/page.tsx must use arkhe-control-btn arkhe-control-btn--danger');

  const equipeSrc = readFileSync(join(root, 'app/equipe/page.tsx'), 'utf8');
  assert.equal(equipeSrc.includes('equipe-action-btn'), false, 'equipe/page.tsx must not reference equipe-action-btn');
  assert.ok(equipeSrc.includes('className="arkhe-control-btn"'), 'equipe/page.tsx must use arkhe-control-btn');
  assert.ok(equipeSrc.includes('arkhe-control-btn arkhe-control-btn--danger'), 'equipe/page.tsx must use arkhe-control-btn arkhe-control-btn--danger');

  const accountMgmtSrc = readFileSync(join(root, 'components/account-management.tsx'), 'utf8');
  assert.equal(accountMgmtSrc.includes('directory-copy-btn'), false, 'account-management.tsx must not reference directory-copy-btn');
  assert.ok(accountMgmtSrc.includes('arkhe-control-btn arkhe-control-btn--icon'), 'account-management.tsx must use arkhe-control-btn arkhe-control-btn--icon');
});
