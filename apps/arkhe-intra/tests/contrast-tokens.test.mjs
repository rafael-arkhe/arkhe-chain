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

const tokensCss = readFileFromTgz(
  join(repoRoot, 'vendor/arkhe-ui-0.1.0.tgz'),
  'package/dist/tokens.css',
);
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

test('vendored @arkhe/ui tokens.css exposes expected light-theme semantic contrast tokens', () => {
  assert.equal(resolveColor('var(--arkhe-on-surface-variant)', lightTokens), '#434655');
  assert.equal(resolveColor('var(--arkhe-surface-low)', lightTokens), '#f2f4f7');
  assert.equal(resolveColor('var(--arkhe-text-muted)', lightTokens), '#5c647a');
  assert.equal(resolveColor('var(--arkhe-surface-container)', lightTokens), '#eceef1');
  assert.equal(resolveColor('var(--arkhe-input-border)', lightTokens), '#64748b');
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

test('WCAG 2.2 SC 1.4.11: desenvolvimento selector borders meet >= 3:1 in light mode', () => {
  const runRule = developmentRules.get('.development-run');
  const pillRule = developmentRules.get('.catalog-pill');
  const layerRowRule = developmentRules.get('.development-layer-row');
  const layerRowHoverRule = developmentRules.get('.development-layer-row:hover');

  assert.ok(runRule, 'development.css must define .development-run');
  assert.ok(pillRule, 'development.css must define .catalog-pill');
  assert.ok(layerRowRule, 'development.css must define .development-layer-row');
  assert.ok(layerRowHoverRule, 'development.css must define .development-layer-row:hover');

  const surfaceLowest = resolveColor('var(--arkhe-surface-lowest)', lightTokens);
  const bg = resolveColor('var(--arkhe-bg)', lightTokens);

  const runBorder = resolveColor(extractBorderColor(runRule.get('border')), lightTokens);
  const runBg = resolveColor(runRule.get('background'), lightTokens);
  assert.equal(runBorder, '#64748b', '.development-run must use #64748b border');
  const runRatio = contrastRatio(runBorder, runBg);
  assert.ok(
    runRatio >= 3.0,
    `.development-run border (${runBorder} on ${runBg}) must be >= 3:1, got ${runRatio.toFixed(2)}:1`,
  );

  const pillBorder = resolveColor(extractBorderColor(pillRule.get('border')), lightTokens);
  const pillBg = resolveColor(pillRule.get('background'), lightTokens);
  assert.equal(pillBorder, '#64748b', '.catalog-pill must use #64748b border');
  const pillRatio = contrastRatio(pillBorder, pillBg);
  assert.ok(
    pillRatio >= 3.0,
    `.catalog-pill border (${pillBorder} on ${pillBg}) must be >= 3:1, got ${pillRatio.toFixed(2)}:1`,
  );

  const layerRowBorder = resolveColor(extractBorderColor(layerRowRule.get('border')), lightTokens);
  assert.equal(layerRowBorder, '#64748b', '.development-layer-row must use #64748b border at rest');
  const layerRowRatio = contrastRatio(layerRowBorder, surfaceLowest);
  assert.ok(
    layerRowRatio >= 3.0,
    `.development-layer-row rest border (${layerRowBorder} on ${surfaceLowest}) must be >= 3:1, got ${layerRowRatio.toFixed(2)}:1`,
  );

  const layerRowHoverBorder = resolveColor(layerRowHoverRule.get('border-color'), lightTokens);
  const layerRowHoverBg = resolveColor(layerRowHoverRule.get('background'), lightTokens);
  assert.equal(layerRowHoverBorder, '#64748b', '.development-layer-row:hover must use #64748b border-color');
  const layerRowHoverRatio = contrastRatio(layerRowHoverBorder, layerRowHoverBg || bg);
  assert.ok(
    layerRowHoverRatio >= 3.0,
    `.development-layer-row:hover border (${layerRowHoverBorder} on ${layerRowHoverBg}) must be >= 3:1, got ${layerRowHoverRatio.toFixed(2)}:1`,
  );
});

