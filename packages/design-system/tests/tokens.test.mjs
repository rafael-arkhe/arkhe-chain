import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DARK_SURFACES,
  LIGHT_SURFACES,
  SURFACE_IDS,
  SURFACE_PALETTES,
  SURFACES,
  resolveSurfaceFromPathname,
} from '../dist/surfaces.js';
import { arkheTailwindPreset } from '../tailwind-preset.mjs';

const require = createRequire(import.meta.url);
const root = dirname(dirname(fileURLToPath(import.meta.url)));
const rawTokensCss = readFileSync(join(root, 'styles/tokens.css'), 'utf8');
const tokensCss = rawTokensCss.replace(
  /@import\s+["'](@arkhe\/tokens\/tokens\.css)["'];/g,
  (_match, specifier) => readFileSync(require.resolve(specifier), 'utf8'),
);

function relativeLuminance(hex) {
  const clean = hex.replace('#', '');
  const rgb = [0, 2, 4].map((offset) => {
    const channel = parseInt(clean.slice(offset, offset + 2), 16) / 255;
    return channel <= 0.03928 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2];
}

function contrastRatio(hexA, hexB) {
  const l1 = relativeLuminance(hexA);
  const l2 = relativeLuminance(hexB);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

function parseBlockTokens(css, selectorPattern) {
  const stripped = css.replace(/\/\*[\s\S]*?\*\//g, '');
  const matches = [...stripped.matchAll(new RegExp(`(?:^|\\n)\\s*${selectorPattern}\\s*\\{([^}]*)\\}`, 'g'))];
  assert.ok(matches.length > 0, `tokens.css missing block matching ${selectorPattern}`);
  const tokens = {};
  for (const match of matches) {
    for (const chunk of match[1].split(';')) {
      const colon = chunk.indexOf(':');
      if (colon === -1) continue;
      const name = chunk.slice(0, colon).trim();
      const value = chunk.slice(colon + 1).trim();
      if (name.startsWith('--') && value.length > 0) tokens[name] = value;
    }
  }
  return tokens;
}

function resolveHex(tokenName, tokens, depth = 0) {
  if (depth > 10) throw new Error(`var() cycle for ${tokenName}`);
  const raw = tokens[tokenName];
  assert.ok(raw, `Missing token ${tokenName}`);
  const ref = raw.match(/^var\(\s*(--[\w-]+)\s*\)$/);
  if (ref) return resolveHex(ref[1], tokens, depth + 1);
  assert.match(raw, /^#[0-9a-fA-F]{6}$/, `Token ${tokenName} did not resolve to hex: ${raw}`);
  return raw;
}

test('all surface accent presets pass WCAG AA (>= 4.5:1) on white and light cool-gray backgrounds', () => {
  for (const id of SURFACE_IDS) {
    const palette = SURFACE_PALETTES[id];
    for (const [bgName, bgHex] of [
      ['white', LIGHT_SURFACES.white],
      ['canvas', LIGHT_SURFACES.canvas],
      ['coolGray', LIGHT_SURFACES.coolGray],
    ]) {
      const ratio = contrastRatio(palette.accent, bgHex);
      assert.ok(
        ratio >= 4.5,
        `Surface ${id} accent ${palette.accent} on ${bgName} (${bgHex}) has contrast ${ratio.toFixed(2)} < 4.5`,
      );
      const hoverRatio = contrastRatio(palette.accentHover, bgHex);
      assert.ok(
        hoverRatio >= 4.5,
        `Surface ${id} accentHover ${palette.accentHover} on ${bgName} (${bgHex}) has contrast ${hoverRatio.toFixed(2)} < 4.5`,
      );
    }

    const onAccentRatio = contrastRatio(palette.onAccent, palette.accent);
    assert.ok(
      onAccentRatio >= 4.5,
      `Surface ${id} onAccent ${palette.onAccent} on ${palette.accent} has contrast ${onAccentRatio.toFixed(2)} < 4.5`,
    );

    const badgeRatio = contrastRatio(palette.onAccent, palette.sidebarBadge);
    assert.ok(
      badgeRatio >= 4.5,
      `Surface ${id} onAccent on sidebarBadge ${palette.sidebarBadge} has contrast ${badgeRatio.toFixed(2)} < 4.5`,
    );

    const indicatorRatio = contrastRatio(palette.sidebarIndicator, LIGHT_SURFACES.sidebar);
    assert.ok(
      indicatorRatio >= 4.5,
      `Surface ${id} sidebarIndicator ${palette.sidebarIndicator} on sidebar has contrast ${indicatorRatio.toFixed(2)} < 4.5`,
    );
  }
});

test('tokens.css supports light and dark modes with WCAG AA contrast and zero remote CDN fonts', () => {
  assert.doesNotMatch(tokensCss, /https?:\/\//i, 'tokens.css must stay free of remote CDN URLs');

  const rootTokens = parseBlockTokens(tokensCss, ':root');
  const darkOverrides = parseBlockTokens(tokensCss, "\\[data-theme=['\"]dark['\"]\\]");
  const lightOverrides = parseBlockTokens(tokensCss, "\\[data-theme=['\"]light['\"]\\]");
  const dark = { ...rootTokens, ...darkOverrides };
  const light = { ...rootTokens, ...lightOverrides };

  // Resolved canonical tokens sourced from @arkhe/tokens
  assert.ok(light['--arkhe-surface'], 'light theme must define --arkhe-surface');
  assert.ok(light['--arkhe-border'], 'light theme must define --arkhe-border');

  const themes = [
    ['light', light],
    ['dark', dark],
  ];

  const textPairs = [
    ['--arkhe-on-surface', '--arkhe-bg', 4.5],
    ['--arkhe-on-surface', '--arkhe-surface', 4.5],
    ['--arkhe-on-surface-variant', '--arkhe-bg', 4.5],
    ['--arkhe-on-surface-variant', '--arkhe-surface', 4.5],
    ['--arkhe-text-muted', '--arkhe-bg', 4.5],
    ['--arkhe-primary', '--arkhe-bg', 4.5],
    ['--arkhe-primary', '--arkhe-surface', 4.5],
    ['--arkhe-on-primary', '--arkhe-primary', 4.5],
    ['--arkhe-pass', '--arkhe-pass-bg', 4.5],
    ['--arkhe-fail', '--arkhe-fail-bg', 4.5],
    ['--arkhe-inconclusive', '--arkhe-inconclusive-bg', 4.5],
    ['--arkhe-error', '--arkhe-bg', 4.5],
    ['--arkhe-warning', '--arkhe-warning-soft', 4.5],
    ['--arkhe-input-border', '--arkhe-bg', 3.0],
    ['--arkhe-input-border', '--arkhe-surface', 3.0],
    ['--arkhe-focus-ring', '--arkhe-bg', 3.0],
    ['--arkhe-focus-ring', '--arkhe-surface', 3.0],
  ];

  for (const [themeName, tokens] of themes) {
    for (const [fg, bg, min] of textPairs) {
      const fgHex = resolveHex(fg, tokens);
      const bgHex = resolveHex(bg, tokens);
      const ratio = contrastRatio(fgHex, bgHex);
      assert.ok(
        ratio >= min,
        `[${themeName}] ${fg} (${fgHex}) on ${bg} (${bgHex}) contrast ${ratio.toFixed(2)} < ${min}`,
      );
    }
  }

  for (const id of SURFACE_IDS) {
    const blockMatch = tokensCss.match(new RegExp(`\\[data-surface=['"]${id}['"]\\]\\s*\\{([^}]+)\\}`));
    assert.ok(blockMatch, `tokens.css missing [data-surface="${id}"] block`);
    const body = blockMatch[1];
    assert.equal(body.includes('--arkhe-sidebar-width'), false, `surface ${id} must not alter shell geometry`);
    assert.equal(body.includes('--arkhe-bg'), false, `surface ${id} must not alter canvas background`);
  }
});

test('tailwind-preset.mjs references CSS custom properties instead of hardcoded hex strings', () => {
  const colors = arkheTailwindPreset.theme.extend.colors;
  function assertNoHex(node, path) {
    for (const [key, value] of Object.entries(node)) {
      if (key === 'ck') continue;
      const fullPath = `${path}.${key}`;
      if (typeof value === 'string') {
        assert.match(value, /^var\(--arkhe-/, `${fullPath} must reference var(--arkhe-*), got ${value}`);
      } else if (value && typeof value === 'object') {
        assertNoHex(value, fullPath);
      }
    }
  }
  assertNoHex(colors, 'colors');
});

test('resolveSurfaceFromPathname maps routes cleanly and never exposes cockpit in SURFACES', () => {
  assert.equal(resolveSurfaceFromPathname('/'), 'core');
  assert.equal(resolveSurfaceFromPathname('/documentos'), 'core');
  assert.equal(resolveSurfaceFromPathname('/enterprise'), 'enterprise');
  assert.equal(resolveSurfaceFromPathname('/enterprise/perfis'), 'enterprise');
  assert.equal(resolveSurfaceFromPathname('/govtech'), 'govtech');
  assert.equal(resolveSurfaceFromPathname('/govtech/casos'), 'govtech');
  assert.equal(SURFACES.length, 3);
  assert.equal(SURFACES.some((surface) => surface.href === '/cockpit'), false);
});

test('shared dark-surface tokens meet WCAG 2.2 AA contrast on all Melodic Lab and Preflight backgrounds', () => {
  const rootTokens = parseBlockTokens(tokensCss, ':root');
  const mutedHex = resolveHex('--arkhe-dark-text-muted', rootTokens);
  const subtleHex = resolveHex('--arkhe-dark-text-subtle', rootTokens);
  const focusHex = resolveHex('--arkhe-dark-focus-ring', rootTokens);

  for (const [surfaceName, bgHex] of Object.entries(DARK_SURFACES)) {
    const mutedRatio = contrastRatio(mutedHex, bgHex);
    assert.ok(
      mutedRatio >= 4.5,
      `--arkhe-dark-text-muted (${mutedHex}) on ${surfaceName} (${bgHex}) contrast ${mutedRatio.toFixed(2)} < 4.5`,
    );

    const subtleRatio = contrastRatio(subtleHex, bgHex);
    assert.ok(
      subtleRatio >= 4.5,
      `--arkhe-dark-text-subtle (${subtleHex}) on ${surfaceName} (${bgHex}) contrast ${subtleRatio.toFixed(2)} < 4.5`,
    );

    const focusRatio = contrastRatio(focusHex, bgHex);
    assert.ok(
      focusRatio >= 3.0,
      `--arkhe-dark-focus-ring (${focusHex}) on ${surfaceName} (${bgHex}) contrast ${focusRatio.toFixed(2)} < 3.0`,
    );
  }
});
