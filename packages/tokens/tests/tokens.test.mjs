import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  LIGHT_SURFACES,
  SURFACE_IDS,
  SURFACE_PALETTES,
  SURFACES,
  THEME_MODES,
  THEME_TOKENS,
  TYPOGRAPHY_STACKS,
  resolveSurfaceFromPathname,
} from '../dist/index.js';
import arkheTailwindPreset from '../dist/tailwind-v3.mjs';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const tokensCss = readFileSync(join(root, 'dist/tokens.css'), 'utf8');
const tailwindV4Css = readFileSync(join(root, 'dist/tailwind-v4.css'), 'utf8');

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

const TEXT_MIN = 4.5;
const UI_MIN = 3.0;

const WCAG_PAIRS = [
  ['text-primary', 'surface', TEXT_MIN],
  ['text-primary', 'panel', TEXT_MIN],
  ['text-primary', 'control', TEXT_MIN],
  ['text-secondary', 'surface', TEXT_MIN],
  ['text-secondary', 'panel', TEXT_MIN],
  ['text-muted', 'panel', TEXT_MIN],
  ['text-muted', 'control', TEXT_MIN],
  ['on-brand', 'brand', TEXT_MIN],
  ['on-brand', 'brand-strong', TEXT_MIN],
  ['on-danger', 'danger', TEXT_MIN],
  ['on-danger', 'danger-strong', TEXT_MIN],
  ['brand', 'surface', TEXT_MIN],
  ['brand', 'panel', TEXT_MIN],
  ['skill', 'panel', TEXT_MIN],
  ['subagent', 'panel', TEXT_MIN],
  ['warning', 'panel', TEXT_MIN],
  ['danger', 'panel', TEXT_MIN],
  ['status-verified-fg', 'status-verified-bg', TEXT_MIN],
  ['status-partial-fg', 'status-partial-bg', TEXT_MIN],
  ['status-pending-fg', 'status-pending-bg', TEXT_MIN],
  ['status-error-fg', 'status-error-bg', TEXT_MIN],
  ['text-primary', 'accent-tint-bg', TEXT_MIN],
  ['text-secondary', 'accent-tint-bg', TEXT_MIN],
  ['brand', 'accent-tint-bg', TEXT_MIN],
  ['focus-ring', 'surface', UI_MIN],
  ['focus-ring', 'panel', UI_MIN],
  ['border-control', 'surface', UI_MIN],
  ['border-control', 'panel', UI_MIN],
  ['border-control', 'control', UI_MIN],
  ['border-control-strong', 'surface', UI_MIN],
  ['border-control-strong', 'panel', UI_MIN],
  ['border-control-strong', 'control', UI_MIN],
  ['chart-tick-text', 'surface', TEXT_MIN],
  ['chart-tick-text', 'panel', TEXT_MIN],
  ['chart-axis-stroke', 'surface', UI_MIN],
  ['chart-axis-stroke', 'panel', UI_MIN],
  ['badge-accent-fg', 'badge-accent-bg', TEXT_MIN],
  ['note-target-b-fg', 'note-target-b-bg', TEXT_MIN],
];

test('WCAG AA contrast passes for every foreground/background pair in both dark and light themes', () => {
  for (const mode of THEME_MODES) {
    const theme = THEME_TOKENS[mode];
    for (const [fg, bg, min] of WCAG_PAIRS) {
      const ratio = contrastRatio(theme[fg], theme[bg]);
      assert.ok(
        ratio >= min,
        `[${mode}] ${fg} (${theme[fg]}) on ${bg} (${theme[bg]}) contrast ${ratio.toFixed(2)}:1 < ${min}:1`,
      );
    }
  }
});

test('all surface accent presets pass WCAG AA (>= 4.5:1) on light surfaces and dark sidebar', () => {
  for (const id of SURFACE_IDS) {
    const palette = SURFACE_PALETTES[id];
    for (const [bgName, bgHex] of [
      ['white', LIGHT_SURFACES.white],
      ['canvas', LIGHT_SURFACES.canvas],
      ['coolGray', LIGHT_SURFACES.coolGray],
    ]) {
      const ratio = contrastRatio(palette.accent, bgHex);
      assert.ok(ratio >= 4.5, `Surface ${id} accent on ${bgName}: ${ratio.toFixed(2)} < 4.5`);
      const hoverRatio = contrastRatio(palette.accentHover, bgHex);
      assert.ok(hoverRatio >= 4.5, `Surface ${id} accentHover on ${bgName}: ${hoverRatio.toFixed(2)} < 4.5`);
    }

    assert.ok(contrastRatio(palette.onAccent, palette.accent) >= 4.5);
    assert.ok(contrastRatio(palette.onAccent, palette.sidebarBadge) >= 4.5);
    assert.ok(contrastRatio(palette.sidebarIndicator, LIGHT_SURFACES.sidebar) >= 4.5);
  }
});

test('tokens.css supports :root, [data-theme="dark"], [data-theme="light"], prefers-color-scheme, and [data-surface]', () => {
  assert.match(tokensCss, /:root\s*\{/);
  assert.match(tokensCss, /\[data-theme="dark"\]\s*\{/);
  assert.match(tokensCss, /\[data-theme="light"\]\s*\{/);
  assert.match(tokensCss, /@media\s*\(prefers-color-scheme:\s*light\)/);
  assert.match(tokensCss, /--accent-tint-bg:\s*var\(--palette-tint-blue-dark\);/);
  assert.match(tokensCss, /--accent-tint-bg:\s*var\(--palette-tint-blue-light\);/);
  assert.match(tokensCss, /--arkhe-accent-tint:\s*var\(--accent-tint-bg\);/);

  for (const id of SURFACE_IDS) {
    const blockMatch = tokensCss.match(new RegExp(`\\[data-surface="${id}"\\]\\s*\\{([^}]+)\\}`));
    assert.ok(blockMatch, `tokens.css missing [data-surface="${id}"]`);
    const body = blockMatch[1];
    assert.equal(body.includes('--arkhe-sidebar-width'), false);
    assert.equal(body.includes('--arkhe-bg'), false);
    assert.equal(body.includes('--surface:'), false);
  }
});

test('tailwind-v4.css bridges canonical tokens via @theme inline and offline typography', () => {
  assert.match(tailwindV4Css, /@import\s+"\.\/tokens\.css";/);
  assert.match(tailwindV4Css, /@theme inline\s*\{/);
  assert.match(tailwindV4Css, /--color-surface:\s*var\(--surface\);/);
  assert.match(tailwindV4Css, /--color-accent-tint-bg:\s*var\(--accent-tint-bg\);/);
  assert.match(tailwindV4Css, /--color-accent-tint-border:\s*var\(--accent-tint-border\);/);
  assert.match(tailwindV4Css, /--color-brand:\s*var\(--brand\);/);
  assert.match(tailwindV4Css, /--color-focus-ring:\s*var\(--focus-ring\);/);
  assert.match(tailwindV4Css, /Inter Variable/);
  assert.match(tailwindV4Css, /IBM Plex Mono/);
  assert.doesNotMatch(tailwindV4Css, /fonts\.googleapis\.com/i);
});

test('tailwind-v3 preset references CSS custom properties instead of hardcoded hex values', () => {
  const { colors, fontFamily } = arkheTailwindPreset.theme.extend;
  assert.equal(colors.primary.DEFAULT, 'var(--arkhe-primary)');
  assert.equal(colors.surface.DEFAULT, 'var(--arkhe-surface)');
  assert.equal(colors['on-surface'], 'var(--arkhe-on-surface)');
  assert.equal(colors.ck.canvas, 'rgb(var(--ck-canvas) / <alpha-value>)');
  assert.equal(fontFamily.sans[0], 'Inter Variable');
  assert.equal(fontFamily.mono[0], 'IBM Plex Mono');
});

test('typed ESM metadata exposes typography stacks and route resolution', () => {
  assert.match(TYPOGRAPHY_STACKS.sans, /Inter Variable/);
  assert.match(TYPOGRAPHY_STACKS.mono, /IBM Plex Mono/);
  assert.equal(resolveSurfaceFromPathname('/'), 'core');
  assert.equal(resolveSurfaceFromPathname('/enterprise/perfis'), 'enterprise');
  assert.equal(resolveSurfaceFromPathname('/govtech/casos'), 'govtech');
  assert.equal(SURFACES.length, 3);
});
