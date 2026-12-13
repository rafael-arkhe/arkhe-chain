import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DARK_SURFACES,
  LIGHT_SURFACES,
  SURFACE_IDS,
  SURFACE_PALETTES,
  SURFACES,
  resolveSurfaceFromPathname,
} from '../src/index.mjs';

const root = dirname(dirname(fileURLToPath(import.meta.url)));

function relativeLuminance(hex) {
  const clean = hex.replace('#', '');
  const rgb = [0, 2, 4].map(offset => {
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

test('tokens.css exports shared light tokens and scoped data-surface accent presets only', () => {
  const css = readFileSync(join(root, 'src/tokens.css'), 'utf8');
  for (const token of [
    '--arkhe-bg',
    '--arkhe-surface',
    '--arkhe-border',
    '--arkhe-input-border',
    '--arkhe-focus-ring',
    '--arkhe-focus-halo',
    '--arkhe-font-sans',
    '--arkhe-space-md',
    '--arkhe-radius-md',
    "--surface-accent",
    "--surface-sidebar-indicator",
  ]) {
    assert.ok(css.includes(token), `tokens.css missing ${token}`);
  }
  const inputBorderMatch = css.match(/--arkhe-input-border:\s*(#[0-9a-fA-F]{6})/);
  const focusRingMatch = css.match(/--arkhe-focus-ring:\s*(#[0-9a-fA-F]{6})/);
  assert.ok(inputBorderMatch, 'tokens.css must define hex --arkhe-input-border');
  assert.ok(focusRingMatch, 'tokens.css must define hex --arkhe-focus-ring');
  for (const [bgName, bgHex] of [
    ['white', LIGHT_SURFACES.white],
    ['subtle', '#f8fafc'],
  ]) {
    const borderRatio = contrastRatio(inputBorderMatch[1], bgHex);
    assert.ok(
      borderRatio >= 3,
      `--arkhe-input-border (${inputBorderMatch[1]}) on ${bgName} (${bgHex}) has contrast ${borderRatio.toFixed(2)} < 3.0`,
    );
    const focusRatio = contrastRatio(focusRingMatch[1], bgHex);
    assert.ok(
      focusRatio >= 3,
      `--arkhe-focus-ring (${focusRingMatch[1]}) on ${bgName} (${bgHex}) has contrast ${focusRatio.toFixed(2)} < 3.0`,
    );
  }
  for (const id of SURFACE_IDS) {
    const blockMatch = css.match(new RegExp(`\\[data-surface=['"]${id}['"]\\]\\s*\\{([^}]+)\\}`));
    assert.ok(blockMatch, `tokens.css missing [data-surface="${id}"] block`);
    const body = blockMatch[1];
    assert.equal(body.includes('--arkhe-sidebar-width'), false, `surface ${id} must not alter shell geometry`);
    assert.equal(body.includes('--arkhe-bg'), false, `surface ${id} must not alter light canvas background`);
  }
});

test('dark-surface tokens pass WCAG AA text (>= 4.5:1) and focus (>= 3.0:1) contrast on dark backgrounds', () => {
  const css = readFileSync(join(root, 'src/tokens.css'), 'utf8');
  const mutedMatch = css.match(/--arkhe-dark-text-muted:\s*(#[0-9a-fA-F]{6})/);
  const subtleMatch = css.match(/--arkhe-dark-text-subtle:\s*(#[0-9a-fA-F]{6})/);
  const focusRingMatch = css.match(/--arkhe-dark-focus-ring:\s*(#[0-9a-fA-F]{6})/);

  assert.ok(mutedMatch, 'tokens.css must define hex --arkhe-dark-text-muted');
  assert.ok(subtleMatch, 'tokens.css must define hex --arkhe-dark-text-subtle');
  assert.ok(focusRingMatch, 'tokens.css must define hex --arkhe-dark-focus-ring');

  for (const [bgName, bgHex] of Object.entries(DARK_SURFACES)) {
    const mutedRatio = contrastRatio(mutedMatch[1], bgHex);
    assert.ok(
      mutedRatio >= 4.5,
      `--arkhe-dark-text-muted (${mutedMatch[1]}) on ${bgName} (${bgHex}) has contrast ${mutedRatio.toFixed(2)} < 4.5`,
    );

    const subtleRatio = contrastRatio(subtleMatch[1], bgHex);
    assert.ok(
      subtleRatio >= 4.5,
      `--arkhe-dark-text-subtle (${subtleMatch[1]}) on ${bgName} (${bgHex}) has contrast ${subtleRatio.toFixed(2)} < 4.5`,
    );

    const focusRatio = contrastRatio(focusRingMatch[1], bgHex);
    assert.ok(
      focusRatio >= 3,
      `--arkhe-dark-focus-ring (${focusRingMatch[1]}) on ${bgName} (${bgHex}) has contrast ${focusRatio.toFixed(2)} < 3.0`,
    );
  }
});

test('resolveSurfaceFromPathname maps routes cleanly and never exposes cockpit in SURFACES', () => {
  assert.equal(resolveSurfaceFromPathname('/'), 'core');
  assert.equal(resolveSurfaceFromPathname('/documentos'), 'core');
  assert.equal(resolveSurfaceFromPathname('/enterprise'), 'enterprise');
  assert.equal(resolveSurfaceFromPathname('/enterprise/perfis'), 'enterprise');
  assert.equal(resolveSurfaceFromPathname('/govtech'), 'govtech');
  assert.equal(resolveSurfaceFromPathname('/govtech/casos'), 'govtech');
  assert.equal(SURFACES.length, 3);
  assert.equal(SURFACES.some(surface => surface.href === '/cockpit'), false);
});
