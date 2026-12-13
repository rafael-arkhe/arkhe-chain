import '@angular/compiler';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import test from 'node:test';
import {
  DEFAULT_ARKHE_DROPZONE_ARIA_LABEL,
  matchesArkheFileAccept,
} from '../dist/fesm2022/arkhe-preflight-a11y.mjs';

const pkgRoot = resolve(import.meta.dirname, '..');
const distDir = resolve(pkgRoot, 'dist');

function relativeLuminance(hex) {
  const clean = hex.replace('#', '');
  const [r, g, b] = [0, 2, 4].map((offset) => {
    const channel = parseInt(clean.slice(offset, offset + 2), 16) / 255;
    return channel <= 0.03928
      ? channel / 12.92
      : Math.pow((channel + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrastRatio(fgHex, bgHex) {
  const l1 = relativeLuminance(fgHex);
  const l2 = relativeLuminance(bgHex);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

test('matchesArkheFileAccept filters audio, json, and unsupported files', () => {
  const accept = 'audio/*,.json,application/json';
  assert.equal(matchesArkheFileAccept({ name: 'master.wav', type: 'audio/wav' }, accept), true);
  assert.equal(matchesArkheFileAccept({ name: 'track.flac', type: '' }, accept), true);
  assert.equal(matchesArkheFileAccept({ name: 'ledger.json', type: 'application/json' }, accept), true);
  assert.equal(matchesArkheFileAccept({ name: 'ledger.json', type: '' }, accept), true);
  assert.equal(matchesArkheFileAccept({ name: 'notes.txt', type: 'text/plain' }, accept), false);
  assert.equal(matchesArkheFileAccept({ name: 'image.png', type: 'image/png' }, accept), false);
  assert.equal(matchesArkheFileAccept({ name: 'anything.bin', type: '' }, '*/*'), true);
});

test('DEFAULT_ARKHE_DROPZONE_ARIA_LABEL is a non-empty Portuguese label', () => {
  assert.ok(DEFAULT_ARKHE_DROPZONE_ARIA_LABEL.trim().length > 10);
});

test('WCAG 2.2 AA contrast ratios for @arkhe/preflight-a11y token fallbacks meet 4.5:1 text and 3:1 non-text thresholds', () => {
  // Primary/success buttons and active chips: #09090b on semantic fills (>= 4.5:1)
  assert.ok(contrastRatio('#09090b', '#22d3ee') >= 4.5, 'primary button / brand chip contrast >= 4.5:1');
  assert.ok(contrastRatio('#09090b', '#2dd4bf') >= 4.5, 'success button / pass chip contrast >= 4.5:1');
  assert.ok(contrastRatio('#09090b', '#fbbf24') >= 4.5, 'warn chip contrast >= 4.5:1');
  assert.ok(contrastRatio('#09090b', '#fb7185') >= 4.5, 'fail chip contrast >= 4.5:1');

  // Non-text contrast: input border (#71717a) on bg-slate-950 (#020617) >= 3.8:1 and on bg-slate-900 (#0f172a) >= 3:1
  assert.ok(contrastRatio('#71717a', '#020617') >= 3.8, 'input border on slate-950 >= 3.8:1');
  assert.ok(contrastRatio('#71717a', '#0f172a') >= 3.0, 'input border on slate-900 >= 3:1');

  // Dropzone dashed border (#22d3ee) on bg-slate-900 (#0f172a) >= 3:1
  assert.ok(contrastRatio('#22d3ee', '#0f172a') >= 3.0, 'dropzone border on slate-900 >= 3:1');
});

test('generated TypeScript declarations expose all new accessibility primitives', () => {
  const dtsPath = resolve(distDir, 'types', 'arkhe-preflight-a11y.d.ts');
  const dts = readFileSync(dtsPath, 'utf8');

  assert.match(dts, /class ArkheFileUploadComponent/);
  assert.match(dts, /class ArkheFormFieldComponent/);
  assert.match(dts, /class ArkheIconButtonComponent/);
  assert.match(dts, /class ArkheToggleButtonDirective/);
  assert.match(dts, /class ArkheCurrentPageDirective/);
  assert.match(dts, /class ArkheStatusRegionComponent/);
  assert.match(dts, /function matchesArkheFileAccept/);
});
