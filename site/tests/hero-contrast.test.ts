import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { test } from 'node:test';
import { gunzipSync } from 'node:zlib';

const siteRoot = resolve(import.meta.dirname, '..');
const repoRoot = resolve(siteRoot, '..');
const heroVisualSource = readFileSync(
  resolve(siteRoot, 'src', 'components', 'HeroVisual.tsx'),
  'utf-8',
);
const appSource = readFileSync(resolve(siteRoot, 'src', 'App.tsx'), 'utf-8');
const arkheUiTarball = resolve(repoRoot, 'vendor', 'arkhe-ui-0.1.0.tgz');

type Rgb = readonly [number, number, number];

function readFileFromTgz(tgzPath: string, targetEntry: string): string {
  const tarBuffer = gunzipSync(readFileSync(tgzPath));
  let offset = 0;

  while (offset + 512 <= tarBuffer.length) {
    const header = tarBuffer.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) {
      break;
    }

    const name = header.subarray(0, 100).toString('utf-8').replace(/\0.*$/, '');
    const sizeOctal = header.subarray(124, 136).toString('utf-8').replace(/\0.*$/, '').trim();
    const size = sizeOctal ? Number.parseInt(sizeOctal, 8) : 0;
    const dataStart = offset + 512;
    const dataEnd = dataStart + size;

    if (name === targetEntry) {
      return tarBuffer.subarray(dataStart, dataEnd).toString('utf-8');
    }

    offset = dataStart + Math.ceil(size / 512) * 512;
  }

  throw new Error(`Entry ${targetEntry} not found in ${tgzPath}`);
}

function parseDeclarations(blockBody: string): Map<string, string> {
  const tokens = new Map<string, string>();
  const cleaned = blockBody.replace(/\/\*[\s\S]*?\*\//g, '');
  for (const match of cleaned.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
    tokens.set(match[1], match[2].trim());
  }
  return tokens;
}

function extractCssBlock(css: string, selectorRegex: RegExp): string {
  const match = css.match(selectorRegex);
  assert.ok(match, `Expected CSS block matching ${selectorRegex}`);
  const start = match.index + match[0].length;
  let depth = 1;
  let index = start;

  while (index < css.length && depth > 0) {
    if (css[index] === '{') depth += 1;
    else if (css[index] === '}') depth -= 1;
    index += 1;
  }

  return css.slice(start, index - 1);
}

function resolveCssValue(raw: string, tokens: Map<string, string>, depth = 0): string {
  assert.ok(depth < 10, `Circular CSS variable reference while resolving ${raw}`);
  const varMatch = raw.trim().match(/^var\((--[a-z0-9-]+)\)$/i);
  if (!varMatch) {
    return raw.trim();
  }
  const next = tokens.get(varMatch[1]);
  assert.ok(next, `Missing CSS token ${varMatch[1]} in @arkhe/ui tokens.css`);
  return resolveCssValue(next, tokens, depth + 1);
}

function parseHexColor(hex: string): Rgb {
  const normalized = hex.trim();
  const match = normalized.match(/^#([0-9a-f]{6})$/i);
  assert.ok(match, `Expected 6-digit hex color, received: ${hex}`);
  const value = Number.parseInt(match[1], 16);
  return [(value >> 16) & 0xff, (value >> 8) & 0xff, value & 0xff];
}

function compositeOver(fg: Rgb, alpha: number, bg: Rgb): Rgb {
  return [
    fg[0] * alpha + bg[0] * (1 - alpha),
    fg[1] * alpha + bg[1] * (1 - alpha),
    fg[2] * alpha + bg[2] * (1 - alpha),
  ];
}

function relativeLuminance(rgb: Rgb): number {
  const [r, g, b] = rgb.map((channel) => {
    const s = channel / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrastRatio(a: Rgb, b: Rgb): number {
  const lumA = relativeLuminance(a);
  const lumB = relativeLuminance(b);
  const lighter = Math.max(lumA, lumB);
  const darker = Math.min(lumA, lumB);
  return (lighter + 0.05) / (darker + 0.05);
}

function loadThemeTokens(): Record<'dark' | 'light', Map<string, string>> {
  const tokensCss = readFileFromTgz(arkheUiTarball, 'package/dist/tokens.css');
  const rootPrimitives = parseDeclarations(extractCssBlock(tokensCss, /:root\s*\{/));
  const darkSemantic = parseDeclarations(
    extractCssBlock(tokensCss, /:root,\s*\[data-theme="dark"\]\s*\{/),
  );
  const lightSemantic = parseDeclarations(
    extractCssBlock(tokensCss, /\[data-theme="light"\]\s*\{/),
  );

  return {
    dark: new Map([...rootPrimitives, ...darkSemantic]),
    light: new Map([...rootPrimitives, ...darkSemantic, ...lightSemantic]),
  };
}

function resolveColorToken(value: string, tokens: Map<string, string>): Rgb {
  return parseHexColor(resolveCssValue(value, tokens));
}

test('HeroVisual.tsx uses @arkhe/ui CSS tokens instead of hardcoded dark hex colors', () => {
  assert.doesNotMatch(heroVisualSource, /#0c0f12/i);
  assert.doesNotMatch(heroVisualSource, /#141a1f/i);
  assert.doesNotMatch(
    heroVisualSource,
    /\b(?:fill|stroke|stopColor)\s*=\s*["']#[0-9a-f]{3,8}["']/i,
  );

  for (const token of [
    'var(--surface)',
    'var(--panel)',
    'var(--skill)',
    'var(--border-strong)',
    'var(--text-primary)',
    'var(--text-muted)',
  ]) {
    assert.ok(
      heroVisualSource.includes(token),
      `Expected HeroVisual.tsx to reference theme token ${token}`,
    );
  }
});

test('Hero text meets WCAG 2.2 AA (>= 4.5:1) over HeroVisual surfaces in both light and dark themes', () => {
  const themes = loadThemeTokens();

  const fadeStopMatch = heroVisualSource.match(
    /<stop\s+offset="0%"\s+stopColor="([^"]+)"\s+stopOpacity="([^"]+)"\s*\/>/,
  );
  assert.ok(fadeStopMatch, 'Expected offset="0%" stop in linearGradient#fade');
  const fadeStopColor = fadeStopMatch[1];
  const fadeStopOpacity = Number.parseFloat(fadeStopMatch[2]);
  assert.ok(
    Number.isFinite(fadeStopOpacity),
    'Expected numeric stopOpacity in linearGradient#fade',
  );

  const blockFillMatch = heroVisualSource.match(/<motion\.rect[\s\S]*?fill="([^"]+)"/);
  assert.ok(blockFillMatch, 'Expected fill attribute on chain block motion.rect');
  const blockFill = blockFillMatch[1];

  const tipFillMatch = heroVisualSource.match(/<rect[\s\S]*?x="488"[\s\S]*?fill="([^"]+)"/);
  assert.ok(tipFillMatch, 'Expected fill attribute on tip rect');
  const tipFill = tipFillMatch[1];

  const radialMatch = appSource.match(/rgba\((\d+),(\d+),(\d+),([0-9.]+)\)/);
  assert.ok(radialMatch, 'Expected hero radial glow rgba() in App.tsx');
  const radialColor: Rgb = [
    Number.parseInt(radialMatch[1], 10),
    Number.parseInt(radialMatch[2], 10),
    Number.parseInt(radialMatch[3], 10),
  ];
  const radialAlpha = Number.parseFloat(radialMatch[4]);

  const blockOpacities = [...heroVisualSource.matchAll(/opacity:\s*(0\.\d+)/g)].map((m) =>
    Number.parseFloat(m[1]),
  );
  assert.ok(blockOpacities.length >= 4, 'Expected four chain block opacity values');

  const layerOpacities = [
    { label: 'desktop (opacity-90)', alpha: 0.9 },
    { label: 'mobile (max-lg:opacity-40)', alpha: 0.4 },
  ];

  for (const themeName of ['light', 'dark'] as const) {
    const tokens = themes[themeName];
    const surface = resolveColorToken('var(--surface)', tokens);
    const textFg = resolveColorToken('var(--text-primary)', tokens);
    const textFgMuted = resolveColorToken('var(--text-secondary)', tokens);
    const fadeColor = resolveColorToken(fadeStopColor, tokens);
    const blockColor = resolveColorToken(blockFill, tokens);
    const tipColor = resolveColorToken(tipFill, tokens);

    const baseWithGlow = compositeOver(radialColor, radialAlpha, surface);

    for (const layer of layerOpacities) {
      const gradientPeak = compositeOver(fadeColor, fadeStopOpacity * layer.alpha, baseWithGlow);

      const surfaces: Array<{ name: string; color: Rgb }> = [
        { name: 'radial glow + fade gradient peak', color: gradientPeak },
        {
          name: 'tip box',
          color: compositeOver(tipColor, layer.alpha, gradientPeak),
        },
        ...blockOpacities.map((opacity, index) => ({
          name: `chain block h=${index} (opacity ${opacity})`,
          color: compositeOver(blockColor, opacity * layer.alpha, gradientPeak),
        })),
      ];

      for (const sample of surfaces) {
        const fgRatio = contrastRatio(textFg, sample.color);
        const mutedRatio = contrastRatio(textFgMuted, sample.color);

        assert.ok(
          fgRatio >= 4.5,
          `[${themeName} / ${layer.label}] text-fg contrast over ${sample.name} was ${fgRatio.toFixed(2)}:1 (< 4.5:1)`,
        );
        assert.ok(
          mutedRatio >= 4.5,
          `[${themeName} / ${layer.label}] text-fg-muted contrast over ${sample.name} was ${mutedRatio.toFixed(2)}:1 (< 4.5:1)`,
        );
      }
    }
  }
});
