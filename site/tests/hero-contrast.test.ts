import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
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
const indexCssSource = readFileSync(resolve(siteRoot, 'src', 'index.css'), 'utf-8');
const siteCatalog = JSON.parse(
  readFileSync(resolve(repoRoot, 'packages', 'i18n-pt-br', 'catalogs', 'site.pt-br.json'), 'utf-8'),
) as Record<string, string>;
const arkheUiTarball = resolve(repoRoot, 'vendor', 'arkhe-ui-0.1.0.tgz');
const canonicalTokensCssPath = resolve(repoRoot, 'packages', 'tokens', 'dist', 'tokens.css');
const primitivesTokensPath = resolve(
  repoRoot,
  'packages',
  'tokens',
  'src',
  'dtcg',
  'primitives.tokens.json',
);
const semanticTokensPath = resolve(
  repoRoot,
  'packages',
  'tokens',
  'src',
  'dtcg',
  'semantic.tokens.json',
);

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

function dtcgRefToCssVar(value: string): string {
  const paletteMatch = value.trim().match(/^\{palette\.([a-z0-9-]+)\.([a-z0-9-]+)\}$/i);
  if (paletteMatch) {
    return `var(--palette-${paletteMatch[1]}-${paletteMatch[2]})`;
  }
  const semanticMatch = value.trim().match(/^\{semantic\.([a-z0-9-]+)\}$/i);
  if (semanticMatch) {
    return `var(--${semanticMatch[1]})`;
  }
  return value.trim();
}

function loadCanonicalTokensFromDtcg(): Record<'dark' | 'light', Map<string, string>> {
  const primitivesJson = JSON.parse(readFileSync(primitivesTokensPath, 'utf-8')) as {
    palette: Record<string, Record<string, { $value: string }>>;
  };
  const semanticJson = JSON.parse(readFileSync(semanticTokensPath, 'utf-8')) as {
    themes: Record<'dark' | 'light', Record<string, { $value: string }>>;
  };

  const primitives = new Map<string, string>();
  for (const [group, entries] of Object.entries(primitivesJson.palette)) {
    for (const [key, entry] of Object.entries(entries)) {
      primitives.set(`--palette-${group}-${key}`, entry.$value);
    }
  }

  const dark = new Map<string, string>(primitives);
  for (const [name, entry] of Object.entries(semanticJson.themes.dark)) {
    dark.set(`--${name}`, dtcgRefToCssVar(entry.$value));
  }

  const light = new Map<string, string>(dark);
  for (const [name, entry] of Object.entries(semanticJson.themes.light)) {
    light.set(`--${name}`, dtcgRefToCssVar(entry.$value));
  }

  return { dark, light };
}

function loadThemeTokens(): Record<'dark' | 'light', Map<string, string>> {
  const uiTokensCss = readFileFromTgz(arkheUiTarball, 'package/dist/tokens.css');
  const uiRoot = parseDeclarations(extractCssBlock(uiTokensCss, /:root\s*\{/));
  const uiDark = parseDeclarations(extractCssBlock(uiTokensCss, /\[data-theme="dark"\]\s*\{/));
  const uiLight = parseDeclarations(extractCssBlock(uiTokensCss, /\[data-theme="light"\]\s*\{/));

  if (existsSync(canonicalTokensCssPath)) {
    const canonicalCss = readFileSync(canonicalTokensCssPath, 'utf-8');
    const rootPrimitives = parseDeclarations(extractCssBlock(canonicalCss, /:root\s*\{/));
    const darkSemantic = parseDeclarations(
      extractCssBlock(canonicalCss, /\[data-theme="dark"\]\s*\{/),
    );
    const lightSemantic = parseDeclarations(
      extractCssBlock(canonicalCss, /\[data-theme="light"\]\s*\{/),
    );

    return {
      dark: new Map([...rootPrimitives, ...darkSemantic, ...uiRoot, ...uiDark]),
      light: new Map([
        ...rootPrimitives,
        ...darkSemantic,
        ...lightSemantic,
        ...uiRoot,
        ...uiDark,
        ...uiLight,
      ]),
    };
  }

  const dtcg = loadCanonicalTokensFromDtcg();
  return {
    dark: new Map([...dtcg.dark, ...uiRoot, ...uiDark]),
    light: new Map([...dtcg.light, ...uiRoot, ...uiDark, ...uiLight]),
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

test('enforces skip-link to #main-content, >= 3:1 <details> border contrast, and :focus-visible outline in site', () => {
  // SC 2.4.1 (Bypass Blocks): skip-link antes de <header> apontando para <main id="main-content" tabIndex={-1}>
  assert.ok(
    typeof siteCatalog['a11y.skipToMain'] === 'string' &&
      siteCatalog['a11y.skipToMain'].trim().length > 0,
    'Expected non-empty pt-BR label for a11y.skipToMain in site.pt-br.json',
  );

  const headerIndex = appSource.indexOf('<header');
  assert.ok(headerIndex > 0, 'Expected <header> landmark in site/src/App.tsx');

  const skipLinkMatch = appSource.match(/<a\b[^>]*href="#main-content"[^>]*>[\s\S]*?<\/a>/);
  assert.ok(
    skipLinkMatch && skipLinkMatch.index !== undefined,
    'Expected skip-link <a href="#main-content"> in site/src/App.tsx (WCAG 2.2 SC 2.4.1)',
  );
  assert.ok(
    skipLinkMatch.index < headerIndex,
    'Expected skip-link <a href="#main-content"> to appear before <header> (WCAG 2.2 SC 2.4.1)',
  );
  assert.match(
    skipLinkMatch[0],
    /\bsr-only\b/,
    'Expected skip-link to use sr-only when unfocused',
  );
  assert.match(
    skipLinkMatch[0],
    /\bfocus:not-sr-only\b/,
    'Expected skip-link to become visible on keyboard focus via focus:not-sr-only',
  );
  assert.match(
    skipLinkMatch[0],
    /t\(['"]a11y\.skipToMain['"]\)/,
    'Expected skip-link text to resolve from a11y.skipToMain i18n key',
  );

  const mainTagMatch = appSource.match(/<main\b[^>]*>/);
  assert.ok(mainTagMatch, 'Expected <main> landmark in site/src/App.tsx');
  assert.match(
    mainTagMatch[0],
    /\bid="main-content"/,
    'Expected <main> to declare id="main-content" as skip-link target (WCAG 2.2 SC 2.4.1)',
  );
  assert.match(
    mainTagMatch[0],
    /\btabIndex=\{-1\}/,
    'Expected <main> to declare tabIndex={-1} for programmatic focus on skip-link activation',
  );

  // SC 1.4.11 (Non-text Contrast): todas as 3 tags <details> usam border-[var(--border-control)] (>= 3:1)
  const detailsTags = appSource.match(/<details\b[^>]*>/g) ?? [];
  assert.ok(
    detailsTags.length >= 3,
    `Expected at least 3 <details> controls in site/src/App.tsx, found ${detailsTags.length}`,
  );
  for (const [index, tag] of detailsTags.entries()) {
    assert.doesNotMatch(
      tag,
      /\bborder-border-strong\b/,
      `<details> #${index + 1} must not use low-contrast border-border-strong (WCAG 2.2 SC 1.4.11)`,
    );
    assert.match(
      tag,
      /\bborder-\[var\(--border-control\)\]/,
      `<details> #${index + 1} must use border-[var(--border-control)] for >= 3:1 contrast (WCAG 2.2 SC 1.4.11)`,
    );
  }

  const themes = loadThemeTokens();
  for (const themeName of ['dark', 'light'] as const) {
    const tokens = themes[themeName];
    const borderControl = resolveColorToken('var(--border-control)', tokens);
    const surface = resolveColorToken('var(--surface)', tokens);
    const ratio = contrastRatio(borderControl, surface);
    assert.ok(
      ratio >= 3.0,
      `[${themeName}] --border-control contrast over --surface was ${ratio.toFixed(2)}:1 (< 3.0:1, WCAG 2.2 SC 1.4.11)`,
    );
  }

  // SC 2.4.7 (Focus Visible): regra global em @layer base para :focus-visible com outline: 2px solid var(--brand)
  const baseLayer = extractCssBlock(indexCssSource, /@layer\s+base\s*\{/);
  const focusRuleMatch = baseLayer.match(/([^{}]*:focus-visible[^{}]*)\{([^}]*)\}/);
  assert.ok(
    focusRuleMatch,
    'Expected global :focus-visible rule inside @layer base in site/src/index.css (WCAG 2.2 SC 2.4.7)',
  );

  const selectorList = focusRuleMatch[1];
  const ruleBody = focusRuleMatch[2];
  for (const selector of [
    'a:focus-visible',
    'summary:focus-visible',
    'button:focus-visible',
    '[tabindex="-1"]:focus-visible',
  ]) {
    assert.ok(
      selectorList.includes(selector),
      `Expected ${selector} in @layer base :focus-visible rule in site/src/index.css`,
    );
  }
  assert.match(
    ruleBody,
    /outline\s*:\s*2px\s+solid\s+var\(--brand\)\s*;/,
    'Expected outline: 2px solid var(--brand); in @layer base :focus-visible rule',
  );
  assert.match(
    ruleBody,
    /outline-offset\s*:\s*2px\s*;/,
    'Expected outline-offset: 2px; in @layer base :focus-visible rule',
  );
});
