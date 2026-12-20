import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const dtcgDir = join(root, 'src', 'dtcg');
const distDir = join(root, 'dist');

const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const primitives = JSON.parse(readFileSync(join(dtcgDir, 'primitives.tokens.json'), 'utf8'));
const semantic = JSON.parse(readFileSync(join(dtcgDir, 'semantic.tokens.json'), 'utf8'));
const surfacesConfig = JSON.parse(readFileSync(join(dtcgDir, 'surfaces.tokens.json'), 'utf8'));
const dashboardCraft = JSON.parse(readFileSync(join(dtcgDir, 'dashboard-craft.tokens.json'), 'utf8'));

const LITERAL_COLOR_RE = /#[0-9a-f]{3,8}\b|\brgba?\(/i;

/**
 * Flatten a DTCG token group into [dotPath, tokenNode] pairs.
 */
function flattenTokens(obj, prefix = []) {
  const entries = [];
  for (const [key, value] of Object.entries(obj)) {
    if (key.startsWith('$')) continue;
    if (value && typeof value === 'object' && '$value' in value) {
      entries.push([prefix.concat(key).join('.'), value]);
    } else if (value && typeof value === 'object') {
      entries.push(...flattenTokens(value, prefix.concat(key)));
    }
  }
  return entries;
}

const primitiveMap = new Map(flattenTokens(primitives));

/**
 * Convert a DTCG reference like `{palette.cyan.400}` or `{semantic.brand}`
 * into its corresponding CSS `var(--...)` expression.
 */
function dtcgRefToCssVar(ref) {
  const match = /^\{([a-z0-9.-]+)\}$/i.exec(ref.trim());
  if (!match) {
    throw new Error(`Token semântico deve usar referência DTCG {grupo.nome}, recebido: ${ref}`);
  }
  const path = match[1];
  if (path.startsWith('semantic.')) {
    return `var(--${path.slice('semantic.'.length)})`;
  }
  if (!primitiveMap.has(path)) {
    throw new Error(`Referência DTCG inexistente: ${ref}`);
  }
  return `var(--${path.replace(/\./g, '-')})`;
}

/**
 * Resolve a DTCG reference like `{palette.neutral.0}` to its raw Layer 1 value.
 */
function resolveDtcgPrimitive(ref) {
  const match = /^\{([a-z0-9.-]+)\}$/i.exec(ref.trim());
  if (!match) return ref;
  const node = primitiveMap.get(match[1]);
  if (!node) {
    throw new Error(`Referência DTCG primitiva inexistente: ${ref}`);
  }
  return node.$value;
}

/**
 * Validate semantic theme tokens have no literal colors and resolve cleanly.
 */
function buildSemanticDecls(themeTokens) {
  const lines = [];
  for (const [name, node] of Object.entries(themeTokens)) {
    if (name.startsWith('$')) continue;
    const raw = node.$value;
    if (LITERAL_COLOR_RE.test(raw)) {
      throw new Error(`Camada 2 não permite cor literal em ${name}: ${raw}`);
    }
    lines.push(`  --${name}: ${dtcgRefToCssVar(raw)};`);
  }
  return lines;
}

function buildTokensCss() {
  const paletteLines = [];
  for (const [group, tokens] of Object.entries(primitives.palette)) {
    for (const [key, node] of Object.entries(tokens)) {
      paletteLines.push(`  --palette-${group}-${key}: ${node.$value};`);
    }
  }
  for (const [key, node] of Object.entries(primitives.shadow)) {
    paletteLines.push(`  --palette-shadow-${key}: ${node.$value};`);
  }

  const scaleLines = [
    `  --arkhe-font-sans: ${primitives.typography['font-sans'].$value};`,
    `  --arkhe-font-display: ${primitives.typography['font-display'].$value};`,
    `  --arkhe-font-mono: ${primitives.typography['font-mono'].$value};`,
  ];
  for (const [key, node] of Object.entries(primitives.space)) {
    scaleLines.push(`  --arkhe-space-${key}: ${node.$value};`);
  }
  for (const [key, node] of Object.entries(primitives.radius)) {
    scaleLines.push(`  --arkhe-radius-${key}: ${node.$value};`);
  }
  for (const key of Object.keys(primitives.shadow)) {
    scaleLines.push(`  --arkhe-shadow-${key}: var(--palette-shadow-${key});`);
  }
  for (const [key, node] of Object.entries(primitives.layout)) {
    scaleLines.push(`  --arkhe-${key}: ${node.$value};`);
  }

  const darkSemanticLines = buildSemanticDecls(semantic.themes.dark);
  const lightSemanticLines = buildSemanticDecls(semantic.themes.light);

  const craftMotionLines = [
    `  --craft-duration-instant: ${dashboardCraft.motion.duration.instant.$value};`,
    `  --craft-duration-fast: ${dashboardCraft.motion.duration.fast.$value};`,
    `  --craft-duration-base: ${dashboardCraft.motion.duration.base.$value};`,
    `  --craft-duration-deliberate: ${dashboardCraft.motion.duration.deliberate.$value};`,
    `  --craft-ease-standard: ${dashboardCraft.motion.easing.standard.$value};`,
    `  --craft-ease-decelerate: ${dashboardCraft.motion.easing.decelerate.$value};`,
    `  --craft-ease-tactile: ${dashboardCraft.motion.easing.tactile.$value};`,
    `  --craft-numeric-variant: ${dashboardCraft.numeric.fontVariantNumeric.$value};`,
    `  --craft-skeleton-duration: ${dashboardCraft.loading.duration.$value};`,
    `  --craft-font-size-min: ${dashboardCraft.typography.minBodySize.$value};`,
    `  --craft-space-unit: ${dashboardCraft.layout.spacingUnit.$value};`,
    `  --craft-radius-none: ${dashboardCraft.layout.radius.none.$value};`,
    `  --craft-radius-control: ${dashboardCraft.layout.radius.control.$value};`,
    `  --craft-radius-panel: ${dashboardCraft.layout.radius.panel.$value};`,
  ];

  const buildCraftThemeLines = (mode) => [
    `  --craft-chart-surface: ${dashboardCraft.chart[mode].surface.$value};`,
    `  --craft-chart-border: ${dashboardCraft.chart[mode].border.$value};`,
    `  --craft-chart-gridline: ${dashboardCraft.chart[mode].gridline.$value};`,
    `  --craft-chart-axis: ${dashboardCraft.chart[mode].axis.$value};`,
    `  --craft-chart-primary: ${dashboardCraft.chart[mode].seriesPrimary.$value};`,
    `  --craft-chart-secondary: ${dashboardCraft.chart[mode].seriesSecondary.$value};`,
    `  --craft-chart-success: ${dashboardCraft.chart[mode].seriesSuccess.$value};`,
    `  --craft-chart-warning: ${dashboardCraft.chart[mode].seriesWarning.$value};`,
    `  --craft-chart-danger: ${dashboardCraft.chart[mode].seriesDanger.$value};`,
    `  --craft-skeleton-base: ${dashboardCraft.loading[mode].skeletonBase.$value};`,
    `  --craft-skeleton-highlight: ${dashboardCraft.loading[mode].skeletonHighlight.$value};`,
    `  --craft-skeleton-border: ${dashboardCraft.loading[mode].skeletonBorder.$value};`,
  ];

  const darkCraftLines = buildCraftThemeLines('dark');
  const lightCraftLines = buildCraftThemeLines('light');

  const arkheAliasLines = Object.entries(semantic.arkheAliases).map(
    ([name, value]) => `  --${name}: ${value};`,
  );

  const coreSurface = surfacesConfig.surfaces.core.tokens;
  const defaultSurfaceLines = [
    `  --surface-accent: ${dtcgRefToCssVar(coreSurface.accent)};`,
    `  --surface-accent-hover: ${dtcgRefToCssVar(coreSurface.accentHover)};`,
    `  --surface-accent-soft: ${dtcgRefToCssVar(coreSurface.accentSoft)};`,
    `  --surface-accent-border: ${dtcgRefToCssVar(coreSurface.accentBorder)};`,
    `  --surface-accent-ink: ${dtcgRefToCssVar(coreSurface.accentInk)};`,
    `  --surface-on-accent: ${dtcgRefToCssVar(coreSurface.onAccent)};`,
    `  --surface-sidebar-indicator: ${dtcgRefToCssVar(coreSurface.sidebarIndicator)};`,
    `  --surface-sidebar-badge: ${dtcgRefToCssVar(coreSurface.sidebarBadge)};`,
    `  --surface-sidebar-badge-ink: ${dtcgRefToCssVar(coreSurface.sidebarBadgeInk)};`,
  ];

  const surfaceBlocks = Object.values(surfacesConfig.surfaces).map((surface) => {
    const t = surface.tokens;
    return [
      `[data-surface="${surface.id}"] {`,
      `  --surface-accent: ${dtcgRefToCssVar(t.accent)};`,
      `  --surface-accent-hover: ${dtcgRefToCssVar(t.accentHover)};`,
      `  --surface-accent-soft: ${dtcgRefToCssVar(t.accentSoft)};`,
      `  --surface-accent-border: ${dtcgRefToCssVar(t.accentBorder)};`,
      `  --surface-accent-ink: ${dtcgRefToCssVar(t.accentInk)};`,
      `  --surface-on-accent: ${dtcgRefToCssVar(t.onAccent)};`,
      `  --surface-sidebar-indicator: ${dtcgRefToCssVar(t.sidebarIndicator)};`,
      `  --surface-sidebar-badge: ${dtcgRefToCssVar(t.sidebarBadge)};`,
      `  --surface-sidebar-badge-ink: ${dtcgRefToCssVar(t.sidebarBadgeInk)};`,
      `  --color-primary: var(--surface-accent);`,
      `  --color-accent: var(--surface-accent);`,
      `}`,
    ].join('\n');
  });

  return [
    '/* =====================================================================',
    `   @arkhe/tokens v${pkg.version} — Gerado a partir da fonte DTCG canônica`,
    '   Camada 1: primitivos (--palette-*)',
    '   Camada 2: semânticos dark-first (:root, [data-theme="dark"], [data-theme="light"])',
    '   ===================================================================== */',
    '',
    '/* CAMADA 1 — PRIMITIVOS */',
    ':root {',
    ...paletteLines,
    '}',
    '',
    '/* CAMADA 2 — SEMÂNTICOS (dark-first em :root) */',
    ':root {',
    ...darkSemanticLines,
    '',
    ...arkheAliasLines,
    '',
    ...scaleLines,
    '',
    ...craftMotionLines,
    ...darkCraftLines,
    '',
    ...defaultSurfaceLines,
    '}',
    '',
    '[data-theme="dark"] {',
    ...darkSemanticLines,
    ...darkCraftLines,
    '}',
    '',
    '/* CAMADA 2 — SEMÂNTICOS (tema claro: reatribui somente camada semântica) */',
    '[data-theme="light"] {',
    ...lightSemanticLines,
    ...lightCraftLines,
    '}',
    '',
    '@media (prefers-color-scheme: light) {',
    '  :root:not([data-theme]) {',
    ...lightSemanticLines.map((line) => `  ${line}`),
    ...lightCraftLines.map((line) => `  ${line}`),
    '  }',
    '}',
    '',
    '@media (prefers-reduced-motion: reduce) {',
    '  :root {',
    `    --craft-duration-fast: ${dashboardCraft.motion.reducedMotion.duration.$value};`,
    `    --craft-duration-base: ${dashboardCraft.motion.reducedMotion.duration.$value};`,
    `    --craft-duration-deliberate: ${dashboardCraft.motion.reducedMotion.duration.$value};`,
    `    --craft-skeleton-duration: ${dashboardCraft.motion.reducedMotion.duration.$value};`,
    '  }',
    '}',
    '',
    '/* PRESETS DE ACENTO POR SUPERFÍCIE (mantêm neutros, texto e estados idênticos) */',
    ...surfaceBlocks,
    '',
  ].join('\n');
}

function buildTailwindV4Css() {
  return [
    '/* @arkhe/tokens — Adaptador Tailwind v4 (@theme inline) */',
    '@import "./tokens.css";',
    '',
    '@theme inline {',
    '  /* superfícies */',
    '  --color-surface: var(--surface);',
    '  --color-panel: var(--panel);',
    '  --color-control: var(--control);',
    '  --color-control-strong: var(--control-strong);',
    '  --color-accent-tint-bg: var(--accent-tint-bg);',
    '  --color-accent-tint-border: var(--accent-tint-border);',
    '',
    '  /* bordas */',
    '  --color-border-default: var(--border-default);',
    '  --color-border-strong: var(--border-strong);',
    '  --color-border-control: var(--border-control);',
    '  --color-border-control-strong: var(--border-control-strong);',
    '',
    '  /* texto */',
    '  --color-fg: var(--text-primary);',
    '  --color-fg-muted: var(--text-secondary);',
    '  --color-fg-subtle: var(--text-muted);',
    '',
    '  /* acentos semânticos */',
    '  --color-brand: var(--brand);',
    '  --color-brand-strong: var(--brand-strong);',
    '  --color-on-brand: var(--on-brand);',
    '  --color-skill: var(--skill);',
    '  --color-subagent: var(--subagent);',
    '  --color-warning: var(--warning);',
    '  --color-danger: var(--danger);',
    '  --color-danger-strong: var(--danger-strong);',
    '  --color-on-danger: var(--on-danger);',
    '  --color-focus-ring: var(--focus-ring);',
    '',
    '  /* estados */',
    '  --color-status-verified-bg: var(--status-verified-bg);',
    '  --color-status-verified-fg: var(--status-verified-fg);',
    '  --color-status-partial-bg: var(--status-partial-bg);',
    '  --color-status-partial-fg: var(--status-partial-fg);',
    '  --color-status-pending-bg: var(--status-pending-bg);',
    '  --color-status-pending-fg: var(--status-pending-fg);',
    '  --color-status-error-bg: var(--status-error-bg);',
    '  --color-status-error-fg: var(--status-error-fg);',
    '',
    '  /* tipografia offline-safe */',
    `  --font-sans: ${primitives.typography['font-sans'].$value};`,
    `  --font-display: ${primitives.typography['font-display'].$value};`,
    `  --font-mono: ${primitives.typography['font-mono'].$value};`,
    '',
    '  /* raios */',
    `  --radius-control: ${primitives.radius.control.$value};`,
    `  --radius-panel: ${primitives.radius.panel.$value};`,
    '}',
    '',
  ].join('\n');
}

function buildTailwindV3Preset() {
  return `// @arkhe/tokens — Adaptador Tailwind v3 gerado a partir da fonte DTCG canônica.
// Tokens de cockpit (ck-*) preservados via variáveis CSS com escopo em .cockpit.
const ck = (name) => \`rgb(var(--ck-\${name}) / <alpha-value>)\`;

export const arkheTailwindPreset = {
  theme: {
    extend: {
      colors: {
        primary: {
          DEFAULT: 'var(--arkhe-primary)',
          container: 'var(--arkhe-primary-container)',
          dark: 'var(--arkhe-primary-hover)',
          fixed: 'var(--arkhe-primary-fixed)',
          'fixed-dim': 'var(--arkhe-primary-fixed-dim)',
          light: 'var(--arkhe-primary-fixed)',
        },
        tertiary: {
          DEFAULT: 'var(--arkhe-tertiary)',
          container: 'var(--arkhe-tertiary-container)',
          fixed: 'var(--arkhe-tertiary-fixed)',
          'fixed-dim': 'var(--arkhe-tertiary-fixed-dim)',
        },
        accent: 'var(--arkhe-focus-ring)',
        background: 'var(--arkhe-bg)',
        surface: {
          DEFAULT: 'var(--arkhe-surface)',
          lowest: 'var(--arkhe-surface-lowest)',
          low: 'var(--arkhe-surface-low)',
          container: 'var(--arkhe-surface-container)',
          high: 'var(--arkhe-surface-high)',
          highest: 'var(--arkhe-surface-highest)',
          'accent-tint': 'var(--arkhe-accent-tint)',
        },
        ink: 'var(--arkhe-on-surface)',
        'on-surface': 'var(--arkhe-on-surface)',
        'on-surface-variant': 'var(--arkhe-on-surface-variant)',
        muted: 'var(--arkhe-on-surface-variant)',
        outline: 'var(--arkhe-outline)',
        'outline-variant': 'var(--arkhe-outline-variant)',
        border: 'var(--arkhe-border)',
        error: {
          DEFAULT: 'var(--arkhe-error)',
          container: 'var(--arkhe-error-container)',
        },
        ck: {
          canvas: ck('canvas'),
          surface: ck('surface'),
          elevated: ck('elevated'),
          border: ck('border'),
          text: ck('text'),
          'text-2': ck('text-2'),
          muted: ck('muted'),
          faint: ck('faint'),
          lemma: ck('lemma'),
          refuted: ck('refuted'),
          conjecture: ck('conjecture'),
          pending: ck('pending'),
        },
      },
      fontFamily: {
        sans: ['Inter Variable', 'Inter', 'ui-sans-serif', 'system-ui', '-apple-system', 'Segoe UI', 'sans-serif'],
        display: ['Inter Variable', 'Inter', 'ui-sans-serif', 'system-ui', '-apple-system', 'Segoe UI', 'sans-serif'],
        mono: ['IBM Plex Mono', 'ui-monospace', 'SFMono-Regular', 'Consolas', 'monospace'],
        'ck-sans': ['Inter Variable', 'Inter', 'Segoe UI', 'system-ui', 'sans-serif'],
        'ck-mono': ['IBM Plex Mono', 'Cascadia Mono', 'ui-monospace', 'monospace'],
      },
      fontSize: {
        'ck-headline': ['24px', { lineHeight: '32px', letterSpacing: '-0.01em', fontWeight: '600' }],
        'ck-title': ['20px', { lineHeight: '28px', letterSpacing: '-0.01em', fontWeight: '500' }],
        'ck-body': ['14px', { lineHeight: '20px' }],
        'ck-label': ['12px', { lineHeight: '16px', letterSpacing: '0.04em', fontWeight: '500' }],
        'ck-meta': ['11px', { lineHeight: '14px', letterSpacing: '0.06em', fontWeight: '500' }],
      },
    },
  },
};

export default arkheTailwindPreset;
`;
}

function buildTailwindV3Dts() {
  return `export interface ArkheTailwindPreset {
  theme: {
    extend: {
      colors: Record<string, unknown>;
      fontFamily: Record<string, string[]>;
      fontSize: Record<string, unknown>;
    };
  };
}

export declare const arkheTailwindPreset: ArkheTailwindPreset;
export default arkheTailwindPreset;
`;
}

function buildIndexJs() {
  const lightSurfaces = Object.fromEntries(
    Object.entries(surfacesConfig.lightSurfaces).map(([k, v]) => [k, resolveDtcgPrimitive(v)]),
  );

  const surfacePalettes = Object.fromEntries(
    Object.entries(surfacesConfig.surfaces).map(([id, surface]) => {
      const resolved = {
        id: surface.id,
        name: surface.name,
        subtitle: surface.subtitle,
        href: surface.href,
        accent: resolveDtcgPrimitive(surface.tokens.accent),
        accentHover: resolveDtcgPrimitive(surface.tokens.accentHover),
        accentSoft: resolveDtcgPrimitive(surface.tokens.accentSoft),
        accentBorder: resolveDtcgPrimitive(surface.tokens.accentBorder),
        accentInk: resolveDtcgPrimitive(surface.tokens.accentInk),
        onAccent: resolveDtcgPrimitive(surface.tokens.onAccent),
        sidebarIndicator: resolveDtcgPrimitive(surface.tokens.sidebarIndicator),
        sidebarBadge: resolveDtcgPrimitive(surface.tokens.sidebarBadge),
      };
      return [id, resolved];
    }),
  );

  const resolvedThemes = {};
  for (const [themeName, tokens] of Object.entries(semantic.themes)) {
    const out = {};
    for (const [tokenName, node] of Object.entries(tokens)) {
      if (tokenName.startsWith('$')) continue;
      if (node.$value.startsWith('{semantic.')) {
        const refName = node.$value.slice('{semantic.'.length, -1);
        out[tokenName] = resolveDtcgPrimitive(tokens[refName].$value);
      } else {
        out[tokenName] = resolveDtcgPrimitive(node.$value);
      }
    }
    resolvedThemes[themeName] = out;
  }

  return `// @arkhe/tokens v${pkg.version} — Metadados ESM tipados gerados da fonte DTCG canônica.

export const TOKENS_VERSION = ${JSON.stringify(pkg.version)};

export const THEME_MODES = Object.freeze(['dark', 'light']);

export const SURFACE_IDS = Object.freeze(${JSON.stringify(Object.keys(surfacePalettes))});

export const LIGHT_SURFACES = Object.freeze(${JSON.stringify(lightSurfaces, null, 2)});

export const SURFACE_PALETTES = Object.freeze({
${Object.entries(surfacePalettes)
  .map(([id, palette]) => `  ${id}: Object.freeze(${JSON.stringify(palette, null, 4).replace(/\n/g, '\n  ')})`)
  .join(',\n')}
});

export const SURFACES = Object.freeze([
  SURFACE_PALETTES.core,
  SURFACE_PALETTES.enterprise,
  SURFACE_PALETTES.govtech,
]);

export const THEME_TOKENS = Object.freeze({
  dark: Object.freeze(${JSON.stringify(resolvedThemes.dark, null, 4).replace(/\n/g, '\n  ')}),
  light: Object.freeze(${JSON.stringify(resolvedThemes.light, null, 4).replace(/\n/g, '\n  ')}),
});

export const TYPOGRAPHY_STACKS = Object.freeze({
  sans: ${JSON.stringify(primitives.typography['font-sans'].$value)},
  display: ${JSON.stringify(primitives.typography['font-display'].$value)},
  mono: ${JSON.stringify(primitives.typography['font-mono'].$value)},
});

export const DASHBOARD_CRAFT_TOKENS = Object.freeze(${JSON.stringify(
    {
      motion: {
        duration: {
          instant: dashboardCraft.motion.duration.instant.$value,
          fast: dashboardCraft.motion.duration.fast.$value,
          base: dashboardCraft.motion.duration.base.$value,
          deliberate: dashboardCraft.motion.duration.deliberate.$value,
        },
        easing: {
          standard: dashboardCraft.motion.easing.standard.$value,
          decelerate: dashboardCraft.motion.easing.decelerate.$value,
          tactile: dashboardCraft.motion.easing.tactile.$value,
        },
        reducedMotionDuration: dashboardCraft.motion.reducedMotion.duration.$value,
      },
      chart: {
        dark: Object.fromEntries(
          Object.entries(dashboardCraft.chart.dark).map(([k, v]) => [k, v.$value]),
        ),
        light: Object.fromEntries(
          Object.entries(dashboardCraft.chart.light).map(([k, v]) => [k, v.$value]),
        ),
      },
      numeric: {
        fontVariantNumeric: dashboardCraft.numeric.fontVariantNumeric.$value,
      },
      loading: {
        states: dashboardCraft.loading.states,
        dataAttribute: dashboardCraft.loading.dataAttribute,
        ariaBusyAttribute: dashboardCraft.loading.ariaBusyAttribute,
        duration: dashboardCraft.loading.duration.$value,
      },
      budget: dashboardCraft.budget,
    },
    null,
    2,
  )});

export const SLOP_SPEC_CONTRACT = Object.freeze(${JSON.stringify(dashboardCraft.slopSpec, null, 2)});

export const SLOP_DIMENSIONS = Object.freeze(SLOP_SPEC_CONTRACT.dimensions);

export const SLOP_INVARIANTS = Object.freeze(SLOP_SPEC_CONTRACT.invariants);

export const SLOP_GATES = Object.freeze(SLOP_SPEC_CONTRACT.gates);

export const SLOP_AUDIT_REPORT_SCHEMA = Object.freeze(SLOP_SPEC_CONTRACT.auditReportSchema);

export const SLOP_REJECTION_CODES = Object.freeze({
  invariants: Object.freeze(
    Object.fromEntries(SLOP_SPEC_CONTRACT.invariants.map((inv) => [inv.id, inv.rejectionCode])),
  ),
  gates: Object.freeze(
    Object.fromEntries(SLOP_SPEC_CONTRACT.gates.map((gate) => [gate.id, gate.rejectionCode])),
  ),
});

/**
 * Resolve o identificador da superfície ativa a partir do caminho da rota.
 * @param {string} pathname
 * @returns {'core' | 'enterprise' | 'govtech'}
 */
export function resolveSurfaceFromPathname(pathname) {
  if (typeof pathname === 'string') {
    if (pathname === '/enterprise' || pathname.startsWith('/enterprise/')) return 'enterprise';
    if (pathname === '/govtech' || pathname.startsWith('/govtech/')) return 'govtech';
  }
  return 'core';
}
`;
}

function buildIndexDts() {
  return `export type ThemeMode = 'dark' | 'light';

export type SurfaceId = 'core' | 'enterprise' | 'govtech';

export interface SurfacePalette {
  readonly id: SurfaceId;
  readonly name: string;
  readonly subtitle: string;
  readonly href: string;
  readonly accent: string;
  readonly accentHover: string;
  readonly accentSoft: string;
  readonly accentBorder: string;
  readonly accentInk: string;
  readonly onAccent: string;
  readonly sidebarIndicator: string;
  readonly sidebarBadge: string;
}

export declare const TOKENS_VERSION: string;

export declare const THEME_MODES: readonly ['dark', 'light'];

export declare const SURFACE_IDS: readonly ['core', 'enterprise', 'govtech'];

export declare const LIGHT_SURFACES: Readonly<{
  white: string;
  canvas: string;
  coolGray: string;
  sidebar: string;
}>;

export declare const SURFACE_PALETTES: Readonly<Record<SurfaceId, SurfacePalette>>;

export declare const SURFACES: readonly SurfacePalette[];

export declare const THEME_TOKENS: Readonly<Record<ThemeMode, Readonly<Record<string, string>>>>;

export declare const TYPOGRAPHY_STACKS: Readonly<{
  sans: string;
  display: string;
  mono: string;
}>;

export declare const DASHBOARD_CRAFT_TOKENS: Readonly<{
  motion: Readonly<{
    duration: Readonly<Record<'instant' | 'fast' | 'base' | 'deliberate', string>>;
    easing: Readonly<Record<'standard' | 'decelerate' | 'tactile', string>>;
    reducedMotionDuration: string;
  }>;
  chart: Readonly<Record<ThemeMode, Readonly<Record<string, string>>>>;
  numeric: Readonly<{ fontVariantNumeric: string }>;
  loading: Readonly<{
    states: readonly string[];
    dataAttribute: string;
    ariaBusyAttribute: string;
    duration: string;
  }>;
  budget: Readonly<{ melodicLabMaxInitialKb: number }>;
}>;

export type SlopDimension =
  | 'tokens'
  | 'typography'
  | 'color'
  | 'layout'
  | 'motion'
  | 'a11y'
  | 'ownership'
  | 'fragmentation';

export type SlopVerdict = 'PASS' | 'FAIL_SLOP' | 'FAIL_A11Y' | 'FAIL_STRUCTURE';

export type SlopGateId =
  | 'SLOP-G0'
  | 'SLOP-G1'
  | 'SLOP-G2'
  | 'SLOP-G3'
  | 'SLOP-G4'
  | 'SLOP-G5'
  | 'SLOP-G6';

export type SlopInvariantId =
  | 'SLOP-I1' | 'SLOP-I2' | 'SLOP-I3' | 'SLOP-I4' | 'SLOP-I5' | 'SLOP-I6' | 'SLOP-I7'
  | 'SLOP-I8' | 'SLOP-I9' | 'SLOP-I10' | 'SLOP-I11' | 'SLOP-I12' | 'SLOP-I13' | 'SLOP-I14'
  | 'SLOP-I15' | 'SLOP-I16' | 'SLOP-I17' | 'SLOP-I18' | 'SLOP-I19' | 'SLOP-I20' | 'SLOP-I21'
  | 'SLOP-I22' | 'SLOP-I23' | 'SLOP-I24' | 'SLOP-I25' | 'SLOP-I26' | 'SLOP-I27' | 'SLOP-I28';

export interface SlopInvariantSpec {
  readonly id: SlopInvariantId;
  readonly dimension: SlopDimension;
  readonly gate: SlopGateId;
  readonly rejectionCode: string;
  readonly severity: 'P0' | 'P1';
  readonly weight: number;
  readonly description: string;
}

export interface SlopGateSpec {
  readonly id: SlopGateId;
  readonly name: string;
  readonly rejectionCode: string;
  readonly invariants: readonly SlopInvariantId[];
  readonly verdictOnFail: Exclude<SlopVerdict, 'PASS'>;
}

export type SlopAuditReportDimensions = Readonly<Record<SlopDimension, number>>;

export interface SlopAuditReport {
  readonly commit: string;
  readonly design_spec_hash: string;
  readonly tell_score: number;
  readonly dimensions: SlopAuditReportDimensions;
  readonly verdict: SlopVerdict;
}

export declare const SLOP_SPEC_CONTRACT: Readonly<{
  version: string;
  tellScoreMaxAllowed: number;
  dimensions: readonly SlopDimension[];
  verdicts: readonly SlopVerdict[];
  invariants: readonly SlopInvariantSpec[];
  gates: readonly SlopGateSpec[];
  auditReportSchema: Readonly<{
    format: 'yaml';
    filename: 'slop_audit_report.yaml';
    requiredFields: readonly string[];
    dimensionKeys: readonly SlopDimension[];
    verdicts: readonly SlopVerdict[];
    tellScoreRange: readonly [number, number];
  }>;
}>;

export declare const SLOP_DIMENSIONS: readonly SlopDimension[];
export declare const SLOP_INVARIANTS: readonly SlopInvariantSpec[];
export declare const SLOP_GATES: readonly SlopGateSpec[];
export declare const SLOP_AUDIT_REPORT_SCHEMA: typeof SLOP_SPEC_CONTRACT.auditReportSchema;
export declare const SLOP_REJECTION_CODES: Readonly<{
  invariants: Readonly<Record<SlopInvariantId, string>>;
  gates: Readonly<Record<SlopGateId, string>>;
}>;

export declare function resolveSurfaceFromPathname(pathname: string): SurfaceId;
`;
}

mkdirSync(distDir, { recursive: true });
writeFileSync(join(distDir, 'tokens.css'), buildTokensCss(), 'utf8');
writeFileSync(join(distDir, 'tailwind-v4.css'), buildTailwindV4Css(), 'utf8');
writeFileSync(join(distDir, 'tailwind-v3.mjs'), buildTailwindV3Preset(), 'utf8');
writeFileSync(join(distDir, 'tailwind-v3.d.ts'), buildTailwindV3Dts(), 'utf8');
writeFileSync(join(distDir, 'index.js'), buildIndexJs(), 'utf8');
writeFileSync(join(distDir, 'index.d.ts'), buildIndexDts(), 'utf8');

console.log(`@arkhe/tokens v${pkg.version}: 4 adaptadores gerados em dist/.`);
