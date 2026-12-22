import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { compareWithBaseline, scanTargetSlop } from './slop-scanner.mjs';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const repoRoot = dirname(dirname(root));
const dtcgDir = join(root, 'src', 'dtcg');
const distDir = join(root, 'dist');

const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const primitivesRaw = readFileSync(join(dtcgDir, 'primitives.tokens.json'), 'utf8');
const primitives = JSON.parse(primitivesRaw);
const semantic = JSON.parse(readFileSync(join(dtcgDir, 'semantic.tokens.json'), 'utf8'));
const surfacesConfig = JSON.parse(readFileSync(join(dtcgDir, 'surfaces.tokens.json'), 'utf8'));
const dashboardCraftRaw = readFileSync(join(dtcgDir, 'dashboard-craft.tokens.json'), 'utf8');
const dashboardCraft = JSON.parse(dashboardCraftRaw);
const dashboardCraftSpecHash = createHash('sha256').update(dashboardCraftRaw, 'utf8').digest('hex');
const contractedHexList = [...new Set(
  [...(primitivesRaw + '\n' + dashboardCraftRaw).matchAll(/#[0-9a-fA-F]{3,8}\b/g)].map((m) => m[0].toLowerCase()),
)].sort();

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
    `  --radius-sm: ${dashboardCraft.layout.radius.sm.$value};`,
    `  --radius-md: ${dashboardCraft.layout.radius.md.$value};`,
    `  --radius-lg: ${dashboardCraft.layout.radius.lg.$value};`,
    `  --craft-radius-none: 0px;`,
    `  --craft-radius-control: ${dashboardCraft.layout.radius.md.$value};`,
    `  --craft-radius-panel: ${dashboardCraft.layout.radius.lg.$value};`,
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

export const SLOP_BASELINE = Object.freeze({
  commit: SLOP_SPEC_CONTRACT.slopBaseline.commit,
  timestamp: SLOP_SPEC_CONTRACT.slopBaseline.timestamp,
  counters: Object.freeze({ ...SLOP_SPEC_CONTRACT.slopBaseline.counters }),
  hard_gates_failed: Object.freeze([...SLOP_SPEC_CONTRACT.slopBaseline.hard_gates_failed]),
  score_gates_failed: Object.freeze([...SLOP_SPEC_CONTRACT.slopBaseline.score_gates_failed]),
});

export const SLOP_CONTRACTED_HEX = Object.freeze(${JSON.stringify(contractedHexList)});

export const SLOP_DESIGN_SPEC_HASH = ${JSON.stringify(dashboardCraftSpecHash)};

export const SLOP_REJECTION_CODES = Object.freeze({
  invariants: Object.freeze(
    Object.fromEntries(SLOP_SPEC_CONTRACT.invariants.map((inv) => [inv.id, inv.rejectionCode])),
  ),
  gates: Object.freeze(
    Object.fromEntries(SLOP_SPEC_CONTRACT.gates.map((gate) => [gate.id, gate.rejectionCode])),
  ),
});

export const SLOP_HARD_GATES = Object.freeze(['SLOP-G0', 'SLOP-G5']);

export const SLOP_TELL_SCORE_WEIGHTS = Object.freeze({
  'SLOP-G0': 15,
  ...Object.fromEntries(SLOP_SPEC_CONTRACT.invariants.map((inv) => [inv.id, inv.weight])),
});

const SLOP_TELL_SCORE_NOTE = 'Normalizado em [0, 100] com cap em 100: tell_score = min(100, max(0, round(total)))';

/**
 * Mede contadores determinísticos de dívida/ratchet sobre arquivos CSS de superfícies.
 */
export function measureSurfaceSlopCounters(cssFiles) {
  const contractedSet = new Set(SLOP_CONTRACTED_HEX);
  const uncontractedHexes = new Set();
  const radiiPerSurface = {};
  let hardcoded = 0;
  let micro_text = 0;
  let off_scale_spacing = 0;
  let radius_scales_max = 0;

  for (const entry of Array.isArray(cssFiles) ? cssFiles : []) {
    const name = String(entry?.name ?? 'surface');
    const src = typeof entry?.css === 'string' ? entry.css : '';
    for (const m of src.matchAll(/#[0-9a-fA-F]{3,8}\\b/g)) {
      hardcoded += 1;
      const h = m[0].toLowerCase();
      if (!contractedSet.has(h)) uncontractedHexes.add(h);
    }
    for (const m of src.matchAll(/font-size\\s*:\\s*([0-9.]+)px/gi)) {
      if (parseFloat(m[1]) < 13) micro_text += 1;
    }
    for (const m of src.matchAll(/(?:^|[;{\\s])(?:padding(?:-(?:top|right|bottom|left))?|margin(?:-(?:top|right|bottom|left))?|(?:row-|column-)?gap)\\s*:\\s*([^;{}]+)/gi)) {
      for (const px of m[1].matchAll(/\\b([0-9.]+)px\\b/gi)) {
        const n = parseFloat(px[1]);
        if (n > 0 && n % 4 !== 0) off_scale_spacing += 1;
      }
    }
    const radii = new Set();
    for (const m of src.matchAll(/border-radius\\s*:\\s*([^;{}]+)/gi)) {
      const val = m[1].trim();
      if (val === '0' || val === '0px') continue;
      for (const tok of val.split(/\\s+/)) {
        if (tok === '0' || tok === '0px') continue;
        radii.add(tok);
      }
    }
    radiiPerSurface[name] = radii.size;
    if (radii.size > radius_scales_max) radius_scales_max = radii.size;
  }

  return {
    hardcoded,
    distinct_uncontracted_hex: uncontractedHexes.size,
    micro_text,
    off_scale_spacing,
    radius_scales_max,
    uncontracted_hexes: [...uncontractedHexes].sort(),
    radii_per_surface: radiiPerSurface,
  };
}

function parseHexRgb(hex) {
  if (typeof hex !== 'string') return null;
  const clean = hex.trim().replace(/^#/, '');
  if (!/^[0-9a-fA-F]{6}$/.test(clean)) return null;
  return [
    parseInt(clean.slice(0, 2), 16),
    parseInt(clean.slice(2, 4), 16),
    parseInt(clean.slice(4, 6), 16),
  ];
}

function wcagContrastRatio(fgHex, bgHex) {
  const fg = parseHexRgb(fgHex);
  const bg = parseHexRgb(bgHex);
  if (!fg || !bg) return 0;
  const lum = (rgb) => {
    const [r, g, b] = rgb.map((c) => {
      const s = c / 255;
      return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const l1 = lum(fg);
  const l2 = lum(bg);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

function nonEmptyList(value) {
  return Array.isArray(value) && value.length > 0;
}

/**
 * Avalia deterministicamente e em modo fail-closed todos os 28 invariantes (SLOP-I1..I28)
 * e os 7 gates (SLOP-G0..G6), retornando o relatório canônico de auditoria.
 */
export function evaluateSlopGates(snapshot) {
  const dimensions = Object.fromEntries(SLOP_DIMENSIONS.map((d) => [d, 0]));
  const invariantResults = [];
  const invariantMap = new Map(SLOP_INVARIANTS.map((inv) => [inv.id, inv]));

  if (!snapshot || typeof snapshot !== 'object') {
    const gates = SLOP_GATES.map((g) => ({
      id: g.id,
      name: g.name,
      passed: false,
      rejectionCode: g.rejectionCode,
      failedInvariants: [...g.invariants],
    }));
    return {
      report: {
        commit: 'unknown',
        design_spec_hash: SLOP_DESIGN_SPEC_HASH,
        tell_score: 100,
        type_scale_ok: false,
        type_scale_failure_reason: 'Regra SLOP-I6 (typography.modularScalePx): snapshot ausente ou inválido (fail-closed)',
        tell_score_formula: {
          weights: { ...SLOP_TELL_SCORE_WEIGHTS },
          computation: 'SLOP-G0(15) + fail-closed(100) = 115 → min(100, 115) = 100',
          total: 115,
          tell_score: 100,
          note: SLOP_TELL_SCORE_NOTE,
        },
        dimensions,
        verdict: 'FAIL_SLOP',
      },
      gates,
      invariants: SLOP_INVARIANTS.map((inv) => ({
        id: inv.id,
        dimension: inv.dimension,
        gate: inv.gate,
        passed: false,
        rejectionCode: inv.rejectionCode,
        evidence: ['snapshot ausente ou inválido (fail-closed)'],
      })),
    };
  }

  const recordInvariant = (id, passed, evidence = []) => {
    const spec = invariantMap.get(id);
    if (!passed) {
      dimensions[spec.dimension] += 1;
    }
    const res = {
      id: spec.id,
      dimension: spec.dimension,
      gate: spec.gate,
      passed: Boolean(passed),
      rejectionCode: passed ? null : spec.rejectionCode,
      evidence: passed ? [] : (evidence.length > 0 ? evidence : [spec.description]),
    };
    invariantResults.push(res);
    return res;
  };

  // SLOP-G0: Build & tokens (fail-closed)
  const build = snapshot.build ?? {};
  const requiredVars = Array.isArray(build.requiredCssVars) ? build.requiredCssVars : [];
  const missingBuildVars = typeof build.tokensCss === 'string'
    ? requiredVars.filter((v) => !build.tokensCss.includes(v))
    : requiredVars;
  const g0Passed = build.tokensCssPresent === true && build.tokensDistPresent === true && missingBuildVars.length === 0;

  // D1 — Tokens (SLOP-I1..I3)
  const tok = snapshot.tokens ?? {};
  recordInvariant('SLOP-I1', !nonEmptyList(tok.hardcodedViolations), tok.hardcodedViolations ?? []);
  recordInvariant('SLOP-I2', tok.contractDrift !== true, ['Drift detectado entre contrato DTCG e dist/tokens.css']);
  recordInvariant('SLOP-I3', !nonEmptyList(tok.removedBaselineTokens), tok.removedBaselineTokens ?? []);

  // D2 — Tipografia (SLOP-I4..I7)
  const typ = snapshot.typography ?? {};
  const minBodyOk = typeof typ.minBodyFontPx === 'number' && typ.minBodyFontPx >= 13;
  recordInvariant('SLOP-I4', minBodyOk, ['minBodyFontPx=' + String(typ.minBodyFontPx) + ' < 13px']);
  recordInvariant('SLOP-I5', !nonEmptyList(typ.dimBodyMatches), typ.dimBodyMatches ?? []);
  const scaleStepsOk = typeof typ.typeScaleSteps === 'number' && typ.typeScaleSteps >= 4 && typ.typeScaleSteps <= 6;
  const typeScaleDivergences = Array.isArray(typ.typeScaleDivergences) ? typ.typeScaleDivergences : [];
  const typeScaleOk = scaleStepsOk && typeScaleDivergences.length === 0 && typ.typeScaleOk !== false;
  let typeScaleFailureReason = null;
  if (!typeScaleOk) {
    if (typeof typ.typeScaleFailureReason === 'string' && typ.typeScaleFailureReason.trim().length > 0) {
      typeScaleFailureReason = typ.typeScaleFailureReason.trim();
    } else if (typeScaleDivergences.length > 0) {
      typeScaleFailureReason = typeScaleDivergences
        .map((d) =>
          typeof d === 'string'
            ? d
            : String(d.component ?? 'componente') + ' (' + String(d.rule ?? 'SLOP-I6') + '): ' + String(d.detail ?? 'divergência da escala tipográfica'),
        )
        .join('; ');
    } else {
      const source = typeof typ.typeScaleSource === 'string' && typ.typeScaleSource.trim().length > 0
        ? typ.typeScaleSource.trim()
        : 'contrato tipográfico';
      typeScaleFailureReason = 'Regra SLOP-I6 (typography.modularScalePx) em ' + source + ': typeScaleSteps=' + String(typ.typeScaleSteps) + ' fora da faixa contratada [4, 6]';
    }
  }
  recordInvariant('SLOP-I6', typeScaleOk, typeScaleFailureReason ? [typeScaleFailureReason] : []);
  recordInvariant('SLOP-I7', !nonEmptyList(typ.gradientHeadingMatches), typ.gradientHeadingMatches ?? []);

  // D3 — Cor (SLOP-I8..I11)
  const col = snapshot.color ?? {};
  recordInvariant('SLOP-I8', !nonEmptyList(col.defaultPaletteBrandMatches), col.defaultPaletteBrandMatches ?? []);
  recordInvariant('SLOP-I9', !nonEmptyList(col.unjustifiedAiColors), col.unjustifiedAiColors ?? []);
  const contrastPairs = Array.isArray(col.contrastPairs) ? col.contrastPairs : [];
  const contrastFailures = [];
  if (contrastPairs.length === 0) {
    contrastFailures.push('Nenhum par de contraste WCAG fornecido (fail-closed)');
  } else {
    for (const pair of contrastPairs) {
      const ratio = wcagContrastRatio(pair.fg, pair.bg);
      const min = typeof pair.minRatio === 'number' ? pair.minRatio : 4.5;
      if (ratio < min) {
        const pairLabel = pair.label ?? (String(pair.fg) + '/' + String(pair.bg));
        contrastFailures.push(pairLabel + ': ' + ratio.toFixed(2) + ':1 < ' + String(min) + ':1');
      }
    }
  }
  recordInvariant('SLOP-I10', contrastFailures.length === 0, contrastFailures);
  const darkSlopFailures = [];
  if (nonEmptyList(col.pureBlackGlowMatches)) darkSlopFailures.push(...col.pureBlackGlowMatches);
  if (col.hasThemeToggle !== true) darkSlopFailures.push('Toggle de tema dark/light ausente');
  recordInvariant('SLOP-I11', darkSlopFailures.length === 0, darkSlopFailures);

  // D4 — Layout e forma (SLOP-I12..I15)
  const lay = snapshot.layout ?? {};
  const shapeFailures = [];
  const radiusMap = lay.radiusScalesPerSurface && typeof lay.radiusScalesPerSurface === 'object'
    ? Object.entries(lay.radiusScalesPerSurface)
    : [];
  if (radiusMap.length === 0) {
    shapeFailures.push('Escalas de border-radius por superfície não informadas (fail-closed)');
  } else {
    for (const [surface, count] of radiusMap) {
      if (typeof count !== 'number' || count > 3) {
        shapeFailures.push(surface + ': ' + String(count) + ' escalas de raio (> 3)');
      }
    }
  }
  recordInvariant('SLOP-I12', shapeFailures.length === 0, shapeFailures);
  recordInvariant(
    'SLOP-I13',
    !nonEmptyList(lay.offScaleSpacings),
    (lay.offScaleSpacings ?? []).map((v) => 'Espaçamento fora da escala 8-pt: ' + String(v) + 'px'),
  );
  recordInvariant('SLOP-I14', !nonEmptyList(lay.nestedCardMatches), lay.nestedCardMatches ?? []);
  const skeletonFailures = [];
  if (nonEmptyList(lay.boilerplateSkeletonMatches)) skeletonFailures.push(...lay.boilerplateSkeletonMatches);
  if (lay.hasStructuredLoading !== true) skeletonFailures.push('Contrato data-loading-state/aria-busy ausente');
  recordInvariant('SLOP-I15', skeletonFailures.length === 0, skeletonFailures);

  // D5 — Movimento (SLOP-I16..I19)
  const mot = snapshot.motion ?? {};
  recordInvariant('SLOP-I16', !nonEmptyList(mot.unjustifiedMotionMatches), mot.unjustifiedMotionMatches ?? []);
  recordInvariant('SLOP-I17', !nonEmptyList(mot.inconsistentMotionMatches), mot.inconsistentMotionMatches ?? []);
  recordInvariant(
    'SLOP-I18',
    mot.reducedMotionCollapsesTo0ms === true,
    ['prefers-reduced-motion: reduce não colapsa durações para 0ms'],
  );
  const allowedProps = new Set(SLOP_SPEC_CONTRACT.policy.allowedAnimatedProperties);
  const badAnimProps = (Array.isArray(mot.layoutAnimationProperties) ? mot.layoutAnimationProperties : [])
    .filter((p) => !allowedProps.has(String(p).trim().toLowerCase()));
  recordInvariant(
    'SLOP-I19',
    badAnimProps.length === 0,
    badAnimProps.map((p) => 'Propriedade animada fora de transform/opacity: ' + String(p)),
  );

  // D6 — Acessibilidade (SLOP-I20..I23)
  const a11y = snapshot.a11y ?? {};
  recordInvariant('SLOP-I20', !nonEmptyList(a11y.interactiveDivMatches), a11y.interactiveDivMatches ?? []);
  recordInvariant('SLOP-I21', !nonEmptyList(a11y.headingSkips), a11y.headingSkips ?? []);
  recordInvariant('SLOP-I22', !nonEmptyList(a11y.unlabeledInputs), a11y.unlabeledInputs ?? []);
  recordInvariant('SLOP-I23', !nonEmptyList(a11y.missingAriaStates), a11y.missingAriaStates ?? []);

  // D7 — Propriedade e governança (SLOP-I24..I26)
  const own = snapshot.ownership ?? {};
  const registry = SLOP_SPEC_CONTRACT.policy.ownershipRegistry;
  const surfaces = Array.isArray(own.surfaces) ? own.surfaces : [];
  const unowned = surfaces.length === 0
    ? ['Nenhuma superfície registrada no snapshot (fail-closed)']
    : surfaces.filter((s) => !Object.prototype.hasOwnProperty.call(registry, s));
  recordInvariant('SLOP-I24', unowned.length === 0, unowned);
  recordInvariant('SLOP-I25', !nonEmptyList(own.inventedProps), own.inventedProps ?? []);
  recordInvariant('SLOP-I26', !nonEmptyList(own.duplicatedPatterns), own.duplicatedPatterns ?? []);

  // D8 — Fragmentação e detecção (SLOP-I27..I28)
  const frag = snapshot.fragmentation ?? {};
  recordInvariant('SLOP-I27', !nonEmptyList(frag.competingLibraries), frag.competingLibraries ?? []);

  const formulaTerms = [];
  let rawScore = 0;
  if (!g0Passed) {
    rawScore += SLOP_TELL_SCORE_WEIGHTS['SLOP-G0'];
    formulaTerms.push({ id: 'SLOP-G0', weight: SLOP_TELL_SCORE_WEIGHTS['SLOP-G0'] });
  }
  for (const res of invariantResults) {
    if (!res.passed) {
      const w = invariantMap.get(res.id).weight;
      rawScore += w;
      formulaTerms.push({ id: res.id, weight: w });
    }
  }
  const tellScore = Math.max(0, Math.min(100, Math.round(rawScore)));
  const maxAllowed = typeof frag.tellScoreMaxAllowed === 'number'
    ? frag.tellScoreMaxAllowed
    : SLOP_SPEC_CONTRACT.tellScoreMaxAllowed;
  recordInvariant('SLOP-I28', tellScore <= maxAllowed, ['tell_score=' + String(tellScore) + ' > limiar ' + String(maxAllowed)]);

  const formulaComputation = formulaTerms.length === 0
    ? '0 (nenhuma violação)'
    : formulaTerms.map((t) => t.id + '(' + String(t.weight) + ')').join(' + ') +
      ' = ' + String(rawScore) + ' → min(100, ' + String(rawScore) + ') = ' + String(tellScore);

  const tellScoreFormula = {
    weights: { ...SLOP_TELL_SCORE_WEIGHTS },
    computation: formulaComputation,
    total: rawScore,
    tell_score: tellScore,
    note: SLOP_TELL_SCORE_NOTE,
  };

  const resultById = new Map(invariantResults.map((r) => [r.id, r]));
  const gates = SLOP_GATES.map((gateSpec) => {
    if (gateSpec.id === 'SLOP-G0') {
      return {
        id: gateSpec.id,
        name: gateSpec.name,
        passed: g0Passed,
        rejectionCode: g0Passed ? null : gateSpec.rejectionCode,
        failedInvariants: g0Passed ? [] : ['SLOP-G0'],
      };
    }
    const failedInvs = gateSpec.invariants.filter((invId) => !resultById.get(invId)?.passed);
    const passed = failedInvs.length === 0;
    return {
      id: gateSpec.id,
      name: gateSpec.name,
      passed,
      rejectionCode: passed ? null : gateSpec.rejectionCode,
      failedInvariants: failedInvs,
    };
  });

  const gateById = new Map(gates.map((g) => [g.id, g]));
  let verdict = 'PASS';
  if (!gateById.get('SLOP-G5').passed) {
    verdict = 'FAIL_A11Y';
  } else if (!gateById.get('SLOP-G3').passed) {
    verdict = 'FAIL_STRUCTURE';
  } else if (gates.some((g) => !g.passed)) {
    verdict = 'FAIL_SLOP';
  }

  const report = {
    commit: typeof snapshot.commit === 'string' && snapshot.commit.trim().length > 0 ? snapshot.commit.trim() : 'HEAD',
    design_spec_hash: typeof snapshot.designSpecHash === 'string' && /^[0-9a-f]{64}$/i.test(snapshot.designSpecHash)
      ? snapshot.designSpecHash.toLowerCase()
      : SLOP_DESIGN_SPEC_HASH,
    tell_score: tellScore,
    type_scale_ok: typeScaleOk,
    ...(typeScaleOk ? {} : { type_scale_failure_reason: typeScaleFailureReason }),
    tell_score_formula: tellScoreFormula,
    dimensions,
    verdict,
  };

  return { report, gates, invariants: invariantResults };
}

/**
 * Avalia modo ratchet (padrão: falha apenas em net-new violations current > baseline
 * ou regressão de hard gate) e modo --strict (release branches: falha se tell_score > 25
 * ou hard gate falho).
 */
export function evaluateSlopRatchet(evaluation, options = {}) {
  const mode = options?.strict === true || options?.mode === 'strict' ? 'strict' : 'ratchet';
  const baseline = options?.baseline ?? SLOP_BASELINE;
  const current = options?.counters ?? baseline.counters;
  const counterKeys = [
    'hardcoded',
    'distinct_uncontracted_hex',
    'micro_text',
    'off_scale_spacing',
    'radius_scales_max',
  ];

  const hardGateSet = new Set(SLOP_HARD_GATES);
  const gates = Array.isArray(evaluation?.gates) ? evaluation.gates : [];
  const hardGatesFailed = gates.filter((g) => !g.passed && hardGateSet.has(g.id)).map((g) => g.id);
  const scoreGatesFailed = gates.filter((g) => !g.passed && !hardGateSet.has(g.id)).map((g) => g.id);
  const baselineHardSet = new Set(baseline?.hard_gates_failed ?? []);
  const hardGateRegressions = hardGatesFailed.filter((id) => !baselineHardSet.has(id));

  const netNewViolations = [];
  for (const key of counterKeys) {
    const baseVal = Number(baseline?.counters?.[key] ?? 0);
    const curVal = Number(current?.[key] ?? 0);
    if (curVal > baseVal) {
      netNewViolations.push({
        counter: key,
        baseline: baseVal,
        current: curVal,
        delta: curVal - baseVal,
      });
    }
  }

  const maxAllowed = typeof options?.tellScoreMaxAllowed === 'number'
    ? options.tellScoreMaxAllowed
    : SLOP_SPEC_CONTRACT.tellScoreMaxAllowed;
  const tellScore = Number(evaluation?.report?.tell_score ?? 100);
  const reasons = [];

  if (mode === 'strict') {
    if (tellScore > maxAllowed) {
      reasons.push('Modo --strict rejeitou tell_score=' + String(tellScore) + ' > ' + String(maxAllowed));
    }
    if (hardGatesFailed.length > 0) {
      reasons.push('Modo --strict rejeitou hard gate(s) falho(s): ' + hardGatesFailed.join(', '));
    }
  } else {
    for (const v of netNewViolations) {
      reasons.push(
        'Regressão net-new em ' + v.counter + ': current=' + String(v.current) + ' > baseline=' + String(v.baseline) + ' (+' + String(v.delta) + ')',
      );
    }
    if (hardGateRegressions.length > 0) {
      reasons.push('Regressão de hard gate: ' + hardGateRegressions.join(', '));
    }
  }

  const passed = reasons.length === 0;
  const verdict = passed
    ? 'PASS'
    : (hardGatesFailed.includes('SLOP-G5') ? 'FAIL_A11Y' : 'FAIL_SLOP');

  return {
    mode,
    passed,
    verdict,
    baseline,
    current,
    netNewViolations,
    hardGatesFailed,
    hardGateRegressions,
    scoreGatesFailed,
    reasons,
  };
}

/**
 * Serializa deterministicamente o relatório no formato slop_audit_report.yaml.
 */
export function serializeSlopAuditReportYaml(report) {
  const validated = validateSlopAuditReport(report);
  const lines = [
    'commit: ' + JSON.stringify(validated.commit),
    'design_spec_hash: ' + JSON.stringify(validated.design_spec_hash),
    'tell_score: ' + String(validated.tell_score),
    'type_scale_ok: ' + String(validated.type_scale_ok),
    ...(validated.type_scale_ok ? [] : ['type_scale_failure_reason: ' + JSON.stringify(validated.type_scale_failure_reason)]),
    'tell_score_formula:',
    '  weights:',
    ...Object.entries(validated.tell_score_formula.weights).map(
      ([k, v]) => '    ' + k + ': ' + String(v),
    ),
    '  computation: ' + JSON.stringify(validated.tell_score_formula.computation),
    '  total: ' + String(validated.tell_score_formula.total),
    '  tell_score: ' + String(validated.tell_score_formula.tell_score),
    '  note: ' + JSON.stringify(validated.tell_score_formula.note),
    'dimensions:',
    ...SLOP_DIMENSIONS.map((dim) => '  ' + dim + ': ' + String(validated.dimensions[dim])),
    'verdict: ' + validated.verdict,
    '',
  ];
  return lines.join('\\n');
}

/**
 * Faz parsing determinístico do artefato slop_audit_report.yaml.
 */
export function parseSlopAuditReportYaml(yamlText) {
  if (typeof yamlText !== 'string' || yamlText.trim().length === 0) {
    throw new Error('slop_audit_report.yaml vazio ou inválido');
  }
  const out = { dimensions: {} };
  let section = null;
  let subSection = null;
  const parseScalar = (rawVal) => {
    const trimmed = rawVal.trim();
    if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
      return JSON.parse(trimmed);
    }
    if (trimmed.startsWith("'") && trimmed.endsWith("'")) {
      return trimmed.slice(1, -1);
    }
    return trimmed;
  };

  for (const rawLine of yamlText.split(/\\r?\\n/)) {
    if (rawLine.trim().length === 0 || /^\\s*#/.test(rawLine)) continue;

    if (/^dimensions:\\s*$/.test(rawLine)) {
      section = 'dimensions';
      subSection = null;
      continue;
    }
    if (/^tell_score_formula:\\s*$/.test(rawLine)) {
      section = 'tell_score_formula';
      subSection = null;
      out.tell_score_formula = { weights: {} };
      continue;
    }
    if (section === 'tell_score_formula' && /^  weights:\\s*$/.test(rawLine)) {
      subSection = 'weights';
      continue;
    }
    if (section === 'tell_score_formula' && subSection === 'weights' && /^    ([A-Za-z0-9_-]+):\\s*(.+)\\s*$/.test(rawLine)) {
      const [, key, val] = /^    ([A-Za-z0-9_-]+):\\s*(.+)\\s*$/.exec(rawLine);
      out.tell_score_formula.weights[key] = Number(val.trim());
      continue;
    }
    if (section === 'tell_score_formula' && /^  ([a-z0-9_]+):\\s*(.+)\\s*$/.test(rawLine)) {
      subSection = null;
      const [, key, rawVal] = /^  ([a-z0-9_]+):\\s*(.+)\\s*$/.exec(rawLine);
      if (key === 'total' || key === 'tell_score') {
        out.tell_score_formula[key] = Number(rawVal.trim());
      } else {
        out.tell_score_formula[key] = parseScalar(rawVal);
      }
      continue;
    }
    if (section === 'dimensions' && /^  ([a-z0-9_]+):\\s*(.+)\\s*$/.test(rawLine)) {
      const [, key, val] = /^  ([a-z0-9_]+):\\s*(.+)\\s*$/.exec(rawLine);
      out.dimensions[key] = Number(val.trim());
      continue;
    }

    section = null;
    subSection = null;
    const match = /^([a-z0-9_]+):\\s*(.+)\\s*$/.exec(rawLine);
    if (!match) {
      throw new Error('Linha YAML inválida em slop_audit_report.yaml: ' + rawLine);
    }
    const [, key, rawVal] = match;
    if (key === 'tell_score') {
      out[key] = Number(rawVal.trim());
    } else if (key === 'type_scale_ok') {
      const v = rawVal.trim();
      out[key] = v === 'true' ? true : (v === 'false' ? false : v);
    } else {
      out[key] = parseScalar(rawVal);
    }
  }
  return out;
}

/**
 * Valida em modo fail-closed o schema completo de slop_audit_report.yaml.
 */
export function validateSlopAuditReport(reportOrYaml) {
  const report = typeof reportOrYaml === 'string'
    ? parseSlopAuditReportYaml(reportOrYaml)
    : reportOrYaml;
  if (!report || typeof report !== 'object') {
    throw new Error('Relatório slop_audit_report.yaml ausente');
  }
  if (typeof report.commit !== 'string' || report.commit.trim().length === 0) {
    throw new Error('Campo obrigatório inválido: commit');
  }
  if (typeof report.design_spec_hash !== 'string' || !/^[0-9a-f]{64}$/i.test(report.design_spec_hash)) {
    throw new Error('Campo obrigatório inválido: design_spec_hash (esperado SHA-256 hex de 64 caracteres)');
  }
  if (!Number.isInteger(report.tell_score) || report.tell_score < 0 || report.tell_score > 100) {
    throw new Error('Campo obrigatório inválido: tell_score=' + String(report.tell_score) + ' (esperado inteiro 0..100)');
  }
  if (typeof report.type_scale_ok !== 'boolean') {
    throw new Error('Campo obrigatório inválido: type_scale_ok (esperado booleano)');
  }
  if (
    report.type_scale_ok === false &&
    (typeof report.type_scale_failure_reason !== 'string' || report.type_scale_failure_reason.trim().length === 0)
  ) {
    throw new Error('Campo obrigatório ausente: type_scale_failure_reason é obrigatório quando type_scale_ok=false');
  }
  const formula = report.tell_score_formula;
  if (!formula || typeof formula !== 'object') {
    throw new Error('Campo obrigatório inválido: tell_score_formula');
  }
  if (!formula.weights || typeof formula.weights !== 'object' || Object.keys(formula.weights).length === 0) {
    throw new Error('Campo obrigatório inválido: tell_score_formula.weights');
  }
  if (typeof formula.computation !== 'string' || formula.computation.trim().length === 0) {
    throw new Error('Campo obrigatório inválido: tell_score_formula.computation');
  }
  if (typeof formula.total !== 'number' || !Number.isFinite(formula.total) || formula.total < 0) {
    throw new Error('Campo obrigatório inválido: tell_score_formula.total');
  }
  const expectedCapped = Math.max(0, Math.min(100, Math.round(formula.total)));
  if (formula.tell_score !== report.tell_score || formula.tell_score !== expectedCapped) {
    throw new Error('tell_score_formula inconsistente com tell_score normalizado em [0, 100]');
  }
  if (typeof formula.note !== 'string' || formula.note.trim().length === 0) {
    throw new Error('Campo obrigatório inválido: tell_score_formula.note');
  }
  if (!report.dimensions || typeof report.dimensions !== 'object') {
    throw new Error('Campo obrigatório inválido: dimensions');
  }
  for (const dim of SLOP_DIMENSIONS) {
    const val = report.dimensions[dim];
    if (!Number.isInteger(val) || val < 0) {
      throw new Error('Contador de dimensão inválido em dimensions.' + dim + ': ' + String(val));
    }
  }
  if (!SLOP_AUDIT_REPORT_SCHEMA.verdicts.includes(report.verdict)) {
    throw new Error('Veredito inválido em slop_audit_report.yaml: ' + String(report.verdict));
  }
  if (
    report.verdict === 'PASS' &&
    (report.tell_score > SLOP_SPEC_CONTRACT.tellScoreMaxAllowed ||
      report.dimensions.a11y > 0 ||
      report.dimensions.layout > 0)
  ) {
    throw new Error('Relatório inconsistente: verdict=PASS com violações bloqueantes ou tell_score acima do limiar');
  }
  return report;
}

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

export interface SlopTellScoreFormula {
  readonly weights: Readonly<Record<string, number>>;
  readonly computation: string;
  readonly total: number;
  readonly tell_score: number;
  readonly note: string;
}

export interface SlopCounters {
  readonly hardcoded: number;
  readonly distinct_uncontracted_hex: number;
  readonly micro_text: number;
  readonly off_scale_spacing: number;
  readonly radius_scales_max: number;
}

export interface SlopBaseline {
  readonly commit: string;
  readonly timestamp: string;
  readonly counters: SlopCounters;
  readonly hard_gates_failed: readonly SlopGateId[];
  readonly score_gates_failed: readonly SlopGateId[];
}

export interface SlopAuditReport {
  readonly commit: string;
  readonly design_spec_hash: string;
  readonly tell_score: number;
  readonly type_scale_ok: boolean;
  readonly type_scale_failure_reason?: string;
  readonly tell_score_formula: SlopTellScoreFormula;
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
export declare const SLOP_BASELINE: SlopBaseline;
export declare const SLOP_CONTRACTED_HEX: readonly string[];
export declare const SLOP_HARD_GATES: readonly SlopGateId[];
export declare const SLOP_TELL_SCORE_WEIGHTS: Readonly<Record<string, number>>;
export declare const SLOP_DESIGN_SPEC_HASH: string;
export declare const SLOP_REJECTION_CODES: Readonly<{
  invariants: Readonly<Record<SlopInvariantId, string>>;
  gates: Readonly<Record<SlopGateId, string>>;
}>;

export interface SlopInvariantResult {
  readonly id: SlopInvariantId;
  readonly dimension: SlopDimension;
  readonly gate: SlopGateId;
  readonly passed: boolean;
  readonly rejectionCode: string | null;
  readonly evidence: readonly string[];
}

export interface SlopGateResult {
  readonly id: SlopGateId;
  readonly name: string;
  readonly passed: boolean;
  readonly rejectionCode: string | null;
  readonly failedInvariants: readonly string[];
}

export interface SlopEvaluationOutput {
  readonly report: SlopAuditReport;
  readonly gates: readonly SlopGateResult[];
  readonly invariants: readonly SlopInvariantResult[];
}

export interface SlopRatchetViolation {
  readonly counter: keyof SlopCounters;
  readonly baseline: number;
  readonly current: number;
  readonly delta: number;
}

export interface SlopRatchetOptions {
  readonly mode?: 'ratchet' | 'strict';
  readonly strict?: boolean;
  readonly baseline?: SlopBaseline;
  readonly counters?: SlopCounters;
  readonly tellScoreMaxAllowed?: number;
}

export interface SlopRatchetResult {
  readonly mode: 'ratchet' | 'strict';
  readonly passed: boolean;
  readonly verdict: SlopVerdict;
  readonly baseline: SlopBaseline;
  readonly current: SlopCounters;
  readonly netNewViolations: readonly SlopRatchetViolation[];
  readonly hardGatesFailed: readonly SlopGateId[];
  readonly hardGateRegressions: readonly SlopGateId[];
  readonly scoreGatesFailed: readonly SlopGateId[];
  readonly reasons: readonly string[];
}

export declare function measureSurfaceSlopCounters(
  cssFiles: readonly { name: string; css: string }[],
): SlopCounters & {
  readonly uncontracted_hexes: readonly string[];
  readonly radii_per_surface: Readonly<Record<string, number>>;
};
export declare function evaluateSlopGates(snapshot: Record<string, unknown>): SlopEvaluationOutput;
export declare function evaluateSlopRatchet(
  evaluation: SlopEvaluationOutput,
  options?: SlopRatchetOptions,
): SlopRatchetResult;
export declare function serializeSlopAuditReportYaml(report: SlopAuditReport): string;
export declare function parseSlopAuditReportYaml(yamlText: string): SlopAuditReport;
export declare function validateSlopAuditReport(reportOrYaml: SlopAuditReport | string): SlopAuditReport;

export declare function resolveSurfaceFromPathname(pathname: string): SurfaceId;
`;
}

mkdirSync(distDir, { recursive: true });
const tokensCssOutput = buildTokensCss();
writeFileSync(join(distDir, 'tokens.css'), tokensCssOutput, 'utf8');
writeFileSync(join(distDir, 'tailwind-v4.css'), buildTailwindV4Css(), 'utf8');
writeFileSync(join(distDir, 'tailwind-v3.mjs'), buildTailwindV3Preset(), 'utf8');
writeFileSync(join(distDir, 'tailwind-v3.d.ts'), buildTailwindV3Dts(), 'utf8');
writeFileSync(join(distDir, 'index.js'), buildIndexJs(), 'utf8');
writeFileSync(join(distDir, 'index.d.ts'), buildIndexDts(), 'utf8');

if (process.argv.includes('--gate')) {
  const strict = process.argv.includes('--strict');
  const targetArg = process.argv.find((a) => a.startsWith('--target='));
  const baselineArg = process.argv.find((a) => a.startsWith('--baseline='));
  const defaultTargetDir = join(repoRoot, 'apps', 'arkhe-intra');
  const targetDir = targetArg ? resolve(repoRoot, targetArg.slice('--target='.length)) : defaultTargetDir;
  const isDefaultTarget = resolve(targetDir) === resolve(defaultTargetDir);
  const baselinePath = baselineArg
    ? resolve(repoRoot, baselineArg.slice('--baseline='.length))
    : join(root, 'slop_baseline.json');

  const mod = await import(pathToFileURL(join(distDir, 'index.js')).href);
  const surfaceCssFiles = [
    { name: 'apps/chladni-dashboard', rel: 'apps/chladni-dashboard/public/dashboard.css' },
    { name: 'apps/preflight', rel: 'apps/preflight/src/styles.css' },
    { name: 'apps/arkhe-intra/auditoria', rel: 'apps/arkhe-intra/app/auditoria.css' },
    { name: 'apps/arkhe-intra/billing', rel: 'apps/arkhe-intra/app/billing.css' },
  ]
    .filter((entry) => existsSync(join(repoRoot, entry.rel)))
    .map((entry) => ({ name: entry.name, css: readFileSync(join(repoRoot, entry.rel), 'utf8') }));

  const counters = mod.measureSurfaceSlopCounters(surfaceCssFiles);
  const scan = scanTargetSlop({
    targetDir,
    repoRoot,
    pkgRoot: root,
    dtcgDir,
    doNotCreate: mod.SLOP_SPEC_CONTRACT.policy.doNotCreate,
    competingUiLibraries: mod.SLOP_SPEC_CONTRACT.policy.competingUiLibraries,
  });

  const templateFiles = [
    'apps/chladni-dashboard/public/index.html',
    'apps/preflight/src/app/app.html',
    'apps/preflight/src/app/components/cockpit-tab.component.ts',
    'apps/preflight/src/app/components/c2pa-tab.component.ts',
    'apps/preflight/src/app/components/solana-tab.component.ts',
    'apps/arkhe-intra/components/ui.tsx',
    'apps/arkhe-intra/components/shell.tsx',
  ]
    .filter((rel) => existsSync(join(repoRoot, rel)))
    .map((rel) => readFileSync(join(repoRoot, rel), 'utf8'))
    .join('\n');

  const contrastPairs = [];
  for (const mode of ['dark', 'light']) {
    const palette = dashboardCraft.chart[mode];
    const bg = palette.surface.$value;
    for (const key of ['border', 'gridline', 'seriesPrimary', 'seriesSecondary', 'seriesSuccess', 'seriesWarning', 'seriesDanger']) {
      contrastPairs.push({ fg: palette[key].$value, bg, minRatio: 3.0, label: `chart.${mode}.${key}` });
    }
    contrastPairs.push({ fg: palette.axis.$value, bg, minRatio: 4.5, label: `chart.${mode}.axis` });
  }

  const templateInteractiveDivs = [...templateFiles.matchAll(/<div\b[^>]*\b(?:onClick|\(click\))\s*=/gs)].map((m) => m[0]);
  const interactiveDivMatches = [...new Set([...templateInteractiveDivs, ...scan.findings.interactiveDivMatches])];
  const evaluation = mod.evaluateSlopGates({
    commit: 'HEAD',
    designSpecHash: mod.SLOP_DESIGN_SPEC_HASH,
    build: {
      tokensCssPresent: true,
      tokensDistPresent: true,
      requiredCssVars: [
        '--radius-sm: 4px;',
        '--radius-md: 6px;',
        '--radius-lg: 8px;',
        '--craft-font-size-min: 13px;',
      ],
      tokensCss: tokensCssOutput,
    },
    tokens: {
      hardcodedViolations: scan.findings.hardcodedViolations,
      contractDrift: scan.dtcgSemanticRefs.length > 0,
      removedBaselineTokens: [],
    },
    typography: {
      minBodyFontPx: parseInt(dashboardCraft.typography.minBodySize.$value, 10),
      dimBodyMatches: scan.findings.dimBodyMatches,
      typeScaleSteps: dashboardCraft.typography.modularScalePx.length,
      gradientHeadingMatches: scan.findings.gradientHeadingMatches,
    },
    color: {
      defaultPaletteBrandMatches: scan.findings.defaultPaletteBrandMatches,
      unjustifiedAiColors: scan.findings.unjustifiedAiColors,
      contrastPairs,
      pureBlackGlowMatches: scan.findings.pureBlackGlowMatches,
      hasThemeToggle: tokensCssOutput.includes('[data-theme="dark"]') && tokensCssOutput.includes('[data-theme="light"]'),
    },
    layout: {
      radiusScalesPerSurface: counters.radii_per_surface,
      offScaleSpacings: scan.findings.offScaleSpacings,
      nestedCardMatches: [],
      boilerplateSkeletonMatches: scan.findings.boilerplateSkeletonMatches,
      hasStructuredLoading: templateFiles.includes('data-loading-state="loading"') && templateFiles.includes('aria-busy="true"'),
    },
    motion: {
      unjustifiedMotionMatches: [],
      inconsistentMotionMatches: scan.findings.inconsistentMotionMatches,
      reducedMotionCollapsesTo0ms: tokensCssOutput.includes('--craft-duration-fast: 0ms;') && scan.reducedMotionOk,
      layoutAnimationProperties: scan.findings.layoutAnimationProperties,
    },
    a11y: {
      interactiveDivMatches,
      headingSkips: [],
      unlabeledInputs: [],
      missingAriaStates: scan.findings.focusRemovedMatches,
    },
    ownership: {
      surfaces: ['packages/tokens', 'apps/chladni-dashboard', 'apps/preflight', 'apps/arkhe-intra'],
      inventedProps: [],
      duplicatedPatterns: scan.findings.duplicatedPatterns,
    },
    fragmentation: {
      competingLibraries: scan.findings.competingLibraries,
      tellScoreMaxAllowed: mod.SLOP_SPEC_CONTRACT.tellScoreMaxAllowed,
    },
  });

  const ratchet = mod.evaluateSlopRatchet(evaluation, { strict, counters });
  const baselineMetrics =
    (isDefaultTarget || baselineArg) && existsSync(baselinePath)
      ? JSON.parse(readFileSync(baselinePath, 'utf8')).metrics
      : null;
  const targetComparison = compareWithBaseline(scan.metrics, baselineMetrics, {
    defaultToZero: !isDefaultTarget && !baselineArg,
  });

  const combinedReasons = [
    ...ratchet.reasons,
    ...targetComparison.regressions.map(
      (r) =>
        `Regressão net-new em ${r.metric}: current=${r.current} > baseline=${r.baseline} (+${r.delta})`,
    ),
  ];
  const combinedNetNew = [
    ...ratchet.netNewViolations,
    ...targetComparison.regressions.map((r) => ({
      counter: r.metric,
      baseline: r.baseline,
      current: r.current,
      delta: r.delta,
    })),
  ];
  const passed = ratchet.passed && targetComparison.regressions.length === 0;
  const verdict = passed ? 'PASS' : (ratchet.verdict === 'FAIL_A11Y' ? 'FAIL_A11Y' : 'FAIL_SLOP');

  const yamlReport = mod.serializeSlopAuditReportYaml(evaluation.report);
  console.log(yamlReport);
  console.log(
    JSON.stringify(
      {
        mode: ratchet.mode,
        passed,
        verdict,
        netNewViolations: combinedNetNew,
        reasons: combinedReasons,
      },
      null,
      2,
    ),
  );
  if (!passed) {
    process.exit(1);
  }
} else {
  console.log(`@arkhe/tokens v${pkg.version}: 4 adaptadores gerados em dist/.`);
}
