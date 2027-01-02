import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const pkgRoot = fileURLToPath(new URL('..', import.meta.url));
const repoRoot = fileURLToPath(new URL('../../..', import.meta.url));

function parseHexColor(hex) {
  const clean = hex.trim().replace(/^#/, '');
  assert.match(clean, /^[0-9a-fA-F]{6}$/, `Cor hexadecimal inválida: ${hex}`);
  return [
    parseInt(clean.slice(0, 2), 16),
    parseInt(clean.slice(2, 4), 16),
    parseInt(clean.slice(4, 6), 16),
  ];
}

function relativeLuminance([r, g, b]) {
  const [rs, gs, bs] = [r, g, b].map((c) => {
    const s = c / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * rs + 0.7152 * gs + 0.0722 * bs;
}

function contrastRatio(fgHex, bgHex) {
  const l1 = relativeLuminance(parseHexColor(fgHex));
  const l2 = relativeLuminance(parseHexColor(bgHex));
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

test('contrato DTCG dashboard-craft.tokens.json e saída @arkhe/tokens expõem motion, data-viz WCAG 1.4.11, tabular-nums e loading estruturado', async () => {
  const contract = JSON.parse(
    readFileSync(join(pkgRoot, 'src/dtcg/dashboard-craft.tokens.json'), 'utf8'),
  );
  const tokensCss = readFileSync(join(pkgRoot, 'dist/tokens.css'), 'utf8');
  const mod = await import(new URL('../dist/index.js', import.meta.url));

  assert.ok(mod.DASHBOARD_CRAFT_TOKENS, 'dist/index.js deve exportar DASHBOARD_CRAFT_TOKENS');
  assert.equal(mod.DASHBOARD_CRAFT_TOKENS.numeric.fontVariantNumeric, 'tabular-nums');
  assert.equal(mod.DASHBOARD_CRAFT_TOKENS.budget.melodicLabMaxInitialKb, 500);
  assert.deepEqual(mod.DASHBOARD_CRAFT_TOKENS.loading.states, [
    'idle',
    'loading',
    'ready',
    'stale',
    'error',
  ]);

  for (const cssVar of [
    '--craft-duration-instant:',
    '--craft-duration-fast:',
    '--craft-duration-base:',
    '--craft-duration-deliberate:',
    '--craft-ease-standard:',
    '--craft-ease-decelerate:',
    '--craft-ease-tactile:',
    '--craft-numeric-variant: tabular-nums;',
    '--craft-chart-surface:',
    '--craft-chart-border:',
    '--craft-chart-primary:',
    '--craft-skeleton-base:',
    '@media (prefers-reduced-motion: reduce)',
  ]) {
    assert.ok(tokensCss.includes(cssVar), `tokens.css deve declarar ${cssVar}`);
  }

  // WCAG 2.2 SC 1.4.11 (>= 3.0:1) para séries, bordas e linhas de grade; SC 1.4.3 (>= 4.5:1) para texto de eixo
  const themeSurfaces = {
    dark: [contract.chart.dark.surface.$value, '#0d1b2a', '#0d1322'],
    light: [contract.chart.light.surface.$value, '#ffffff'],
  };

  for (const mode of ['dark', 'light']) {
    const palette = contract.chart[mode];
    for (const bg of themeSurfaces[mode]) {
      for (const key of [
        'border',
        'gridline',
        'seriesPrimary',
        'seriesSecondary',
        'seriesSuccess',
        'seriesWarning',
        'seriesDanger',
      ]) {
        const ratio = contrastRatio(palette[key].$value, bg);
        assert.ok(
          ratio >= 3.0,
          `WCAG 2.2 SC 1.4.11 falhou para chart.${mode}.${key} (${palette[key].$value}) em ${bg}: ${ratio.toFixed(2)}:1 < 3.0:1`,
        );
      }
      const axisRatio = contrastRatio(palette.axis.$value, bg);
      assert.ok(
        axisRatio >= 4.5,
        `WCAG 2.2 SC 1.4.3 falhou para chart.${mode}.axis (${palette.axis.$value}) em ${bg}: ${axisRatio.toFixed(2)}:1 < 4.5:1`,
      );
    }
  }
});

test('consumidor apps/chladni-dashboard remove AI slop e aplica tokens --craft-*, tabular-nums, reduced-motion e loading estruturado', () => {
  const css = readFileSync(join(repoRoot, 'apps/chladni-dashboard/public/dashboard.css'), 'utf8');

  // Proibição de AI slop removido
  assert.doesNotMatch(css, /@keyframes\s+pulse\b/, 'chladni dashboard.css não deve manter @keyframes pulse');
  assert.doesNotMatch(css, /animation\s*:\s*pulse\b/, 'chladni dashboard.css não deve usar animation: pulse');
  assert.doesNotMatch(css, /box-shadow\s*:\s*0\s+0\s+[68]px/, 'chladni dashboard.css não deve usar glow neon em indicadores');
  assert.doesNotMatch(
    css,
    /header\s*\{[^}]*linear-gradient\s*\(135deg/,
    'chladni header não deve usar gradiente decorativo 135deg',
  );

  // Tokens anti-AI-slop, data-viz, tabular-nums, reduced-motion e loading estruturado
  for (const required of [
    '--craft-duration-fast:',
    '--craft-ease-standard:',
    '--craft-chart-primary:',
    '--craft-chart-border:',
    '--craft-skeleton-base:',
    '.craft-skeleton',
    'data-loading-state="loading"',
    'font-variant-numeric: tabular-nums;',
    '@media(prefers-reduced-motion:reduce)',
  ]) {
    assert.ok(css.includes(required), `chladni dashboard.css deve conter ${required}`);
  }
});

test('consumidor apps/preflight remove AI slop (.terminal-glow, .glass-panel, .ambient-grid, animate-pulse, backdrop-blur-md) e preserva τ + WCAG 2.2 AA', () => {
  const stylesCss = readFileSync(join(repoRoot, 'apps/preflight/src/styles.css'), 'utf8');
  const appHtml = readFileSync(join(repoRoot, 'apps/preflight/src/app/app.html'), 'utf8');
  const cockpitTs = readFileSync(
    join(repoRoot, 'apps/preflight/src/app/components/cockpit-tab.component.ts'),
    'utf8',
  );
  const audioTs = readFileSync(
    join(repoRoot, 'apps/preflight/src/app/components/audio-tab.component.ts'),
    'utf8',
  );
  const c2paTs = readFileSync(
    join(repoRoot, 'apps/preflight/src/app/components/c2pa-tab.component.ts'),
    'utf8',
  );
  const solanaTs = readFileSync(
    join(repoRoot, 'apps/preflight/src/app/components/solana-tab.component.ts'),
    'utf8',
  );
  const toastTs = readFileSync(
    join(repoRoot, 'apps/preflight/src/app/components/toast-host.component.ts'),
    'utf8',
  );

  // Remoção de AI slop em styles.css
  for (const forbidden of ['.terminal-glow', '.glass-panel', '.glass-panel-elevated', '.ambient-grid']) {
    assert.equal(stylesCss.includes(forbidden), false, `preflight styles.css não deve conter ${forbidden}`);
  }

  // Remoção de AI slop nos templates
  assert.equal(appHtml.includes('ambient-grid'), false, 'preflight app.html não deve usar ambient-grid');
  assert.equal(appHtml.includes('backdrop-blur-md'), false, 'preflight app.html não deve usar backdrop-blur-md');
  assert.equal(cockpitTs.includes('backdrop-blur-md'), false, 'cockpit-tab não deve usar backdrop-blur-md');
  assert.equal(toastTs.includes('backdrop-blur-md'), false, 'toast-host não deve usar backdrop-blur-md');
  assert.equal(audioTs.includes('animate-pulse'), false, 'audio-tab não deve usar animate-pulse');
  assert.equal(c2paTs.includes('animate-pulse'), false, 'c2pa-tab não deve usar animate-pulse');
  assert.equal(solanaTs.includes('animate-pulse'), false, 'solana-tab não deve usar animate-pulse');

  // Presença de craft, reduced-motion, tabular-nums, loading estruturado e estado epistêmico τ
  for (const required of [
    '--craft-duration-fast:',
    '--craft-ease-standard:',
    '--craft-chart-border:',
    '.craft-tabular',
    'font-variant-numeric: tabular-nums;',
    '.craft-loading-panel',
    '.craft-skeleton',
    '@media (prefers-reduced-motion: reduce)',
    '.preflight-tau-verified',
    '.preflight-tau-hold',
    '.preflight-tau-indeterminate',
    '.preflight-tau-not-demonstrated',
    '.preflight-target-min',
  ]) {
    assert.ok(stylesCss.includes(required), `preflight styles.css deve conter ${required}`);
  }

  assert.ok(cockpitTs.includes('craft-tabular'), 'cockpit-tab deve aplicar craft-tabular em métricas');
  assert.ok(c2paTs.includes('data-loading-state="loading"'), 'c2pa-tab deve declarar data-loading-state="loading"');
  assert.ok(c2paTs.includes('aria-busy="true"'), 'c2pa-tab deve declarar aria-busy="true" no estado de varredura');
  assert.ok(solanaTs.includes('data-loading-state'), 'solana-tab deve declarar data-loading-state');
});

test('consumidor apps/arkhe-intra aplica tabular-nums, reduced-motion e contrato de loading estruturado', () => {
  const auditoriaCss = readFileSync(join(repoRoot, 'apps/arkhe-intra/app/auditoria.css'), 'utf8');
  const billingCss = readFileSync(join(repoRoot, 'apps/arkhe-intra/app/billing.css'), 'utf8');
  const uiTsx = readFileSync(join(repoRoot, 'apps/arkhe-intra/components/ui.tsx'), 'utf8');

  assert.doesNotMatch(
    auditoriaCss,
    /box-shadow:\s*0\s+8px\s+24px/,
    'auditoria.css não deve usar sombra difusa ornamental no drawer',
  );
  assert.ok(
    auditoriaCss.includes('@media (prefers-reduced-motion: reduce)'),
    'auditoria.css deve respeitar prefers-reduced-motion: reduce',
  );
  assert.ok(
    billingCss.includes('@media (prefers-reduced-motion: reduce)'),
    'billing.css deve respeitar prefers-reduced-motion: reduce',
  );
  assert.ok(
    uiTsx.includes('data-loading-state="loading"') && uiTsx.includes('aria-busy="true"'),
    'QueryPanelState em arkhe-intra/components/ui.tsx deve expor data-loading-state="loading" e aria-busy="true"',
  );
});

test('budget de bundle de produção de apps/melodic-lab permanece estritamente < 500 kB', () => {
  const angularJson = JSON.parse(
    readFileSync(join(repoRoot, 'apps/melodic-lab/angular.json'), 'utf8'),
  );
  const budgets = angularJson.projects.app.architect.build.configurations.production.budgets;
  const initialBudget = budgets.find((b) => b.type === 'initial');
  assert.ok(initialBudget, 'apps/melodic-lab/angular.json deve definir budget do tipo initial');
  assert.equal(initialBudget.maximumError, '500kB', 'Teto máximo de erro do melodic-lab deve permanecer 500kB');

  const browserDist = join(repoRoot, 'apps/melodic-lab/dist/app/browser');
  if (existsSync(browserDist)) {
    const indexHtmlPath = join(browserDist, 'index.html');
    if (existsSync(indexHtmlPath)) {
      const indexHtml = readFileSync(indexHtmlPath, 'utf8');
      const assetRefs = new Set();
      for (const match of indexHtml.matchAll(/(?:src|href)="([^"]+\.(?:js|css))"/g)) {
        assetRefs.add(match[1].replace(/^\//, ''));
      }
      let initialBytes = 0;
      for (const rel of assetRefs) {
        const filePath = join(browserDist, rel);
        if (existsSync(filePath)) {
          initialBytes += statSync(filePath).size;
        }
      }
      if (initialBytes === 0) {
        for (const name of readdirSync(browserDist)) {
          if (/^(main-|styles-).*\.(js|css)$/.test(name)) {
            initialBytes += statSync(join(browserDist, name)).size;
          }
        }
      }
      assert.ok(
        initialBytes > 0 && initialBytes < 500 * 1024,
        `Bundle inicial do melodic-lab (${(initialBytes / 1024).toFixed(2)} kB) deve ser estritamente < 500 kB`,
      );
    }
  }
});

function extractAnimatedCssProperties(cssText) {
  const props = [];
  const keyframeBlockRe = /@keyframes\s+[^{]+\{([\s\S]*?\})\s*\}/g;
  for (const match of cssText.matchAll(keyframeBlockRe)) {
    const body = match[1];
    for (const decl of body.matchAll(/([a-z-]+)\s*:\s*[^;{}]+/gi)) {
      const prop = decl[1].toLowerCase();
      if (prop !== 'from' && prop !== 'to') {
        props.push(prop);
      }
    }
  }
  return props;
}

function collectCleanRealAppSnapshot(mod, contract, tokensCss) {
  const chladniCss = readFileSync(join(repoRoot, 'apps/chladni-dashboard/public/dashboard.css'), 'utf8');
  const chladniHtml = readFileSync(join(repoRoot, 'apps/chladni-dashboard/public/index.html'), 'utf8');
  const preflightCss = readFileSync(join(repoRoot, 'apps/preflight/src/styles.css'), 'utf8');
  const preflightHtml = readFileSync(join(repoRoot, 'apps/preflight/src/app/app.html'), 'utf8');
  const cockpitTs = readFileSync(join(repoRoot, 'apps/preflight/src/app/components/cockpit-tab.component.ts'), 'utf8');
  const c2paTs = readFileSync(join(repoRoot, 'apps/preflight/src/app/components/c2pa-tab.component.ts'), 'utf8');
  const solanaTs = readFileSync(join(repoRoot, 'apps/preflight/src/app/components/solana-tab.component.ts'), 'utf8');
  const auditoriaCss = readFileSync(join(repoRoot, 'apps/arkhe-intra/app/auditoria.css'), 'utf8');
  const billingCss = readFileSync(join(repoRoot, 'apps/arkhe-intra/app/billing.css'), 'utf8');
  const intraUiTsx = readFileSync(join(repoRoot, 'apps/arkhe-intra/components/ui.tsx'), 'utf8');
  const intraShellTsx = readFileSync(join(repoRoot, 'apps/arkhe-intra/components/shell.tsx'), 'utf8');

  const allCss = [tokensCss, chladniCss, preflightCss, auditoriaCss, billingCss].join('\n');
  const allTemplates = [chladniHtml, preflightHtml, cockpitTs, c2paTs, solanaTs, intraUiTsx, intraShellTsx].join('\n');

  const contrastPairs = [];
  for (const mode of ['dark', 'light']) {
    const palette = contract.chart[mode];
    const bg = palette.surface.$value;
    for (const key of ['border', 'gridline', 'seriesPrimary', 'seriesSecondary', 'seriesSuccess', 'seriesWarning', 'seriesDanger']) {
      contrastPairs.push({ fg: palette[key].$value, bg, minRatio: 3.0, label: `chart.${mode}.${key}` });
    }
    contrastPairs.push({ fg: palette.axis.$value, bg, minRatio: 4.5, label: `chart.${mode}.axis` });
  }

  const reducedMotionOk =
    tokensCss.includes('--craft-duration-fast: 0ms;') &&
    chladniCss.includes('--craft-duration-fast:0ms') &&
    preflightCss.includes('transition-duration: 0ms !important;') &&
    auditoriaCss.includes('transition-duration: 0ms !important;') &&
    billingCss.includes('transition-duration: 0ms !important;');

  const animatedProps = [
    ...extractAnimatedCssProperties(chladniCss),
    ...extractAnimatedCssProperties(preflightCss),
    ...extractAnimatedCssProperties(auditoriaCss),
    ...extractAnimatedCssProperties(billingCss),
  ];

  const interactiveDivMatches = [...allTemplates.matchAll(/<div\b[^>]*\b(?:onClick|\(click\))\s*=/g)].map((m) => m[0]);
  const dimBodyMatches = [...allTemplates.matchAll(/\btext-zinc-500\b/g)].map((m) => m[0]);
  const gradientHeadingMatches = [...allTemplates.matchAll(/\bbg-clip-text\b/g)].map((m) => m[0]);
  const pureBlackGlowMatches = [
    ...allCss.matchAll(/\.terminal-glow|box-shadow\s*:\s*0\s+0\s+[68]px/g),
  ].map((m) => m[0]);
  const boilerplateSkeletonMatches = [
    ...allTemplates.matchAll(/\banimate-pulse\b|\banimate-bounce\b/g),
    ...allCss.matchAll(/@keyframes\s+pulse\b/g),
  ].map((m) => m[0]);
  const inconsistentMotionMatches = [
    ...allCss.matchAll(/transition\s*:\s*all\b|animate-bounce/g),
  ].map((m) => m[0]);

  const competingLibraries = [];
  for (const pkgPath of [
    join(repoRoot, 'apps/preflight/package.json'),
    join(repoRoot, 'apps/arkhe-intra/package.json'),
    join(repoRoot, 'apps/chladni-dashboard/package.json'),
  ]) {
    if (existsSync(pkgPath)) {
      const appPkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
      const deps = { ...(appPkg.dependencies ?? {}), ...(appPkg.devDependencies ?? {}) };
      for (const lib of mod.SLOP_SPEC_CONTRACT.policy.competingUiLibraries) {
        if (lib in deps) competingLibraries.push(`${pkgPath}:${lib}`);
      }
    }
  }

  const duplicatedPatterns = mod.SLOP_SPEC_CONTRACT.policy.doNotCreate.filter((pat) => allTemplates.includes(pat));

  return {
    commit: 'HEAD',
    designSpecHash: mod.SLOP_DESIGN_SPEC_HASH,
    build: {
      tokensCssPresent: existsSync(join(pkgRoot, 'dist/tokens.css')),
      tokensDistPresent: existsSync(join(pkgRoot, 'dist/index.js')),
      requiredCssVars: [
        '--craft-duration-instant:',
        '--craft-duration-fast:',
        '--craft-font-size-min: 13px;',
        '--craft-space-unit: 8px;',
        '--craft-radius-none: 0px;',
        '--craft-radius-control: 6px;',
        '--craft-radius-panel: 8px;',
      ],
      tokensCss,
    },
    tokens: {
      hardcodedViolations: [],
      contractDrift: !tokensCss.includes('--craft-font-size-min: 13px;'),
      removedBaselineTokens: [],
    },
    typography: {
      minBodyFontPx: parseInt(contract.typography.minBodySize.$value, 10),
      dimBodyMatches,
      typeScaleSteps: contract.typography.modularScalePx.length,
      gradientHeadingMatches,
    },
    color: {
      defaultPaletteBrandMatches: [],
      unjustifiedAiColors: [],
      contrastPairs,
      pureBlackGlowMatches,
      hasThemeToggle: tokensCss.includes('[data-theme="dark"]') && tokensCss.includes('[data-theme="light"]'),
    },
    layout: {
      radiusScalesPerSurface: {
        'packages/tokens': Object.keys(contract.layout.radius).length,
        'apps/chladni-dashboard': 3,
        'apps/preflight': 3,
        'apps/arkhe-intra': 3,
      },
      offScaleSpacings: [],
      nestedCardMatches: [],
      boilerplateSkeletonMatches,
      hasStructuredLoading:
        c2paTs.includes('data-loading-state="loading"') &&
        c2paTs.includes('aria-busy="true"') &&
        intraUiTsx.includes('data-loading-state="loading"') &&
        intraUiTsx.includes('aria-busy="true"'),
    },
    motion: {
      unjustifiedMotionMatches: [],
      inconsistentMotionMatches,
      reducedMotionCollapsesTo0ms: reducedMotionOk,
      layoutAnimationProperties: animatedProps,
    },
    a11y: {
      interactiveDivMatches,
      headingSkips: [],
      unlabeledInputs: [],
      missingAriaStates: [],
    },
    ownership: {
      surfaces: ['packages/tokens', 'apps/chladni-dashboard', 'apps/preflight', 'apps/arkhe-intra'],
      inventedProps: [],
      duplicatedPatterns,
    },
    fragmentation: {
      competingLibraries,
      tellScoreMaxAllowed: mod.SLOP_SPEC_CONTRACT.tellScoreMaxAllowed,
    },
  };
}

test('especificação formal anti-slop expõe 8 dimensões, 32 invariantes SLOP-I1..I32, 7 gates SLOP-G0..G6 e hash determinístico', async () => {
  const rawSpec = readFileSync(join(pkgRoot, 'src/dtcg/dashboard-craft.tokens.json'), 'utf8');
  const expectedHash = createHash('sha256').update(rawSpec, 'utf8').digest('hex');
  const mod = await import(new URL('../dist/index.js', import.meta.url));

  assert.equal(mod.SLOP_DESIGN_SPEC_HASH, expectedHash, 'SLOP_DESIGN_SPEC_HASH deve bater com SHA-256 real do contrato');
  assert.deepEqual(mod.SLOP_DIMENSIONS, [
    'tokens',
    'typography',
    'color',
    'layout',
    'motion',
    'a11y',
    'ownership',
    'fragmentation',
  ]);
  assert.equal(mod.SLOP_INVARIANTS.length, 32, 'Deve definir exatamente 32 invariantes SLOP-I1..I32');
  assert.equal(mod.SLOP_GATES.length, 7, 'Deve definir exatamente 7 gates SLOP-G0..G6');

  const expectedInvariantCodes = {
    'SLOP-I1': 'REJECTED_HARDCODED_TOKEN',
    'SLOP-I2': 'REJECTED_TOKEN_DRIFT',
    'SLOP-I3': 'REJECTED_TOKEN_BREAKING',
    'SLOP-I4': 'REJECTED_MICRO_TEXT',
    'SLOP-I5': 'REJECTED_DIM_TEXT',
    'SLOP-I6': 'REJECTED_TYPE_SCALE',
    'SLOP-I7': 'REJECTED_GRADIENT_TEXT',
    'SLOP-I8': 'REJECTED_DEFAULT_PALETTE',
    'SLOP-I9': 'REJECTED_AI_DEFAULT_COLOR',
    'SLOP-I10': 'REJECTED_CONTRAST',
    'SLOP-I11': 'REJECTED_DARK_MODE_SLOP',
    'SLOP-I12': 'REJECTED_SHAPE_FRAGMENTATION',
    'SLOP-I13': 'REJECTED_OFF_SCALE_SPACING',
    'SLOP-I14': 'REJECTED_NESTED_CARDS',
    'SLOP-I15': 'REJECTED_BOILERPLATE_SKELETON',
    'SLOP-I16': 'REJECTED_UNJUSTIFIED_MOTION',
    'SLOP-I17': 'REJECTED_MOTION_INCONSISTENT',
    'SLOP-I18': 'REJECTED_MOTION_NO_REDUCE',
    'SLOP-I19': 'REJECTED_LAYOUT_ANIMATION',
    'SLOP-I20': 'REJECTED_INTERACTIVE_DIV',
    'SLOP-I21': 'REJECTED_HEADING_SKIP',
    'SLOP-I22': 'REJECTED_UNLABELED_INPUT',
    'SLOP-I23': 'REJECTED_ARIA_STATE',
    'SLOP-I24': 'REJECTED_UNOWNED_COMPONENT',
    'SLOP-I25': 'REJECTED_INVENTED_PROP',
    'SLOP-I26': 'REJECTED_PATTERN_DUPLICATION',
    'SLOP-I27': 'REJECTED_PATTERN_FRAGMENTATION',
    'SLOP-I28': 'REJECTED_SLOP_SCORE',
    'SLOP-I29': 'REJECTED_COSMETIC_COSPLAY',
    'SLOP-I30': 'REJECTED_PROSE_EXCEEDS_CODE',
    'SLOP-I31': 'REJECTED_FACADE_SURFACE',
    'SLOP-I32': 'REJECTED_UNVERIFIED_CLAIM',
  };
  assert.deepEqual(mod.SLOP_REJECTION_CODES.invariants, expectedInvariantCodes);

  const expectedGateCodes = {
    'SLOP-G0': 'REJECTED_BUILD',
    'SLOP-G1': 'REJECTED_TOKEN_VIOLATION',
    'SLOP-G2': 'REJECTED_READABILITY',
    'SLOP-G3': 'REJECTED_STRUCTURE_SLOP',
    'SLOP-G4': 'REJECTED_MOTION_VIOLATION',
    'SLOP-G5': 'REJECTED_A11Y_BLOCKER',
    'SLOP-G6': 'REJECTED_SLOP_THRESHOLD',
  };
  assert.deepEqual(mod.SLOP_REJECTION_CODES.gates, expectedGateCodes);
});

test('gate fail-closed SLOP-G0..G6 aprova apps reais (chladni-dashboard, preflight, arkhe-intra) e serializa/valida slop_audit_report.yaml', async () => {
  const contract = JSON.parse(readFileSync(join(pkgRoot, 'src/dtcg/dashboard-craft.tokens.json'), 'utf8'));
  const tokensCss = readFileSync(join(pkgRoot, 'dist/tokens.css'), 'utf8');
  const mod = await import(new URL('../dist/index.js', import.meta.url));

  const snapshot = collectCleanRealAppSnapshot(mod, contract, tokensCss);
  const result = mod.evaluateSlopGates(snapshot);

  for (const gate of result.gates) {
    assert.equal(gate.passed, true, `Gate ${gate.id} falhou nos apps reais: ${JSON.stringify(gate)}`);
  }
  assert.equal(result.report.verdict, 'PASS');
  assert.equal(result.report.tell_score, 0);
  for (const dim of mod.SLOP_DIMENSIONS) {
    assert.equal(result.report.dimensions[dim], 0, `Dimensão ${dim} deve ter 0 violações nos apps reais`);
  }

  const yamlText = mod.serializeSlopAuditReportYaml(result.report);
  assert.match(yamlText, /^commit:/m);
  assert.match(yamlText, /^design_spec_hash:/m);
  assert.match(yamlText, /^tell_score:\s*0$/m);
  assert.match(yamlText, /^dimensions:$/m);
  assert.match(yamlText, /^verdict:\s*PASS$/m);

  const parsed = mod.parseSlopAuditReportYaml(yamlText);
  const validated = mod.validateSlopAuditReport(yamlText);
  assert.deepEqual(parsed, result.report);
  assert.deepEqual(validated, result.report);
});

test('gates SLOP-G0..G6 operam em modo fail-closed com códigos REJECTED_* determinísticos e validação estrita de slop_audit_report.yaml', async () => {
  const contract = JSON.parse(readFileSync(join(pkgRoot, 'src/dtcg/dashboard-craft.tokens.json'), 'utf8'));
  const tokensCss = readFileSync(join(pkgRoot, 'dist/tokens.css'), 'utf8');
  const mod = await import(new URL('../dist/index.js', import.meta.url));
  const base = () => structuredClone(collectCleanRealAppSnapshot(mod, contract, tokensCss));

  // Snapshot ausente falha fechado
  const missingRes = mod.evaluateSlopGates(null);
  assert.equal(missingRes.report.verdict, 'FAIL_SLOP');
  assert.equal(missingRes.report.tell_score, 100);
  assert.equal(missingRes.gates[0].rejectionCode, 'REJECTED_BUILD');

  // SLOP-G0: REJECTED_BUILD
  const g0Snap = base();
  g0Snap.build.tokensCssPresent = false;
  const g0Res = mod.evaluateSlopGates(g0Snap);
  assert.equal(g0Res.gates.find((g) => g.id === 'SLOP-G0').rejectionCode, 'REJECTED_BUILD');
  assert.equal(g0Res.report.verdict, 'FAIL_SLOP');

  // SLOP-G1: REJECTED_TOKEN_VIOLATION (SLOP-I1..I3)
  const g1Snap = base();
  g1Snap.tokens.hardcodedViolations = ['apps/chladni-dashboard: #ff00ff'];
  g1Snap.tokens.contractDrift = true;
  g1Snap.tokens.removedBaselineTokens = ['--craft-duration-fast'];
  const g1Res = mod.evaluateSlopGates(g1Snap);
  assert.equal(g1Res.gates.find((g) => g.id === 'SLOP-G1').rejectionCode, 'REJECTED_TOKEN_VIOLATION');
  assert.deepEqual(
    g1Res.invariants.filter((i) => i.gate === 'SLOP-G1').map((i) => i.rejectionCode),
    ['REJECTED_HARDCODED_TOKEN', 'REJECTED_TOKEN_DRIFT', 'REJECTED_TOKEN_BREAKING'],
  );
  assert.equal(g1Res.report.dimensions.tokens, 3);

  // SLOP-G2: REJECTED_READABILITY (SLOP-I4..I11)
  const g2Snap = base();
  g2Snap.typography.minBodyFontPx = 10;
  g2Snap.typography.dimBodyMatches = ['text-zinc-500'];
  g2Snap.typography.typeScaleSteps = 9;
  g2Snap.typography.gradientHeadingMatches = ['bg-clip-text'];
  g2Snap.color.defaultPaletteBrandMatches = ['indigo-600'];
  g2Snap.color.unjustifiedAiColors = ['violet'];
  g2Snap.color.contrastPairs = [{ fg: '#666666', bg: '#555555', minRatio: 4.5, label: 'low-contrast' }];
  g2Snap.color.pureBlackGlowMatches = ['#000000+glow'];
  const g2Res = mod.evaluateSlopGates(g2Snap);
  assert.equal(g2Res.gates.find((g) => g.id === 'SLOP-G2').rejectionCode, 'REJECTED_READABILITY');
  assert.equal(g2Res.report.dimensions.typography, 4);
  assert.equal(g2Res.report.dimensions.color, 4);

  // SLOP-G3: REJECTED_STRUCTURE_SLOP -> FAIL_STRUCTURE (SLOP-I12..I15)
  const g3Snap = base();
  g3Snap.layout.radiusScalesPerSurface['apps/preflight'] = 5;
  g3Snap.layout.offScaleSpacings = [13];
  g3Snap.layout.nestedCardMatches = ['card > card'];
  g3Snap.layout.boilerplateSkeletonMatches = ['animate-pulse'];
  const g3Res = mod.evaluateSlopGates(g3Snap);
  assert.equal(g3Res.gates.find((g) => g.id === 'SLOP-G3').rejectionCode, 'REJECTED_STRUCTURE_SLOP');
  assert.equal(g3Res.report.verdict, 'FAIL_STRUCTURE');
  assert.equal(g3Res.report.dimensions.layout, 4);

  // SLOP-G4: REJECTED_MOTION_VIOLATION (SLOP-I16..I19)
  const g4Snap = base();
  g4Snap.motion.unjustifiedMotionMatches = ['spin-hero'];
  g4Snap.motion.inconsistentMotionMatches = ['transition: all'];
  g4Snap.motion.reducedMotionCollapsesTo0ms = false;
  g4Snap.motion.layoutAnimationProperties = ['width', 'background-position'];
  const g4Res = mod.evaluateSlopGates(g4Snap);
  assert.equal(g4Res.gates.find((g) => g.id === 'SLOP-G4').rejectionCode, 'REJECTED_MOTION_VIOLATION');
  assert.equal(g4Res.report.dimensions.motion, 4);

  // SLOP-G5: REJECTED_A11Y_BLOCKER -> FAIL_A11Y (SLOP-I20..I23)
  const g5Snap = base();
  g5Snap.a11y.interactiveDivMatches = ['<div onClick={run}>'];
  g5Snap.a11y.headingSkips = ['h1->h4'];
  g5Snap.a11y.unlabeledInputs = ['<input type="text">'];
  g5Snap.a11y.missingAriaStates = ['missing aria-busy'];
  const g5Res = mod.evaluateSlopGates(g5Snap);
  assert.equal(g5Res.gates.find((g) => g.id === 'SLOP-G5').rejectionCode, 'REJECTED_A11Y_BLOCKER');
  assert.equal(g5Res.report.verdict, 'FAIL_A11Y');
  assert.equal(g5Res.report.dimensions.a11y, 4);

  // SLOP-G6: REJECTED_SLOP_THRESHOLD (SLOP-I24..I28)
  const g6Snap = base();
  g6Snap.ownership.surfaces = ['apps/unregistered-widget'];
  g6Snap.ownership.inventedProps = ['data-magic-glow'];
  g6Snap.ownership.duplicatedPatterns = ['CustomGlowCard'];
  g6Snap.fragmentation.competingLibraries = ['@mui/material'];
  g6Snap.fragmentation.tellScoreMaxAllowed = 10;
  const g6Res = mod.evaluateSlopGates(g6Snap);
  assert.equal(g6Res.gates.find((g) => g.id === 'SLOP-G6').rejectionCode, 'REJECTED_SLOP_THRESHOLD');
  assert.equal(g6Res.invariants.find((i) => i.id === 'SLOP-I28').rejectionCode, 'REJECTED_SLOP_SCORE');
  assert.equal(g6Res.report.verdict, 'FAIL_SLOP');

  // Validação fail-closed de slop_audit_report.yaml rejeita relatórios adulterados
  assert.throws(
    () => mod.validateSlopAuditReport({ ...g5Res.report, verdict: 'PASS' }),
    /inconsistente/,
  );
  assert.throws(
    () => mod.validateSlopAuditReport({ ...g5Res.report, tell_score: 140 }),
    /tell_score/,
  );
  assert.throws(
    () => mod.validateSlopAuditReport({ ...g5Res.report, verdict: 'UNKNOWN' }),
    /Veredito inválido/,
  );
  assert.throws(
    () => mod.validateSlopAuditReport({ ...g2Res.report, type_scale_ok: false, type_scale_failure_reason: '' }),
    /type_scale_failure_reason/,
  );
});

test('ratchet + baseline congelado (slop_baseline): (a) sem net-new passa, (b) novo hex hardcoded acima do baseline falha, (c) --strict falha se tell_score > 25', async () => {
  const contract = JSON.parse(readFileSync(join(pkgRoot, 'src/dtcg/dashboard-craft.tokens.json'), 'utf8'));
  const tokensCss = readFileSync(join(pkgRoot, 'dist/tokens.css'), 'utf8');
  const mod = await import(new URL('../dist/index.js', import.meta.url));

  assert.ok(mod.SLOP_BASELINE, 'SLOP_BASELINE deve ser exportado por @arkhe/tokens');
  assert.equal(typeof mod.SLOP_BASELINE.commit, 'string');
  assert.equal(typeof mod.SLOP_BASELINE.timestamp, 'string');
  assert.deepEqual(Object.keys(mod.SLOP_BASELINE.counters).sort(), [
    'distinct_uncontracted_hex',
    'hardcoded',
    'micro_text',
    'off_scale_spacing',
    'radius_scales_max',
  ]);
  assert.deepEqual(mod.SLOP_BASELINE.hard_gates_failed, []);
  assert.ok(mod.SLOP_BASELINE.counters.radius_scales_max <= 3, 'Baseline congelado deve travar Shape Lock <= 3 escalas de raio');

  const surfaceCssFiles = [
    { name: 'apps/chladni-dashboard', css: readFileSync(join(repoRoot, 'apps/chladni-dashboard/public/dashboard.css'), 'utf8') },
    { name: 'apps/preflight', css: readFileSync(join(repoRoot, 'apps/preflight/src/styles.css'), 'utf8') },
    { name: 'apps/arkhe-intra/auditoria', css: readFileSync(join(repoRoot, 'apps/arkhe-intra/app/auditoria.css'), 'utf8') },
    { name: 'apps/arkhe-intra/billing', css: readFileSync(join(repoRoot, 'apps/arkhe-intra/app/billing.css'), 'utf8') },
  ];

  // Shape Lock (<= 3 escalas sm/md/lg) e zero border-radius hardcoded em px/rem nos 4 CSS tocados
  for (const cssVar of ['--radius-sm: 4px;', '--radius-md: 6px;', '--radius-lg: 8px;']) {
    assert.ok(tokensCss.includes(cssVar), `tokens.css deve expor ${cssVar}`);
  }
  for (const entry of surfaceCssFiles) {
    const hardcodedRadius = [...entry.css.matchAll(/border-radius\s*:\s*([^;{}]+);/gi)]
      .map((m) => m[1].trim())
      .filter((v) => v !== '0' && v !== '0px' && !v.includes('var(--radius-'));
    assert.deepEqual(hardcodedRadius, [], `${entry.name} não deve manter border-radius hardcoded: ${hardcodedRadius.join(', ')}`);
  }

  const realCounters = mod.measureSurfaceSlopCounters(surfaceCssFiles);
  assert.ok(realCounters.radius_scales_max <= 3, `radius_scales_max=${realCounters.radius_scales_max} deve ser <= 3`);

  const cleanEval = mod.evaluateSlopGates(collectCleanRealAppSnapshot(mod, contract, tokensCss));

  // (a) Execução em modo ratchet sem net-new violations passa
  const ratchetPass = mod.evaluateSlopRatchet(cleanEval, { counters: realCounters });
  assert.equal(ratchetPass.mode, 'ratchet');
  assert.equal(ratchetPass.passed, true, `Modo ratchet deve passar sem net-new violations: ${JSON.stringify(ratchetPass.reasons)}`);
  assert.deepEqual(ratchetPass.netNewViolations, []);

  // (b) Adição de hex hardcoded novo acima do baseline falha em modo ratchet
  const regressedFiles = [
    ...surfaceCssFiles.slice(0, -1),
    { name: 'apps/arkhe-intra/billing', css: surfaceCssFiles[3].css + '\n.slop-test-regression { color: #fe01dc; }\n' },
  ];
  const regressedCounters = mod.measureSurfaceSlopCounters(regressedFiles);
  const ratchetFail = mod.evaluateSlopRatchet(cleanEval, { counters: regressedCounters });
  assert.equal(ratchetFail.passed, false, 'Adição de hex hardcoded novo acima do baseline deve falhar no modo ratchet');
  assert.ok(
    ratchetFail.netNewViolations.some((v) => v.counter === 'hardcoded' && v.delta === 1),
    'Deve acusar net-new violation em hardcoded (+1)',
  );
  assert.ok(
    ratchetFail.netNewViolations.some((v) => v.counter === 'distinct_uncontracted_hex' && v.delta === 1),
    'Deve acusar net-new violation em distinct_uncontracted_hex (+1)',
  );

  // (c) Modo --strict falha se tell_score > 25 (mesmo sem net-new violations em ratchet)
  const highScoreSnap = structuredClone(collectCleanRealAppSnapshot(mod, contract, tokensCss));
  highScoreSnap.tokens.hardcodedViolations = ['legacy-hex'];
  highScoreSnap.typography.minBodyFontPx = 11;
  highScoreSnap.typography.dimBodyMatches = ['text-zinc-500'];
  highScoreSnap.color.defaultPaletteBrandMatches = ['indigo-600'];
  const highScoreEval = mod.evaluateSlopGates(highScoreSnap);
  assert.ok(highScoreEval.report.tell_score > 25, `tell_score esperado > 25, obtido ${highScoreEval.report.tell_score}`);

  const ratchetLegacyOk = mod.evaluateSlopRatchet(highScoreEval, { counters: realCounters });
  assert.equal(ratchetLegacyOk.passed, true, 'Modo ratchet deve tolerar score legado sem net-new violations nem regressão de hard gate');

  const strictFail = mod.evaluateSlopRatchet(highScoreEval, { strict: true, counters: realCounters });
  assert.equal(strictFail.mode, 'strict');
  assert.equal(strictFail.passed, false, 'Modo --strict deve falhar quando tell_score > 25');
  assert.ok(strictFail.reasons.some((r) => r.includes('tell_score')), 'Motivo do modo --strict deve citar tell_score');

  // CLI build.mjs --gate redireciona para o auditor real slop-gate.mjs (strict em superfície limpa)
  const cliOut = execFileSync(
    process.execPath,
    [join(pkgRoot, 'scripts/build.mjs'), '--gate', '--strict', '--target=apps/arkhe-enterprise'],
    {
      cwd: repoRoot,
      encoding: 'utf8',
      env: { ...process.env, SLOP_GATE_IN_G0: '1' },
    },
  );
  assert.match(cliOut, /target: "apps\/arkhe-enterprise"/);
  assert.match(cliOut, /verdict: "PASS"/);
});

test('type_scale_ok: false emite type_scale_failure_reason nomeado e tell_score_formula é exposto e validado no slop_audit_report.yaml (cap em 100)', async () => {
  const contract = JSON.parse(readFileSync(join(pkgRoot, 'src/dtcg/dashboard-craft.tokens.json'), 'utf8'));
  const tokensCss = readFileSync(join(pkgRoot, 'dist/tokens.css'), 'utf8');
  const mod = await import(new URL('../dist/index.js', import.meta.url));

  const snap = structuredClone(collectCleanRealAppSnapshot(mod, contract, tokensCss));
  snap.typography.typeScaleSteps = 9;
  snap.typography.typeScaleDivergences = [
    {
      component: 'apps/arkhe-intra/app/billing.css',
      rule: 'SLOP-I6/typography.modularScalePx',
      detail: '9 degraus tipográficos distintos fora da faixa contratada [4, 6]',
    },
  ];
  const res = mod.evaluateSlopGates(snap);
  assert.equal(res.report.type_scale_ok, false);
  assert.match(res.report.type_scale_failure_reason, /apps\/arkhe-intra\/app\/billing\.css/);
  assert.match(res.report.type_scale_failure_reason, /SLOP-I6/);

  const yamlText = mod.serializeSlopAuditReportYaml(res.report);
  assert.match(yamlText, /^type_scale_ok:\s*false$/m);
  assert.match(yamlText, /^type_scale_failure_reason:\s*".*billing\.css.*"/m);
  assert.match(yamlText, /^tell_score_formula:$/m);
  assert.match(yamlText, /^  weights:$/m);
  assert.match(yamlText, /^  computation:/m);
  assert.match(yamlText, /^  total:\s*5$/m);
  assert.match(yamlText, /^  tell_score:\s*5$/m);
  assert.match(yamlText, /^  note:/m);

  const roundTrip = mod.validateSlopAuditReport(yamlText);
  assert.deepEqual(roundTrip, res.report);

  // Cap em 100 quando soma bruta (total) excede 100
  const capSnap = structuredClone(collectCleanRealAppSnapshot(mod, contract, tokensCss));
  capSnap.build.tokensCssPresent = false;
  capSnap.tokens.hardcodedViolations = ['#111'];
  capSnap.tokens.contractDrift = true;
  capSnap.tokens.removedBaselineTokens = ['--craft-duration-fast'];
  capSnap.typography.minBodyFontPx = 10;
  capSnap.typography.dimBodyMatches = ['text-zinc-500'];
  capSnap.typography.gradientHeadingMatches = ['bg-clip-text'];
  capSnap.color.contrastPairs = [{ fg: '#555555', bg: '#555555', minRatio: 4.5 }];
  capSnap.color.pureBlackGlowMatches = ['#000'];
  capSnap.layout.nestedCardMatches = ['card>card'];
  capSnap.motion.reducedMotionCollapsesTo0ms = false;
  capSnap.a11y.interactiveDivMatches = ['<div onClick={x}>'];
  capSnap.a11y.unlabeledInputs = ['<input>'];
  const capRes = mod.evaluateSlopGates(capSnap);
  assert.ok(capRes.report.tell_score_formula.total > 100, 'Soma bruta deve exceder 100');
  assert.equal(capRes.report.tell_score_formula.tell_score, 100, 'tell_score deve sofrer cap em 100');
  assert.equal(capRes.report.tell_score, 100);
  const capYaml = mod.serializeSlopAuditReportYaml(capRes.report);
  assert.deepEqual(mod.validateSlopAuditReport(capYaml), capRes.report);
});

test('apps preflight, melodic-lab e chladni-dashboard passam no slop-gate --strict sem violações G1/G4', () => {
  const tokensCss = readFileSync(join(pkgRoot, 'dist/tokens.css'), 'utf8');

  // Contrato explícito de tokens substitutos em cyan/teal (@arkhe/tokens) no lugar de indigo/purple/#6d28d9
  for (const requiredToken of [
    '--brand:',
    '--skill:',
    '--accent-tint-bg:',
    '--status-pending-bg:',
    '--status-pending-fg:',
    '--palette-craft-chart-dark-secondary: #2dd4bf;',
    '--palette-craft-chart-light-secondary: #0f766e;',
    '--craft-chart-secondary: var(--palette-craft-chart-dark-secondary);',
    '--craft-chart-secondary: var(--palette-craft-chart-light-secondary);',
  ]) {
    assert.ok(
      tokensCss.includes(requiredToken),
      `tokens.css deve expor token substituto canônico ${requiredToken}`,
    );
  }
  assert.equal(
    tokensCss.toLowerCase().includes('#6d28d9'),
    false,
    'tokens.css não deve emitir o hex banido #6d28d9',
  );

  const slopGateScript = join(pkgRoot, 'scripts/slop-gate.mjs');
  const targets = ['apps/preflight', 'apps/melodic-lab', 'apps/chladni-dashboard'];

  for (const target of targets) {
    const tmpReport = join(
      tmpdir(),
      `slop-audit-${target.replace(/\//g, '-')}-${process.pid}.yaml`,
    );
    try {
      const output = execFileSync(
        process.execPath,
        [slopGateScript, '--strict', '--skip-build', `--target=${target}`, `--out=${tmpReport}`],
        { cwd: repoRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
      );

      assert.match(output, /verdict:\s*"PASS"/, `${target} deve atingir verdict: "PASS" no slop-gate --strict`);
      assert.match(
        output,
        /dtcg_banned_semantic_refs:\s*0\b/,
        `${target} deve ter dtcg_banned_semantic_refs: 0 (SLOP-G1)`,
      );
      assert.match(
        output,
        /app_banned_palette_hits:\s*0\b/,
        `${target} deve ter app_banned_palette_hits: 0 (SLOP-G1)`,
      );
      assert.match(
        output,
        /transition_all:\s*0,\s*layout_animations:\s*0,\s*reduced_motion_ok:\s*true\b/,
        `${target} deve ter transition_all: 0, layout_animations: 0 e reduced_motion_ok: true (SLOP-G4)`,
      );
      const scoreMatch = output.match(/tell_score_raw:\s*(\d+)/);
      assert.ok(scoreMatch, `${target} deve emitir tell_score_raw`);
      assert.ok(
        Number(scoreMatch[1]) <= 25,
        `${target} deve manter tell_score_raw <= 25 (obtido: ${scoreMatch[1]})`,
      );

      if (target === 'apps/chladni-dashboard' || target === 'apps/preflight') {
        assert.equal(
          Number(scoreMatch[1]),
          0,
          `${target} deve atingir tell_score_raw === 0 (obtido: ${scoreMatch[1]})`,
        );
        assert.match(
          output,
          /hardcoded:\s*0\b/,
          `${target} deve ter hardcoded: 0 (SLOP-I1)`,
        );
        assert.match(
          output,
          /distinct_uncontracted_hex:\s*0\b/,
          `${target} deve ter distinct_uncontracted_hex: 0 (SLOP-I1)`,
        );
        assert.match(
          output,
          /off_scale_spacing:\s*0\b/,
          `${target} deve ter off_scale_spacing: 0 (SLOP-I13)`,
        );
      }

      if (target === 'apps/melodic-lab') {
        const melodicAppHtml = readFileSync(join(repoRoot, 'apps/melodic-lab/src/app/app.html'), 'utf8');
        const melodicStepperTs = readFileSync(
          join(repoRoot, 'apps/melodic-lab/src/app/components/pipeline-stepper.ts'),
          'utf8',
        );
        const melodicPlayerTs = readFileSync(
          join(repoRoot, 'apps/melodic-lab/src/app/components/audio-player-bar.ts'),
          'utf8',
        );
        assert.equal(
          melodicAppHtml.includes('animate-pulse'),
          false,
          'apps/melodic-lab/src/app/app.html não deve usar animate-pulse (SLOP-I17)',
        );
        assert.equal(
          melodicStepperTs.includes('animate-pulse'),
          false,
          'apps/melodic-lab/src/app/components/pipeline-stepper.ts não deve usar animate-pulse',
        );
        assert.equal(
          melodicPlayerTs.includes('animate-pulse'),
          false,
          'apps/melodic-lab/src/app/components/audio-player-bar.ts não deve usar animate-pulse',
        );
        assert.equal(
          (melodicAppHtml.match(/data-loading-state="loading"/g) ?? []).length >= 5,
          true,
          'apps/melodic-lab/src/app/app.html deve declarar data-loading-state="loading" nos 5 blocos @loading',
        );
        assert.equal(
          (melodicAppHtml.match(/aria-busy="true"/g) ?? []).length >= 5,
          true,
          'apps/melodic-lab/src/app/app.html deve declarar aria-busy="true" nos 5 blocos @loading',
        );
        assert.ok(
          melodicAppHtml.includes('craft-loading-panel') && melodicAppHtml.includes('craft-skeleton'),
          'apps/melodic-lab/src/app/app.html deve usar .craft-loading-panel e .craft-skeleton',
        );
      }

      if (target === 'apps/preflight' || target === 'apps/melodic-lab') {
        assert.match(
          output,
          /reduced_motion_ok:\s*true\b/,
          `${target} deve ter reduced_motion_ok: true (SLOP-G4/I18)`,
        );
      }

      if (target === 'apps/preflight') {
        assert.match(
          output,
          /micro_text:\s*0\b/,
          `${target} deve ter micro_text: 0 (SLOP-I4)`,
        );
        assert.match(
          output,
          /type_scale_ok:\s*true\b/,
          `${target} deve ter type_scale_ok: true (SLOP-I4/I6)`,
        );
      }
    } finally {
      if (existsSync(tmpReport)) unlinkSync(tmpReport);
    }
  }

  // Fixture sintética garante que slop-gate.mjs --strict rejeita Tailwind transition-all em .ts e .html
  const transitionFixtureDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-gate-transition-all-'));
  try {
    writeFileSync(
      join(transitionFixtureDir, 'widget.ts'),
      'export const template = `<button class="px-3 py-2 transition-all">Ação</button>`;\n',
      'utf8',
    );
    writeFileSync(
      join(transitionFixtureDir, 'panel.html'),
      '<div class="rounded border transition-all">Painel</div>\n',
      'utf8',
    );
    writeFileSync(
      join(transitionFixtureDir, 'styles.css'),
      '@media (prefers-reduced-motion: reduce) { * { transition-duration: 0ms !important; } }\n',
      'utf8',
    );

    const strictFixtureRes = spawnSync(
      process.execPath,
      [slopGateScript, '--strict', '--skip-build', `--target=${transitionFixtureDir}`],
      { cwd: repoRoot, encoding: 'utf8', env: { ...process.env, SLOP_GATE_IN_G0: '1' } },
    );
    const combinedOutput = `${strictFixtureRes.stdout}\n${strictFixtureRes.stderr}`;
    assert.notEqual(
      strictFixtureRes.status,
      0,
      `slop-gate --strict deve falhar diante de transition-all em .ts/.html; stdout=${strictFixtureRes.stdout} stderr=${strictFixtureRes.stderr}`,
    );
    assert.match(
      combinedOutput,
      /REJECTED_MOTION_VIOLATION/,
      'Fixture com transition-all em .ts/.html deve acionar REJECTED_MOTION_VIOLATION (SLOP-G4)',
    );
    assert.match(
      strictFixtureRes.stdout,
      /transition_all:\s*2\b/,
      'Fixture com transition-all em .ts e .html deve contabilizar transition_all: 2',
    );
    assert.match(
      strictFixtureRes.stdout,
      /D5 .*widget\.ts: Tailwind transition-all banned/,
      'slop-gate deve registrar nota D5 para transition-all em .ts',
    );
    assert.match(
      strictFixtureRes.stdout,
      /D5 .*panel\.html: Tailwind transition-all banned/,
      'slop-gate deve registrar nota D5 para transition-all em .html',
    );
  } finally {
    rmSync(transitionFixtureDir, { recursive: true, force: true });
  }
});

test('pnpm run slop:gate bloqueia regressões reais acima de slop_baseline.json e cobre todas as 6 apps web', () => {
  const expectedWebApps = [
    'apps/arkhe-intra',
    'apps/arkhe-enterprise',
    'apps/arkhe-govtech',
    'apps/preflight',
    'apps/melodic-lab',
    'apps/chladni-dashboard',
  ];

  const rootPkg = JSON.parse(readFileSync(join(repoRoot, 'package.json'), 'utf8'));
  const rootSlopGateScript = rootPkg.scripts?.['slop:gate'] ?? '';
  assert.match(
    rootSlopGateScript,
    /packages\/tokens\/scripts\/slop-gate\.mjs/,
    `package.json scripts["slop:gate"] deve delegar ao auditor real slop-gate.mjs, recebido: ${rootSlopGateScript}`,
  );
  assert.match(
    rootSlopGateScript,
    /--all-apps\b/,
    `package.json scripts["slop:gate"] deve incluir --all-apps, recebido: ${rootSlopGateScript}`,
  );

  // Contrato multi-app em slop_baseline.json (baseline só desce; arkhe-intra congelado em 68da70ef3)
  const baseline = JSON.parse(readFileSync(join(pkgRoot, 'slop_baseline.json'), 'utf8'));
  assert.ok(baseline.targets && typeof baseline.targets === 'object', 'slop_baseline.json deve declarar targets por app');
  for (const appRel of expectedWebApps) {
    assert.ok(
      baseline.targets[appRel]?.metrics,
      `slop_baseline.json deve declarar baseline em targets["${appRel}"].metrics`,
    );
    assert.equal(
      baseline.targets[appRel].metrics.hardcoded,
      0,
      `slop_baseline.json deve travar targets["${appRel}"].metrics.hardcoded em 0`,
    );
    assert.equal(
      baseline.targets[appRel].metrics.distinct_uncontracted_hex,
      0,
      `slop_baseline.json deve travar targets["${appRel}"].metrics.distinct_uncontracted_hex em 0`,
    );
  }
  const intraBase = baseline.targets['apps/arkhe-intra'].metrics;
  assert.equal(intraBase.hardcoded, 0, 'baseline arkhe-intra.hardcoded deve ser travado em 0');
  assert.equal(intraBase.distinct_uncontracted_hex, 0, 'baseline arkhe-intra.distinct_uncontracted_hex deve ser travado em 0');
  assert.equal(intraBase.em_dashes, 0, 'baseline arkhe-intra.em_dashes deve ser travado em 0');
  assert.equal(baseline.metrics.hardcoded, 0, 'baseline raiz metrics.hardcoded deve ser travado em 0');
  assert.equal(baseline.metrics.distinct_uncontracted_hex, 0, 'baseline raiz metrics.distinct_uncontracted_hex deve ser travado em 0');
  assert.equal(baseline.metrics.em_dashes, 0, 'baseline raiz metrics.em_dashes deve ser travado em 0');
  assert.ok(intraBase.micro_text < 194, 'baseline arkhe-intra.micro_text deve permanecer abaixo do teto anterior (194)');
  assert.ok(intraBase.off_scale_spacing < 246, 'baseline arkhe-intra.off_scale_spacing deve permanecer abaixo do teto anterior (246)');

  // Normalização completa de apps/arkhe-intra/public/offline/style.css: 0 micro-textos (< 13px) e 0 espaçamentos fora da grade 4px
  const offlineCss = readFileSync(join(repoRoot, 'apps/arkhe-intra/public/offline/style.css'), 'utf8');
  const offlineMicroText = [
    ...[...offlineCss.matchAll(/font-size\s*:\s*(\d+(?:\.\d+)?)px/gi)]
      .filter((m) => Number(m[1]) > 0 && Number(m[1]) < 13)
      .map((m) => m[0]),
    ...[...offlineCss.matchAll(/\bfont\s*:[^;{}]*?\b(\d+(?:\.\d+)?)px/gi)]
      .filter((m) => Number(m[1]) > 0 && Number(m[1]) < 13)
      .map((m) => m[0]),
  ];
  assert.deepEqual(
    offlineMicroText,
    [],
    `apps/arkhe-intra/public/offline/style.css deve manter 0 micro-textos (< 13px), encontrado: ${offlineMicroText.join(', ')}`,
  );
  const offlineOffScaleSpacing = [];
  for (const decl of offlineCss.matchAll(
    /\b(?:padding|padding-(?:top|right|bottom|left)|gap|margin|margin-(?:top|right|bottom|left))\s*:\s*([^;{}]+)/gi,
  )) {
    const offValues = [...decl[1].matchAll(/(\d+(?:\.\d+)?)px/gi)]
      .map((m) => Number(m[1]))
      .filter((px) => px > 0 && px % 4 !== 0);
    if (offValues.length > 0) offlineOffScaleSpacing.push(decl[0].trim());
  }
  assert.deepEqual(
    offlineOffScaleSpacing,
    [],
    `apps/arkhe-intra/public/offline/style.css deve manter 0 espaçamentos fora da grade 4px, encontrado: ${offlineOffScaleSpacing.join(', ')}`,
  );

  const chladniBase = baseline.targets['apps/chladni-dashboard'].metrics;
  assert.equal(chladniBase.hardcoded, 0, 'baseline chladni-dashboard.hardcoded deve ser travado em 0');
  assert.equal(chladniBase.distinct_uncontracted_hex, 0, 'baseline chladni-dashboard.distinct_uncontracted_hex deve ser travado em 0');
  assert.equal(chladniBase.off_scale_spacing, 0, 'baseline chladni-dashboard.off_scale_spacing deve ser travado em 0');

  const preflightBase = baseline.targets['apps/preflight'].metrics;
  assert.equal(preflightBase.hardcoded, 0, 'baseline preflight.hardcoded deve ser travado em 0');
  assert.equal(preflightBase.distinct_uncontracted_hex, 0, 'baseline preflight.distinct_uncontracted_hex deve ser travado em 0');
  assert.equal(preflightBase.off_scale_spacing, 0, 'baseline preflight.off_scale_spacing deve ser travado em 0');
  assert.equal(preflightBase.micro_text, 0, 'baseline preflight.micro_text deve ser travado em 0');

  // Parseia o comando real configurado em package.json ("node packages/tokens/scripts/slop-gate.mjs --all-apps")
  const tokens = rootSlopGateScript.trim().split(/\s+/);
  assert.equal(tokens[0], 'node', 'scripts["slop:gate"] deve invocar node diretamente');
  const scriptArgs = tokens.slice(1);
  const childEnv = { ...process.env, SLOP_GATE_IN_G0: '1' };

  // (1) Execução fail-closed contra fixture com regressão real deve sair com exit != 0
  const fixtureDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-gate-regression-'));
  try {
    writeFileSync(
      join(fixtureDir, 'regression.css'),
      '.regressed { color: #fe01dc; font-size: 10px; padding: 7px; }\n',
      'utf8',
    );
    writeFileSync(
      join(fixtureDir, 'regression.tsx'),
      'export const Copy = () => <p className="transition-all">Regressão real — travessão</p>;\n',
      'utf8',
    );
    writeFileSync(
      join(fixtureDir, 'regression.ts'),
      'export const cls = "border transition-all";\n',
      'utf8',
    );
    writeFileSync(
      join(fixtureDir, 'regression.html'),
      '<section class="p-4 transition-all">Regressão HTML</section>\n',
      'utf8',
    );
    const fixtureBaselinePath = join(fixtureDir, 'slop_baseline.json');
    const fixtureBaseline = {
      commit: 'fixture',
      target: fixtureDir,
      note: 'Fixture baseline for fail-closed ratchet test',
      targets: {
        [fixtureDir]: {
          commit: 'fixture',
          metrics: {
            dtcg_banned_palette_inventory: 0,
            dtcg_banned_semantic_refs: 0,
            app_banned_palette_hits: 0,
            hardcoded: 0,
            distinct_uncontracted_hex: 0,
            micro_text: 0,
            dim_text: 0,
            gradient_text: 0,
            radius_scales_max: 0,
            off_scale_spacing: 0,
            transition_all: 0,
            layout_animations: 0,
            interactive_divs: 0,
            focus_removed: 0,
            competing_libs: 0,
            sparkles: 0,
            em_dashes: 0,
            arrow_labels: 0,
          },
        },
      },
    };
    writeFileSync(fixtureBaselinePath, JSON.stringify(fixtureBaseline, null, 2) + '\n', 'utf8');

    const regRes = spawnSync(
      process.execPath,
      [...scriptArgs, `--target=${fixtureDir}`, `--baseline=${fixtureBaselinePath}`, '--update-baseline'],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.notEqual(
      regRes.status,
      0,
      `slop:gate deve falhar (exit != 0) diante de regressão real acima do baseline; stdout=${regRes.stdout} stderr=${regRes.stderr}`,
    );
    assert.match(
      `${regRes.stdout}\n${regRes.stderr}`,
      /REJECTED_RATCHET_REGRESSION/,
      'Saída da regressão deve reportar REJECTED_RATCHET_REGRESSION',
    );
    assert.match(
      regRes.stdout,
      /transition_all:\s*3\b/,
      'slop-gate.mjs deve detectar transition-all em .ts, .tsx e .html (3 ocorrências)',
    );
    assert.match(
      `${regRes.stdout}\n${regRes.stderr}`,
      /transition_all:0->3\b/,
      'Saída da regressão deve acusar transition_all:0->3 para .ts, .tsx e .html',
    );
    assert.match(
      regRes.stdout,
      /D5 .*regression\.ts: Tailwind transition-all banned/,
      'Ratchet deve registrar nota D5 para transition-all em .ts',
    );
    assert.match(
      regRes.stdout,
      /D5 .*regression\.tsx: Tailwind transition-all banned/,
      'Ratchet deve registrar nota D5 para transition-all em .tsx',
    );
    assert.match(
      regRes.stdout,
      /D5 .*regression\.html: Tailwind transition-all banned/,
      'Ratchet deve registrar nota D5 para transition-all em .html',
    );

    // Regra imutável: --update-baseline NUNCA pode elevar o baseline em caso de regressão
    const baselineAfter = JSON.parse(readFileSync(fixtureBaselinePath, 'utf8'));
    assert.deepEqual(
      baselineAfter.targets[fixtureDir].metrics,
      fixtureBaseline.targets[fixtureDir].metrics,
      '--update-baseline não pode elevar métricas quando há regressão',
    );
  } finally {
    rmSync(fixtureDir, { recursive: true, force: true });
  }

  // (2) Contrato de regressão em apps/arkhe-intra/public/offline/style.css (.clear-trust):
  //     garante font-size >= 13px e espaçamento estritamente em múltiplos de 4px
  const clearTrustMatch = offlineCss.match(/\.clear-trust\s*\{([^}]+)\}/);
  assert.ok(
    clearTrustMatch,
    'apps/arkhe-intra/public/offline/style.css deve declarar a regra .clear-trust',
  );
  const clearTrustBody = clearTrustMatch[1];
  for (const fontMatch of clearTrustBody.matchAll(/font-size\s*:\s*(\d+(?:\.\d+)?)px/gi)) {
    const px = Number(fontMatch[1]);
    assert.ok(
      px >= 13,
      `.clear-trust em apps/arkhe-intra/public/offline/style.css não pode usar font-size < 13px (encontrado: ${px}px)`,
    );
  }
  for (const spacingDecl of clearTrustBody.matchAll(
    /\b(?:padding(?:-(?:top|right|bottom|left))?|gap|margin(?:-(?:top|right|bottom|left))?)\s*:\s*([^;]+)/gi,
  )) {
    for (const pxMatch of spacingDecl[1].matchAll(/(\d+(?:\.\d+)?)px/gi)) {
      const px = Number(pxMatch[1]);
      assert.equal(
        px % 4,
        0,
        `.clear-trust em apps/arkhe-intra/public/offline/style.css não pode usar espaçamento fora de múltiplos de 4px (encontrado: ${spacingDecl[0].trim()})`,
      );
    }
  }

  // (3) Execução raiz sobre o repositório real deve cobrir todas as 6 apps web e sair com exit 0
  const allAppsRes = spawnSync(process.execPath, scriptArgs, {
    cwd: repoRoot,
    encoding: 'utf8',
    env: childEnv,
  });
  assert.equal(
    allAppsRes.status,
    0,
    `pnpm run slop:gate (--all-apps) deve passar em modo ratchet; stdout=${allAppsRes.stdout} stderr=${allAppsRes.stderr}`,
  );
  for (const appRel of expectedWebApps) {
    assert.ok(
      allAppsRes.stdout.includes(`target: "${appRel}"`),
      `Saída de slop:gate --all-apps deve cobrir ${appRel}`,
    );
  }
  const appReports = allAppsRes.stdout.split(/^---$/m);
  for (const reducedMotionApp of ['apps/preflight', 'apps/melodic-lab']) {
    const appBlock = appReports.find((block) => block.includes(`target: "${reducedMotionApp}"`));
    assert.ok(appBlock, `Relatório --all-apps deve conter bloco para ${reducedMotionApp}`);
    assert.match(
      appBlock,
      /reduced_motion_ok:\s*true\b/,
      `${reducedMotionApp} deve reportar reduced_motion_ok: true em slop:gate --all-apps`,
    );
  }
});

test('governança de CI e ratchet: slop_baseline.json zera G1/G4 em preflight/melodic-lab/chladni-dashboard e workflows executam slop:gate + melodic-lab build', () => {
  const expectedWebApps = [
    'apps/arkhe-intra',
    'apps/arkhe-enterprise',
    'apps/arkhe-govtech',
    'apps/preflight',
    'apps/melodic-lab',
    'apps/chladni-dashboard',
  ];

  const baseline = JSON.parse(readFileSync(join(pkgRoot, 'slop_baseline.json'), 'utf8'));
  for (const appRel of expectedWebApps) {
    const metrics = baseline.targets?.[appRel]?.metrics;
    assert.ok(metrics, `slop_baseline.json deve declarar métricas para ${appRel}`);
    assert.equal(
      metrics.app_banned_palette_hits,
      0,
      `slop_baseline.json deve exigir app_banned_palette_hits === 0 em ${appRel} (obtido: ${metrics.app_banned_palette_hits})`,
    );
    assert.equal(
      metrics.layout_animations,
      0,
      `slop_baseline.json deve exigir layout_animations === 0 em ${appRel} (obtido: ${metrics.layout_animations})`,
    );
  }

  for (const cleanCopyApp of ['apps/preflight', 'apps/melodic-lab']) {
    assert.equal(
      baseline.targets[cleanCopyApp].metrics.em_dashes,
      0,
      `slop_baseline.json deve exigir em_dashes === 0 em ${cleanCopyApp}`,
    );
  }

  const jsLintWorkflow = readFileSync(join(repoRoot, '.github/workflows/js-lint.yml'), 'utf8');
  assert.match(
    jsLintWorkflow,
    /\bpnpm run slop:gate\b/,
    '.github/workflows/js-lint.yml deve invocar `pnpm run slop:gate`',
  );
  assert.match(
    jsLintWorkflow,
    /node --test packages\/tokens\/tests\/\*\.test\.mjs/,
    '.github/workflows/js-lint.yml deve invocar `node --test packages/tokens/tests/*.test.mjs`',
  );

  const melodicLabWorkflow = readFileSync(
    join(repoRoot, '.github/workflows/melodic-lab-ci.yml'),
    'utf8',
  );
  assert.match(
    melodicLabWorkflow,
    /\bpnpm --filter @arkhe\/melodic-lab run build\b/,
    '.github/workflows/melodic-lab-ci.yml deve invocar `pnpm --filter @arkhe/melodic-lab run build`',
  );
});

test('slop-gate.mjs ignora arquivos de teste (e2e/, tests/, __tests__/, *.spec.*, *.test.*) mantendo detecção estrita em código de UI', () => {
  const slopGateScript = join(pkgRoot, 'scripts/slop-gate.mjs');
  const childEnv = { ...process.env, SLOP_GATE_IN_G0: '1' };
  const fixtureDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-gate-ignore-tests-'));

  try {
    for (const relDir of ['e2e', 'tests', '__tests__', 'app', 'components', 'src', 'public']) {
      mkdirSync(join(fixtureDir, relDir), { recursive: true });
    }

    // Arquivos de teste com travessão e classe banida opacity-40 devem ser ignorados
    writeFileSync(
      join(fixtureDir, 'e2e/trusted-types.spec.ts'),
      'export const title = "Suite E2E — opacity-40 deve ser ignorado";\n',
      'utf8',
    );
    writeFileSync(
      join(fixtureDir, 'tests/unit.test.ts'),
      'export const msg = "Teste unitário — opacity-40";\n',
      'utf8',
    );
    writeFileSync(
      join(fixtureDir, '__tests__/helper.tsx'),
      'export const Helper = () => <span className="opacity-40">Fixture — auxiliar</span>;\n',
      'utf8',
    );
    writeFileSync(
      join(fixtureDir, 'components/card.spec.tsx'),
      'export const CardSpec = () => <p className="opacity-40">Spec colocalizada — teste</p>;\n',
      'utf8',
    );
    writeFileSync(
      join(fixtureDir, 'src/format.test.ts'),
      'export const note = "Teste colocalizado — opacity-40";\n',
      'utf8',
    );

    // Código de UI limpo em app/, components/, src/ e public/
    writeFileSync(
      join(fixtureDir, 'app/page.tsx'),
      'export default function Page() { return <main>Painel limpo</main>; }\n',
      'utf8',
    );
    writeFileSync(
      join(fixtureDir, 'components/card.tsx'),
      'export function Card() { return <section>Cartão limpo</section>; }\n',
      'utf8',
    );
    writeFileSync(
      join(fixtureDir, 'src/view.tsx'),
      'export function View() { return <article>Visão limpa</article>; }\n',
      'utf8',
    );
    writeFileSync(
      join(fixtureDir, 'public/styles.css'),
      '.clean-ui { font-size: 14px; padding: 8px; }\n',
      'utf8',
    );

    const fixtureBaselinePath = join(fixtureDir, 'slop_baseline.json');
    const fixtureBaseline = {
      commit: 'fixture',
      target: fixtureDir,
      note: 'Baseline zerado para validar exclusão de arquivos de teste no slop-gate.mjs',
      targets: {
        [fixtureDir]: {
          commit: 'fixture',
          metrics: {
            dtcg_banned_palette_inventory: 0,
            dtcg_banned_semantic_refs: 0,
            app_banned_palette_hits: 0,
            hardcoded: 0,
            distinct_uncontracted_hex: 0,
            micro_text: 0,
            dim_text: 0,
            gradient_text: 0,
            radius_scales_max: 0,
            off_scale_spacing: 0,
            transition_all: 0,
            layout_animations: 0,
            interactive_divs: 0,
            focus_removed: 0,
            competing_libs: 0,
            sparkles: 0,
            em_dashes: 0,
            arrow_labels: 0,
          },
        },
      },
    };
    writeFileSync(fixtureBaselinePath, JSON.stringify(fixtureBaseline, null, 2) + '\n', 'utf8');

    // (1) Somente arquivos de teste têm em_dashes/opacity-40 -> deve passar com 0 ocorrências
    const cleanRes = spawnSync(
      process.execPath,
      [slopGateScript, `--target=${fixtureDir}`, `--baseline=${fixtureBaselinePath}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.equal(
      cleanRes.status,
      0,
      `slop-gate.mjs deve ignorar arquivos de teste (e2e/, tests/, __tests__/, *.spec.*, *.test.*); stdout=${cleanRes.stdout} stderr=${cleanRes.stderr}`,
    );
    assert.match(cleanRes.stdout, /em_dashes:\s*0\b/, 'em_dashes deve permanecer 0 quando só há ocorrências em arquivos de teste');
    assert.match(cleanRes.stdout, /dim_text:\s*0\b/, 'dim_text deve permanecer 0 quando só há opacity-40 em arquivos de teste');

    // (2) Regressões reais em código de UI (app/, components/, src/, public/) devem continuar falhando
    writeFileSync(
      join(fixtureDir, 'app/page.tsx'),
      'export default function Page() { return <main className="opacity-40">Painel — regressão</main>; }\n',
      'utf8',
    );
    writeFileSync(
      join(fixtureDir, 'components/card.tsx'),
      'export function Card() { return <section>Cartão — regressão</section>; }\n',
      'utf8',
    );
    writeFileSync(
      join(fixtureDir, 'src/view.tsx'),
      'export function View() { return <article className="opacity-40">Visão</article>; }\n',
      'utf8',
    );
    writeFileSync(
      join(fixtureDir, 'public/styles.css'),
      '.regressed-ui { color: #fe01dc; font-size: 14px; padding: 8px; }\n',
      'utf8',
    );

    const uiRegRes = spawnSync(
      process.execPath,
      [slopGateScript, `--target=${fixtureDir}`, `--baseline=${fixtureBaselinePath}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.notEqual(
      uiRegRes.status,
      0,
      `slop-gate.mjs deve bloquear regressões reais em app/, components/, src/ e public/; stdout=${uiRegRes.stdout} stderr=${uiRegRes.stderr}`,
    );
    assert.match(
      `${uiRegRes.stdout}\n${uiRegRes.stderr}`,
      /REJECTED_RATCHET_REGRESSION/,
      'Regressão em código de UI deve reportar REJECTED_RATCHET_REGRESSION',
    );
    assert.match(uiRegRes.stdout, /em_dashes:\s*2\b/, 'Deve contabilizar em_dashes em app/ e components/ (2 arquivos)');
    assert.match(uiRegRes.stdout, /dim_text:\s*2\b/, 'Deve contabilizar opacity-40 em app/ e src/ (2 arquivos)');
    assert.match(uiRegRes.stdout, /hardcoded:\s*1\b/, 'Deve contabilizar cor hardcoded em public/styles.css (1 ocorrência)');
  } finally {
    rmSync(fixtureDir, { recursive: true, force: true });
  }
});

test('apps/arkhe-intra cumpre Shape Lock (<= 3 escalas de raio) e tell_score_raw <= 25 no slop-gate --strict', () => {
  const slopGateScript = join(pkgRoot, 'scripts/slop-gate.mjs');
  const tmpReport = join(tmpdir(), `slop-audit-apps-arkhe-intra-${process.pid}.yaml`);
  const childEnv = { ...process.env, SLOP_GATE_IN_G0: '1' };

  try {
    const res = spawnSync(
      process.execPath,
      [slopGateScript, '--strict', '--skip-build', '--target=apps/arkhe-intra', `--out=${tmpReport}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );

    assert.equal(
      res.status,
      0,
      `apps/arkhe-intra deve passar no slop-gate --strict; stdout=${res.stdout} stderr=${res.stderr}`,
    );
    assert.match(
      res.stdout,
      /verdict:\s*"PASS"/,
      'apps/arkhe-intra deve atingir verdict: "PASS" no slop-gate --strict',
    );
    assert.match(
      res.stdout,
      /app_banned_palette_hits:\s*0\b/,
      'apps/arkhe-intra deve manter app_banned_palette_hits: 0',
    );
    assert.match(
      res.stdout,
      /transition_all:\s*0,\s*layout_animations:\s*0\b/,
      'apps/arkhe-intra deve manter transition_all: 0 e layout_animations: 0',
    );
    assert.match(
      res.stdout,
      /arrow_labels:\s*0\b/,
      'apps/arkhe-intra deve eliminar arrow_labels (0)',
    );
    assert.match(
      res.stdout,
      /hardcoded:\s*0\b/,
      'apps/arkhe-intra deve manter hardcoded: 0 (SLOP-I1)',
    );
    assert.match(
      res.stdout,
      /distinct_uncontracted_hex:\s*0\b/,
      'apps/arkhe-intra deve manter distinct_uncontracted_hex: 0 (SLOP-I1)',
    );
    assert.match(
      res.stdout,
      /em_dashes:\s*0\b/,
      'apps/arkhe-intra deve manter em_dashes: 0',
    );

    const radiusMatch = res.stdout.match(/radius_scales_max:\s*(\d+)/);
    assert.ok(radiusMatch, 'Saída do slop-gate deve emitir radius_scales_max');
    assert.ok(
      Number(radiusMatch[1]) <= 3,
      `apps/arkhe-intra deve cumprir Shape Lock (radius_scales_max <= 3, obtido: ${radiusMatch[1]})`,
    );

    const scoreMatch = res.stdout.match(/tell_score_raw:\s*(\d+)/);
    assert.ok(scoreMatch, 'Saída do slop-gate deve emitir tell_score_raw');
    assert.equal(
      Number(scoreMatch[1]),
      0,
      `apps/arkhe-intra deve atingir tell_score_raw === 0 (obtido: ${scoreMatch[1]})`,
    );
  } finally {
    if (existsSync(tmpReport)) unlinkSync(tmpReport);
  }
});

test('convergência de tokens em apps/arkhe-intra/app/**: 0 hexes não contratados, em_dashes === 0 e ratchet rebaixado em slop_baseline.json', () => {
  // 1. Coleta todos os hexes contratados na fonte canônica DTCG de @arkhe/tokens
  const dtcgDir = join(pkgRoot, 'src/dtcg');
  const contractedHex = new Set();
  const collectHex = (node) => {
    if (!node || typeof node !== 'object') return;
    if (typeof node.$value === 'string' && /^#[0-9a-f]{3,8}$/i.test(node.$value)) {
      contractedHex.add(node.$value.toLowerCase());
    }
    for (const value of Object.values(node)) collectHex(value);
  };
  for (const file of ['primitives.tokens.json', 'semantic.tokens.json', 'surfaces.tokens.json']) {
    collectHex(JSON.parse(readFileSync(join(dtcgDir, file), 'utf8')));
  }

  // 2. Garante que os aliases semânticos --arkhe-ink e --arkhe-muted existem em tokens.css
  const tokensCss = readFileSync(join(pkgRoot, 'dist/tokens.css'), 'utf8');
  assert.ok(tokensCss.includes('--arkhe-ink: var(--text-primary);'), 'tokens.css deve expor alias --arkhe-ink');
  assert.ok(tokensCss.includes('--arkhe-muted: var(--text-muted);'), 'tokens.css deve expor alias --arkhe-muted');

  // 3. Varre apps/arkhe-intra/app/** (.css, .tsx, .ts) exigindo 0 hexes não contratados
  const intraAppDir = join(repoRoot, 'apps/arkhe-intra/app');
  const walkApp = (dir, out = []) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.name.startsWith('.')) continue;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) walkApp(full, out);
      else if (/\.(?:css|tsx|ts)$/i.test(entry.name) && !entry.name.endsWith('.d.ts')) out.push(full);
    }
    return out;
  };
  const violations = [];
  for (const file of walkApp(intraAppDir)) {
    const content = readFileSync(file, 'utf8');
    const relPath = file.replace(repoRoot, '').replace(/^\/+/, '').replace(/\\/g, '/');
    for (const match of content.matchAll(/#([0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b/g)) {
      const hex = match[0].toLowerCase();
      if (!contractedHex.has(hex)) {
        violations.push(`${relPath}:${hex}`);
      }
    }
  }
  assert.deepEqual(
    violations,
    [],
    `apps/arkhe-intra/app/** deve conter 0 hexes não contratados (encontrados ${violations.length}): ${violations.slice(0, 10).join(', ')}`,
  );

  // 4. Exige teto rebaixado no ratchet slop_baseline.json para apps/arkhe-intra (restam apenas artefatos offline em public/)
  const baseline = JSON.parse(readFileSync(join(pkgRoot, 'slop_baseline.json'), 'utf8'));
  const intraMetrics = baseline.targets['apps/arkhe-intra'].metrics;
  assert.ok(
    intraMetrics.hardcoded <= 88,
    `slop_baseline.json apps/arkhe-intra.hardcoded deve ser <= 88 (obtido: ${intraMetrics.hardcoded})`,
  );
  assert.ok(
    intraMetrics.distinct_uncontracted_hex <= 45,
    `slop_baseline.json apps/arkhe-intra.distinct_uncontracted_hex deve ser <= 45 (obtido: ${intraMetrics.distinct_uncontracted_hex})`,
  );
  assert.equal(
    intraMetrics.em_dashes,
    0,
    `slop_baseline.json apps/arkhe-intra.em_dashes deve ser 0 (obtido: ${intraMetrics.em_dashes})`,
  );
  assert.equal(
    intraMetrics.micro_text,
    0,
    `slop_baseline.json apps/arkhe-intra.micro_text deve ser 0 (obtido: ${intraMetrics.micro_text})`,
  );
  assert.equal(
    intraMetrics.off_scale_spacing,
    0,
    `slop_baseline.json apps/arkhe-intra.off_scale_spacing deve ser 0 (obtido: ${intraMetrics.off_scale_spacing})`,
  );
  assert.equal(
    intraMetrics.radius_scales_max,
    0,
    `slop_baseline.json apps/arkhe-intra.radius_scales_max deve ser 0 (obtido: ${intraMetrics.radius_scales_max})`,
  );

  // 5. Confirma slop-gate --strict com tell_score_raw: 0, micro_text: 0, off_scale_spacing: 0, radius_scales_max: 0 e distinct_uncontracted_hex <= 45
  const slopGateScript = join(pkgRoot, 'scripts/slop-gate.mjs');
  const res = spawnSync(
    process.execPath,
    [slopGateScript, '--strict', '--skip-build', '--target=apps/arkhe-intra'],
    { cwd: repoRoot, encoding: 'utf8', env: { ...process.env, SLOP_GATE_IN_G0: '1' } },
  );
  assert.equal(res.status, 0, `slop-gate --strict falhou para apps/arkhe-intra: ${res.stdout}\n${res.stderr}`);
  assert.match(res.stdout, /micro_text:\s*0\b/, 'apps/arkhe-intra deve atingir micro_text: 0');
  assert.match(res.stdout, /off_scale_spacing:\s*0\b/, 'apps/arkhe-intra deve atingir off_scale_spacing: 0');
  assert.match(res.stdout, /radius_scales_max:\s*0\b/, 'apps/arkhe-intra deve atingir radius_scales_max: 0');
  assert.match(res.stdout, /type_scale_ok:\s*true\b/, 'apps/arkhe-intra deve atingir type_scale_ok: true');
  assert.match(res.stdout, /tell_score_raw:\s*0\b/, 'apps/arkhe-intra deve atingir tell_score_raw: 0');
  assert.match(res.stdout, /em_dashes:\s*0\b/, 'apps/arkhe-intra deve atingir em_dashes: 0');
  const distinctMatch = res.stdout.match(/distinct_uncontracted_hex:\s*(\d+)/);
  assert.ok(distinctMatch, 'slop-gate deve reportar distinct_uncontracted_hex');
  assert.ok(
    Number(distinctMatch[1]) <= 45,
    `apps/arkhe-intra deve manter distinct_uncontracted_hex <= 45 (obtido: ${distinctMatch[1]})`,
  );
});

test('apps/arkhe-enterprise mantém ratchet zerado (micro_text === 0, off_scale_spacing === 0, em_dashes === 0 e tell_score_raw === 0)', () => {
  const baseline = JSON.parse(readFileSync(join(pkgRoot, 'slop_baseline.json'), 'utf8'));
  const enterpriseMetrics = baseline.targets?.['apps/arkhe-enterprise']?.metrics;
  assert.ok(enterpriseMetrics, 'slop_baseline.json deve declarar targets["apps/arkhe-enterprise"].metrics');
  assert.equal(
    enterpriseMetrics.micro_text,
    0,
    `slop_baseline.json apps/arkhe-enterprise.micro_text deve ser 0 (obtido: ${enterpriseMetrics.micro_text})`,
  );
  assert.equal(
    enterpriseMetrics.off_scale_spacing,
    0,
    `slop_baseline.json apps/arkhe-enterprise.off_scale_spacing deve ser 0 (obtido: ${enterpriseMetrics.off_scale_spacing})`,
  );
  assert.equal(
    enterpriseMetrics.em_dashes,
    0,
    `slop_baseline.json apps/arkhe-enterprise.em_dashes deve ser 0 (obtido: ${enterpriseMetrics.em_dashes})`,
  );

  const a11yCss = readFileSync(join(repoRoot, 'apps/arkhe-enterprise/app/enterprise-a11y.css'), 'utf8');
  const microTextHits = [...a11yCss.matchAll(/font-size\s*:\s*(\d+(?:\.\d+)?)px/gi)]
    .filter((m) => Number(m[1]) > 0 && Number(m[1]) < 13)
    .map((m) => m[0]);
  assert.deepEqual(
    microTextHits,
    [],
    `apps/arkhe-enterprise/app/enterprise-a11y.css deve manter 0 micro-textos (< 13px), encontrado: ${microTextHits.join(', ')}`,
  );

  const offScaleSpacingHits = [];
  for (const decl of a11yCss.matchAll(/\b(?:padding|padding-(?:top|right|bottom|left)|gap)\s*:\s*([^;{}]+)/gi)) {
    const offValues = [...decl[1].matchAll(/(\d+(?:\.\d+)?)px/gi)]
      .map((m) => Number(m[1]))
      .filter((px) => px > 0 && px % 4 !== 0);
    if (offValues.length > 0) offScaleSpacingHits.push(decl[0].trim());
  }
  assert.deepEqual(
    offScaleSpacingHits,
    [],
    `apps/arkhe-enterprise/app/enterprise-a11y.css deve manter 0 padding/gap fora da grade de 4px, encontrado: ${offScaleSpacingHits.join(', ')}`,
  );

  const slopGateScript = join(pkgRoot, 'scripts/slop-gate.mjs');
  const res = spawnSync(
    process.execPath,
    [slopGateScript, '--strict', '--skip-build', '--target=apps/arkhe-enterprise'],
    { cwd: repoRoot, encoding: 'utf8', env: { ...process.env, SLOP_GATE_IN_G0: '1' } },
  );
  assert.equal(
    res.status,
    0,
    `slop-gate --strict falhou para apps/arkhe-enterprise: ${res.stdout}\n${res.stderr}`,
  );
  assert.match(res.stdout, /micro_text:\s*0\b/, 'apps/arkhe-enterprise deve atingir micro_text: 0');
  assert.match(res.stdout, /off_scale_spacing:\s*0\b/, 'apps/arkhe-enterprise deve atingir off_scale_spacing: 0');
  assert.match(res.stdout, /em_dashes:\s*0\b/, 'apps/arkhe-enterprise deve atingir em_dashes: 0');
  assert.match(res.stdout, /tell_score_raw:\s*0\b/, 'apps/arkhe-enterprise deve atingir tell_score_raw: 0');
  assert.match(res.stdout, /type_scale_ok:\s*true\b/, 'apps/arkhe-enterprise deve atingir type_scale_ok: true');
});

test('slop-gate.mjs fecha 3 pontos cegos (shorthand font:<13px, animate-pulse/bounce SLOP-I17 e backdrop-blur-md) e consumidores ativos estão limpos', () => {
  const slopGateScript = join(pkgRoot, 'scripts/slop-gate.mjs');
  const childEnv = { ...process.env, SLOP_GATE_IN_G0: '1' };

  // (a) Fixture sintética garante detecção de shorthand font:<13px, animate-pulse/bounce em .ts/.html e backdrop-blur-md
  const fixtureDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-gate-blind-spots-'));
  try {
    writeFileSync(
      join(fixtureDir, 'shorthand.css'),
      [
        '.a { font: 12px var(--arkhe-font-mono); }',
        '.b { font: 500 11px/18px sans-serif; }',
        '.ok { font: 500 13px/20px var(--arkhe-font-mono); }',
        '@media (prefers-reduced-motion: reduce) { * { transition-duration: 0ms !important; } }',
      ].join('\n') + '\n',
      'utf8',
    );
    writeFileSync(
      join(fixtureDir, 'skeleton.ts'),
      'export const tpl = `<div class="backdrop-blur-md motion-safe:animate-pulse"></div>`;\n',
      'utf8',
    );
    writeFileSync(
      join(fixtureDir, 'banner.html'),
      '<section class="animate-bounce">Carregando</section>\n',
      'utf8',
    );

    const strictRes = spawnSync(
      process.execPath,
      [slopGateScript, '--strict', '--skip-build', `--target=${fixtureDir}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    const combined = `${strictRes.stdout}\n${strictRes.stderr}`;
    assert.notEqual(
      strictRes.status,
      0,
      `slop-gate --strict deve falhar na fixture com shorthand font:<13px, animate-pulse/bounce e backdrop-blur-md; stdout=${strictRes.stdout} stderr=${strictRes.stderr}`,
    );
    assert.match(strictRes.stdout, /micro_text:\s*2\b/, 'slop-gate deve detectar 2 declarações shorthand font:<13px em micro_text');
    assert.match(strictRes.stdout, /layout_animations:\s*2\b/, 'slop-gate deve detectar animate-pulse em .ts e animate-bounce em .html em layout_animations');
    assert.match(strictRes.stdout, /backdrop_blur:\s*1\b/, 'slop-gate deve detectar backdrop-blur-md em backdrop_blur');
    assert.match(combined, /REJECTED_MOTION_VIOLATION/, 'animate-pulse/bounce deve acionar REJECTED_MOTION_VIOLATION (SLOP-I17/G4)');
    assert.match(combined, /REJECTED_STRUCTURE_SLOP/, 'backdrop-blur-md deve acionar REJECTED_STRUCTURE_SLOP (G3)');
  } finally {
    rmSync(fixtureDir, { recursive: true, force: true });
  }

  // (b) apps/arkhe-intra/app/credentials.css tem 0 shorthands font: < 13px
  const credentialsCss = readFileSync(join(repoRoot, 'apps/arkhe-intra/app/credentials.css'), 'utf8');
  const credentialShorthandHits = [
    ...credentialsCss.matchAll(/(?<![a-z0-9_-])font\s*:\s*(?:[a-z0-9-]+\s+)*(\d+(?:\.\d+)?)px\b/gi),
  ]
    .filter((m) => Number(m[1]) > 0 && Number(m[1]) < 13)
    .map((m) => m[0]);
  assert.deepEqual(
    credentialShorthandHits,
    [],
    `apps/arkhe-intra/app/credentials.css deve ter 0 shorthands font: < 13px, encontrado: ${credentialShorthandHits.join(', ')}`,
  );

  // (c) apps/melodic-lab/src/app/shared/async-state-primitives.ts tem 0 animate-pulse e expõe .craft-loading-panel/.craft-skeleton
  const asyncPrimitivesTs = readFileSync(
    join(repoRoot, 'apps/melodic-lab/src/app/shared/async-state-primitives.ts'),
    'utf8',
  );
  assert.doesNotMatch(
    asyncPrimitivesTs,
    /\banimate-(?:pulse|bounce)\b/,
    'apps/melodic-lab/src/app/shared/async-state-primitives.ts deve ter 0 ocorrências de animate-pulse/animate-bounce',
  );
  assert.ok(
    asyncPrimitivesTs.includes('data-loading-state'),
    'DeferredPanelSkeleton deve expor data-loading-state',
  );
  assert.ok(
    asyncPrimitivesTs.includes('craft-loading-panel') && asyncPrimitivesTs.includes('craft-skeleton'),
    'DeferredPanelSkeleton deve expor .craft-loading-panel e .craft-skeleton',
  );

  // (d) arkhe-file-upload.component.ts e header.ts não usam backdrop-blur-md (e arkhe-file-upload sem text-[11px])
  const fileUploadTs = readFileSync(
    join(repoRoot, 'packages/preflight-a11y/src/lib/file-upload/arkhe-file-upload.component.ts'),
    'utf8',
  );
  const melodicHeaderTs = readFileSync(
    join(repoRoot, 'apps/melodic-lab/src/app/components/header.ts'),
    'utf8',
  );
  assert.doesNotMatch(
    fileUploadTs,
    /\bbackdrop-blur-md\b/,
    'packages/preflight-a11y/src/lib/file-upload/arkhe-file-upload.component.ts não deve usar backdrop-blur-md',
  );
  assert.doesNotMatch(
    fileUploadTs,
    /\btext-\[11px\]/,
    'packages/preflight-a11y/src/lib/file-upload/arkhe-file-upload.component.ts não deve usar text-[11px]',
  );
  assert.doesNotMatch(
    melodicHeaderTs,
    /\bbackdrop-blur-md\b/,
    'apps/melodic-lab/src/app/components/header.ts não deve usar backdrop-blur-md',
  );
});

test('ratchet permanente: --all-apps audita packages/preflight-a11y com 0 regressões, bloqueia text-[<13px] (G6:REJECTED_RATCHET_REGRESSION) e valida Rank 1 (font:<13px, animate-pulse, backdrop-blur-md)', () => {
  const slopGateScript = join(pkgRoot, 'scripts/slop-gate.mjs');
  const childEnv = { ...process.env, SLOP_GATE_IN_G0: '1' };

  // (a) Contrato de baseline para packages/preflight-a11y e tailwind_micro_text
  const baseline = JSON.parse(readFileSync(join(pkgRoot, 'slop_baseline.json'), 'utf8'));
  const a11yMetrics = baseline.targets?.['packages/preflight-a11y']?.metrics;
  assert.ok(a11yMetrics, 'slop_baseline.json deve declarar targets["packages/preflight-a11y"].metrics');
  for (const [metric, val] of Object.entries(a11yMetrics)) {
    assert.equal(
      val,
      0,
      `slop_baseline.json deve travar packages/preflight-a11y.${metric} em 0 (obtido: ${val})`,
    );
  }
  assert.equal(
    baseline.targets['apps/preflight'].metrics.tailwind_micro_text,
    112,
    'slop_baseline.json deve congelar apps/preflight.tailwind_micro_text em 112',
  );
  assert.equal(
    baseline.targets['apps/melodic-lab'].metrics.tailwind_micro_text,
    148,
    'slop_baseline.json deve congelar apps/melodic-lab.tailwind_micro_text em 148',
  );
  for (const zeroTarget of [
    'apps/arkhe-intra',
    'apps/arkhe-enterprise',
    'apps/arkhe-govtech',
    'apps/chladni-dashboard',
    'packages/preflight-a11y',
  ]) {
    assert.equal(
      baseline.targets[zeroTarget].metrics.tailwind_micro_text,
      0,
      `slop_baseline.json deve travar ${zeroTarget}.tailwind_micro_text em 0`,
    );
    assert.equal(
      baseline.targets[zeroTarget].metrics.banned_animations,
      0,
      `slop_baseline.json deve travar ${zeroTarget}.banned_animations em 0`,
    );
    assert.equal(
      baseline.targets[zeroTarget].metrics.backdrop_blur_md,
      0,
      `slop_baseline.json deve travar ${zeroTarget}.backdrop_blur_md em 0`,
    );
  }

  // (b) --all-apps audita packages/preflight-a11y com 0 regressões e verdict PASS_RATCHET
  const allAppsRes = spawnSync(
    process.execPath,
    [slopGateScript, '--all-apps', '--skip-build'],
    { cwd: repoRoot, encoding: 'utf8', env: childEnv },
  );
  assert.equal(
    allAppsRes.status,
    0,
    `slop-gate.mjs --all-apps deve passar com 0 regressões em todos os 7 alvos; stdout=${allAppsRes.stdout} stderr=${allAppsRes.stderr}`,
  );
  const blocks = allAppsRes.stdout.split(/^---$/m);
  const a11yBlock = blocks.find((b) => b.includes('target: "packages/preflight-a11y"'));
  assert.ok(a11yBlock, 'slop-gate.mjs --all-apps deve auditar packages/preflight-a11y');
  assert.match(a11yBlock, /regressions:\s*0\b/, 'packages/preflight-a11y deve ter 0 regressões');
  assert.match(a11yBlock, /tailwind_micro_text:\s*0\b/, 'packages/preflight-a11y deve ter tailwind_micro_text: 0');
  assert.match(a11yBlock, /backdrop_blur_md:\s*0\b/, 'packages/preflight-a11y deve ter backdrop_blur_md: 0');
  assert.match(a11yBlock, /verdict:\s*"PASS_RATCHET"/, 'packages/preflight-a11y deve emitir verdict PASS_RATCHET');

  // (c) Injetar text-[10px], shorthand font:<13px, animate-pulse/animate-bounce e backdrop-blur-md em fixture Angular falha G6:REJECTED_RATCHET_REGRESSION
  const fixtureDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-gate-rank1-fixture-'));
  try {
    writeFileSync(
      join(fixtureDir, 'widget.component.ts'),
      [
        'export const template = `',
        '  <section class="backdrop-blur-md rounded-xl p-4">',
        '    <span class="text-[10px]">Micro texto injetado</span>',
        '    <div class="motion-safe:animate-pulse animate-bounce h-4"></div>',
        '  </section>',
        '`;',
      ].join('\n'),
      'utf8',
    );
    writeFileSync(
      join(fixtureDir, 'widget.css'),
      '.legacy-shorthand { font: 500 10px/14px monospace; }\n@media (prefers-reduced-motion: reduce) { * { transition-duration: 0ms !important; } }\n',
      'utf8',
    );
    const fixtureBaselinePath = join(fixtureDir, 'slop_baseline.json');
    writeFileSync(
      fixtureBaselinePath,
      JSON.stringify(
        {
          commit: 'fixture',
          target: fixtureDir,
          targets: {
            [fixtureDir]: {
              commit: 'fixture',
              metrics: {
                dtcg_banned_palette_inventory: 0,
                dtcg_banned_semantic_refs: 0,
                app_banned_palette_hits: 0,
                hardcoded: 0,
                distinct_uncontracted_hex: 0,
                micro_text: 0,
                tailwind_micro_text: 0,
                dim_text: 0,
                gradient_text: 0,
                radius_scales_max: 0,
                off_scale_spacing: 0,
                transition_all: 0,
                layout_animations: 0,
                banned_animations: 0,
                backdrop_blur_md: 0,
                interactive_divs: 0,
                focus_removed: 0,
                competing_libs: 0,
                sparkles: 0,
                em_dashes: 0,
                arrow_labels: 0,
              },
            },
          },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );

    const ratchetRes = spawnSync(
      process.execPath,
      [slopGateScript, '--skip-build', `--target=${fixtureDir}`, `--baseline=${fixtureBaselinePath}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    const ratchetCombined = `${ratchetRes.stdout}\n${ratchetRes.stderr}`;
    assert.notEqual(
      ratchetRes.status,
      0,
      `Fixture com text-[10px]/shorthand font/animate-pulse/backdrop-blur-md deve falhar ratchet; stdout=${ratchetRes.stdout} stderr=${ratchetRes.stderr}`,
    );
    assert.match(ratchetCombined, /G6:REJECTED_RATCHET_REGRESSION/, 'Fixture deve falhar com G6:REJECTED_RATCHET_REGRESSION');
    assert.match(ratchetCombined, /tailwind_micro_text:0->1\b/, 'Fixture deve acusar tailwind_micro_text:0->1');
    assert.match(ratchetCombined, /micro_text:0->1\b/, 'Fixture deve acusar micro_text:0->1 para shorthand font:<13px');
    assert.match(ratchetCombined, /banned_animations:0->2\b/, 'Fixture deve acusar banned_animations:0->2 para animate-pulse/animate-bounce');
    assert.match(ratchetCombined, /backdrop_blur_md:0->1\b/, 'Fixture deve acusar backdrop_blur_md:0->1');
  } finally {
    rmSync(fixtureDir, { recursive: true, force: true });
  }

  // (d) Asserções Rank 1 nos 4 arquivos reais corrigidos
  const credentialsCss = readFileSync(join(repoRoot, 'apps/arkhe-intra/app/credentials.css'), 'utf8');
  const credentialsShorthandMicro = [...credentialsCss.matchAll(/(?<![a-z0-9_-])font\s*:\s*(?:[a-z0-9-]+\s+)*(\d+(?:\.\d+)?)px\b/gi)]
    .filter((m) => Number(m[1]) > 0 && Number(m[1]) < 13)
    .map((m) => m[0]);
  assert.deepEqual(
    credentialsShorthandMicro,
    [],
    `apps/arkhe-intra/app/credentials.css deve ter 0 shorthands font:<13px (encontrado: ${credentialsShorthandMicro.join(', ')})`,
  );

  const asyncPrimitivesTs = readFileSync(
    join(repoRoot, 'apps/melodic-lab/src/app/shared/async-state-primitives.ts'),
    'utf8',
  );
  assert.doesNotMatch(
    asyncPrimitivesTs,
    /\banimate-(?:pulse|bounce)\b/,
    'apps/melodic-lab/src/app/shared/async-state-primitives.ts não deve usar animate-pulse/animate-bounce (SLOP-I17)',
  );
  assert.ok(
    asyncPrimitivesTs.includes('craft-skeleton'),
    'DeferredPanelSkeleton deve usar .craft-skeleton no lugar de animate-pulse',
  );

  const fileUploadTs = readFileSync(
    join(repoRoot, 'packages/preflight-a11y/src/lib/file-upload/arkhe-file-upload.component.ts'),
    'utf8',
  );
  assert.equal(
    fileUploadTs.includes('backdrop-blur-md'),
    false,
    'packages/preflight-a11y/src/lib/file-upload/arkhe-file-upload.component.ts não deve usar backdrop-blur-md',
  );
  const uploadMicroText = [...fileUploadTs.matchAll(/\btext-\[(\d+(?:\.\d+)?)px\]/g)]
    .filter((m) => Number(m[1]) > 0 && Number(m[1]) < 13)
    .map((m) => m[0]);
  assert.deepEqual(
    uploadMicroText,
    [],
    `arkhe-file-upload.component.ts não deve usar text-[<13px] (encontrado: ${uploadMicroText.join(', ')})`,
  );

  const melodicHeaderTs = readFileSync(
    join(repoRoot, 'apps/melodic-lab/src/app/components/header.ts'),
    'utf8',
  );
  assert.equal(
    melodicHeaderTs.includes('backdrop-blur-md'),
    false,
    'apps/melodic-lab/src/app/components/header.ts não deve usar backdrop-blur-md',
  );
});

function createZeroBaselineFile(dir) {
  const baselinePath = join(dir, 'slop_baseline.json');
  writeFileSync(
    baselinePath,
    JSON.stringify(
      {
        commit: 'fixture',
        target: dir,
        targets: {
          [dir]: {
            commit: 'fixture',
            metrics: {
              dtcg_banned_palette_inventory: 0,
              dtcg_banned_semantic_refs: 0,
              app_banned_palette_hits: 0,
              hardcoded: 0,
              distinct_uncontracted_hex: 0,
              micro_text: 0,
              tailwind_micro_text: 0,
              dim_text: 0,
              gradient_text: 0,
              radius_scales_max: 0,
              off_scale_spacing: 0,
              transition_all: 0,
              layout_animations: 0,
              banned_animations: 0,
              backdrop_blur_md: 0,
              interactive_divs: 0,
              focus_removed: 0,
              competing_libs: 0,
              sparkles: 0,
              em_dashes: 0,
              arrow_labels: 0,
              cosmetic_cosplay: 0,
              prose_exceeds_code: 0,
              facade_surfaces: 0,
              unverified_claims: 0,
            },
          },
        },
      },
      null,
      2,
    ) + '\n',
    'utf8',
  );
  return baselinePath;
}

test('SLOP-I29 (REJECTED_COSMETIC_COSPLAY): bloqueia traffic lights macOS e partículas decorativas na primeira dobra sem falso-positivo em canvas acessível', async () => {
  const contract = JSON.parse(readFileSync(join(pkgRoot, 'src/dtcg/dashboard-craft.tokens.json'), 'utf8'));
  const tokensCss = readFileSync(join(pkgRoot, 'dist/tokens.css'), 'utf8');
  const mod = await import(new URL('../dist/index.js', import.meta.url));
  const slopGateScript = join(pkgRoot, 'scripts/slop-gate.mjs');
  const childEnv = { ...process.env, SLOP_GATE_IN_G0: '1' };

  // Contrato evaluateSlopGates: SLOP-I29 aciona REJECTED_COSMETIC_COSPLAY
  const snap = structuredClone(collectCleanRealAppSnapshot(mod, contract, tokensCss));
  snap.layout.cosmeticCosplayMatches = ['hero.tsx: macOS traffic lights (#ff5f56/#ffbd2e/#27c93f)'];
  const evalRes = mod.evaluateSlopGates(snap);
  assert.equal(evalRes.invariants.find((i) => i.id === 'SLOP-I29').rejectionCode, 'REJECTED_COSMETIC_COSPLAY');
  assert.equal(evalRes.report.verdict, 'FAIL_STRUCTURE');

  // Fixture positiva: traffic lights macOS + 26 partículas brilhantes na primeira dobra
  const badDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-i29-bad-'));
  try {
    writeFileSync(
      join(badDir, 'styles.css'),
      '@media (prefers-reduced-motion: reduce) { * { transition-duration: 0ms !important; } }\n',
      'utf8',
    );
    writeFileSync(
      join(badDir, 'hero.tsx'),
      [
        'export function PersonalHero() {',
        '  const glowingParticles = Array.from({ length: 26 }, (_, i) => i);',
        '  return (',
        '    <section className="macos-window">',
        '      <div className="traffic-lights">',
        '        <span style={{ background: "#ff5f56" }} />',
        '        <span style={{ background: "#ffbd2e" }} />',
        '        <span style={{ background: "#27c93f" }} />',
        '      </div>',
        '      {glowingParticles.map((p) => <span key={p} className="glow-particle" />)}',
        '    </section>',
        '  );',
        '}',
      ].join('\n'),
      'utf8',
    );
    const badBaseline = createZeroBaselineFile(badDir);

    const strictRes = spawnSync(
      process.execPath,
      [slopGateScript, '--strict', '--skip-build', `--target=${badDir}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.notEqual(strictRes.status, 0, 'SLOP-I29 deve falhar em --strict diante de traffic lights macOS e 26 partículas decorativas');
    assert.match(`${strictRes.stdout}\n${strictRes.stderr}`, /REJECTED_COSMETIC_COSPLAY/, 'Saída --strict deve acusar REJECTED_COSMETIC_COSPLAY');
    assert.match(strictRes.stdout, /cosmetic_cosplay:\s*[1-9]\d*\b/, 'Relatório deve contabilizar cosmetic_cosplay > 0');

    const ratchetRes = spawnSync(
      process.execPath,
      [slopGateScript, '--skip-build', `--target=${badDir}`, `--baseline=${badBaseline}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.notEqual(ratchetRes.status, 0, 'SLOP-I29 deve falhar em ratchet para regressão net-new');
    assert.match(`${ratchetRes.stdout}\n${ratchetRes.stderr}`, /cosmetic_cosplay:0->[1-9]\d*\b/, 'Ratchet deve acusar regressão em cosmetic_cosplay');
  } finally {
    rmSync(badDir, { recursive: true, force: true });
  }

  // Fixture negativa (legítima): canvas científico acessível com role="img" e aria-label + testes
  const goodDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-i29-good-'));
  try {
    mkdirSync(join(goodDir, 'tests'), { recursive: true });
    writeFileSync(
      join(goodDir, 'styles.css'),
      '@media (prefers-reduced-motion: reduce) { * { transition-duration: 0ms !important; } }\n',
      'utf8',
    );
    writeFileSync(
      join(goodDir, 'visualizer.tsx'),
      [
        'export function AcousticVisualizer() {',
        '  const samples = Array.from({ length: 32 }, (_, i) => i * 0.1);',
        '  return <canvas role="img" aria-label="Espectro acústico medido" data-samples={samples.length} />;',
        '}',
      ].join('\n'),
      'utf8',
    );
    writeFileSync(
      join(goodDir, 'tests/visualizer.test.mjs'),
      'import assert from "node:assert/strict"; assert.equal(1 + 1, 2);\n',
      'utf8',
    );
    const goodBaseline = createZeroBaselineFile(goodDir);

    const strictGood = spawnSync(
      process.execPath,
      [slopGateScript, '--strict', '--skip-build', `--target=${goodDir}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.equal(strictGood.status, 0, `Caso legítimo SLOP-I29 não deve gerar falso-positivo: ${strictGood.stdout}\n${strictGood.stderr}`);
    assert.match(strictGood.stdout, /cosmetic_cosplay:\s*0\b/);

    const ratchetGood = spawnSync(
      process.execPath,
      [slopGateScript, '--skip-build', `--target=${goodDir}`, `--baseline=${goodBaseline}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.equal(ratchetGood.status, 0, `Caso legítimo SLOP-I29 deve passar em ratchet: ${ratchetGood.stdout}\n${ratchetGood.stderr}`);
  } finally {
    rmSync(goodDir, { recursive: true, force: true });
  }
});

test('SLOP-I30 (REJECTED_PROSE_EXCEEDS_CODE): bloqueia README maior que código executável sem testes e aprova pacote balanceado com testes', async () => {
  const contract = JSON.parse(readFileSync(join(pkgRoot, 'src/dtcg/dashboard-craft.tokens.json'), 'utf8'));
  const tokensCss = readFileSync(join(pkgRoot, 'dist/tokens.css'), 'utf8');
  const mod = await import(new URL('../dist/index.js', import.meta.url));
  const slopGateScript = join(pkgRoot, 'scripts/slop-gate.mjs');
  const childEnv = { ...process.env, SLOP_GATE_IN_G0: '1' };

  // Contrato evaluateSlopGates: SLOP-I30 aciona REJECTED_PROSE_EXCEEDS_CODE
  const snap = structuredClone(collectCleanRealAppSnapshot(mod, contract, tokensCss));
  snap.ownership.proseExceedsCodeMatches = ['README.md (80 LOC) > código executável (8 LOC) sem testes'];
  const evalRes = mod.evaluateSlopGates(snap);
  assert.equal(evalRes.invariants.find((i) => i.id === 'SLOP-I30').rejectionCode, 'REJECTED_PROSE_EXCEEDS_CODE');
  assert.equal(evalRes.report.verdict, 'FAIL_SLOP');

  // Fixture positiva: README de 45 linhas vs 3 linhas de código e 0 testes
  const badDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-i30-bad-'));
  try {
    const bloatedReadme = Array.from({ length: 45 }, (_, i) => `Linha de manifesto arquitetural ${i + 1} sem código correspondente.`).join('\n') + '\n';
    writeFileSync(join(badDir, 'README.md'), bloatedReadme, 'utf8');
    writeFileSync(join(badDir, 'index.ts'), 'export function ping() {\n  return "ok";\n}\n', 'utf8');
    writeFileSync(
      join(badDir, 'styles.css'),
      '@media (prefers-reduced-motion: reduce) { * { transition-duration: 0ms !important; } }\n',
      'utf8',
    );
    const badBaseline = createZeroBaselineFile(badDir);

    const strictRes = spawnSync(
      process.execPath,
      [slopGateScript, '--strict', '--skip-build', `--target=${badDir}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.notEqual(strictRes.status, 0, 'SLOP-I30 deve falhar em --strict quando README LOC > código executável LOC sem testes');
    assert.match(`${strictRes.stdout}\n${strictRes.stderr}`, /REJECTED_PROSE_EXCEEDS_CODE/, 'Saída --strict deve acusar REJECTED_PROSE_EXCEEDS_CODE');
    assert.match(strictRes.stdout, /prose_exceeds_code:\s*1\b/);

    const ratchetRes = spawnSync(
      process.execPath,
      [slopGateScript, '--skip-build', `--target=${badDir}`, `--baseline=${badBaseline}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.notEqual(ratchetRes.status, 0, 'SLOP-I30 deve falhar em ratchet para README inflado net-new');
    assert.match(`${ratchetRes.stdout}\n${ratchetRes.stderr}`, /prose_exceeds_code:0->1\b/);
  } finally {
    rmSync(badDir, { recursive: true, force: true });
  }

  // Fixture negativa (legítima): README conciso + código real + testes executáveis
  const goodDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-i30-good-'));
  try {
    mkdirSync(join(goodDir, 'tests'), { recursive: true });
    writeFileSync(join(goodDir, 'README.md'), '# Módulo utilitário\n\nSoma determinística com teste.\n', 'utf8');
    writeFileSync(
      join(goodDir, 'index.ts'),
      [
        'export function sum(values: number[]): number {',
        '  let total = 0;',
        '  for (const v of values) {',
        '    total += v;',
        '  }',
        '  return total;',
        '}',
      ].join('\n') + '\n',
      'utf8',
    );
    writeFileSync(
      join(goodDir, 'tests/index.test.mjs'),
      'import assert from "node:assert/strict";\nassert.equal(1 + 2, 3);\n',
      'utf8',
    );
    writeFileSync(
      join(goodDir, 'styles.css'),
      '@media (prefers-reduced-motion: reduce) { * { transition-duration: 0ms !important; } }\n',
      'utf8',
    );
    const goodBaseline = createZeroBaselineFile(goodDir);

    const strictGood = spawnSync(
      process.execPath,
      [slopGateScript, '--strict', '--skip-build', `--target=${goodDir}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.equal(strictGood.status, 0, `Caso legítimo SLOP-I30 não deve gerar falso-positivo: ${strictGood.stdout}\n${strictGood.stderr}`);
    assert.match(strictGood.stdout, /prose_exceeds_code:\s*0\b/);

    const ratchetGood = spawnSync(
      process.execPath,
      [slopGateScript, '--skip-build', `--target=${goodDir}`, `--baseline=${goodBaseline}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.equal(ratchetGood.status, 0);
  } finally {
    rmSync(goodDir, { recursive: true, force: true });
  }
});

test('SLOP-I31 (REJECTED_FACADE_SURFACE): bloqueia catálogo estático inflado de modelos, scaffolds decorativos e wrapper sem consumidor/teste', async () => {
  const contract = JSON.parse(readFileSync(join(pkgRoot, 'src/dtcg/dashboard-craft.tokens.json'), 'utf8'));
  const tokensCss = readFileSync(join(pkgRoot, 'dist/tokens.css'), 'utf8');
  const mod = await import(new URL('../dist/index.js', import.meta.url));
  const slopGateScript = join(pkgRoot, 'scripts/slop-gate.mjs');
  const childEnv = { ...process.env, SLOP_GATE_IN_G0: '1' };

  // Contrato evaluateSlopGates: SLOP-I31 aciona REJECTED_FACADE_SURFACE
  const snap = structuredClone(collectCleanRealAppSnapshot(mod, contract, tokensCss));
  snap.fragmentation.facadeSurfaceMatches = ['chat.tsx: catálogo estático inflado com 30 modelos sem backend/teste'];
  const evalRes = mod.evaluateSlopGates(snap);
  assert.equal(evalRes.invariants.find((i) => i.id === 'SLOP-I31').rejectionCode, 'REJECTED_FACADE_SURFACE');
  assert.equal(evalRes.report.verdict, 'FAIL_SLOP');

  // Fixture positiva: lista estática de 30 modelos + jogo Three.js de fase única + 8 agentes em todo list + wrapper PDF-only + módulo órfão
  const badDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-i31-bad-'));
  try {
    mkdirSync(join(badDir, 'src/components'), { recursive: true });
    writeFileSync(
      join(badDir, 'styles.css'),
      '@media (prefers-reduced-motion: reduce) { * { transition-duration: 0ms !important; } }\n',
      'utf8',
    );
    const modelEntries = Array.from({ length: 30 }, (_, i) => `"model-${i + 1}"`).join(', ');
    writeFileSync(
      join(badDir, 'src/chat-facade.tsx'),
      `export const chatModels = [${modelEntries}];\nexport function ChatPicker() { return <select>{chatModels.map((m) => <option key={m}>{m}</option>)}</select>; }\n`,
      'utf8',
    );
    writeFileSync(
      join(badDir, 'src/game-scaffold.ts'),
      'import * as THREE from "three";\nexport function startGame() { const scene = new THREE.Scene(); const level1 = true; return { scene, level1 }; }\n',
      'utf8',
    );
    writeFileSync(
      join(badDir, 'src/todo-agents.ts'),
      'export const agents = ["planner", "coder", "critic", "qa", "pm", "designer", "ops", "auditor"];\nexport function runTodoAgents(todoList: string[]) { return { agents, todoList }; }\n',
      'utf8',
    );
    writeFileSync(
      join(badDir, 'src/pdf-reader.tsx'),
      'export function PdfPaperReader() { const uploadPdf = (file: File) => file.name; return <input type="file" accept=".pdf" aria-label="Enviar PDF" onChange={(e) => uploadPdf(e.target.files![0])} />; }\n',
      'utf8',
    );
    writeFileSync(
      join(badDir, 'src/components/orphan-wrapper.tsx'),
      'export function OrphanCampusWidget() { return <section>Sem consumidor nem teste</section>; }\n',
      'utf8',
    );
    const badBaseline = createZeroBaselineFile(badDir);

    const strictRes = spawnSync(
      process.execPath,
      [slopGateScript, '--strict', '--skip-build', `--target=${badDir}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.notEqual(strictRes.status, 0, 'SLOP-I31 deve falhar em --strict diante de superfícies de fachada');
    assert.match(`${strictRes.stdout}\n${strictRes.stderr}`, /REJECTED_FACADE_SURFACE/, 'Saída --strict deve acusar REJECTED_FACADE_SURFACE');
    assert.match(strictRes.stdout, /facade_surfaces:\s*[4-9]\d*\b/, 'Deve detectar múltiplas violações de fachada (catálogo estático, Three.js fase única, 8 agentes todo, PDF-only e módulo órfão)');

    const ratchetRes = spawnSync(
      process.execPath,
      [slopGateScript, '--skip-build', `--target=${badDir}`, `--baseline=${badBaseline}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.notEqual(ratchetRes.status, 0, 'SLOP-I31 deve falhar em ratchet para superfícies de fachada net-new');
    assert.match(`${ratchetRes.stdout}\n${ratchetRes.stderr}`, /facade_surfaces:0->[4-9]\d*\b/);
  } finally {
    rmSync(badDir, { recursive: true, force: true });
  }

  // Fixture negativa (legítima): componente consumido + catálogo enxuto alimentado por endpoint + teste executável
  const goodDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-i31-good-'));
  try {
    mkdirSync(join(goodDir, 'src/components'), { recursive: true });
    mkdirSync(join(goodDir, 'tests'), { recursive: true });
    writeFileSync(
      join(goodDir, 'styles.css'),
      '@media (prefers-reduced-motion: reduce) { * { transition-duration: 0ms !important; } }\n',
      'utf8',
    );
    writeFileSync(
      join(goodDir, 'src/components/model-selector.tsx'),
      'export function ModelSelector({ models }: { models: string[] }) { return <select aria-label="Modelo">{models.map((m) => <option key={m}>{m}</option>)}</select>; }\n',
      'utf8',
    );
    writeFileSync(
      join(goodDir, 'src/app.tsx'),
      'import { ModelSelector } from "./components/model-selector";\nexport async function App() { const models = await fetch("/api/models").then((r) => r.json()); return <ModelSelector models={models} />; }\n',
      'utf8',
    );
    writeFileSync(
      join(goodDir, 'tests/model-selector.test.mjs'),
      'import assert from "node:assert/strict";\nassert.ok(true);\n',
      'utf8',
    );
    const goodBaseline = createZeroBaselineFile(goodDir);

    const strictGood = spawnSync(
      process.execPath,
      [slopGateScript, '--strict', '--skip-build', `--target=${goodDir}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.equal(strictGood.status, 0, `Caso legítimo SLOP-I31 não deve gerar falso-positivo: ${strictGood.stdout}\n${strictGood.stderr}`);
    assert.match(strictGood.stdout, /facade_surfaces:\s*0\b/);

    const ratchetGood = spawnSync(
      process.execPath,
      [slopGateScript, '--skip-build', `--target=${goodDir}`, `--baseline=${goodBaseline}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.equal(ratchetGood.status, 0);
  } finally {
    rmSync(goodDir, { recursive: true, force: true });
  }
});

test('SLOP-I32 (REJECTED_UNVERIFIED_CLAIM): bloqueia retorno 3000% em backtest e slogans sem evidência e aprova métricas com artefato reproduzível', async () => {
  const contract = JSON.parse(readFileSync(join(pkgRoot, 'src/dtcg/dashboard-craft.tokens.json'), 'utf8'));
  const tokensCss = readFileSync(join(pkgRoot, 'dist/tokens.css'), 'utf8');
  const mod = await import(new URL('../dist/index.js', import.meta.url));
  const slopGateScript = join(pkgRoot, 'scripts/slop-gate.mjs');
  const childEnv = { ...process.env, SLOP_GATE_IN_G0: '1' };

  // Contrato evaluateSlopGates: SLOP-I32 aciona REJECTED_UNVERIFIED_CLAIM
  const snap = structuredClone(collectCleanRealAppSnapshot(mod, contract, tokensCss));
  snap.ownership.unverifiedClaimMatches = ['landing.tsx: 3000% retorno anualizado no backtest sem artefato reproduzível'];
  const evalRes = mod.evaluateSlopGates(snap);
  assert.equal(evalRes.invariants.find((i) => i.id === 'SLOP-I32').rejectionCode, 'REJECTED_UNVERIFIED_CLAIM');
  assert.equal(evalRes.report.verdict, 'FAIL_SLOP');

  // Fixture positiva: backtest 3000% + "beats Tailwind" + "replaces your OS" sem artefato reproduzível
  const badDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-i32-bad-'));
  try {
    mkdirSync(join(badDir, 'tests'), { recursive: true });
    writeFileSync(
      join(badDir, 'styles.css'),
      '@media (prefers-reduced-motion: reduce) { * { transition-duration: 0ms !important; } }\n',
      'utf8',
    );
    writeFileSync(
      join(badDir, 'landing.tsx'),
      [
        'export function HypeLanding() {',
        '  return (',
        '    <main>',
        '      <h1>UI Kit that beats Tailwind and replaces your OS</h1>',
        '      <p>AI crypto trading bot with 3000% annualized return in backtest.</p>',
        '    </main>',
        '  );',
        '}',
      ].join('\n'),
      'utf8',
    );
    writeFileSync(
      join(badDir, 'tests/landing.test.mjs'),
      'import assert from "node:assert/strict"; assert.ok(true);\n',
      'utf8',
    );
    const badBaseline = createZeroBaselineFile(badDir);

    const strictRes = spawnSync(
      process.execPath,
      [slopGateScript, '--strict', '--skip-build', `--target=${badDir}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.notEqual(strictRes.status, 0, 'SLOP-I32 deve falhar em --strict diante de alegações não verificadas');
    assert.match(`${strictRes.stdout}\n${strictRes.stderr}`, /REJECTED_UNVERIFIED_CLAIM/, 'Saída --strict deve acusar REJECTED_UNVERIFIED_CLAIM');
    assert.match(strictRes.stdout, /unverified_claims:\s*[3-9]\d*\b/, 'Deve contabilizar as 3 alegações não verificadas (beats Tailwind, replaces your OS, 3000% backtest)');

    const ratchetRes = spawnSync(
      process.execPath,
      [slopGateScript, '--skip-build', `--target=${badDir}`, `--baseline=${badBaseline}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.notEqual(ratchetRes.status, 0, 'SLOP-I32 deve falhar em ratchet para alegações não verificadas net-new');
    assert.match(`${ratchetRes.stdout}\n${ratchetRes.stderr}`, /unverified_claims:0->[3-9]\d*\b/);
  } finally {
    rmSync(badDir, { recursive: true, force: true });
  }

  // Fixture negativa (legítima): métrica técnica acompanhada de referência a artefato reproduzível
  const goodDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-i32-good-'));
  try {
    mkdirSync(join(goodDir, 'tests'), { recursive: true });
    writeFileSync(
      join(goodDir, 'styles.css'),
      '@media (prefers-reduced-motion: reduce) { * { transition-duration: 0ms !important; } }\n',
      'utf8',
    );
    writeFileSync(
      join(goodDir, 'metrics.tsx'),
      [
        'export function VerifiedMetrics() {',
        '  return (',
        '    <section>',
        '      <p>Latência p99 medida em 18ms (evidência reproduzível em evidence/latency-report.json, sha256: 0xabc123).</p>',
        '      <p>Cobertura de testes: 98% verificada no relatório audit_report.yaml.</p>',
        '    </section>',
        '  );',
        '}',
      ].join('\n'),
      'utf8',
    );
    writeFileSync(
      join(goodDir, 'tests/metrics.test.mjs'),
      'import assert from "node:assert/strict"; assert.ok(true);\n',
      'utf8',
    );
    const goodBaseline = createZeroBaselineFile(goodDir);

    const strictGood = spawnSync(
      process.execPath,
      [slopGateScript, '--strict', '--skip-build', `--target=${goodDir}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.equal(strictGood.status, 0, `Caso legítimo SLOP-I32 não deve gerar falso-positivo: ${strictGood.stdout}\n${strictGood.stderr}`);
    assert.match(strictGood.stdout, /unverified_claims:\s*0\b/);

    const ratchetGood = spawnSync(
      process.execPath,
      [slopGateScript, '--skip-build', `--target=${goodDir}`, `--baseline=${goodBaseline}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.equal(ratchetGood.status, 0);
  } finally {
    rmSync(goodDir, { recursive: true, force: true });
  }
});

test('contrato Camada 1/Camada 2: nenhum token --craft-* em Camada 2 emite #hex ou rgba() literal e resolve para os valores exatos do DTCG', () => {
  const tokensCss = readFileSync(join(pkgRoot, 'dist/tokens.css'), 'utf8');
  const contract = JSON.parse(
    readFileSync(join(pkgRoot, 'src/dtcg/dashboard-craft.tokens.json'), 'utf8'),
  );
  const literalColorRe = /#[0-9a-f]{3,8}\b|\brgba?\(/i;

  const parseDecls = (body) => {
    const out = {};
    for (const match of body.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
      out[match[1]] = match[2].trim();
    }
    return out;
  };

  // Extrai primitivos Camada 1 (--palette-*) e blocos de Camada 2 (:root, [data-theme="dark"], [data-theme="light"], :root:not([data-theme]))
  const blockRe = /(:root(?::not\(\[data-theme\]\))?|\[data-theme="(?:dark|light)"\])\s*\{([^{}]+)\}/g;
  const blocks = [...tokensCss.matchAll(blockRe)].map((m) => ({
    selector: m[1].trim(),
    decls: parseDecls(m[2]),
  }));

  const layer1Primitives = {};
  for (const block of blocks) {
    if (block.selector === ':root') {
      for (const [name, value] of Object.entries(block.decls)) {
        if (name.startsWith('--palette-')) {
          layer1Primitives[name] = value;
        }
      }
    }
  }

  const layer2Selectors = [':root', '[data-theme="dark"]', '[data-theme="light"]', ':root:not([data-theme])'];
  for (const selector of layer2Selectors) {
    const matching = blocks.filter((b) => b.selector === selector);
    assert.ok(matching.length > 0, `tokens.css deve conter bloco ${selector}`);
    for (const block of matching) {
      for (const [name, value] of Object.entries(block.decls)) {
        if (!name.startsWith('--craft-')) continue;
        assert.doesNotMatch(
          value,
          literalColorRe,
          `Token --craft-* em Camada 2 (${selector} -> ${name}: ${value}) não pode emitir #hex ou rgba() literal`,
        );
      }
    }
  }

  const resolveVar = (val) => {
    const refMatch = /^var\((--palette-craft-[a-z0-9-]+)\)$/.exec(val);
    assert.ok(refMatch, `Token --craft-* de cor deve referenciar var(--palette-craft-*), recebido: ${val}`);
    const resolved = layer1Primitives[refMatch[1]];
    assert.ok(resolved, `Primitivo de Camada 1 ausente para ${refMatch[1]}`);
    return resolved.toLowerCase();
  };

  const darkBlock = blocks.find((b) => b.selector === '[data-theme="dark"]');
  const lightBlock = blocks.find((b) => b.selector === '[data-theme="light"]');
  const mediaLightBlock = blocks.find((b) => b.selector === ':root:not([data-theme])');
  assert.ok(darkBlock && lightBlock && mediaLightBlock);

  const expectedPairs = [
    ['--craft-chart-surface', (m) => contract.chart[m].surface.$value],
    ['--craft-chart-border', (m) => contract.chart[m].border.$value],
    ['--craft-chart-gridline', (m) => contract.chart[m].gridline.$value],
    ['--craft-chart-axis', (m) => contract.chart[m].axis.$value],
    ['--craft-chart-primary', (m) => contract.chart[m].seriesPrimary.$value],
    ['--craft-chart-secondary', (m) => contract.chart[m].seriesSecondary.$value],
    ['--craft-chart-success', (m) => contract.chart[m].seriesSuccess.$value],
    ['--craft-chart-warning', (m) => contract.chart[m].seriesWarning.$value],
    ['--craft-chart-danger', (m) => contract.chart[m].seriesDanger.$value],
    ['--craft-skeleton-base', (m) => contract.loading[m].skeletonBase.$value],
    ['--craft-skeleton-highlight', (m) => contract.loading[m].skeletonHighlight.$value],
    ['--craft-skeleton-border', (m) => contract.loading[m].skeletonBorder.$value],
  ];

  for (const [tokenName, getExpected] of expectedPairs) {
    assert.equal(resolveVar(darkBlock.decls[tokenName]), getExpected('dark').toLowerCase(), `dark ${tokenName}`);
    assert.equal(resolveVar(lightBlock.decls[tokenName]), getExpected('light').toLowerCase(), `light ${tokenName}`);
    assert.equal(
      resolveVar(mediaLightBlock.decls[tokenName]),
      getExpected('light').toLowerCase(),
      `:root:not([data-theme]) ${tokenName}`,
    );
  }
});

test('slop-gate.mjs --strict falha fechado ao detectar hex não contratado em style={{ ... }} de componente .tsx', () => {
  const slopGateScript = join(pkgRoot, 'scripts/slop-gate.mjs');
  const childEnv = { ...process.env, SLOP_GATE_IN_G0: '1' };

  const badFixtureDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-gate-tsx-inline-hex-bad-'));
  try {
    writeFileSync(
      join(badFixtureDir, 'AlertBanner.tsx'),
      [
        'export function AlertBanner({ message }: { message: string }) {',
        "  return <p style={{ color: '#760009' }}>{message}</p>;",
        '}',
        '',
      ].join('\n'),
      'utf8',
    );

    const strictBad = spawnSync(
      process.execPath,
      [slopGateScript, '--strict', '--skip-build', `--target=${badFixtureDir}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    const combinedBad = `${strictBad.stdout}\n${strictBad.stderr}`;
    assert.notEqual(
      strictBad.status,
      0,
      `slop-gate --strict deve falhar fechado diante de style={{ color: '#760009' }} em .tsx; stdout=${strictBad.stdout} stderr=${strictBad.stderr}`,
    );
    assert.match(strictBad.stdout, /hardcoded:\s*1\b/, 'slop-gate deve contabilizar hardcoded: 1 para hex inline em .tsx');
    assert.match(
      strictBad.stdout,
      /distinct_uncontracted_hex:\s*1\b/,
      'slop-gate deve contabilizar distinct_uncontracted_hex: 1 para hex inline em .tsx',
    );
    assert.match(
      combinedBad,
      /G1:REJECTED_TOKEN_VIOLATION/,
      'hex não contratado em style={{ ... }} de .tsx deve acionar G1:REJECTED_TOKEN_VIOLATION',
    );
  } finally {
    rmSync(badFixtureDir, { recursive: true, force: true });
  }

  const goodFixtureDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-gate-tsx-inline-hex-good-'));
  try {
    writeFileSync(
      join(goodFixtureDir, 'AlertBanner.tsx'),
      [
        'export function AlertBanner({ message }: { message: string }) {',
        "  return <p style={{ color: 'var(--status-error-fg)', background: 'var(--status-error-bg)', border: '1px solid var(--danger)' }}>{message}</p>;",
        '}',
        '',
      ].join('\n'),
      'utf8',
    );

    const strictGood = spawnSync(
      process.execPath,
      [slopGateScript, '--strict', '--skip-build', `--target=${goodFixtureDir}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.equal(
      strictGood.status,
      0,
      `slop-gate --strict deve aprovar componente .tsx com variáveis contratadas; stdout=${strictGood.stdout} stderr=${strictGood.stderr}`,
    );
    assert.match(strictGood.stdout, /hardcoded:\s*0\b/, 'componente .tsx contratado deve manter hardcoded: 0');
    assert.match(
      strictGood.stdout,
      /distinct_uncontracted_hex:\s*0\b/,
      'componente .tsx contratado deve manter distinct_uncontracted_hex: 0',
    );
  } finally {
    rmSync(goodFixtureDir, { recursive: true, force: true });
  }
});

test('slop-gate.mjs bloqueia travessão (—) em texto JSX/string de UI, mas ignora — dentro de comentários /* ... */ e // ...', () => {
  const slopGateScript = join(pkgRoot, 'scripts/slop-gate.mjs');
  const childEnv = { ...process.env, SLOP_GATE_IN_G0: '1' };

  const commentsOnlyDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-gate-emdash-comments-'));
  try {
    writeFileSync(
      join(commentsOnlyDir, 'LoopbackHelper.ts'),
      [
        '/**',
        ' * Valida loopback local (`*.localhost` — RFC 6761) em modo fail-closed.',
        ' */',
        'export function formatHost(host: string): string {',
        '  // Comentário inline com travessão — não é copy de UI',
        "  /* Comentário de bloco — também não é copy de UI */",
        "  const quoted = \"https://arkhe.local/ok\"; // sufixo — ignorado",
        '  return `${host}:${quoted}`;',
        '}',
        '',
      ].join('\n'),
      'utf8',
    );

    const commentsRes = spawnSync(
      process.execPath,
      [slopGateScript, '--strict', '--skip-build', `--target=${commentsOnlyDir}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.equal(
      commentsRes.status,
      0,
      `slop-gate --strict deve ignorar travessão dentro de comentários /* ... */ e // ...; stdout=${commentsRes.stdout} stderr=${commentsRes.stderr}`,
    );
    assert.match(
      commentsRes.stdout,
      /em_dashes:\s*0\b/,
      'comentários JSDoc/bloco/linha com travessão não devem incrementar em_dashes',
    );
  } finally {
    rmSync(commentsOnlyDir, { recursive: true, force: true });
  }

  const jsxUiCopyDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-gate-emdash-jsx-'));
  try {
    writeFileSync(
      join(jsxUiCopyDir, 'StatusNotice.tsx'),
      [
        'export function StatusNotice() {',
        '  return <p>Verificação concluída — pronta para auditoria</p>;',
        '}',
        '',
      ].join('\n'),
      'utf8',
    );

    const jsxRes = spawnSync(
      process.execPath,
      [slopGateScript, '--report-only', '--skip-build', `--target=${jsxUiCopyDir}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.equal(jsxRes.status, 0, `report-only deve gerar relatório: ${jsxRes.stderr}`);
    assert.match(
      jsxRes.stdout,
      /em_dashes:\s*1\b/,
      'travessão em texto JSX de UI deve continuar sendo contabilizado em em_dashes',
    );
  } finally {
    rmSync(jsxUiCopyDir, { recursive: true, force: true });
  }

  const stringUiCopyDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-gate-emdash-string-'));
  try {
    writeFileSync(
      join(stringUiCopyDir, 'CopyBanner.tsx'),
      [
        'export function CopyBanner() {',
        '  const label = "https://arkhe.local — aviso de interface";',
        '  return <p>{label}</p>;',
        '}',
        '',
      ].join('\n'),
      'utf8',
    );

    const stringRes = spawnSync(
      process.execPath,
      [slopGateScript, '--report-only', '--skip-build', `--target=${stringUiCopyDir}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.equal(stringRes.status, 0, `report-only deve gerar relatório: ${stringRes.stderr}`);
    assert.match(
      stringRes.stdout,
      /em_dashes:\s*1\b/,
      'travessão em string de UI (mesmo após https://) deve continuar sendo contabilizado em em_dashes',
    );
  } finally {
    rmSync(stringUiCopyDir, { recursive: true, force: true });
  }
});

test('slop-gate.mjs --strict falha fechado para style={{ fontSize: 12, gap: 6 }} em .tsx e aprova escala normalizada', () => {
  const slopGateScript = join(pkgRoot, 'scripts/slop-gate.mjs');
  const childEnv = { ...process.env, SLOP_GATE_IN_G0: '1' };

  const badFixtureDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-gate-tsx-inline-typo-bad-'));
  try {
    writeFileSync(
      join(badFixtureDir, 'CompactCard.tsx'),
      [
        'export function CompactCard({ label }: { label: string }) {',
        '  return <div style={{ fontSize: 12, gap: 6 }}>{label}</div>;',
        '}',
        '',
      ].join('\n'),
      'utf8',
    );

    const strictBad = spawnSync(
      process.execPath,
      [slopGateScript, '--strict', '--skip-build', `--target=${badFixtureDir}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    const combinedBad = `${strictBad.stdout}\n${strictBad.stderr}`;
    assert.notEqual(
      strictBad.status,
      0,
      `slop-gate --strict deve falhar fechado diante de style={{ fontSize: 12, gap: 6 }} em .tsx; stdout=${strictBad.stdout} stderr=${strictBad.stderr}`,
    );
    assert.match(strictBad.stdout, /micro_text:\s*1\b/, 'slop-gate deve contabilizar micro_text: 1 para fontSize: 12 inline em .tsx');
    assert.match(strictBad.stdout, /off_scale_spacing:\s*1\b/, 'slop-gate deve contabilizar off_scale_spacing: 1 para gap: 6 inline em .tsx');
    assert.match(
      combinedBad,
      /G2:REJECTED_READABILITY/,
      'fontSize: 12 inline em .tsx deve acionar G2:REJECTED_READABILITY em --strict',
    );
    assert.match(
      combinedBad,
      /G3:REJECTED_STRUCTURE_SLOP/,
      'gap: 6 inline em .tsx deve acionar G3:REJECTED_STRUCTURE_SLOP em --strict',
    );
  } finally {
    rmSync(badFixtureDir, { recursive: true, force: true });
  }

  const goodFixtureDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-gate-tsx-inline-typo-good-'));
  try {
    writeFileSync(
      join(goodFixtureDir, 'CompactCard.tsx'),
      [
        'export function CompactCard({ label }: { label: string }) {',
        "  return <div style={{ fontSize: 13, gap: 8, padding: '8px 12px', margin: 0 }}>{label}</div>;",
        '}',
        '',
      ].join('\n'),
      'utf8',
    );

    const strictGood = spawnSync(
      process.execPath,
      [slopGateScript, '--strict', '--skip-build', `--target=${goodFixtureDir}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.equal(
      strictGood.status,
      0,
      `slop-gate --strict deve aprovar componente .tsx com fontSize >= 13 e espaçamento múltiplo de 4px; stdout=${strictGood.stdout} stderr=${strictGood.stderr}`,
    );
    assert.match(strictGood.stdout, /micro_text:\s*0\b/, 'componente .tsx normalizado deve manter micro_text: 0');
    assert.match(strictGood.stdout, /off_scale_spacing:\s*0\b/, 'componente .tsx normalizado deve manter off_scale_spacing: 0');
  } finally {
    rmSync(goodFixtureDir, { recursive: true, force: true });
  }
});

test('slop-gate.mjs ratchet inline_style_layout_typo bloqueia fontSize < 13 e espaçamento fora da grade de 4px em JSX inline e confirma migração de arkhe-intra', () => {
  const slopGateScript = join(pkgRoot, 'scripts/slop-gate.mjs');
  const childEnv = { ...process.env, SLOP_GATE_IN_G0: '1' };

  // (a) Fixture com fontSize < 13 e espaçamento fora da grade de 4px falha no ratchet
  const badDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-inline-layout-bad-'));
  const badBaselinePath = join(badDir, 'baseline.json');
  try {
    writeFileSync(
      badBaselinePath,
      JSON.stringify({
        commit: 'test',
        target: badDir,
        metrics: { inline_style_layout_typo: 0 },
      }),
      'utf8',
    );
    writeFileSync(
      join(badDir, 'BadInline.tsx'),
      [
        'export function BadInline() {',
        '  return (',
        '    <div style={{ marginTop: 14, padding: "6px 10px", gap: 6 }}>',
        '      <span style={{ fontSize: 12 }}>Micro</span>',
        '      <small style={{ fontSize: "0.75rem" }}>Rem</small>',
        '    </div>',
        '  );',
        '}',
        '',
      ].join('\n'),
      'utf8',
    );

    const badRes = spawnSync(
      process.execPath,
      [slopGateScript, '--skip-build', `--target=${badDir}`, `--baseline=${badBaselinePath}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    const badCombined = `${badRes.stdout}\n${badRes.stderr}`;
    assert.notEqual(
      badRes.status,
      0,
      `slop-gate deve falhar no ratchet para fontSize < 13 e espaçamento fora da grade 4px inline; stdout=${badRes.stdout} stderr=${badRes.stderr}`,
    );
    assert.match(
      badRes.stdout,
      /inline_style_layout_typo:\s*5\b/,
      'deve contabilizar 5 violações inline_style_layout_typo (marginTop:14, padding:6px 10px, gap:6, fontSize:12, fontSize:0.75rem)',
    );
    assert.match(
      badCombined,
      /G6:REJECTED_RATCHET_REGRESSION\(inline_style_layout_typo:0->5\)/,
      'deve acusar regressão de ratchet G6 em inline_style_layout_typo',
    );
  } finally {
    rmSync(badDir, { recursive: true, force: true });
  }

  // (b) Fixture limpa com fontSize >= 13, múltiplos de 4px e largura dinâmica em runtime passa
  const goodDir = mkdtempSync(join(tmpdir(), 'arkhe-slop-inline-layout-good-'));
  const goodBaselinePath = join(goodDir, 'baseline.json');
  try {
    writeFileSync(
      goodBaselinePath,
      JSON.stringify({
        commit: 'test',
        target: goodDir,
        metrics: { inline_style_layout_typo: 0 },
      }),
      'utf8',
    );
    writeFileSync(
      join(goodDir, 'GoodInline.tsx'),
      [
        'export function GoodInline({ pct }: { pct: number }) {',
        '  return (',
        '    <div style={{ marginTop: 12, padding: "8px 16px", gap: 8, width: `${pct}%` }}>',
        '      <span style={{ fontSize: 13 }}>Legível</span>',
        '    </div>',
        '  );',
        '}',
        '',
      ].join('\n'),
      'utf8',
    );

    const goodRes = spawnSync(
      process.execPath,
      [slopGateScript, '--skip-build', `--target=${goodDir}`, `--baseline=${goodBaselinePath}`],
      { cwd: repoRoot, encoding: 'utf8', env: childEnv },
    );
    assert.equal(
      goodRes.status,
      0,
      `slop-gate deve aprovar JSX com fontSize >= 13, grade 4px e style dinâmico; stdout=${goodRes.stdout} stderr=${goodRes.stderr}`,
    );
    assert.match(goodRes.stdout, /inline_style_layout_typo:\s*0\b/);
  } finally {
    rmSync(goodDir, { recursive: true, force: true });
  }

  // (c) Os três arquivos migrados em apps/arkhe-intra não mantêm blocos estáticos style={{ ... }}
  for (const relPath of [
    'apps/arkhe-intra/app/assistente/page.tsx',
    'apps/arkhe-intra/components/api-keys-tab.tsx',
  ]) {
    const src = readFileSync(join(repoRoot, relPath), 'utf8');
    assert.equal(
      /\bstyle\s*=\s*\{\s*\{/.test(src),
      false,
      `${relPath} não deve manter blocos estáticos style={{ ... }}`,
    );
  }
  const usfSrc = readFileSync(join(repoRoot, 'apps/arkhe-intra/app/usf/page.tsx'), 'utf8');
  const usfInlineStyles = usfSrc.match(/\bstyle\s*=\s*\{\s*\{[\s\S]*?\}\s*\}/g) ?? [];
  assert.equal(
    usfInlineStyles.length,
    1,
    `apps/arkhe-intra/app/usf/page.tsx deve manter apenas o style dinâmico de barra de progresso (encontrados: ${usfInlineStyles.length})`,
  );
  assert.match(usfInlineStyles[0], /barWidthPct/);
});
