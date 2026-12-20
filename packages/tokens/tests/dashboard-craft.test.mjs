import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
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
