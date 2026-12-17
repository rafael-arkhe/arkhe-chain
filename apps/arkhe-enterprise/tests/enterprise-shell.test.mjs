import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = resolve(root, '../..');

test('Arkhe Enterprise uses a single @arkhe/ui light-mode topbar with no nested .ent-header or /cockpit', () => {
  const layout = readFileSync(join(root, 'app/layout.tsx'), 'utf8');
  assert.ok(layout.includes('@arkhe/ui/tokens.css'));
  assert.ok(layout.includes('@arkhe/ui/styles/base.css'));
  assert.ok(layout.includes('@arkhe/ui/styles/enterprise.css'));
  assert.ok(layout.includes('lang="pt-BR"'));

  const ctx = readFileSync(join(root, 'components/enterprise-context.tsx'), 'utf8');
  assert.ok(ctx.includes('ArkheTopbar'), 'Enterprise shell must use shared ArkheTopbar');
  assert.equal(ctx.includes('className="ent-header"'), false, 'Nested .ent-header must be removed');
  assert.equal(existsSync(join(root, 'app/cockpit')), false, 'Production app must not ship /cockpit');
});

test('Arkhe Enterprise ships App Router error, not-found, and loading boundaries wired to @arkhe/ui', () => {
  const errorFile = readFileSync(join(root, 'app/error.tsx'), 'utf8');
  const notFoundFile = readFileSync(join(root, 'app/not-found.tsx'), 'utf8');
  const loadingFile = readFileSync(join(root, 'app/loading.tsx'), 'utf8');

  assert.match(errorFile, /'use client'/);
  assert.match(errorFile, /ArkheErrorView/);
  assert.match(errorFile, /onRetry=\{reset\}/);
  assert.match(notFoundFile, /ArkheNotFoundView/);
  assert.match(notFoundFile, /homeHref="\/"/);
  assert.match(loadingFile, /ArkheLoadingSkeleton/);
});

test('Arkhe Enterprise main landmark supports programmatic focus from skip link', () => {
  const ctx = readFileSync(join(root, 'components/enterprise-context.tsx'), 'utf8');
  assert.match(
    ctx,
    /<main\s+id="conteudo"\s+className="ent-workspace"\s+tabIndex=\{-1\}>/,
    '<main id="conteudo"> must declare tabIndex={-1} for skip-link focus transfer',
  );
});

test('Arkhe Enterprise wraps radio and checkbox groups in fieldset and legend', () => {
  const onboarding = readFileSync(join(root, 'components/enterprise-onboarding.tsx'), 'utf8');
  const onboardingFieldsets = onboarding.match(/<fieldset\s+className="ent-fieldset">/g) ?? [];
  const onboardingLegends = onboarding.match(/<legend>/g) ?? [];
  assert.ok(
    onboardingFieldsets.length >= 3,
    `Expected at least 3 <fieldset className="ent-fieldset"> wrappers in enterprise-onboarding.tsx, found ${onboardingFieldsets.length}`,
  );
  assert.ok(
    onboardingLegends.length >= 3,
    `Expected at least 3 <legend> elements in enterprise-onboarding.tsx, found ${onboardingLegends.length}`,
  );

  const perfis = readFileSync(join(root, 'app/perfis/page.tsx'), 'utf8');
  assert.match(
    perfis,
    /<fieldset\s+className="ent-fieldset">[\s\S]*?<legend>[\s\S]*?<\/legend>[\s\S]*?<div\s+className="ent-persona-grid">/,
    'app/perfis/page.tsx must wrap .ent-persona-grid checkboxes in <fieldset className="ent-fieldset"> with <legend>',
  );
});

test('EvidenceDialog restores trigger focus on close and row inspect buttons have per-document aria-label', () => {
  const dashboard = readFileSync(join(root, 'components/enterprise-dashboard.tsx'), 'utf8');
  assert.match(
    dashboard,
    /activeElement\s+instanceof\s+HTMLElement/,
    'EvidenceDialog must capture activeElement before opening the modal',
  );
  assert.match(
    dashboard,
    /isConnected[\s\S]*?\.focus\(\)/,
    'EvidenceDialog cleanup must restore focus when the trigger remains connected',
  );
  assert.match(
    dashboard,
    /aria-label=\{`Inspecionar evidências de \$\{doc\.title\}`\}/,
    'Each row Inspecionar button must include the document title in aria-label',
  );
});

test('Vendored @arkhe/ui enterprise.css binds WCAG-compliant contrast tokens and fieldset reset', () => {
  const tgzPath = join(repoRoot, 'vendor/arkhe-ui-0.1.0.tgz');
  const enterpriseCss = execFileSync(
    'tar',
    ['-xOf', tgzPath, 'package/dist/styles/enterprise.css'],
    { encoding: 'utf8' },
  );

  const choiceSmallMatch = enterpriseCss.match(/\.ent-choice small\s*\{([^}]*)\}/);
  assert.ok(choiceSmallMatch, '.ent-choice small rule must exist in vendored enterprise.css');
  assert.match(
    choiceSmallMatch[1],
    /color:\s*var\(--arkhe-on-surface-variant\)/,
    '.ent-choice small must use var(--arkhe-on-surface-variant)',
  );

  const choiceMatch = enterpriseCss.match(/\.ent-choice\s*\{([^}]*)\}/);
  assert.ok(choiceMatch, '.ent-choice rule must exist in vendored enterprise.css');
  assert.match(
    choiceMatch[1],
    /border:\s*1px solid var\(--arkhe-input-border\)/,
    '.ent-choice must bind border to var(--arkhe-input-border)',
  );

  const focusRowMatch = enterpriseCss.match(/\.ent-focus-row\s*\{([^}]*)\}/);
  assert.ok(focusRowMatch, '.ent-focus-row rule must exist in vendored enterprise.css');
  assert.match(
    focusRowMatch[1],
    /border:\s*1px solid var\(--arkhe-input-border\)/,
    '.ent-focus-row must bind border to var(--arkhe-input-border)',
  );

  assert.match(
    enterpriseCss,
    /\.ent-fieldset\s*\{[^}]*border:\s*0/,
    'vendored enterprise.css must define .ent-fieldset reset rules',
  );
  assert.match(
    enterpriseCss,
    /\.ent-fieldset\s*>\s*legend\s*\{/,
    'vendored enterprise.css must define .ent-fieldset > legend styling',
  );
});
