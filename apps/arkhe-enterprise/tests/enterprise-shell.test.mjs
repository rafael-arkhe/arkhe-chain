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

test('Arkhe Enterprise imports local enterprise-a11y.css after @arkhe/ui/styles/enterprise.css with token-only contrast overrides', () => {
  const layout = readFileSync(join(root, 'app/layout.tsx'), 'utf8');
  const enterpriseCssIdx = layout.indexOf("import '@arkhe/ui/styles/enterprise.css'");
  const a11yCssIdx = layout.indexOf("import './enterprise-a11y.css'");
  assert.ok(enterpriseCssIdx !== -1, 'layout.tsx must import @arkhe/ui/styles/enterprise.css');
  assert.ok(a11yCssIdx !== -1, 'layout.tsx must import ./enterprise-a11y.css');
  assert.ok(
    a11yCssIdx > enterpriseCssIdx,
    'layout.tsx must import ./enterprise-a11y.css after @arkhe/ui/styles/enterprise.css',
  );

  const a11yCssPath = join(root, 'app/enterprise-a11y.css');
  assert.ok(existsSync(a11yCssPath), 'apps/arkhe-enterprise/app/enterprise-a11y.css must exist');
  const a11yCss = readFileSync(a11yCssPath, 'utf8');

  assert.match(
    a11yCss,
    /\.ent-choice\s+small\s*\{[^}]*color:\s*var\(--arkhe-on-surface-variant\)/s,
    '.ent-choice small must override color with var(--arkhe-on-surface-variant)',
  );
  assert.match(
    a11yCss,
    /\.ent-choice[\s\S]*border-color:\s*var\(--arkhe-input-border\)/,
    '.ent-choice must override border-color with var(--arkhe-input-border)',
  );
  assert.match(
    a11yCss,
    /\.ent-focus-row[\s\S]*border-color:\s*var\(--arkhe-input-border\)/,
    '.ent-focus-row must override border-color with var(--arkhe-input-border)',
  );
  assert.match(
    a11yCss,
    /\.ent-fieldset\s*\{[^}]*border:\s*0/s,
    'enterprise-a11y.css must define .ent-fieldset reset rules',
  );
  assert.match(
    a11yCss,
    /\.ent-fieldset\s*>\s*legend\s*\{/s,
    'enterprise-a11y.css must define .ent-fieldset > legend styling',
  );
  assert.equal(
    /#[0-9a-fA-F]{3,8}\b/.test(a11yCss),
    false,
    'enterprise-a11y.css must reuse @arkhe/tokens variables with zero raw hex values',
  );
});

test('Arkhe Enterprise EvidenceDialog restores trigger focus and Inspecionar buttons include document titles', () => {
  const dashboard = readFileSync(join(root, 'components/enterprise-dashboard.tsx'), 'utf8');
  const dialogSection = dashboard.slice(
    dashboard.indexOf('function EvidenceDialog'),
    dashboard.indexOf('export function EnterpriseDashboard'),
  );

  assert.match(
    dialogSection,
    /document\.activeElement\s+instanceof\s+HTMLElement/,
    'EvidenceDialog must capture document.activeElement before opening the modal',
  );
  assert.match(
    dialogSection,
    /showModal\(\)/,
    'EvidenceDialog must open the native dialog with showModal()',
  );
  assert.match(
    dialogSection,
    /isConnected[\s\S]*?\.focus\(\)/,
    'EvidenceDialog must restore focus to the triggering element on close/unmount when still connected',
  );

  assert.match(
    dashboard,
    /aria-label=\{`Inspecionar evidências de \$\{doc\.title\}`\}/,
    'Each Inspecionar button must expose a document-specific aria-label',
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

test('Arkhe Enterprise onboarding and representation move focus instead of dropping to body on unmount (SC 2.4.3)', () => {
  const onboarding = readFileSync(join(root, 'components/enterprise-onboarding.tsx'), 'utf8');
  assert.match(
    onboarding,
    /setPreviewOnlyAccepted\(true\);\s*requestAnimationFrame\(\(\) => heading\.current\?\.focus\(\)\)/,
    'enterprise-onboarding.tsx must focus heading.current when entering preview-only mode',
  );

  const representation = readFileSync(join(root, 'components/enterprise-representation.tsx'), 'utf8');
  assert.match(
    representation,
    /useEffect\(\(\) => \{\s*if \(recorded\) \{\s*recordedStatusRef\.current\?\.focus\(\);\s*\}\s*\}, \[recorded\]\)/,
    'enterprise-representation.tsx must focus recordedStatusRef.current after setRecorded(true)',
  );
  assert.match(
    representation,
    /<p\s+ref=\{recordedStatusRef\}\s+className="ent-info"\s+role="status"\s+tabIndex=\{-1\}>/,
    'enterprise-representation.tsx recorded status paragraph must expose role="status" and tabIndex={-1}',
  );
});

test('test_enterprise_dashboard_reflects_verified_representation_basis', () => {
  const dashboard = readFileSync(join(root, 'components/enterprise-dashboard.tsx'), 'utf8');
  const helperStart = dashboard.indexOf('export function formatProfileStatusNote');
  const dashboardStart = dashboard.indexOf('export function EnterpriseDashboard');
  assert.ok(helperStart !== -1, 'enterprise-dashboard.tsx must export formatProfileStatusNote');
  assert.ok(dashboardStart !== -1, 'enterprise-dashboard.tsx must export EnterpriseDashboard');

  const helperSection = dashboard.slice(helperStart, dashboard.indexOf('function EvidenceDialog'));
  const dashboardComponent = dashboard.slice(dashboardStart);

  assert.match(
    helperSection,
    /representationBasis\?\.powers_verified\s*===\s*true/,
    'formatProfileStatusNote must conditionally check representationBasis?.powers_verified === true',
  );
  assert.match(
    helperSection,
    /Perfil local registrado\. Representação legal verificada \(\$\{representationBasis\.kind\}\)\. Políticas e âncoras do preset ainda não são executadas pelo runtime\./,
    'formatProfileStatusNote must return the verified representation note with kind when powers_verified is true',
  );
  assert.match(
    helperSection,
    /Perfil local registrado\. Representação legal não verificada\. Políticas e âncoras do preset ainda não são executadas pelo runtime\./,
    'formatProfileStatusNote must return the unverified representation note when powers_verified is not true',
  );

  assert.equal(
    /Perfil local registrado\.\s*Representação legal não verificada\./.test(dashboardComponent),
    false,
    'EnterpriseDashboard must not hardcode the contradictory static unverified representation literal',
  );
  assert.match(
    dashboardComponent,
    /formatProfileStatusNote\(data\.profile\?\.representation_basis\)/,
    'EnterpriseDashboard must derive the profile status note from data.profile?.representation_basis',
  );
});
