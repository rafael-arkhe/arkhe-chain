import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_GOVTECH_TAB,
  GOVTECH_TABS,
  buildGovTechUrl,
  parseGovTechTab,
} from '../lib/govtech-tabs.ts';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

test('standalone GovTech shell uses shared design system topbar and preserves offline verifier', () => {
  const layout = readFileSync(resolve(root, 'app/layout.tsx'), 'utf8');
  const shell = readFileSync(resolve(root, 'components/govtech-shell.tsx'), 'utf8');
  const nextConfig = readFileSync(resolve(root, 'next.config.mjs'), 'utf8');

  assert.match(layout, /<html lang="pt-BR"[^>]*>/);
  assert.match(layout, /@arkhe\/ui\/tokens\.css/);
  assert.match(layout, /@arkhe\/ui\/styles\/base\.css/);
  assert.match(layout, /@arkhe\/ui\/styles\/govtech\.css/);
  assert.match(layout, /\.\/govtech-a11y\.css/);
  assert.ok(
    layout.indexOf('@arkhe/ui/styles/govtech.css') < layout.indexOf('./govtech-a11y.css'),
    'govtech-a11y.css must be imported after @arkhe/ui/styles/govtech.css',
  );
  assert.match(shell, /ArkheTopbar/);
  assert.match(shell, /currentSurface="govtech"/);
  assert.doesNotMatch(shell, /gov-account-bar/);
  assert.doesNotMatch(shell, /\/cockpit/);
  assert.ok(existsSync(resolve(root, 'public/govtech/offline.html')), 'offline verifier HTML must exist');
  assert.ok(existsSync(resolve(root, 'public/govtech/verify.mjs')), 'offline verifier script must exist');
  assert.match(nextConfig, /connect-src 'none'/);
});

test('Arkhe GovTech ships App Router error, not-found, and loading boundaries wired to @arkhe/ui', () => {
  const errorFile = readFileSync(resolve(root, 'app/error.tsx'), 'utf8');
  const notFoundFile = readFileSync(resolve(root, 'app/not-found.tsx'), 'utf8');
  const loadingFile = readFileSync(resolve(root, 'app/loading.tsx'), 'utf8');

  assert.match(errorFile, /'use client'/);
  assert.match(errorFile, /ArkheErrorView/);
  assert.match(errorFile, /onRetry=\{reset\}/);
  assert.match(notFoundFile, /ArkheNotFoundView/);
  assert.match(notFoundFile, /homeHref="\/"/);
  assert.match(loadingFile, /ArkheLoadingSkeleton/);
});

test('test_govtech_shell_restores_tab_from_url_and_handles_invalid_param', () => {
  for (const tab of GOVTECH_TABS) {
    assert.equal(parseGovTechTab(new URLSearchParams(`tab=${tab}`)), tab);
    assert.equal(parseGovTechTab({ tab }), tab);
    assert.equal(parseGovTechTab({ tab: [tab, 'overview'] }), tab);
    assert.equal(parseGovTechTab(`?tab=${tab}`), tab);
  }

  assert.equal(parseGovTechTab(undefined), DEFAULT_GOVTECH_TAB);
  assert.equal(parseGovTechTab(null), DEFAULT_GOVTECH_TAB);
  assert.equal(parseGovTechTab({}), DEFAULT_GOVTECH_TAB);
  assert.equal(parseGovTechTab({ tab: '' }), DEFAULT_GOVTECH_TAB);
  assert.equal(parseGovTechTab({ tab: 'invalida' }), DEFAULT_GOVTECH_TAB);
  assert.equal(parseGovTechTab(new URLSearchParams('tab=desconhecida')), DEFAULT_GOVTECH_TAB);
  assert.equal(parseGovTechTab('?tab=invalida&orgao=secti'), DEFAULT_GOVTECH_TAB);

  assert.equal(buildGovTechUrl('overview'), '/');
  assert.equal(buildGovTechUrl('policies'), '/?tab=policies');
  assert.equal(
    buildGovTechUrl('evidence', new URLSearchParams('orgao=secti&tab=cases')),
    '/?orgao=secti&tab=evidence',
  );
  assert.equal(
    buildGovTechUrl('overview', new URLSearchParams('orgao=secti&tab=cases')),
    '/?orgao=secti',
  );
  assert.equal(
    buildGovTechUrl('invalida', new URLSearchParams('tab=cases')),
    '/',
  );

  const pageSrc = readFileSync(resolve(root, 'app/page.tsx'), 'utf8');
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');

  assert.match(pageSrc, /parseGovTechTab/);
  assert.match(pageSrc, /searchParams/);
  assert.match(pageSrc, /initialTab=\{initialTab\}/);

  assert.match(appSrc, /useSearchParams/);
  assert.match(appSrc, /useRouter/);
  assert.match(appSrc, /parseGovTechTab/);
  assert.match(appSrc, /buildGovTechUrl/);
  assert.doesNotMatch(appSrc, /useState\(\s*['"]overview['"]\s*\)/);
});

test('exposes_aria_live_status_and_alert_regions_for_govtech_transitions', () => {
  const shellSrc = readFileSync(resolve(root, 'components/govtech-shell.tsx'), 'utf8');
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');
  const operationsSrc = readFileSync(resolve(root, 'components/govtech-operations.tsx'), 'utf8');

  // Shell: loading status, fallback alert, and logout error alert
  assert.match(
    shellSrc,
    /<div className="gov-loading" role="status" aria-live="polite" aria-atomic="true">/,
    'govtech-shell loading state must expose role="status" with aria-live="polite" and aria-atomic="true"',
  );
  assert.match(
    shellSrc,
    /<div className="gov-loading" role="alert" aria-live="assertive" aria-atomic="true">/,
    'govtech-shell unauthenticated fallback must expose role="alert" with aria-live="assertive" and aria-atomic="true"',
  );
  assert.match(
    shellSrc,
    /<div className="gov-message error" role="alert" aria-live="assertive" aria-atomic="true">/,
    'govtech-shell logout error must expose role="alert" with aria-live="assertive" and aria-atomic="true"',
  );

  // App: loading status, load error alert, gate live badge, success/error banners, and verification proof
  assert.match(
    appSrc,
    /<div className="gov-loading" role="status" aria-live="polite" aria-atomic="true">/,
    'govtech-app loading state must expose role="status" with aria-live="polite" and aria-atomic="true"',
  );
  assert.match(
    appSrc,
    /<div className="gov-loading" role="alert" aria-live="assertive" aria-atomic="true">/,
    'govtech-app error fallback must expose role="alert" with aria-live="assertive" and aria-atomic="true"',
  );
  assert.match(
    appSrc,
    /className=\{`gov-live \$\{data\.config\.stopped \? 'stopped' : ''\}`\} role="status" aria-live="polite" aria-atomic="true"/,
    'govtech-app live gate badge must expose role="status" with aria-live="polite" and aria-atomic="true"',
  );
  assert.match(
    appSrc,
    /<div className="gov-message error" role="alert" aria-live="assertive" aria-atomic="true">/,
    'govtech-app error banner must expose role="alert" with aria-live="assertive" and aria-atomic="true"',
  );
  assert.match(
    appSrc,
    /<div className="gov-message" role="status" aria-live="polite" aria-atomic="true">/,
    'govtech-app success banner must expose role="status" with aria-live="polite" and aria-atomic="true"',
  );
  assert.match(
    appSrc,
    /<div className="gov-proof" role="status" aria-live="polite" aria-atomic="true">/,
    'govtech-app verification status must expose role="status" with aria-live="polite" and aria-atomic="true"',
  );

  // Operations: copy feedback live region
  assert.match(
    operationsSrc,
    /<span aria-live="polite">/,
    'govtech-operations copy feedback must expose aria-live="polite"',
  );
});

test('test_govtech_verify_file_input_resets_value_and_clears_stale_banners', () => {
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');

  const changeTabMatch = appSrc.match(/const changeTab = \([^)]*\) => \{([^}]+)\};/);
  assert.ok(changeTabMatch, 'govtech-app must define changeTab');
  const changeTabBody = changeTabMatch[1];
  assert.match(changeTabBody, /setError\(\s*['"]['"]\s*\)/, 'changeTab must clear stale error banner');
  assert.match(changeTabBody, /setSuccess\(\s*['"]['"]\s*\)/, 'changeTab must clear stale success banner');

  const fileInputMatch = appSrc.match(
    /<input\s+type="file"[^>]*onChange=\{\s*async\s+(?:\(\s*)?e(?:\s*\))?\s*=>\s*\{([\s\S]*?)\}\s*\}\s*\/>/,
  );
  assert.ok(fileInputMatch, 'govtech-app verify tab must render a file input with async onChange handler');
  const onChangeBody = fileInputMatch[1];

  const fileReadIndex = onChangeBody.search(/e\.target\.files|f\.text\(\)/);
  assert.notEqual(fileReadIndex, -1, 'file input onChange must read the selected file');

  const beforeRead = onChangeBody.slice(0, fileReadIndex);
  assert.match(
    beforeRead,
    /setError\(\s*['"]['"]\s*\)/,
    'file input onChange must clear stale error banner before reading the file',
  );
  assert.match(
    beforeRead,
    /setSuccess\(\s*['"]['"]\s*\)/,
    'file input onChange must clear stale success banner before reading the file',
  );

  assert.match(
    onChangeBody,
    /finally\s*\{[^}]*e\.target\.value\s*=\s*['"]['"]\s*;?[^}]*\}/,
    'file input onChange must reset e.target.value = "" in a finally block',
  );
});

