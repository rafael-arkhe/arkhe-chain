import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { triggerBlobDownload } from '@arkhe/offline-web-policy/blob-download';

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === './client' && context.parentURL?.endsWith('/use-clipboard-copy.ts')) {
      return nextResolve('./client.ts', context);
    }
    return nextResolve(specifier, context);
  },
});
import {
  DEFAULT_GOVTECH_FILTER_ALL,
  DEFAULT_GOVTECH_TAB,
  DEFAULT_GOV_BLOB_REVOKE_DELAY_MS,
  GOV_BLOB_EXPORT_UNAVAILABLE_ERROR,
  GOV_CASE_CURSOR_MAX_PAGES,
  GOV_CASE_DRAFT_DEBOUNCE_MS,
  GOV_CASE_DRAFT_STORAGE_KEY,
  GOV_CASE_MAX_ITEMS,
  GOV_EMPTY_BUNDLE_ERROR,
  GOV_EMPTY_PEM_ERROR,
  GOV_EMPTY_SOURCE_ERROR,
  GOV_EVIDENCE_ACTION_LABELS,
  GOV_MAX_BUNDLE_BYTES,
  GOV_MAX_PEM_BYTES,
  GOV_MAX_SOURCE_BYTES,
  GOV_QUEUE_STAGES,
  GOVTECH_CASE_STATUSES,
  GOVTECH_TABS,
  buildGovTechQueryUrl,
  buildGovTechUrl,
  canClearGovVerifyState,
  clearGovCaseDraft,
  createEmptyGovVerifyState,
  exportGovBlobWithFeedback,
  filterGovEvidenceEvents,
  filterGovExecutionReceipts,
  formatGovCasesCsv,
  formatGovDraftSavedTime,
  formatGovEvidenceCsv,
  formatGovExecutionCsv,
  formatGovVerifySummary,
  groupGovCasesByStage,
  groupGovQueueCases,
  hasGovCaseDraftContent,
  hasGovVerifyState,
  hasGovVerifyStateContent,
  isGovEvidenceAction,
  isGovSaveShortcut,
  isGovTechNotFoundError,
  parseGovTechQueryState,
  parseGovTechTab,
  readGovCaseDraft,
  readGovSigningPem,
  readGovSourceDigest,
  readGovVerifyBundle,
  resolveCaseByCursor,
  resolveGovTechSelectedCaseState,
  summarizeGovMetrics,
  triggerGovBlobDownload,
  writeGovCaseDraft,
} from '../lib/govtech-tabs.ts';
import {
  ApiError,
  formatUiError,
  isApiNotFoundError,
  resolveSessionBootstrapState,
} from '../../arkhe-intra/lib/client.ts';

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
  const middleware = readFileSync(resolve(root, 'middleware.ts'), 'utf8');
  assert.match(nextConfig, /productionBrowserSourceMaps:\s*false/);
  assert.match(nextConfig, /connect-src 'none'/);
  assert.doesNotMatch(nextConfig, /script-src[^;'"`]*'unsafe-inline'/);
  assert.match(nextConfig, /Reporting-Endpoints/);
  assert.doesNotMatch(nextConfig, /key:\s*['"]Content-Security-Policy-Report-Only['"]/);
  assert.match(middleware, /Content-Security-Policy-Report-Only/);
  assert.match(
    middleware,
    /require-trusted-types-for 'script'; trusted-types nextjs nextjs#bundler; report-to csp-endpoint/,
  );
  assert.match(middleware, /script-src-attr 'none'/);
  assert.match(middleware, /object-src 'none'/);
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
  assert.equal(
    buildGovTechQueryUrl(
      { tab: 'cases', caseId: 'proc-42', q: 'merenda', agency: 'semed', status: 'review' },
    ),
    '/?tab=cases&case=proc-42&q=merenda&agency=semed&status=review',
  );
  assert.equal(
    buildGovTechQueryUrl(
      { tab: 'policies' },
      new URLSearchParams('tab=cases&case=proc-42&q=merenda'),
    ),
    '/?tab=policies&q=merenda',
  );

  const pageSrc = readFileSync(resolve(root, 'app/page.tsx'), 'utf8');
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');

  assert.match(pageSrc, /parseGovTechTab/);
  assert.match(pageSrc, /searchParams/);
  assert.match(pageSrc, /initialTab=\{initialTab\}/);

  assert.match(appSrc, /useSearchParams/);
  assert.match(appSrc, /useRouter/);
  assert.match(appSrc, /parseGovTechQueryState/);
  assert.match(appSrc, /buildGovTechQueryUrl/);
  assert.doesNotMatch(appSrc, /useState\(\s*['"]overview['"]\s*\)/);
});

test('test_govtech_shell_restores_case_and_filters_from_url', () => {
  const fullState = {
    tab: 'cases',
    caseId: 'case-2026-001',
    q: 'contrato merenda',
    agency: 'semed',
    status: 'review',
    evQ: '',
    evAction: DEFAULT_GOVTECH_FILTER_ALL,
    execQ: '',
    queueQ: '',
    queueAgency: DEFAULT_GOVTECH_FILTER_ALL,
  };

  const builtUrl = buildGovTechQueryUrl(fullState);
  assert.equal(
    builtUrl,
    '/?tab=cases&case=case-2026-001&q=contrato+merenda&agency=semed&status=review',
  );
  assert.deepEqual(parseGovTechQueryState(builtUrl), fullState);
  assert.deepEqual(parseGovTechQueryState(new URLSearchParams(builtUrl.slice(2))), fullState);
  assert.deepEqual(
    parseGovTechQueryState({
      tab: 'cases',
      case: ['case-2026-001', 'ignored'],
      q: 'contrato merenda',
      agency: 'semed',
      status: 'review',
    }),
    fullState,
  );

  for (const status of GOVTECH_CASE_STATUSES) {
    const parsed = parseGovTechQueryState(`?tab=cases&status=${status}`);
    assert.equal(parsed.status, status);
  }

  // Returning to the list clears `case` while preserving active queue filters
  const backToListUrl = buildGovTechQueryUrl(
    { tab: 'cases', caseId: null },
    new URLSearchParams(builtUrl.slice(2)),
  );
  assert.equal(
    backToListUrl,
    '/?tab=cases&q=contrato+merenda&agency=semed&status=review',
  );
  assert.deepEqual(parseGovTechQueryState(backToListUrl), {
    tab: 'cases',
    caseId: null,
    q: 'contrato merenda',
    agency: 'semed',
    status: 'review',
    evQ: '',
    evAction: DEFAULT_GOVTECH_FILTER_ALL,
    execQ: '',
    queueQ: '',
    queueAgency: DEFAULT_GOVTECH_FILTER_ALL,
  });

  // Clearing queue filters removes q, agency, and status from URL
  const clearedFiltersUrl = buildGovTechQueryUrl(
    { tab: 'cases', q: '', agency: DEFAULT_GOVTECH_FILTER_ALL, status: DEFAULT_GOVTECH_FILTER_ALL },
    new URLSearchParams(backToListUrl.slice(2)),
  );
  assert.equal(clearedFiltersUrl, '/?tab=cases');
  assert.deepEqual(parseGovTechQueryState(clearedFiltersUrl), {
    tab: 'cases',
    caseId: null,
    q: '',
    agency: DEFAULT_GOVTECH_FILTER_ALL,
    status: DEFAULT_GOVTECH_FILTER_ALL,
    evQ: '',
    evAction: DEFAULT_GOVTECH_FILTER_ALL,
    execQ: '',
    queueQ: '',
    queueAgency: DEFAULT_GOVTECH_FILTER_ALL,
  });

  // Safe fallback for invalid or missing parameters
  assert.deepEqual(parseGovTechQueryState(undefined), {
    tab: DEFAULT_GOVTECH_TAB,
    caseId: null,
    q: '',
    agency: DEFAULT_GOVTECH_FILTER_ALL,
    status: DEFAULT_GOVTECH_FILTER_ALL,
    evQ: '',
    evAction: DEFAULT_GOVTECH_FILTER_ALL,
    execQ: '',
    queueQ: '',
    queueAgency: DEFAULT_GOVTECH_FILTER_ALL,
  });
  assert.deepEqual(
    parseGovTechQueryState('?tab=cases&case=%20%20&q=%20%20&agency=all&status=invalido'),
    {
      tab: 'cases',
      caseId: null,
      q: '',
      agency: DEFAULT_GOVTECH_FILTER_ALL,
      status: DEFAULT_GOVTECH_FILTER_ALL,
      evQ: '',
      evAction: DEFAULT_GOVTECH_FILTER_ALL,
      execQ: '',
      queueQ: '',
      queueAgency: DEFAULT_GOVTECH_FILTER_ALL,
    },
  );
  assert.deepEqual(parseGovTechQueryState('?tab=overview&case=case-2026-001'), {
    tab: 'overview',
    caseId: null,
    q: '',
    agency: DEFAULT_GOVTECH_FILTER_ALL,
    status: DEFAULT_GOVTECH_FILTER_ALL,
    evQ: '',
    evAction: DEFAULT_GOVTECH_FILTER_ALL,
    execQ: '',
    queueQ: '',
    queueAgency: DEFAULT_GOVTECH_FILTER_ALL,
  });

  // Canonical case share link omits unrelated filters when built without currentParams
  assert.equal(
    buildGovTechQueryUrl({ tab: 'cases', caseId: 'case-2026-001' }),
    '/?tab=cases&case=case-2026-001',
  );

  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');
  assert.doesNotMatch(appSrc, /\[\s*selected\s*,\s*setSelected\s*\]\s*=\s*useState/);
  assert.doesNotMatch(appSrc, /\[\s*filter\s*,\s*setFilter\s*\]\s*=\s*useState/);
  assert.doesNotMatch(appSrc, /\[\s*agency\s*,\s*setAgency\s*\]\s*=\s*useState/);
  assert.doesNotMatch(appSrc, /\[\s*status\s*,\s*setStatus\s*\]\s*=\s*useState/);
  assert.match(appSrc, /router\.replace\(nextUrl,\s*\{\s*scroll:\s*false\s*\}\)/);
  assert.match(appSrc, /router\.push\(nextUrl,\s*\{\s*scroll:\s*false\s*\}\)/);
  assert.match(appSrc, /missingCaseNotice/);
  assert.match(appSrc, /Copiar link do processo/);
  assert.match(appSrc, /useClipboardCopy/);
  assert.doesNotMatch(appSrc, /navigator\.clipboard\.writeText/);
  assert.match(appSrc, /\{\.\.\.linkLiveRegionProps\}>\{linkStatus\}/);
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

test('gov_copy_code_announces_clipboard_failure_and_resets_state', async () => {
  const { createClipboardCopyController } = await import('../../arkhe-intra/lib/use-clipboard-copy.ts');
  const operationsSrc = readFileSync(resolve(root, 'components/govtech-operations.tsx'), 'utf8');
  const start = operationsSrc.indexOf('export function GovCopyCode');
  const end = operationsSrc.indexOf('export function GovDialog');
  assert.ok(start !== -1 && end > start, 'GovCopyCode component must exist before GovDialog');

  const govCopyCodeSrc = operationsSrc.slice(start, end);

  // 1. Contrato no consumidor: GovCopyCode consome useClipboardCopy sem timers ou refs manuais
  assert.match(
    operationsSrc,
    /import\s*\{[^}]*\buseClipboardCopy\b[^}]*\}\s*from\s*['"]@intra\/lib\/use-clipboard-copy['"]/,
    'govtech-operations.tsx deve importar useClipboardCopy de @intra/lib/use-clipboard-copy',
  );
  assert.match(
    govCopyCodeSrc,
    /\buseClipboardCopy\s*\(/,
    'GovCopyCode deve consumir useClipboardCopy',
  );
  assert.doesNotMatch(
    govCopyCodeSrc,
    /useState\s*[<(]/,
    'GovCopyCode não deve gerenciar estado manual via useState',
  );
  assert.doesNotMatch(
    govCopyCodeSrc,
    /timerRef|mountedRef/,
    'GovCopyCode não deve manter timerRef ou mountedRef manuais',
  );
  assert.doesNotMatch(
    govCopyCodeSrc,
    /\bsetTimeout\s*\(|\bclearTimeout\s*\(/,
    'GovCopyCode não deve agendar ou limpar timers manuais',
  );
  assert.doesNotMatch(
    govCopyCodeSrc,
    /navigator\.clipboard/,
    'GovCopyCode não deve chamar navigator.clipboard diretamente',
  );
  assert.match(
    govCopyCodeSrc,
    /'Falha ao copiar'/,
    'GovCopyCode must announce explicit Falha ao copiar feedback',
  );
  assert.match(
    govCopyCodeSrc,
    /aria-label=\{[^}]*Falha ao copiar[^}]*\}/,
    'GovCopyCode button aria-label must announce clipboard failure',
  );
  assert.match(
    govCopyCodeSrc,
    /<span aria-live="polite">[\s\S]*'Copiado'[\s\S]*'Falha ao copiar'[\s\S]*<\/span>/,
    'GovCopyCode live region must announce both Copiado and Falha ao copiar',
  );
  // 2. Comportamento via createClipboardCopyController: sucesso, falha e cleanup no dispose()
  const okController = createClipboardCopyController({
    getOptions: () => ({
      resetDelayMs: 25,
      copiedAnnouncement: 'Hash do evento copiado',
      errorAnnouncement: 'Falha ao copiar Hash do evento',
      clipboard: { writeText: async () => {} },
    }),
  });
  assert.equal(await okController.copy('sha256:abc'), true);
  assert.equal(okController.getState().status, 'copied');
  await new Promise(resolve => setTimeout(resolve, 45));
  assert.equal(okController.getState().status, 'idle');
  okController.dispose();

  const errController = createClipboardCopyController({
    getOptions: () => ({
      resetDelayMs: 25,
      copiedAnnouncement: 'Hash do evento copiado',
      errorAnnouncement: 'Falha ao copiar Hash do evento',
      clipboard: undefined,
    }),
  });
  assert.equal(await errController.copy('sha256:abc'), false);
  assert.equal(errController.getState().status, 'error');
  errController.dispose();
});

test('test_govtech_verify_file_input_resets_value_and_clears_stale_banners', () => {
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');

  const changeTabMatch = appSrc.match(/const changeTab = \([^)]*\) => \{[\s\S]*?\};/);
  assert.ok(changeTabMatch, 'changeTab deve existir em components/govtech-app.tsx');
  const changeTabSrc = changeTabMatch[0];

  assert.match(
    changeTabSrc,
    /setError\(\s*['"]['"]\s*\)/,
    'changeTab deve limpar error ao trocar de aba',
  );
  assert.match(
    changeTabSrc,
    /setSuccess\(\s*['"]['"]\s*\)/,
    'changeTab deve limpar success ao trocar de aba',
  );

  const fileInputMatch = appSrc.match(
    /<input type="file"[^>]*onChange=\{async e => \{([\s\S]*?)\s*\}\}\s*\/>/,
  );
  assert.ok(
    fileInputMatch,
    'seletor de arquivo JSON deve existir na aba verify de components/govtech-app.tsx',
  );
  const onChangeBody = fileInputMatch[1];

  const setErrorMatch = onChangeBody.match(/setError\(\s*['"]['"]\s*\)/);
  const setSuccessClearMatch = onChangeBody.match(/setSuccess\(\s*['"]['"]\s*\)/);
  const filesIdx = onChangeBody.indexOf('e.target.files');
  const readFileIdx = onChangeBody.indexOf('readGovVerifyBundle(f)');

  assert.ok(
    setErrorMatch,
    "onChange do <input type=\"file\"> deve chamar setError('') antes da leitura do arquivo",
  );
  assert.ok(
    setSuccessClearMatch,
    "onChange do <input type=\"file\"> deve chamar setSuccess('') antes da leitura do arquivo",
  );
  assert.ok(
    filesIdx !== -1 && readFileIdx !== -1,
    'onChange do <input type="file"> deve ler o arquivo selecionado',
  );
  assert.ok(
    setErrorMatch.index < filesIdx && setErrorMatch.index < readFileIdx,
    'onChange do <input type="file"> deve limpar error antes da leitura do arquivo',
  );
  assert.ok(
    setSuccessClearMatch.index < filesIdx && setSuccessClearMatch.index < readFileIdx,
    'onChange do <input type="file"> deve limpar success antes da leitura do arquivo',
  );
  assert.match(
    onChangeBody,
    /finally\s*\{[^}]*e\.target\.value\s*=\s*['"]['"]\s*;?[^}]*\}/,
    "onChange do <input type=\"file\"> deve executar e.target.value = '' no bloco finally",
  );
});

test('test_govtech_forms_reset_file_inputs_and_clear_stale_state_on_error', async () => {
  assert.equal(GOV_MAX_SOURCE_BYTES, 16777216);
  assert.equal(GOV_MAX_PEM_BYTES, 16384);

  // Contrato comportamental de readGovSourceDigest
  const payload = new TextEncoder().encode('arkhe-govtech-fonte').buffer;
  const digest = await readGovSourceDigest({
    size: payload.byteLength,
    arrayBuffer: async () => payload,
  });
  assert.match(digest, /^[a-f0-9]{64}$/);

  let sourceReadCalled = false;
  await assert.rejects(
    () =>
      readGovSourceDigest({
        size: GOV_MAX_SOURCE_BYTES + 1,
        arrayBuffer: async () => {
          sourceReadCalled = true;
          return payload;
        },
      }),
    /Fonte maior que 16 MiB\./,
  );
  assert.equal(sourceReadCalled, false, 'readGovSourceDigest não deve ler arquivo acima de 16 MiB');

  for (const invalidSize of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
    await assert.rejects(
      () =>
        readGovSourceDigest({
          size: invalidSize,
          arrayBuffer: async () => {
            throw new Error('I/O não deve ser invocado para arquivo-fonte vazio ou inválido');
          },
        }),
      err => {
        assert.ok(err instanceof Error);
        assert.equal(err.message, GOV_EMPTY_SOURCE_ERROR);
        return true;
      },
    );
  }

  await assert.rejects(
    () =>
      readGovSourceDigest({
        size: 16,
        arrayBuffer: async () => {
          throw new Error('Falha simulada de leitura');
        },
      }),
    /Falha simulada de leitura/,
  );

  // Contrato comportamental de readGovSigningPem
  const samplePem = '-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----';
  assert.equal(
    await readGovSigningPem({
      size: samplePem.length,
      text: async () => samplePem,
    }),
    samplePem,
  );

  let pemReadCalled = false;
  await assert.rejects(
    () =>
      readGovSigningPem({
        size: GOV_MAX_PEM_BYTES + 1,
        text: async () => {
          pemReadCalled = true;
          return samplePem;
        },
      }),
    /Arquivo de chave muito grande\./,
  );
  assert.equal(pemReadCalled, false, 'readGovSigningPem não deve ler chave acima de 16384 bytes');

  for (const invalidSize of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
    await assert.rejects(
      () =>
        readGovSigningPem({
          size: invalidSize,
          text: async () => {
            throw new Error('I/O não deve ser invocado para chave PEM vazia ou inválida');
          },
        }),
      err => {
        assert.ok(err instanceof Error);
        assert.equal(err.message, GOV_EMPTY_PEM_ERROR);
        return true;
      },
    );
  }

  // Contrato fail-closed para arquivo de pacote de evidências vazio/inválido em readGovVerifyBundle
  for (const invalidSize of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
    await assert.rejects(
      () =>
        readGovVerifyBundle({
          size: invalidSize,
          text: async () => {
            throw new Error('I/O não deve ser invocado para pacote JSON vazio ou inválido');
          },
        }),
      err => {
        assert.ok(err instanceof Error);
        assert.equal(err.message, GOV_EMPTY_BUNDLE_ERROR);
        return true;
      },
    );
  }

  await assert.rejects(
    () =>
      readGovSigningPem({
        size: 64,
        text: async () => {
          throw new Error('Erro de leitura do PEM');
        },
      }),
    /Erro de leitura do PEM/,
  );

  // Verificação de consumidor em components/govtech-forms.tsx
  const formsSrc = readFileSync(resolve(root, 'components/govtech-forms.tsx'), 'utf8');
  const newCaseStart = formsSrc.indexOf('export function GovNewCase');
  const policyStart = formsSrc.indexOf('export function GovPolicy');
  const reviewStart = formsSrc.indexOf('export function GovReview');

  assert.ok(
    newCaseStart !== -1 && policyStart > newCaseStart && reviewStart > policyStart,
    'GovNewCase, GovPolicy e GovReview devem existir em components/govtech-forms.tsx',
  );

  const govNewCaseSrc = formsSrc.slice(newCaseStart, policyStart);
  const govPolicySrc = formsSrc.slice(policyStart, reviewStart);
  const govReviewSrc = formsSrc.slice(reviewStart);

  // GovNewCase: usa readGovSourceDigest, limpa source no catch e reseta e.target.value no finally
  assert.match(
    govNewCaseSrc,
    /readGovSourceDigest\(/,
    'GovNewCase deve delegar validação e digest do arquivo para readGovSourceDigest',
  );
  assert.doesNotMatch(
    govNewCaseSrc,
    /16777216/,
    'GovNewCase não deve duplicar o limite inline 16777216',
  );
  assert.match(
    govNewCaseSrc,
    /catch\s*\([^)]*\)\s*\{[^}]*setSource\(\s*['"]['"]\s*\)[^}]*\}/,
    "GovNewCase deve chamar setSource('') no bloco catch ao falhar leitura de arquivo",
  );
  assert.match(
    govNewCaseSrc,
    /finally\s*\{[^}]*e\.target\.value\s*=\s*['"]['"]\s*;?[^}]*\}/,
    "GovNewCase deve resetar e.target.value = '' no bloco finally",
  );

  // GovReview: usa readGovSigningPem, limpa key no catch e reseta e.target.value no finally
  assert.match(
    govReviewSrc,
    /readGovSigningPem\(/,
    'GovReview deve delegar leitura e validação da chave .pem para readGovSigningPem',
  );
  assert.doesNotMatch(
    govReviewSrc,
    /16384/,
    'GovReview não deve duplicar o limite inline 16384',
  );
  assert.match(
    govReviewSrc,
    /catch\s*\([^)]*\)\s*\{[^}]*setKey\(\s*['"]['"]\s*\)[^}]*\}/,
    "GovReview deve chamar setKey('') no bloco catch ao falhar leitura de chave .pem",
  );
  assert.match(
    govReviewSrc,
    /finally\s*\{[^}]*e\.target\.value\s*=\s*['"]['"]\s*;?[^}]*\}/,
    "GovReview deve resetar e.target.value = '' no bloco finally",
  );

  // GovPolicy: limpa error no início do onSubmit antes de validar/enviar
  const policySubmitIdx = govPolicySrc.indexOf('e.preventDefault()');
  const policyClearErrorMatch = govPolicySrc.match(/setError\(\s*['"]['"]\s*\)/);
  const policyCallSubmitIdx = govPolicySrc.indexOf('submit(');

  assert.ok(policySubmitIdx !== -1, 'GovPolicy deve chamar e.preventDefault() no onSubmit');
  assert.ok(
    policyClearErrorMatch,
    "GovPolicy deve chamar setError('') no início do onSubmit",
  );
  assert.ok(
    policyClearErrorMatch.index > policySubmitIdx && policyClearErrorMatch.index < policyCallSubmitIdx,
    "GovPolicy deve executar setError('') após e.preventDefault() e antes de submit()",
  );
});

test('test_govtech_evidence_filters_csv_sanitization_and_copy_code_consumer', () => {
  const sampleEvents = [
    {
      seq: 1,
      hash: 'aabbcc0011223344',
      event: {
        at: '2026-04-10T12:00:00Z',
        action: 'created',
        actor: 'Ana Silva',
        caseId: 'case-merenda-01',
        status: 'draft',
      },
    },
    {
      seq: 2,
      hash: 'ddeeff5566778899',
      event: {
        at: '2026-04-10T12:05:00Z',
        action: 'approve',
        actor: 'Carlos "Auditor", SEMED',
        caseId: 'case-merenda-01',
        status: 'authorized',
      },
    },
    {
      seq: 3,
      hash: '9988776655443322',
      event: {
        at: '2026-04-10T12:10:00Z',
        action: 'policy-updated',
        actor: '=CMD|" /C calc"!A0',
        caseId: '',
      },
    },
  ];

  // Sem filtros retorna todos os eventos
  assert.equal(filterGovEvidenceEvents(sampleEvents).length, 3);
  assert.equal(
    filterGovEvidenceEvents(sampleEvents, { q: '   ', action: DEFAULT_GOVTECH_FILTER_ALL }).length,
    3,
  );

  // Busca case-insensitive em ator, ação, hash e caseId
  assert.deepEqual(
    filterGovEvidenceEvents(sampleEvents, { q: 'ANA SILVA' }).map(e => e.seq),
    [1],
  );
  assert.deepEqual(
    filterGovEvidenceEvents(sampleEvents, { q: 'POLICY-UPDATED' }).map(e => e.seq),
    [3],
  );
  assert.deepEqual(
    filterGovEvidenceEvents(sampleEvents, { q: 'DDEEFF5566' }).map(e => e.seq),
    [2],
  );
  assert.deepEqual(
    filterGovEvidenceEvents(sampleEvents, { q: 'CASE-MERENDA-01' }).map(e => e.seq),
    [1, 2],
  );

  // Filtro por ação isolado e combinado com texto
  assert.deepEqual(
    filterGovEvidenceEvents(sampleEvents, { action: 'approve' }).map(e => e.seq),
    [2],
  );
  assert.deepEqual(
    filterGovEvidenceEvents(sampleEvents, { q: 'merenda', action: 'created' }).map(e => e.seq),
    [1],
  );
  assert.deepEqual(
    filterGovEvidenceEvents(sampleEvents, { q: 'inexistente', action: 'created' }),
    [],
  );

  // Formatação CSV: cabeçalho, escape RFC 4180 e neutralização contra CSV formula injection (=, +, -, @)
  const injectionEvents = [
    ...sampleEvents,
    {
      seq: 4,
      hash: '+1+1',
      event: {
        at: '2026-04-10T12:15:00Z',
        action: '-2+3',
        actor: '@SUM(A1:A2)',
        caseId: '  =HYPERLINK("https://evil.test","clique")',
        status: 'rejected',
      },
    },
  ];
  const csv = formatGovEvidenceCsv(injectionEvents);
  const lines = csv.split('\n');
  assert.equal(lines[0], 'seq,at,action,actor,caseId,status,hash');
  assert.equal(lines.length, 5);
  assert.equal(
    lines[1],
    '1,2026-04-10T12:00:00Z,created,Ana Silva,case-merenda-01,draft,aabbcc0011223344',
  );
  assert.equal(
    lines[2],
    '2,2026-04-10T12:05:00Z,approve,"Carlos ""Auditor"", SEMED",case-merenda-01,authorized,ddeeff5566778899',
  );
  assert.equal(
    lines[3],
    '3,2026-04-10T12:10:00Z,policy-updated,"\'=CMD|"" /C calc""!A0",,,9988776655443322',
  );
  assert.equal(
    lines[4],
    '4,2026-04-10T12:15:00Z,\'-2+3,\'@SUM(A1:A2),"\'  =HYPERLINK(""https://evil.test"",""clique"")",rejected,\'+1+1',
  );

  // Verificação de consumidor na aba evidence de components/govtech-app.tsx
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');
  const evidenceStart = appSrc.indexOf("tab === 'evidence'");
  const connectorsStart = appSrc.indexOf("tab === 'connectors'");
  assert.ok(
    evidenceStart !== -1 && connectorsStart > evidenceStart,
    "Aba 'evidence' deve existir antes de 'connectors' em components/govtech-app.tsx",
  );
  const evidenceTabSrc = appSrc.slice(evidenceStart, connectorsStart);

  assert.match(
    appSrc,
    /filterGovEvidenceEvents\(/,
    'components/govtech-app.tsx deve chamar filterGovEvidenceEvents',
  );
  assert.match(
    appSrc,
    /formatGovEvidenceCsv\(/,
    'components/govtech-app.tsx deve chamar formatGovEvidenceCsv',
  );
  assert.match(
    evidenceTabSrc,
    /Exportar CSV/,
    'Aba evidence deve expor botão Exportar CSV',
  );
  assert.match(
    evidenceTabSrc,
    /<GovCopyCode[^>]*value=\{e\.hash\}/,
    'Aba evidence deve usar GovCopyCode para copiar e.hash',
  );
  assert.match(
    evidenceTabSrc,
    /<GovCopyCode[^>]*value=\{j\.operationId\}/,
    'Aba evidence deve usar GovCopyCode para copiar j.operationId',
  );
  assert.doesNotMatch(
    evidenceTabSrc,
    /<code>\{e\.hash\}<\/code>/,
    'Aba evidence não deve manter <code>{e.hash}</code> plano',
  );
  assert.doesNotMatch(
    evidenceTabSrc,
    /<code>\{j\.operationId\}<\/code>/,
    'Aba evidence não deve manter <code>{j.operationId}</code> plano',
  );
});

test('test_govtech_forms_disable_file_inputs_and_cancel_buttons_while_busy', () => {
  const formsSrc = readFileSync(resolve(root, 'components/govtech-forms.tsx'), 'utf8');
  const newCaseStart = formsSrc.indexOf('export function GovNewCase');
  const policyStart = formsSrc.indexOf('export function GovPolicy');
  const reviewStart = formsSrc.indexOf('export function GovReview');

  assert.ok(
    newCaseStart !== -1 && policyStart > newCaseStart && reviewStart > policyStart,
    'GovNewCase, GovPolicy e GovReview devem existir em components/govtech-forms.tsx',
  );

  const govNewCaseSrc = formsSrc.slice(newCaseStart, policyStart);
  const govReviewSrc = formsSrc.slice(reviewStart);

  // GovNewCase: botão "Cancelar e voltar", input de arquivo fonte e botão "Cancelar" devem aplicar disabled={busy}
  assert.match(
    govNewCaseSrc,
    /<button[^>]*className="gov-link gov-back"[^>]*disabled=\{busy\}[^>]*onClick=\{cancel\}[^>]*>[\s\S]*?Cancelar e voltar<\/button>/,
    'GovNewCase deve desabilitar o botão "Cancelar e voltar" com disabled={busy}',
  );
  assert.match(
    govNewCaseSrc,
    /<input[^>]*type="file"[^>]*aria-label="Documento-fonte"[^>]*disabled=\{busy\}[^>]*onChange=\{onSourceFileChange\}[^>]*\/>/,
    'GovNewCase deve desabilitar o input de arquivo Documento-fonte com disabled={busy}',
  );
  assert.match(
    govNewCaseSrc,
    /<button[^>]*type="button"[^>]*className="gov-secondary"[^>]*disabled=\{busy\}[^>]*onClick=\{cancel\}[^>]*>Cancelar<\/button>/,
    'GovNewCase deve desabilitar o botão "Cancelar" de ações do formulário com disabled={busy}',
  );

  // GovReview: input de chave privada .pem deve aplicar disabled={busy}
  assert.match(
    govReviewSrc,
    /<input[^>]*type="file"[^>]*accept="\.pem"[^>]*disabled=\{busy\}[^>]*onChange=\{onKeyFileChange\}[^>]*\/>/,
    'GovReview deve desabilitar o input de chave privada .pem com disabled={busy}',
  );
});

test('test_govtech_verify_bundle_rejects_malformed_json_in_ptbr', async () => {
  assert.equal(GOV_MAX_BUNDLE_BYTES, 8 * 1024 * 1024);

  // Objeto JSON válido é retornado integralmente
  const sampleBundle = { version: 1, caseId: 'case-2026-001', events: [] };
  const parsed = await readGovVerifyBundle({
    size: 64,
    text: async () => JSON.stringify(sampleBundle),
  });
  assert.deepEqual(parsed, sampleBundle);

  // Arquivo acima de 8 MiB rejeita em pt-BR sem invocar file.text()
  let textCalled = false;
  await assert.rejects(
    () =>
      readGovVerifyBundle({
        size: GOV_MAX_BUNDLE_BYTES + 1,
        text: async () => {
          textCalled = true;
          return '{}';
        },
      }),
    /Arquivo maior que 8 MiB\./,
  );
  assert.equal(textCalled, false, 'readGovVerifyBundle não deve ler arquivo acima de 8 MiB');

  // JSON malformado (em arquivos não vazios) rejeita de forma determinística em pt-BR (sem SyntaxError cru do motor)
  for (const malformed of ['{invalido', '', '   ', '{"a": }']) {
    await assert.rejects(
      () =>
        readGovVerifyBundle({
          size: Math.max(1, malformed.length),
          text: async () => malformed,
        }),
      err => {
        assert.ok(err instanceof Error);
        assert.match(err.message, /Pacote JSON inválido\./);
        assert.doesNotMatch(err.message, /Unexpected token|SyntaxError/i);
        return true;
      },
    );
  }

  // Raiz não-objeto (null, array, primitivos) rejeita em pt-BR
  for (const nonObject of ['null', '[]', '[1,2]', '42', '"texto"', 'true', 'false']) {
    await assert.rejects(
      () =>
        readGovVerifyBundle({
          size: nonObject.length,
          text: async () => nonObject,
        }),
      /objeto na raiz/i,
    );
  }

  // Erro de leitura de I/O é propagado sem mascaramento
  await assert.rejects(
    () =>
      readGovVerifyBundle({
        size: 16,
        text: async () => {
          throw new Error('Falha de leitura do disco');
        },
      }),
    /Falha de leitura do disco/,
  );

  // Verificação de consumidor na aba verify de components/govtech-app.tsx
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');
  const verifyStart = appSrc.indexOf("tab === 'verify'");
  const queueStart = appSrc.indexOf("tab === 'queue'");
  assert.ok(
    verifyStart !== -1 && queueStart > verifyStart,
    "Aba 'verify' deve existir antes de 'queue' em components/govtech-app.tsx",
  );
  const verifyTabSrc = appSrc.slice(verifyStart, queueStart);

  assert.match(
    verifyTabSrc,
    /readGovVerifyBundle\(\s*f\s*\)/,
    'Aba verify deve delegar leitura e validação do pacote para readGovVerifyBundle(f)',
  );
  assert.doesNotMatch(
    verifyTabSrc,
    /8388608/,
    'Aba verify não deve duplicar o limite inline 8388608',
  );
  assert.doesNotMatch(
    verifyTabSrc,
    /JSON\.parse\(\s*await\s+f\.text\(\)\s*\)/,
    'Aba verify não deve manter JSON.parse(await f.text()) inline',
  );
});

test('test_govtech_forms_disable_fields_while_busy', () => {
  // 1. GovNewCase: todos os campos editáveis e botões de item devem respeitar busy
  const formsSrc = readFileSync(resolve(root, 'components/govtech-forms.tsx'), 'utf8');
  const newCaseStart = formsSrc.indexOf('export function GovNewCase');
  const policyStart = formsSrc.indexOf('export function GovPolicy');
  assert.ok(
    newCaseStart !== -1 && policyStart > newCaseStart,
    'GovNewCase deve existir antes de GovPolicy em components/govtech-forms.tsx',
  );
  const govNewCaseSrc = formsSrc.slice(newCaseStart, policyStart);

  assert.match(
    govNewCaseSrc,
    /<input[^>]*name="title"[^>]*disabled=\{busy\}[^>]*\/>/,
    'GovNewCase deve desabilitar input title com disabled={busy}',
  );
  assert.match(
    govNewCaseSrc,
    /<input[^>]*name="reference"[^>]*disabled=\{busy\}[^>]*\/>/,
    'GovNewCase deve desabilitar input reference com disabled={busy}',
  );
  assert.match(
    govNewCaseSrc,
    /<select[^>]*name="agency"[^>]*disabled=\{busy\}[^>]*>/,
    'GovNewCase deve desabilitar select agency com disabled={busy}',
  );
  assert.match(
    govNewCaseSrc,
    /<select[^>]*value=\{kind\}[^>]*disabled=\{busy\}[^>]*>/,
    'GovNewCase deve desabilitar select kind com disabled={busy}',
  );
  assert.match(
    govNewCaseSrc,
    /<textarea[^>]*name="body"[^>]*disabled=\{busy\}[^>]*\/>/,
    'GovNewCase deve desabilitar textarea body com disabled={busy}',
  );
  assert.match(
    govNewCaseSrc,
    /<input[^<]*value=\{item\.label\}[^<]*disabled=\{busy\}[^<]*\/>/,
    'GovNewCase deve desabilitar input de descrição do item com disabled={busy}',
  );
  assert.match(
    govNewCaseSrc,
    /<input[^<]*value=\{item\.amount\}[^<]*disabled=\{busy\}[^<]*\/>/,
    'GovNewCase deve desabilitar input de valor do item com disabled={busy}',
  );
  assert.match(
    govNewCaseSrc,
    /<button[^<]*aria-label=\{`Remover item \$\{i \+ 1\}`\}[^<]*disabled=\{busy \|\| items\.length === 1\}[^<]*>/,
    'GovNewCase deve desabilitar botão de remover item durante busy',
  );
  assert.match(
    govNewCaseSrc,
    /<button[^<]*disabled=\{busy \|\| items\.length >= 256\}[^<]*>[\s\S]*?Adicionar item<\/button>/,
    'GovNewCase deve desabilitar botão de adicionar item durante busy',
  );
  assert.match(
    govNewCaseSrc,
    /<input[^<]*value=\{source\}[^<]*disabled=\{busy\}[^<]*\/>/,
    'GovNewCase deve desabilitar input de digest SHA-256 da fonte com disabled={busy}',
  );

  // 2. Formulário de rejeição em components/govtech-app.tsx: textarea disabled={busy} e reset após sucesso
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');
  const rejectFormMatch = appSrc.match(
    /<form onSubmit=\{e => \{[\s\S]*?action\(c,\s*'reject',\s*\{\s*reason\s*\}\)[\s\S]*?<\/form>/,
  );
  assert.ok(rejectFormMatch, 'Formulário de rejeição deve existir em components/govtech-app.tsx');
  const rejectFormSrc = rejectFormMatch[0];

  assert.match(
    rejectFormSrc,
    /<textarea[^>]*name="reason"[^>]*disabled=\{busy\}[^>]*\/>/,
    'Formulário de rejeição deve aplicar disabled={busy} no textarea reason',
  );
  assert.match(
    rejectFormSrc,
    /const form = e\.currentTarget;[\s\S]*await action\(c,\s*'reject',\s*\{\s*reason\s*\}\);\s*form\.reset\(\);/,
    'Formulário de rejeição deve resetar o formulário após sucesso de action(c, "reject", ...)',
  );

  // 3. Aba verify em components/govtech-app.tsx: input file e input checkpoint disabled={busy}
  const verifyStart = appSrc.indexOf("tab === 'verify'");
  const queueStart = appSrc.indexOf("tab === 'queue'");
  assert.ok(verifyStart !== -1 && queueStart > verifyStart);
  const verifyTabSrc = appSrc.slice(verifyStart, queueStart);

  assert.match(
    verifyTabSrc,
    /<input[^>]*type="file"[^>]*disabled=\{busy\}[^>]*onChange=/,
    'Aba verify deve aplicar disabled={busy} no <input type="file">',
  );
  assert.match(
    verifyTabSrc,
    /<input[^>]*value=\{checkpoint\}[^>]*disabled=\{busy\}[^>]*onChange=/,
    'Aba verify deve aplicar disabled={busy} no <input value={checkpoint}>',
  );

  // 4. GovPilotScreen modal em components/govtech-operations.tsx: 5 controles internos e rótulo de loading
  const opsSrc = readFileSync(resolve(root, 'components/govtech-operations.tsx'), 'utf8');
  const pilotStart = opsSrc.indexOf('export function GovPilotScreen');
  const inspectStart = opsSrc.indexOf('export function GovInspect');
  assert.ok(
    pilotStart !== -1 && inspectStart > pilotStart,
    'GovPilotScreen deve existir antes de GovInspect em components/govtech-operations.tsx',
  );
  const pilotScreenSrc = opsSrc.slice(pilotStart, inspectStart);

  assert.match(
    pilotScreenSrc,
    /<input[^<]*value=\{draft\.owner\}[^<]*disabled=\{busy\}[^<]*\/>/,
    'GovPilotScreen deve aplicar disabled={busy} no input draft.owner',
  );
  assert.match(
    pilotScreenSrc,
    /<input[^<]*type="date"[^<]*value=\{draft\.targetDate\}[^<]*disabled=\{busy\}[^<]*\/>/,
    'GovPilotScreen deve aplicar disabled={busy} no input draft.targetDate',
  );
  assert.match(
    pilotScreenSrc,
    /<select[^<]*value=\{c\.state\}[^<]*disabled=\{busy\}[^<]*>/,
    'GovPilotScreen deve aplicar disabled={busy} no select c.state',
  );
  assert.match(
    pilotScreenSrc,
    /<textarea[^<]*value=\{c\.evidence\}[^<]*disabled=\{busy\}[^<]*\/>/,
    'GovPilotScreen deve aplicar disabled={busy} no textarea c.evidence',
  );
  assert.match(
    pilotScreenSrc,
    /<textarea[^<]*value=\{draft\.notes\}[^<]*disabled=\{busy\}[^<]*\/>/,
    'GovPilotScreen deve aplicar disabled={busy} no textarea draft.notes',
  );
  assert.match(
    pilotScreenSrc,
    /<button[^<]*className="gov-primary"[^<]*disabled=\{busy\}[^<]*>\{busy \? 'Salvando…' : 'Salvar plano versionado'\}/,
    'GovPilotScreen deve exibir rótulo de carregamento "Salvando…" no botão Salvar enquanto busy',
  );

  // 5. Handler save do GovPilotScreen em components/govtech-app.tsx deve limpar banners obsoletos de error/success
  const pilotTabMatch = appSrc.match(/tab === 'pilot' && <GovPilotScreen[\s\S]*?\/>\}/);
  assert.ok(pilotTabMatch, "Aba 'pilot' com GovPilotScreen deve existir em components/govtech-app.tsx");
  assert.match(
    pilotTabMatch[0],
    /setBusy\(true\);\s*setError\(''\);\s*setSuccess\(''\);[\s\S]*?await api\('govtech\/pilot',\s*plan\)/,
    'GovPilotScreen save deve limpar error e success antes de chamar api("govtech/pilot", plan)',
  );
});

test('GovTech usa triggerBlobDownload compartilhado com revogação assíncrona e sem vazamento de <a> órfãos', () => {
  const tabsSrc = readFileSync(resolve(root, 'lib/govtech-tabs.ts'), 'utf8');
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');
  assert.match(
    tabsSrc,
    /from\s+['"]@arkhe\/offline-web-policy\/blob-download['"]/,
    'lib/govtech-tabs.ts deve importar triggerBlobDownload do pacote compartilhado',
  );
  assert.match(
    appSrc,
    /\bexportGovBlobWithFeedback\b/,
    'components/govtech-app.tsx deve delegar exportação ao helper exportGovBlobWithFeedback de @/lib/govtech-tabs',
  );
  assert.doesNotMatch(
    appSrc,
    /URL\.createObjectURL\(/,
    'components/govtech-app.tsx não deve manter blocos inline de URL.createObjectURL',
  );
  assert.doesNotMatch(
    appSrc,
    /URL\.revokeObjectURL\(/,
    'components/govtech-app.tsx não deve revogar Object URL inline de forma síncrona',
  );

  const attachedAnchors = new Set();
  const revoked = [];
  const timers = [];
  let seq = 0;

  const mockEnv = {
    Blob: class MockBlob {
      constructor(parts, opts) {
        this.parts = parts;
        this.opts = opts;
      }
    },
    URL: {
      createObjectURL() {
        seq += 1;
        return `blob:govtech-${seq}`;
      },
      revokeObjectURL(url) {
        revoked.push(url);
      },
    },
    document: {
      body: {
        appendChild(node) {
          attachedAnchors.add(node);
          return node;
        },
        removeChild(node) {
          attachedAnchors.delete(node);
          return node;
        },
      },
      createElement() {
        const anchor = {
          href: '',
          download: '',
          style: {},
          click() {},
          remove() {
            attachedAnchors.delete(anchor);
          },
        };
        return anchor;
      },
    },
    setTimeout(callback, delayMs) {
      timers.push({ callback, delayMs });
      return { unref() {} };
    },
  };

  assert.equal(triggerBlobDownload('{"id":"c1"}', 'application/json', 'arkhe-govtech-c1.json', mockEnv), true);
  assert.equal(triggerBlobDownload('id,action\n1,create', 'text/csv;charset=utf-8', 'arkhe-govtech-evidencias.csv', mockEnv), true);
  assert.equal(triggerBlobDownload('ssr', 'text/plain', 'ssr.txt', {}), false);

  assert.equal(attachedAnchors.size, 0, 'chamadas repetidas não devem deixar elementos <a> órfãos');
  assert.deepEqual(revoked, [], 'URL.revokeObjectURL só deve ocorrer após o timer de download');
  assert.equal(timers.length, 2);
  for (const timer of timers) {
    assert.ok(timer.delayMs > 0);
    timer.callback();
  }
  assert.deepEqual(revoked, ['blob:govtech-1', 'blob:govtech-2']);
});

test('govtech-app usa useClipboardCopy com transição idle -> error na falha e sem warnings pós-desmontagem', async () => {
  const {
    CLIPBOARD_COPY_LIVE_REGION_PROPS,
    createClipboardCopyController,
  } = await import('../../arkhe-intra/lib/use-clipboard-copy.ts');
  const {
    CLIPBOARD_UNAVAILABLE_ERROR,
    CLIPBOARD_WRITE_ERROR,
    copyTextToClipboard,
  } = await import('../../arkhe-intra/lib/client.ts');

  assert.deepEqual(CLIPBOARD_COPY_LIVE_REGION_PROPS, {
    role: 'status',
    'aria-live': 'polite',
    'aria-atomic': 'true',
  });

  // 0. Helper canônico copyTextToClipboard trata navigator.clipboard = undefined e writeText rejeitado
  const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  try {
    Object.defineProperty(globalThis, 'navigator', {
      value: { clipboard: undefined },
      configurable: true,
    });
    assert.deepEqual(await copyTextToClipboard('/?tab=cases&case=case-1'), {
      ok: false,
      error: CLIPBOARD_UNAVAILABLE_ERROR,
    });

    Object.defineProperty(globalThis, 'navigator', {
      value: {
        clipboard: {
          async writeText() {
            throw new Error('NotAllowedError');
          },
        },
      },
      configurable: true,
    });
    assert.deepEqual(await copyTextToClipboard('/?tab=cases&case=case-1'), {
      ok: false,
      error: CLIPBOARD_WRITE_ERROR,
    });
  } finally {
    if (originalNavigator) {
      Object.defineProperty(globalThis, 'navigator', originalNavigator);
    } else {
      delete globalThis.navigator;
    }
  }

  // 1. Transição idle -> error quando navigator.clipboard falha ao copiar link do processo
  const controller = createClipboardCopyController({
    getOptions: () => ({
      resetDelayMs: 30,
      copiedAnnouncement: 'Link do processo copiado.',
      errorAnnouncement: 'Não foi possível copiar o link do processo.',
      clipboard: {
        writeText: async () => {
          throw new Error('Clipboard bloqueado');
        },
      },
    }),
  });

  assert.equal(controller.getState().status, 'idle');
  assert.equal(await controller.copy('https://govtech.local/?tab=cases&case=case-1'), false);
  assert.equal(controller.getState().status, 'error');
  assert.equal(
    controller.getState().announcement,
    'Não foi possível copiar o link do processo.',
  );

  // reset({ clearAnnouncement: true }) limpa status e anúncio ao trocar de processo/aba
  controller.reset({ clearAnnouncement: true });
  assert.deepEqual(controller.getState(), { status: 'idle', announcement: '' });
  controller.dispose();

  // 2. Ausência de updates e warnings pós-desmontagem
  const warnings = [];
  const originalWarn = console.warn;
  const originalError = console.error;
  console.warn = (...args) => warnings.push(args.join(' '));
  console.error = (...args) => warnings.push(args.join(' '));

  try {
    let rejectPending;
    const pendingPromise = new Promise((_, reject) => {
      rejectPending = reject;
    });
    let postUnmountUpdates = 0;
    let disposed = false;

    const unmountController = createClipboardCopyController({
      getOptions: () => ({
        resetDelayMs: 25,
        copiedAnnouncement: 'Link do processo copiado.',
        errorAnnouncement: 'Não foi possível copiar o link do processo.',
        clipboard: {
          writeText: () => pendingPromise,
        },
      }),
      onStateChange: () => {
        if (disposed) postUnmountUpdates += 1;
      },
    });

    const copyTask = unmountController.copy('https://govtech.local/?tab=cases&case=case-2');
    disposed = true;
    unmountController.dispose();

    rejectPending(new Error('Falha tardia'));
    assert.equal(await copyTask, false);
    await new Promise(resolve => setTimeout(resolve, 50));

    assert.equal(postUnmountUpdates, 0, 'govtech-app não deve atualizar estado após desmontagem');
    assert.deepEqual(warnings, [], 'Não deve emitir warnings após desmontagem');
  } finally {
    console.warn = originalWarn;
    console.error = originalError;
  }

  // 3. Verificação no consumidor components/govtech-app.tsx
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');
  assert.match(
    appSrc,
    /import\s*\{[^}]*\buseClipboardCopy\b[^}]*\}\s*from\s*['"]@intra\/lib\/use-clipboard-copy['"]/,
    'govtech-app.tsx deve importar useClipboardCopy de @intra/lib/use-clipboard-copy',
  );
  assert.doesNotMatch(
    appSrc,
    /navigator\.clipboard/,
    'govtech-app.tsx não deve chamar navigator.clipboard diretamente',
  );
  assert.doesNotMatch(
    appSrc,
    /\[\s*linkStatus\s*,\s*setLinkStatus\s*\]\s*=\s*useState/,
    'govtech-app.tsx não deve manter estado manual [linkStatus, setLinkStatus]',
  );
  assert.match(
    appSrc,
    /Link do processo copiado\./,
    'govtech-app.tsx deve configurar copiedAnnouncement para o link do processo',
  );
  assert.match(
    appSrc,
    /Não foi possível copiar o link do processo\./,
    'govtech-app.tsx deve configurar errorAnnouncement para o link do processo',
  );
});

test('triggerGovBlobDownload delegates to shared helper and revokes object URL asynchronously after revokeDelayMs', (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const created = [];
  const revoked = [];
  let appended = false;
  let clicked = false;
  let removed = false;

  const mockEnv = {
    URL: {
      createObjectURL(blob) {
        created.push(blob);
        return `blob:gov-${created.length}`;
      },
      revokeObjectURL(url) {
        revoked.push(url);
      },
    },
    document: {
      body: {
        appendChild() {
          appended = true;
        },
      },
      createElement() {
        return {
          style: {},
          click() {
            clicked = true;
          },
          remove() {
            removed = true;
          },
        };
      },
    },
  };

  const blob = new Blob(['seq,at\n'], { type: 'text/csv;charset=utf-8' });
  const ok = triggerGovBlobDownload(blob, 'arkhe-govtech-evidencias.csv', { env: mockEnv });
  assert.equal(ok, true);
  assert.equal(appended, true);
  assert.equal(clicked, true);
  assert.equal(removed, true);
  assert.equal(created.length, 1);
  assert.deepEqual(revoked, [], 'URL.revokeObjectURL não deve ser chamado sincronamente');

  t.mock.timers.tick(DEFAULT_GOV_BLOB_REVOKE_DELAY_MS - 1);
  assert.deepEqual(revoked, [], 'URL.revokeObjectURL não deve ser chamado antes do atraso configurado');

  t.mock.timers.tick(1);
  assert.deepEqual(revoked, ['blob:gov-1'], 'URL.revokeObjectURL deve ser chamado 1 vez após 1000ms');

  const opsSrc = readFileSync(resolve(root, 'components/govtech-operations.tsx'), 'utf8');
  assert.match(opsSrc, /exportGovBlobWithFeedback\(/, 'components/govtech-operations.tsx deve usar exportGovBlobWithFeedback');
  assert.doesNotMatch(
    opsSrc,
    /URL\.revokeObjectURL\(/,
    'components/govtech-operations.tsx não deve conter URL.revokeObjectURL síncrono inline',
  );
});

test('test_govtech_new_case_guards_unsaved_navigation', () => {
  // 1. Contrato comportamental de hasGovCaseDraftContent
  assert.equal(hasGovCaseDraftContent(undefined), false);
  assert.equal(hasGovCaseDraftContent(null), false);
  assert.equal(hasGovCaseDraftContent({}), false);
  assert.equal(
    hasGovCaseDraftContent({
      title: '   ',
      reference: '\t',
      body: '\n ',
      source: ' ',
      items: [{ label: '', amount: '  ' }],
      agency: 'semed',
      initialAgency: 'semed',
      kind: 'despesa',
      initialKind: 'despesa',
    }),
    false,
  );

  assert.equal(hasGovCaseDraftContent({ title: 'Aquisição de insumos' }), true);
  assert.equal(hasGovCaseDraftContent({ reference: 'PROC-2026/001' }), true);
  assert.equal(hasGovCaseDraftContent({ body: 'Justificativa detalhada' }), true);
  assert.equal(hasGovCaseDraftContent({ source: 'a'.repeat(64) }), true);
  assert.equal(hasGovCaseDraftContent({ sourceDigest: 'b'.repeat(64) }), true);
  assert.equal(hasGovCaseDraftContent({ items: [{ label: 'Item 1', amount: '' }] }), true);
  assert.equal(hasGovCaseDraftContent({ items: [{ label: '', amount: '10,00' }] }), true);
  assert.equal(
    hasGovCaseDraftContent({ items: [{ label: '', amount: '' }, { label: '', amount: '' }] }),
    true,
  );
  assert.equal(
    hasGovCaseDraftContent({ agency: 'sesau', initialAgency: 'semed' }),
    true,
  );
  assert.equal(
    hasGovCaseDraftContent({ kind: 'licitacao', initialKind: 'despesa' }),
    true,
  );

  // 2. Verificação de consumidor em components/govtech-forms.tsx
  const formsSrc = readFileSync(resolve(root, 'components/govtech-forms.tsx'), 'utf8');
  const newCaseStart = formsSrc.indexOf('export function GovNewCase');
  const policyStart = formsSrc.indexOf('export function GovPolicy');
  assert.ok(
    newCaseStart !== -1 && policyStart > newCaseStart,
    'GovNewCase deve existir antes de GovPolicy em components/govtech-forms.tsx',
  );
  const govNewCaseSrc = formsSrc.slice(newCaseStart, policyStart);

  assert.match(
    formsSrc,
    /import\s*\{[^}]*\bhasGovCaseDraftContent\b[^}]*\}\s*from\s*['"]\.\.\/lib\/govtech-tabs['"]/,
    'govtech-forms.tsx deve importar hasGovCaseDraftContent de ../lib/govtech-tabs',
  );
  assert.match(
    govNewCaseSrc,
    /hasGovCaseDraftContent\(/,
    'GovNewCase deve calcular dirty usando hasGovCaseDraftContent',
  );
  assert.match(
    govNewCaseSrc,
    /onDirtyChange\?\.\(\s*dirty\s*\)/,
    'GovNewCase deve notificar o componente pai via onDirtyChange(dirty)',
  );
  assert.match(
    govNewCaseSrc,
    /window\.addEventListener\(\s*['"]beforeunload['"]/,
    'GovNewCase deve registrar listener beforeunload quando dirty',
  );
  assert.match(
    govNewCaseSrc,
    /window\.removeEventListener\(\s*['"]beforeunload['"]/,
    'GovNewCase deve remover listener beforeunload na limpeza do efeito',
  );
  assert.match(
    govNewCaseSrc,
    /event\.preventDefault\(\)/,
    'Listener beforeunload de GovNewCase deve chamar event.preventDefault()',
  );
  assert.doesNotMatch(
    govNewCaseSrc,
    /localStorage/,
    'GovNewCase não deve persistir rascunho em localStorage',
  );

  // 3. Verificação de consumidor em components/govtech-app.tsx
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');
  assert.match(
    appSrc,
    /\[\s*draftDirty\s*,\s*setDraftDirty\s*\]\s*=\s*useState\(\s*false\s*\)/,
    'GovtechApp deve rastrear estado draftDirty do formulário GovNewCase',
  );
  assert.match(
    appSrc,
    /const guardNewCaseDiscard = [\s\S]*?if\s*\(\s*creating && draftDirty\s*\)[\s\S]*?setConfirmation\(\{[\s\S]*?Descartar rascunho não salvo\?/,
    'GovtechApp deve confirmar descarte via GovConfirm (setConfirmation) quando creating && draftDirty',
  );
  const changeTabMatch = appSrc.match(/const changeTab = \([^)]*\) => \{[\s\S]*?\};/);
  assert.ok(changeTabMatch, 'changeTab deve existir em components/govtech-app.tsx');
  assert.match(
    changeTabMatch[0],
    /guardNewCaseDiscard\(/,
    'changeTab deve usar guardNewCaseDiscard em vez de setCreating(false) direto',
  );
  assert.doesNotMatch(
    changeTabMatch[0],
    /setCreating\(\s*false\s*\)/,
    'changeTab não deve chamar setCreating(false) diretamente sem guarda',
  );
  assert.match(
    appSrc,
    /<GovNewCase[^>]*onDirtyChange=\{setDraftDirty\}[^>]*cancel=\{\(\)\s*=>\s*guardNewCaseDiscard\(\)\}/,
    'GovNewCase em GovtechApp deve receber onDirtyChange={setDraftDirty} e cancel guardado por guardNewCaseDiscard()',
  );
  assert.doesNotMatch(
    appSrc,
    /cancel=\{\(\)\s*=>\s*setCreating\(\s*false\s*\)\}/,
    'GovNewCase em GovtechApp não deve passar cancel={() => setCreating(false)} direto',
  );
  assert.doesNotMatch(
    appSrc,
    /localStorage/,
    'GovtechApp não deve persistir rascunho em localStorage',
  );
});

test('test_govtech_new_case_persists_draft_guards_unload_and_supports_save_shortcut', () => {
  assert.equal(GOV_CASE_DRAFT_STORAGE_KEY, 'arkhe-govtech:draft:new-case:v1');
  assert.equal(GOV_CASE_DRAFT_DEBOUNCE_MS, 500);
  assert.equal(GOV_CASE_MAX_ITEMS, 256);

  // 1. Round-trip determinístico de writeGovCaseDraft / readGovCaseDraft / clearGovCaseDraft
  const store = new Map();
  const memoryStorage = {
    getItem: key => (store.has(key) ? store.get(key) : null),
    setItem: (key, value) => {
      store.set(key, value);
    },
    removeItem: key => {
      store.delete(key);
    },
  };

  const fixedNow = () => new Date('2026-04-10T14:35:00.000Z');
  const sampleDraft = {
    title: 'Liquidação de equipamentos do laboratório',
    reference: 'PROC-2026/042',
    agency: 'secti',
    kind: 'despesa',
    body: 'Aquisição de espectrômetro com revisão independente.',
    source: 'a'.repeat(64),
    items: [
      { label: 'Espectrômetro óptico', amount: '12500,00' },
      { label: 'Calibração inicial', amount: '1500,00' },
    ],
  };

  const written = writeGovCaseDraft(sampleDraft, memoryStorage, fixedNow);
  assert.deepEqual(written, {
    ...sampleDraft,
    updatedAt: '2026-04-10T14:35:00.000Z',
  });
  assert.ok(store.has(GOV_CASE_DRAFT_STORAGE_KEY));

  const restored = readGovCaseDraft(memoryStorage, {
    validAgencies: ['secti', 'semed'],
    validKinds: ['despesa', 'licitacao'],
    defaultAgency: 'semed',
    defaultKind: 'licitacao',
  });
  assert.deepEqual(restored, written);

  // Sanitização de agency/kind inválidos na leitura
  const sanitized = readGovCaseDraft(memoryStorage, {
    validAgencies: ['semed', 'sesau'],
    validKinds: ['licitacao', 'atendimento'],
    defaultAgency: 'sesau',
    defaultKind: 'atendimento',
  });
  assert.equal(sanitized?.agency, 'sesau');
  assert.equal(sanitized?.kind, 'atendimento');

  // Limite de itens <= 256 na escrita e na leitura
  const manyItems = Array.from({ length: 300 }, (_, idx) => ({
    label: `Item ${idx + 1}`,
    amount: '10,00',
  }));
  const writtenCapped = writeGovCaseDraft({ ...sampleDraft, items: manyItems }, memoryStorage, fixedNow);
  assert.equal(writtenCapped?.items.length, GOV_CASE_MAX_ITEMS);

  store.set(
    GOV_CASE_DRAFT_STORAGE_KEY,
    JSON.stringify({ ...sampleDraft, items: manyItems, updatedAt: '2026-04-10T14:35:00.000Z' }),
  );
  const readCapped = readGovCaseDraft(memoryStorage);
  assert.equal(readCapped?.items.length, GOV_CASE_MAX_ITEMS);

  // Lista vazia de itens normaliza para [1..256]
  store.set(
    GOV_CASE_DRAFT_STORAGE_KEY,
    JSON.stringify({ ...sampleDraft, items: [], updatedAt: '2026-04-10T14:35:00.000Z' }),
  );
  const readEmptyItems = readGovCaseDraft(memoryStorage);
  assert.deepEqual(readEmptyItems?.items, [{ label: '', amount: '' }]);

  // Fallback seguro para JSON corrompido e payloads não-objeto (limpa sem lançar exceção)
  for (const corrupted of ['{invalido', 'null', '[]', '"texto"', '42', '{}', '{"title":"ok","items":"bad"}', '{"title":"ok","items":[null,42]}']) {
    store.set(GOV_CASE_DRAFT_STORAGE_KEY, corrupted);
    assert.equal(readGovCaseDraft(memoryStorage), null);
    assert.equal(store.has(GOV_CASE_DRAFT_STORAGE_KEY), false);
  }

  // Coerção de campos não-string para string sem lançar exceção
  store.set(
    GOV_CASE_DRAFT_STORAGE_KEY,
    JSON.stringify({
      title: 'Processo válido',
      reference: 123,
      agency: null,
      kind: 'despesa',
      body: undefined,
      source: false,
      items: [{ label: 99, amount: '50,00' }],
      updatedAt: '2026-04-10T14:35:00.000Z',
    }),
  );
  const coerced = readGovCaseDraft(memoryStorage);
  assert.equal(coerced?.title, 'Processo válido');
  assert.equal(coerced?.reference, '');
  assert.equal(coerced?.agency, '');
  assert.equal(coerced?.body, '');
  assert.equal(coerced?.source, '');
  assert.deepEqual(coerced?.items, [{ label: '', amount: '50,00' }]);

  // clearGovCaseDraft remove a chave
  clearGovCaseDraft(memoryStorage);
  assert.equal(store.has(GOV_CASE_DRAFT_STORAGE_KEY), false);
  assert.equal(readGovCaseDraft(memoryStorage), null);

  // Storage indisponível ou com QuotaExceededError falha fechado sem lançar exceção
  assert.equal(writeGovCaseDraft(sampleDraft, null, fixedNow), null);
  assert.equal(readGovCaseDraft(null), null);
  assert.doesNotThrow(() => clearGovCaseDraft(null));

  const quotaStorage = {
    getItem() {
      throw new Error('SecurityError');
    },
    setItem() {
      throw new Error('QuotaExceededError');
    },
    removeItem() {
      throw new Error('SecurityError');
    },
  };
  assert.equal(writeGovCaseDraft(sampleDraft, quotaStorage, fixedNow), null);
  assert.equal(readGovCaseDraft(quotaStorage), null);
  assert.doesNotThrow(() => clearGovCaseDraft(quotaStorage));

  // 2. hasGovCaseDraftContent
  assert.equal(hasGovCaseDraftContent(null), false);
  assert.equal(hasGovCaseDraftContent(undefined), false);
  assert.equal(
    hasGovCaseDraftContent({
      title: '   ',
      reference: '',
      agency: 'secti',
      kind: 'despesa',
      body: '  ',
      source: '',
      items: [{ label: ' ', amount: '' }],
    }),
    false,
  );
  assert.equal(hasGovCaseDraftContent({ title: 'Título' }), true);
  assert.equal(hasGovCaseDraftContent({ reference: 'PROC-1' }), true);
  assert.equal(hasGovCaseDraftContent({ body: 'Justificativa' }), true);
  assert.equal(hasGovCaseDraftContent({ source: 'a'.repeat(64) }), true);
  assert.equal(hasGovCaseDraftContent({ items: [{ label: 'Item', amount: '' }] }), true);
  assert.equal(hasGovCaseDraftContent({ items: [{ label: '', amount: '10,00' }] }), true);

  // 3. isGovSaveShortcut e formatGovDraftSavedTime
  assert.equal(isGovSaveShortcut({ key: 's', ctrlKey: true }), true);
  assert.equal(isGovSaveShortcut({ key: 'S', metaKey: true }), true);
  assert.equal(isGovSaveShortcut({ key: 's', ctrlKey: true, altKey: true }), false);
  assert.equal(isGovSaveShortcut({ key: 's', ctrlKey: true, shiftKey: true }), false);
  assert.equal(isGovSaveShortcut({ key: 's' }), false);
  assert.equal(isGovSaveShortcut({ key: 'k', ctrlKey: true }), false);

  assert.match(formatGovDraftSavedTime('2026-04-10T14:35:00.000Z'), /^\d{2}:\d{2}$/);
  assert.equal(formatGovDraftSavedTime('data-invalida'), '');

  // 4. Verificação de consumidor em components/govtech-forms.tsx
  const formsSrc = readFileSync(resolve(root, 'components/govtech-forms.tsx'), 'utf8');
  const newCaseStart = formsSrc.indexOf('export function GovNewCase');
  const policyStart = formsSrc.indexOf('export function GovPolicy');
  assert.ok(
    newCaseStart !== -1 && policyStart > newCaseStart,
    'GovNewCase deve existir antes de GovPolicy em components/govtech-forms.tsx',
  );
  const govNewCaseSrc = formsSrc.slice(newCaseStart, policyStart);

  assert.doesNotMatch(
    govNewCaseSrc,
    /new FormData\(/,
    'GovNewCase não deve usar new FormData(...) após migrar para estado controlado',
  );
  assert.match(govNewCaseSrc, /value=\{title\}/, 'GovNewCase deve controlar o campo title');
  assert.match(govNewCaseSrc, /value=\{reference\}/, 'GovNewCase deve controlar o campo reference');
  assert.match(govNewCaseSrc, /value=\{body\}/, 'GovNewCase deve controlar o campo body');
  assert.match(govNewCaseSrc, /readGovCaseDraft\(/, 'GovNewCase deve hidratar rascunho via readGovCaseDraft');
  assert.match(govNewCaseSrc, /writeGovCaseDraft\(/, 'GovNewCase deve persistir rascunho via writeGovCaseDraft');
  assert.match(govNewCaseSrc, /clearGovCaseDraft\(/, 'GovNewCase deve limpar rascunho via clearGovCaseDraft');
  assert.match(govNewCaseSrc, /hasGovCaseDraftContent\(/, 'GovNewCase deve checar conteúdo via hasGovCaseDraftContent');
  assert.match(govNewCaseSrc, /GOV_CASE_DRAFT_DEBOUNCE_MS/, 'GovNewCase deve usar GOV_CASE_DRAFT_DEBOUNCE_MS no debounce');
  assert.match(govNewCaseSrc, /beforeunload/, 'GovNewCase deve registrar proteção beforeunload');
  assert.match(govNewCaseSrc, /isGovSaveShortcut\(/, 'GovNewCase deve tratar atalho Ctrl/Cmd+S via isGovSaveShortcut');
  assert.match(govNewCaseSrc, /formRef\.current\?\.requestSubmit\(\)/, 'GovNewCase deve acionar requestSubmit() no atalho Ctrl/Cmd+S');
  assert.match(govNewCaseSrc, /role="status" aria-live="polite"/, 'GovNewCase deve expor região role="status" aria-live="polite"');
  assert.match(govNewCaseSrc, /Descartar rascunho/, 'GovNewCase deve oferecer botão "Descartar rascunho" no banner de restauração');
  assert.match(
    govNewCaseSrc,
    /const ok = await submit\(payload\);[\s\S]*if \(ok\)[\s\S]*clearGovCaseDraft\(\)/,
    'GovNewCase deve limpar o rascunho apenas após confirmação de sucesso do submit',
  );

  // 5. Verificação de consumidor em components/govtech-app.tsx
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');
  assert.match(
    appSrc,
    /async function run\([^)]*\(\)\s*=>\s*Promise<unknown>[^)]*\):\s*Promise<boolean>/,
    'govtech-app.tsx deve retornar Promise<boolean> em run()',
  );
  const newCaseMountMatch = appSrc.match(/<GovNewCase[\s\S]*?\/>\}/);
  assert.ok(newCaseMountMatch, 'GovNewCase deve ser montado em components/govtech-app.tsx');
  const newCaseMountSrc = newCaseMountMatch[0];
  assert.match(
    newCaseMountSrc,
    /await api<Case>\('govtech\/cases',\s*values\);\s*clearGovCaseDraft\(\);\s*setCreating\(false\);\s*openCase\(created\.id\);/,
    'govtech-app.tsx deve limpar o rascunho atomicamente após POST /govtech/cases e antes de navegar',
  );
  const guardMatch = appSrc.match(/const guardNewCaseDiscard = [\s\S]*?\n  \};/);
  assert.ok(guardMatch, 'guardNewCaseDiscard deve existir em components/govtech-app.tsx');
  assert.doesNotMatch(
    guardMatch[0],
    /clearGovCaseDraft\(/,
    'guardNewCaseDiscard não deve apagar o rascunho local ao sair ou cancelar o formulário',
  );
  assert.match(
    guardMatch[0],
    /hasGovCaseDraftContent\(readGovCaseDraft\(\)\)/,
    'guardNewCaseDiscard deve informar preservação do rascunho local ao cancelar o formulário',
  );
  const changeTabMatch = appSrc.match(/const changeTab = \([^)]*\) => \{[\s\S]*?\};/);
  assert.ok(changeTabMatch, 'changeTab deve existir em components/govtech-app.tsx');
  assert.doesNotMatch(
    changeTabMatch[0],
    /clearGovCaseDraft\(/,
    'changeTab não deve apagar o rascunho local ao trocar de aba',
  );
});

test('GovtechShell: logout fail-closed via useLogoutAction e retry travado com isFetching', () => {
  const shellSrc = readFileSync(resolve(root, 'components/govtech-shell.tsx'), 'utf8');
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');

  assert.match(
    shellSrc,
    /import\s*\{[^}]*\buseLogoutAction\b[^}]*\}\s*from\s*['"]@arkhe\/ui['"]/,
    'components/govtech-shell.tsx deve importar useLogoutAction de @arkhe/ui',
  );
  assert.doesNotMatch(
    shellSrc,
    /\[\s*logoutBusy\s*,\s*setLogoutBusy\s*\]\s*=\s*useState/,
    'components/govtech-shell.tsx não deve duplicar estado local logoutBusy',
  );
  assert.doesNotMatch(
    shellSrc,
    /\[\s*logoutError\s*,\s*setLogoutError\s*\]\s*=\s*useState/,
    'components/govtech-shell.tsx não deve duplicar estado local logoutError',
  );
  assert.match(
    shellSrc,
    /const\s*\{[^}]*\blogoutBusy\b[^}]*\blogoutError\b[^}]*\bhandleLogout\b[^}]*\}\s*=\s*useLogoutAction\(\s*\{[\s\S]*?onLogout:\s*async\s*\(\)\s*=>\s*\{[\s\S]*?await\s+api\(\s*'logout'\s*,\s*\{\}\s*\)[\s\S]*?queryClient\.clear\(\)[\s\S]*?window\.location\.assign\(/,
    'components/govtech-shell.tsx deve delegar logout fail-closed para useLogoutAction de @arkhe/ui',
  );
  assert.match(
    shellSrc,
    /<button[\s\S]*?type="button"[\s\S]*?onClick=\{\(\)\s*=>\s*void\s+handleLogout\(\)\}[\s\S]*?disabled=\{logoutBusy\}[\s\S]*?aria-busy=\{logoutBusy \|\| undefined\}[\s\S]*?aria-label="Sair da conta"/,
    'botão Sair da conta em components/govtech-shell.tsx deve expor type="button", disabled={logoutBusy}, aria-busy={logoutBusy || undefined} e chamar handleLogout()',
  );
  assert.match(
    appSrc,
    /if\s*\(\s*!data\s*\)\s*return\s*<div className="gov-loading" role="alert" aria-live="assertive" aria-atomic="true">[\s\S]*?<button\s+type="button"\s+disabled=\{q\.isFetching\}\s+onClick=\{\(\)\s*=>\s*void\s+q\.refetch\(\)\}>\{q\.isFetching\s*\?\s*'Tentando novamente…'\s*:\s*'Tentar novamente'\}<\/button>/,
    'botão Tentar novamente no erro de carregamento de components/govtech-app.tsx deve declarar type="button", disabled={q.isFetching} e label condicional "Tentando novamente…"',
  );
});

test('GovtechApp consome caseCount, nextCursor e paginação explícita por beforeRowid sem truncamento silencioso', () => {
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');
  assert.ok(appSrc.includes('data.caseCount'), 'GovtechApp deve exibir data.caseCount como total de processos');
  assert.ok(appSrc.includes('data?.nextCursor'), 'GovtechApp deve consumir nextCursor retornado por /api/govtech');
  assert.ok(
    appSrc.includes('govtech?beforeRowid=${encodeURIComponent(effectiveNextCursor)}'),
    'GovtechApp deve solicitar a página seguinte via beforeRowid',
  );
  assert.ok(
    appSrc.includes('Carregar mais processos') && appSrc.includes('disabled={loadingMore || busy}'),
    'GovtechApp deve oferecer botão explícito para carregar mais processos sem reentrância',
  );
});

test('test_govtech_verify_clear_and_copy_summary_controls', () => {
  // 1. Contrato puro dos helpers de estado do verificador
  const empty = createEmptyGovVerifyState();
  assert.deepEqual(empty, { bundle: null, checkpoint: '', verification: '' });
  assert.equal(hasGovVerifyStateContent(null), false);
  assert.equal(hasGovVerifyStateContent(undefined), false);
  assert.equal(hasGovVerifyStateContent(empty), false);
  assert.equal(hasGovVerifyStateContent({ bundle: null, checkpoint: '   ', verification: '  ' }), false);

  assert.equal(hasGovVerifyStateContent({ bundle: {} }), true);
  assert.equal(hasGovVerifyStateContent({ checkpoint: 'a'.repeat(64) }), true);
  assert.equal(hasGovVerifyStateContent({ verification: '3 eventos verificados.' }), true);

  // Guarda fail-closed de limpeza: exige conteúdo e busy === false
  assert.equal(canClearGovVerifyState(empty, false), false);
  assert.equal(canClearGovVerifyState({ bundle: {} }, true), false);
  assert.equal(canClearGovVerifyState({ checkpoint: 'a'.repeat(64) }, true), false);
  assert.equal(canClearGovVerifyState({ verification: '3 eventos verificados.' }, true), false);
  assert.equal(canClearGovVerifyState({ bundle: {} }, false), true);
  assert.equal(canClearGovVerifyState({ checkpoint: 'a'.repeat(64) }, false), true);
  assert.equal(canClearGovVerifyState({ verification: '3 eventos verificados.' }, false), true);

  // Formatação do resumo copiável
  assert.equal(formatGovVerifySummary(''), '');
  assert.equal(formatGovVerifySummary('   ', 'a'.repeat(64)), '');
  assert.equal(
    formatGovVerifySummary('  4 eventos verificados · Executado.  '),
    '4 eventos verificados · Executado.',
  );
  assert.equal(
    formatGovVerifySummary('4 eventos verificados · Executado.', '  abcd1234  '),
    '4 eventos verificados · Executado.\nCheckpoint SHA-256: abcd1234',
  );

  // 2. Teste consumidor na aba verify de components/govtech-app.tsx
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');
  const verifyStart = appSrc.indexOf("tab === 'verify'");
  const queueStart = appSrc.indexOf("tab === 'queue'");
  assert.ok(
    verifyStart !== -1 && queueStart > verifyStart,
    "Aba 'verify' deve existir antes de 'queue' em components/govtech-app.tsx",
  );
  const verifyTabSrc = appSrc.slice(verifyStart, queueStart);

  // Hook useClipboardCopy dedicado para o resumo da verificação (sem navigator.clipboard direto)
  assert.match(
    appSrc,
    /const\s*\{[^}]*\bverifyCopyStatus\b[^}]*\bverifyCopyAnnouncement\b[^}]*\bcopyVerifyText\b[^}]*\bresetVerifyCopy\b[^}]*\bverifyCopyLiveRegionProps\b[^}]*\}\s*=\s*useClipboardCopy\(\s*\{[\s\S]*?copiedAnnouncement:\s*'Resumo da verificação copiado\.'[\s\S]*?errorAnnouncement:\s*'Não foi possível copiar o resumo da verificação\.'/,
    'GovtechApp deve instanciar useClipboardCopy dedicado para o resumo da verificação em pt-BR',
  );
  assert.doesNotMatch(
    appSrc,
    /navigator\.clipboard\.writeText/,
    'GovtechApp não deve chamar navigator.clipboard.writeText diretamente',
  );

  // Handler clearVerifyState com trava busy fail-closed e uso de createEmptyGovVerifyState()
  assert.match(
    appSrc,
    /function\s+clearVerifyState\s*\(\)\s*\{[\s\S]*?if\s*\(\s*busy\s*\)\s*return;[\s\S]*?createEmptyGovVerifyState\(\)[\s\S]*?resetVerifyCopy\(\{\s*clearAnnouncement:\s*true\s*\}\)/,
    'GovtechApp deve declarar clearVerifyState() com trava fail-closed if (busy) return e createEmptyGovVerifyState()',
  );

  // Handler copyVerifySummary usando formatGovVerifySummary e copyVerifyText
  assert.match(
    appSrc,
    /async\s+function\s+copyVerifySummary\s*\(\)\s*\{[\s\S]*?if\s*\(\s*busy\s*\)\s*return;[\s\S]*?formatGovVerifySummary\(\s*verification\s*,\s*checkpoint\s*\)[\s\S]*?copyVerifyText\(/,
    'GovtechApp deve declarar copyVerifySummary() usando formatGovVerifySummary(verification, checkpoint) e copyVerifyText()',
  );

  // Botão "Limpar" na aba verify com trava busy via canClearGovVerifyState
  assert.match(
    verifyTabSrc,
    /<button[^>]*type="button"[^>]*disabled=\{!canClearGovVerifyState\(\{\s*bundle\s*,\s*checkpoint\s*,\s*verification\s*\},\s*busy\)\}[^>]*onClick=\{clearVerifyState\}[^>]*>[\s\S]*?Limpar<\/button>/,
    'Aba verify deve expor botão "Limpar" travado por canClearGovVerifyState({ bundle, checkpoint, verification }, busy)',
  );

  // Botão "Copiar resumo" na aba verify via useClipboardCopy + live region
  assert.match(
    verifyTabSrc,
    /<button[^>]*type="button"[^>]*disabled=\{busy\}[^>]*onClick=\{\(\)\s*=>\s*void\s+copyVerifySummary\(\)\}[^>]*>[\s\S]*?'Resumo copiado'\s*:\s*'Copiar resumo'[\s\S]*?<\/button>/,
    'Aba verify deve expor botão "Copiar resumo" (alternando para "Resumo copiado") via copyVerifySummary()',
  );
  assert.match(
    verifyTabSrc,
    /\{\.\.\.verifyCopyLiveRegionProps\}>\{verifyCopyAnnouncement\}/,
    'Aba verify deve expor live region acessível para o status de cópia do resumo',
  );
});

test('test_govtech_evidence_url_sync_and_verify_state_contract', () => {
  // Round-trip de evQ e todas as ações válidas de evidência
  for (const action of Object.keys(GOV_EVIDENCE_ACTION_LABELS)) {
    assert.equal(isGovEvidenceAction(action), true);
    const url = buildGovTechQueryUrl({ tab: 'evidence', evQ: 'Ana Silva', evAction: action });
    assert.equal(url, `/?tab=evidence&evQ=Ana+Silva&evAction=${encodeURIComponent(action)}`);
    const parsed = parseGovTechQueryState(url);
    assert.equal(parsed.tab, 'evidence');
    assert.equal(parsed.evQ, 'Ana Silva');
    assert.equal(parsed.evAction, action);
  }

  // Sanitização fail-closed para evAction inválido ou chave de protótipo -> fallback 'all'
  for (const invalidAction of ['invalida', 'all', '  ', 'toString', '__proto__', 'constructor']) {
    assert.equal(isGovEvidenceAction(invalidAction), false);
    const parsed = parseGovTechQueryState(`?tab=evidence&evQ=%20%20&evAction=${encodeURIComponent(invalidAction)}`);
    assert.equal(parsed.evQ, '');
    assert.equal(parsed.evAction, DEFAULT_GOVTECH_FILTER_ALL);

    const built = buildGovTechQueryUrl({ tab: 'evidence', evQ: '   ', evAction: invalidAction });
    assert.equal(built, '/?tab=evidence');
  }

  // Limpeza de evQ e evAction remove ambos os parâmetros da URL preservando tab=evidence
  const activeEvidenceUrl = buildGovTechQueryUrl({ tab: 'evidence', evQ: 'hash-42', evAction: 'approve' });
  assert.equal(activeEvidenceUrl, '/?tab=evidence&evQ=hash-42&evAction=approve');
  const clearedEvidenceUrl = buildGovTechQueryUrl(
    { tab: 'evidence', evQ: '', evAction: DEFAULT_GOVTECH_FILTER_ALL },
    new URLSearchParams(activeEvidenceUrl.slice(2)),
  );
  assert.equal(clearedEvidenceUrl, '/?tab=evidence');

  // Helper puro hasGovVerifyState
  assert.equal(hasGovVerifyState(undefined), false);
  assert.equal(hasGovVerifyState(null), false);
  assert.equal(
    hasGovVerifyState({ bundle: null, checkpoint: '', verification: '', error: '', success: '' }),
    false,
  );
  assert.equal(
    hasGovVerifyState({ bundle: undefined, checkpoint: '   ', verification: '  ', error: ' ', success: '' }),
    false,
  );
  assert.equal(
    hasGovVerifyState({ bundle: { events: [] }, checkpoint: '', verification: '', error: '', success: '' }),
    true,
  );
  assert.equal(
    hasGovVerifyState({ bundle: null, checkpoint: 'a'.repeat(64), verification: '', error: '', success: '' }),
    true,
  );
  assert.equal(
    hasGovVerifyState({ bundle: null, checkpoint: '', verification: '2 eventos verificados', error: '', success: '' }),
    true,
  );
  assert.equal(
    hasGovVerifyState({ bundle: null, checkpoint: '', verification: '', error: 'Pacote JSON inválido.', success: '' }),
    true,
  );
  assert.equal(
    hasGovVerifyState({ bundle: null, checkpoint: '', verification: '', error: '', success: 'Pacote carregado.' }),
    true,
  );
});

test('test_govtech_app_consumer_evidence_url_sync_and_verify_actions', () => {
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');

  // 1. Aba evidence: sem useState local para evidenceQuery/evidenceAction; sincronizada via queryState + updateQuery(..., 'replace')
  assert.doesNotMatch(
    appSrc,
    /\[\s*evidenceQuery\s*,\s*setEvidenceQuery\s*\]\s*=\s*useState/,
    'govtech-app.tsx não deve manter useState local para evidenceQuery',
  );
  assert.doesNotMatch(
    appSrc,
    /\[\s*evidenceAction\s*,\s*setEvidenceAction\s*\]\s*=\s*useState/,
    'govtech-app.tsx não deve manter useState local para evidenceAction',
  );
  assert.match(appSrc, /evidenceQuery\s*=\s*queryState\.evQ/, 'govtech-app.tsx deve derivar evidenceQuery de queryState.evQ');
  assert.match(appSrc, /evidenceAction\s*=\s*queryState\.evAction/, 'govtech-app.tsx deve derivar evidenceAction de queryState.evAction');

  const evidenceStart = appSrc.indexOf("tab === 'evidence'");
  const connectorsStart = appSrc.indexOf("tab === 'connectors'");
  assert.ok(evidenceStart !== -1 && connectorsStart > evidenceStart);
  const evidenceTabSrc = appSrc.slice(evidenceStart, connectorsStart);

  assert.match(
    evidenceTabSrc,
    /updateQuery\(\{\s*tab:\s*'evidence',\s*evQ:\s*e\.target\.value\s*\},\s*'replace'\)/,
    'Input de busca na aba evidence deve atualizar evQ na URL com replace',
  );
  assert.match(
    evidenceTabSrc,
    /updateQuery\(\{\s*tab:\s*'evidence',\s*evAction:\s*e\.target\.value\s*\},\s*'replace'\)/,
    'Select de ação na aba evidence deve atualizar evAction na URL com replace',
  );
  assert.match(
    evidenceTabSrc,
    /updateQuery\(\{\s*tab:\s*'evidence',\s*evQ:\s*'',\s*evAction:\s*DEFAULT_GOVTECH_FILTER_ALL\s*\},\s*'replace'\)/,
    'Botão Limpar na aba evidence deve resetar evQ e evAction na URL com replace',
  );

  // 2. Aba verify: botão Limpar travado por canClearGovVerifyState e botão Copiar resumo conectado a useClipboardCopy
  assert.match(
    appSrc,
    /copiedAnnouncement:\s*'Resumo da verificação copiado\.'/,
    'govtech-app.tsx deve configurar useClipboardCopy dedicado para resumo da verificação',
  );
  assert.match(
    appSrc,
    /errorAnnouncement:\s*'Não foi possível copiar o resumo da verificação\.'/,
    'govtech-app.tsx deve configurar anúncio de erro para cópia do resumo da verificação',
  );

  const clearMatch = appSrc.match(/function clearVerifyState\(\) \{[\s\S]*?\n  \}/);
  assert.ok(clearMatch, 'clearVerifyState deve existir em components/govtech-app.tsx');
  const clearSrc = clearMatch[0];
  assert.match(clearSrc, /if\s*\(\s*busy\s*\)\s*return;/, 'clearVerifyState deve respeitar busy');
  assert.match(clearSrc, /setBundle\(empty\.bundle\)/, 'clearVerifyState deve limpar bundle');
  assert.match(clearSrc, /setCheckpoint\(empty\.checkpoint\)/, 'clearVerifyState deve limpar checkpoint');
  assert.match(clearSrc, /setVerification\(empty\.verification\)/, 'clearVerifyState deve limpar verification');
  assert.match(clearSrc, /setError\(''\)/, 'clearVerifyState deve limpar error');
  assert.match(clearSrc, /setSuccess\(''\)/, 'clearVerifyState deve limpar success');
  assert.match(clearSrc, /resetVerifyCopy\(\{\s*clearAnnouncement:\s*true\s*\}\)/, 'clearVerifyState deve limpar estado de cópia');

  const verifyStart = appSrc.indexOf("tab === 'verify'");
  const queueStart = appSrc.indexOf("tab === 'queue'");
  assert.ok(verifyStart !== -1 && queueStart > verifyStart);
  const verifyTabSrc = appSrc.slice(verifyStart, queueStart);

  assert.match(
    verifyTabSrc,
    /<button[^>]*type="button"[^>]*disabled=\{!canClearGovVerifyState\(\{\s*bundle,\s*checkpoint,\s*verification\s*\},\s*busy\)\}[^>]*onClick=\{clearVerifyState\}[^>]*>[\s\S]*?Limpar<\/button>/,
    'Aba verify deve renderizar botão Limpar travado por canClearGovVerifyState',
  );
  assert.match(
    verifyTabSrc,
    /<button[^>]*type="button"[^>]*disabled=\{busy\}[^>]*onClick=\{\(\)\s*=>\s*void\s+copyVerifySummary\(\)\}[^>]*>[\s\S]*Copiar resumo[\s\S]*<\/button>/,
    'Aba verify deve renderizar botão Copiar resumo conectado a copyVerifySummary()',
  );
  assert.match(
    verifyTabSrc,
    /\{\.\.\.verifyCopyLiveRegionProps\}>\{verifyCopyAnnouncement\}/,
    'Aba verify deve expor live region aria-live="polite" via verifyCopyLiveRegionProps',
  );
});

test('test_govtech_paginated_case_deeplink_and_inspect_receipt_contract', () => {
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');
  const operationsSrc = readFileSync(resolve(root, 'components/govtech-operations.tsx'), 'utf8');

  // 1. GovtechApp consulta GET govtech/cases/:id via useQuery antes de anunciar missingCaseNotice
  assert.match(
    appSrc,
    /selectedCaseQuery\s*=\s*useQuery<Case>\(\{\s*queryKey:\s*\['govtech-case',\s*selected\],\s*queryFn:\s*\(\)\s*=>\s*api<Case>\(`govtech\/cases\/\$\{selected\}`\),\s*enabled:\s*Boolean\(data\s*&&\s*tab\s*===\s*'cases'\s*&&\s*selected\s*&&\s*!c\),\s*retry:\s*false\s*,?\s*\}\)/,
    'GovtechApp deve consultar govtech/cases/${selected} via useQuery<Case> com retry: false quando !c',
  );
  assert.match(
    appSrc,
    /activeCase\s*=\s*c\s*\?\?\s*selectedCaseQuery\.data\s*\?\?\s*null/,
    'GovtechApp deve unificar activeCase = c ?? selectedCaseQuery.data ?? null',
  );
  assert.doesNotMatch(
    appSrc,
    /if\s*\(\s*!data\s*\|\|\s*tab\s*!==\s*'cases'\s*\|\|\s*!selected\s*\|\|\s*c\s*\)\s*return;\s*\n\s*setMissingCaseNotice/,
    'GovtechApp não deve disparar missingCaseNotice imediatamente quando !c sem resolver selectedCaseState',
  );
  assert.doesNotMatch(
    appSrc,
    /selectedCaseQuery\.isError\)\s*return;\s*\n\s*setMissingCaseNotice/,
    'GovtechApp não deve tratar selectedCaseQuery.isError genérico como missingCaseNotice (404)',
  );
  assert.doesNotMatch(
    appSrc,
    /if\s*\(\s*!data\s*\|\|\s*tab\s*!==\s*'cases'\s*\|\|\s*!selected\s*\|\|\s*c\s*\|\|\s*!selectedCaseQuery\.isError\s*\)\s*return;/,
    'GovtechApp não deve tratar selectedCaseQuery.isError genérico (5xx/401/403/rede) como 404 Not Found',
  );
  assert.match(
    appSrc,
    /selectedCaseState\.kind\s*!==\s*'not_found'[\s\S]*?setMissingCaseNotice\([\s\S]*?router\.replace\(nextUrl,\s*\{\s*scroll:\s*false\s*\}\)/,
    'GovtechApp deve anunciar missingCaseNotice e redirecionar somente quando selectedCaseState.kind === "not_found" (HTTP 404)',
  );
  assert.match(
    appSrc,
    /selectedCaseState\.kind\s*===\s*'loading'[\s\S]*?role="status"[\s\S]*?Carregando processo…/,
    'GovtechApp deve exibir estado explícito role="status" ("Carregando processo…") enquanto selectedCaseState.kind === "loading"',
  );
  assert.match(
    appSrc,
    /selectedCaseState\.kind\s*===\s*'error'\s*&&\s*<section[^>]*role="alert"[^>]*>[\s\S]*?formatUiError\(selectedCaseQuery\.error,\s*'Não foi possível carregar o processo\.'\)[\s\S]*?disabled=\{selectedCaseQuery\.isFetching\}[\s\S]*?onClick=\{\(\)\s*=>\s*void\s+selectedCaseQuery\.refetch\(\)\}[\s\S]*?Tentar novamente[\s\S]*?onClick=\{closeCase\}[\s\S]*?Todos os processos/,
    'GovtechApp deve renderizar painel role="alert" com formatUiError, botão "Tentar novamente" (refetch) e "Todos os processos" (closeCase) para erros não-404 sem apagar a URL',
  );
  assert.match(
    appSrc,
    /selectedCaseState\.kind\s*!==\s*'loading'\s*&&\s*selectedCaseState\.kind\s*!==\s*'error'/,
    'GovtechApp não deve renderizar a lista de processos simultaneamente ao painel de erro operacional não-404',
  );

  // 2. GovtechApp expõe inspectReceipt(caseId: string) com cache, fallback GET govtech/cases/:id, trava busy/resolvingCaseId e setError/setExecutionInspectError
  const inspectReceiptMatch = appSrc.match(/async\s+function\s+inspectReceipt\s*\(\s*caseId:\s*string\s*\)\s*(?::\s*Promise<void>\s*)?\{[\s\S]*?\n  \}/);
  assert.ok(inspectReceiptMatch, 'GovtechApp deve declarar async function inspectReceipt(caseId: string)');
  const inspectReceiptSrc = inspectReceiptMatch[0];
  assert.match(inspectReceiptSrc, /if\s*\(\s*busy\s*\|\|\s*resolvingCaseId\s*\)\s*return;/, 'inspectReceipt deve respeitar trava busy/resolvingCaseId');
  assert.match(inspectReceiptSrc, /loadedCases\.find\(/, 'inspectReceipt deve tentar cache em loadedCases antes da rede');
  assert.match(inspectReceiptSrc, /api<Case>\(`govtech\/cases\/\$\{caseId\}`\)/, 'inspectReceipt deve buscar govtech/cases/${caseId} quando fora do cache');
  assert.match(inspectReceiptSrc, /setExecutionInspectError\(/, 'inspectReceipt deve reportar erro inline em executionInspectError');
  assert.match(inspectReceiptSrc, /setError\(/, 'inspectReceipt deve tratar falhas explicitamente com setError(...)');

  assert.match(
    appSrc,
    /<GovExecution\s+data=\{mergedData!\}\s+open=\{openCase\}\s+onInspectReceipt=\{inspectReceipt\}\s+resolvingCaseId=\{resolvingCaseId\}\s+inspectError=\{executionInspectError\}\s+busy=\{busy\}[\s\S]*?\/>/,
    'GovtechApp deve passar onInspectReceipt={inspectReceipt}, resolvingCaseId, inspectError e busy para GovExecution',
  );
  assert.match(
    appSrc,
    /<GovQueue\s+data=\{mergedData!\}\s+open=\{openCase\}\s+onLoadMore=\{loadMoreCases\}\s+loadingMore=\{loadingMore\}\s+busy=\{busy\}[\s\S]*?\/>/,
    'GovtechApp deve passar onLoadMore={loadMoreCases}, loadingMore={loadingMore} e busy={busy} para GovQueue',
  );

  // 3. GovExecution remove o guard silencioso if (c) inspect(c) e aplica fallback determinístico de título
  const execStart = operationsSrc.indexOf('export function GovExecution');
  const controlsStart = operationsSrc.indexOf('const controls =');
  assert.ok(execStart !== -1 && controlsStart > execStart, 'GovExecution deve existir em govtech-operations.tsx');
  const govExecSrc = operationsSrc.slice(execStart, controlsStart);

  assert.doesNotMatch(
    govExecSrc,
    /if\s*\(\s*c\s*\)\s*inspect\(\s*c\s*\)/,
    'GovExecution não pode conter o guard silencioso if (c) inspect(c)',
  );
  assert.match(
    govExecSrc,
    /void\s+onInspectReceipt\(\s*r\.caseId\s*\)/,
    'GovExecution deve invocar void onInspectReceipt(r.caseId) ao clicar em "Inspecionar recibo"',
  );
  assert.match(
    govExecSrc,
    /disabled=\{Boolean\(resolvingCaseId\)\s*\|\|\s*busy\}/,
    'GovExecution deve desabilitar o botão de inspeção durante o carregamento (resolvingCaseId/busy)',
  );
  assert.match(
    govExecSrc,
    /role="alert"/,
    'GovExecution deve exibir erro visível em role="alert" quando processo não for localizado',
  );
  assert.match(
    govExecSrc,
    /<strong>\{casesById\.get\(r\.caseId\)\?\.title\s*\|\|\s*`Processo \$\{r\.caseId\.slice\(0,\s*8\)\}`\}<\/strong>/,
    'GovExecution deve aplicar lookup O(1) via casesById.get(r.caseId)?.title com fallback determinístico `Processo ${r.caseId.slice(0, 8)}` para não renderizar <strong> vazio',
  );

  // 4. GovQueue exibe nota de escopo carregado e botão "Carregar mais processos" quando data.nextCursor !== null
  const queueStart = operationsSrc.indexOf('export function GovQueue');
  assert.ok(queueStart !== -1 && execStart > queueStart, 'GovQueue deve existir antes de GovExecution em govtech-operations.tsx');
  const govQueueSrc = operationsSrc.slice(queueStart, execStart);

  assert.match(
    govQueueSrc,
    /data\.nextCursor\s*!==\s*null/,
    'GovQueue deve condicionar o botão de paginação a data.nextCursor !== null',
  );
  assert.match(
    govQueueSrc,
    /data\.cases\.length[\s\S]*?data\.caseCount/,
    'GovQueue deve exibir nota de escopo carregado (data.cases.length / data.caseCount)',
  );
  assert.match(
    govQueueSrc,
    /Carregar mais processos/,
    'GovQueue deve expor botão "Carregar mais processos" quando data.nextCursor está presente',
  );
});

test('test_govtech_cursor_fallback_resolves_missing_case_and_blocks_silent_inspect', async () => {
  assert.equal(GOV_CASE_CURSOR_MAX_PAGES, 20);

  // 1. Contrato comportamental de resolveCaseByCursor
  const page1 = [
    { id: 'case-300', title: 'Processo 300' },
    { id: 'case-299', title: 'Processo 299' },
  ];
  const pagesByCursor = new Map([
    [
      '299',
      {
        cases: [
          { id: 'case-299', title: 'Processo 299 (duplicado)' },
          { id: 'case-150', title: 'Processo 150' },
        ],
        nextCursor: '150',
      },
    ],
    [
      '150',
      {
        cases: [{ id: 'case-042', title: 'Processo 042' }],
        nextCursor: null,
      },
    ],
  ]);

  // Já carregado localmente -> não chama fetchPage
  let fetchCount = 0;
  const localHit = await resolveCaseByCursor({
    caseId: 'case-300',
    loadedCases: page1,
    nextCursor: '299',
    fetchPage: async () => {
      fetchCount += 1;
      return { cases: [], nextCursor: null };
    },
  });
  assert.equal(localHit.status, 'found');
  assert.equal(localHit.item?.id, 'case-300');
  assert.equal(localHit.pagesFetched, 0);
  assert.equal(fetchCount, 0);

  // Avança beforeRowid sob demanda até localizar processo em página posterior sem duplicar IDs
  const fetchedCursors = [];
  const remoteHit = await resolveCaseByCursor({
    caseId: 'case-042',
    loadedCases: page1,
    nextCursor: '299',
    fetchPage: async cursor => {
      fetchedCursors.push(cursor);
      return pagesByCursor.get(cursor);
    },
  });
  assert.deepEqual(fetchedCursors, ['299', '150']);
  assert.equal(remoteHit.status, 'found');
  assert.equal(remoteHit.item?.id, 'case-042');
  assert.equal(remoteHit.pagesFetched, 2);
  assert.equal(remoteHit.nextCursor, null);
  assert.deepEqual(
    remoteHit.loadedCases.map(item => item.id),
    ['case-300', 'case-299', 'case-150', 'case-042'],
  );

  // Só retorna not_found após esgotar nextCursor === null
  const exhausted = await resolveCaseByCursor({
    caseId: 'case-inexistente',
    loadedCases: page1,
    nextCursor: '299',
    fetchPage: async cursor => pagesByCursor.get(cursor),
  });
  assert.equal(exhausted.status, 'not_found');
  assert.equal(exhausted.item, null);
  assert.equal(exhausted.nextCursor, null);
  assert.equal(exhausted.pagesFetched, 2);

  // Teto explícito fail-closed (maxPages) interrompe paginação sem emitir falso not_found
  let ceilingCalls = 0;
  const ceilingHit = await resolveCaseByCursor({
    caseId: 'case-distante',
    loadedCases: page1,
    nextCursor: 'cursor-1',
    maxPages: 2,
    fetchPage: async cursor => {
      ceilingCalls += 1;
      return {
        cases: [{ id: `case-p-${ceilingCalls}`, title: `Página ${ceilingCalls}` }],
        nextCursor: `cursor-${ceilingCalls + 1}`,
      };
    },
  });
  assert.equal(ceilingHit.status, 'page_limit_reached');
  assert.equal(ceilingHit.item, null);
  assert.equal(ceilingHit.pagesFetched, 2);
  assert.equal(ceilingHit.nextCursor, 'cursor-3');
  assert.equal(ceilingCalls, 2);

  // Cursor repetido/preso falha fechado sem loop infinito
  let stuckCalls = 0;
  const stuckHit = await resolveCaseByCursor({
    caseId: 'case-preso',
    loadedCases: page1,
    nextCursor: 'same-cursor',
    maxPages: 5,
    fetchPage: async () => {
      stuckCalls += 1;
      return { cases: [], nextCursor: 'same-cursor' };
    },
  });
  assert.equal(stuckHit.status, 'page_limit_reached');
  assert.equal(stuckCalls, 1);
});

test('test_govtech_deeplink_distinguishes_404_from_operational_error_with_retry', () => {
  // 1. Comportamento puro de isGovTechNotFoundError
  assert.equal(isGovTechNotFoundError(new ApiError(404, 'Processo não encontrado.')), true);
  assert.equal(isGovTechNotFoundError({ status: 404 }), true);
  assert.equal(isGovTechNotFoundError(new ApiError(500, 'Erro interno do servidor.')), false);
  assert.equal(isGovTechNotFoundError(new ApiError(401, 'Sessão expirada.')), false);
  assert.equal(isGovTechNotFoundError(new ApiError(403, 'Acesso negado.')), false);
  assert.equal(isGovTechNotFoundError(new TypeError('Failed to fetch')), false);
  assert.equal(isGovTechNotFoundError({ status: '404' }), false);
  assert.equal(isGovTechNotFoundError(null), false);
  assert.equal(isGovTechNotFoundError(undefined), false);

  // 2. Máquina de estados pura resolveGovTechSelectedCaseState
  const sampleCase = { id: 'case-123', title: 'Processo 123' };

  // idle: sem dados, fora da aba cases ou sem selected
  assert.deepEqual(
    resolveGovTechSelectedCaseState({
      hasData: false,
      tab: 'cases',
      selected: 'case-123',
      cachedCase: null,
      fetchedCase: null,
      isPending: true,
      isError: false,
      formatError: formatUiError,
    }),
    { kind: 'idle' },
  );
  assert.deepEqual(
    resolveGovTechSelectedCaseState({
      hasData: true,
      tab: 'overview',
      selected: 'case-123',
      cachedCase: null,
      fetchedCase: null,
      isPending: false,
      isError: true,
      error: new ApiError(404, 'Processo não encontrado.'),
      formatError: formatUiError,
    }),
    { kind: 'idle' },
  );
  assert.deepEqual(
    resolveGovTechSelectedCaseState({
      hasData: true,
      tab: 'cases',
      selected: null,
      cachedCase: null,
      fetchedCase: null,
      isPending: false,
      isError: false,
      formatError: formatUiError,
    }),
    { kind: 'idle' },
  );

  // found: cache local ou resposta remota
  assert.deepEqual(
    resolveGovTechSelectedCaseState({
      hasData: true,
      tab: 'cases',
      selected: 'case-123',
      cachedCase: sampleCase,
      fetchedCase: null,
      isPending: false,
      isError: false,
      formatError: formatUiError,
    }),
    { kind: 'found', item: sampleCase },
  );
  assert.deepEqual(
    resolveGovTechSelectedCaseState({
      hasData: true,
      tab: 'cases',
      selected: 'case-123',
      cachedCase: null,
      fetchedCase: sampleCase,
      isPending: false,
      isError: false,
      formatError: formatUiError,
    }),
    { kind: 'found', item: sampleCase },
  );

  // loading: busca pendente sem erro
  assert.deepEqual(
    resolveGovTechSelectedCaseState({
      hasData: true,
      tab: 'cases',
      selected: 'case-123',
      cachedCase: null,
      fetchedCase: null,
      isPending: true,
      isError: false,
      formatError: formatUiError,
    }),
    { kind: 'loading' },
  );

  // not_found: estritamente ApiError(404)
  assert.deepEqual(
    resolveGovTechSelectedCaseState({
      hasData: true,
      tab: 'cases',
      selected: 'case-404',
      cachedCase: null,
      fetchedCase: null,
      isPending: false,
      isError: true,
      error: new ApiError(404, 'Processo não encontrado.'),
      formatError: formatUiError,
    }),
    { kind: 'not_found' },
  );

  // error operacional: 500, 503, 401, 403, erro de rede (TypeError) -> nunca not_found
  const operationalErrors = [
    new ApiError(500, 'Erro interno do servidor (HTTP 500).'),
    new ApiError(503, 'Serviço temporariamente indisponível (HTTP 503).'),
    new ApiError(401, 'Sessão expirada ou não autenticada.'),
    new ApiError(403, 'Você não tem permissão para executar esta operação.'),
    new TypeError('Failed to fetch'),
  ];
  for (const err of operationalErrors) {
    const state = resolveGovTechSelectedCaseState({
      hasData: true,
      tab: 'cases',
      selected: 'case-123',
      cachedCase: null,
      fetchedCase: null,
      isPending: false,
      isError: true,
      error: err,
      formatError: formatUiError,
    });
    assert.equal(state.kind, 'error', `Erro ${err.message} deve produzir kind === "error" e nunca "not_found"`);
    assert.equal(state.message, err.message);
  }

  // fallback de mensagem quando erro não possui texto legível
  assert.deepEqual(
    resolveGovTechSelectedCaseState({
      hasData: true,
      tab: 'cases',
      selected: 'case-123',
      cachedCase: null,
      fetchedCase: null,
      isPending: false,
      isError: true,
      error: {},
      formatError: formatUiError,
    }),
    { kind: 'error', message: 'Não foi possível carregar o processo.' },
  );

  // 3. Contrato de consumidor em govtech-app.tsx
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');

  assert.match(
    appSrc,
    /import\s*\{[^}]*\bformatUiError\b[^}]*\}\s*from\s*'@intra\/lib\/client'/,
    'govtech-app.tsx deve importar formatUiError de @intra/lib/client',
  );
  assert.match(
    appSrc,
    /import\s*\{[^}]*\bresolveGovTechSelectedCaseState\b[^}]*\}\s*from\s*'@\/lib\/govtech-tabs'/,
    'govtech-app.tsx deve importar resolveGovTechSelectedCaseState de @/lib/govtech-tabs',
  );
  assert.match(
    appSrc,
    /const\s+selectedCaseState\s*=\s*resolveGovTechSelectedCaseState\(\{[\s\S]*?error:\s*selectedCaseQuery\.error[\s\S]*?formatError:\s*formatUiError[\s\S]*?\}\)/,
    'govtech-app.tsx deve derivar selectedCaseState via resolveGovTechSelectedCaseState com selectedCaseQuery.error e formatUiError',
  );

  // useEffect dispara missingCaseNotice + router.replace exclusivamente em not_found
  const effectMatch = appSrc.match(/useEffect\(\(\)\s*=>\s*\{\s*if\s*\([^)]*selectedCaseState\.kind\s*!==\s*'not_found'[\s\S]*?\},\s*\[[^\]]*\]\);/);
  assert.ok(effectMatch, 'useEffect de deep-link deve filtrar exclusivamente por selectedCaseState.kind !== "not_found"');
  assert.match(effectMatch[0], /setMissingCaseNotice\(/, 'useEffect de not_found deve anunciar missingCaseNotice');
  assert.match(effectMatch[0], /router\.replace\(nextUrl,\s*\{\s*scroll:\s*false\s*\}\)/, 'useEffect de not_found deve substituir URL via router.replace');

  // Lista não renderiza durante loading ou error
  assert.match(
    appSrc,
    /selectedCaseState\.kind\s*!==\s*'loading'\s*&&\s*selectedCaseState\.kind\s*!==\s*'error'/,
    'Aba cases não deve renderizar a lista enquanto selectedCaseState.kind for loading ou error',
  );

  // Ramo de erro operacional preserva deep-link, anuncia role="alert" e expõe Tentar novamente + Todos os processos
  const errorBranchMatch = appSrc.match(/selectedCaseState\.kind\s*===\s*'error'\s*&&\s*<section[\s\S]*?<\/section>/);
  assert.ok(errorBranchMatch, 'govtech-app.tsx deve renderizar painel explícito quando selectedCaseState.kind === "error"');
  const errorBranchSrc = errorBranchMatch[0];
  assert.match(errorBranchSrc, /role="alert"/, 'Painel de erro operacional deve declarar role="alert"');
  assert.match(errorBranchSrc, /aria-live="assertive"/, 'Painel de erro operacional deve declarar aria-live="assertive"');
  assert.match(errorBranchSrc, /aria-atomic="true"/, 'Painel de erro operacional deve declarar aria-atomic="true"');
  assert.match(
    errorBranchSrc,
    /formatUiError\(selectedCaseQuery\.error,\s*'Não foi possível carregar o processo\.'\)/,
    'Painel de erro operacional deve formatar erro com formatUiError(selectedCaseQuery.error, ...)',
  );
  assert.match(
    errorBranchSrc,
    /<button[^>]*type="button"[^>]*disabled=\{selectedCaseQuery\.isFetching\}[^>]*onClick=\{\(\)\s*=>\s*void\s+selectedCaseQuery\.refetch\(\)\}[^>]*>[\s\S]*?Tentar novamente[\s\S]*?<\/button>/,
    'Painel de erro operacional deve expor botão "Tentar novamente" com disabled={selectedCaseQuery.isFetching} e onClick={() => void selectedCaseQuery.refetch()}',
  );
  assert.match(
    errorBranchSrc,
    /<button[^>]*type="button"[^>]*onClick=\{closeCase\}[^>]*>[\s\S]*?Todos os processos<\/button>/,
    'Painel de erro operacional deve expor ação secundária "Todos os processos" conectada a closeCase',
  );
});

test('test_is_api_not_found_error_distinguishes_404_from_operational_and_network_errors', () => {
  assert.equal(isApiNotFoundError(new ApiError(404, 'Processo não encontrado.')), true);
  assert.equal(isApiNotFoundError(new ApiError(500, 'Erro interno do servidor.')), false);
  assert.equal(isApiNotFoundError(new ApiError(502, 'Bad Gateway')), false);
  assert.equal(isApiNotFoundError(new ApiError(503, 'Serviço indisponível')), false);
  assert.equal(isApiNotFoundError(new ApiError(401, 'Não autenticado')), false);
  assert.equal(isApiNotFoundError(new ApiError(403, 'Sem permissão')), false);
  assert.equal(isApiNotFoundError(new TypeError('Failed to fetch')), false);
  assert.equal(isApiNotFoundError(new Error('Network timeout')), false);
  assert.equal(isApiNotFoundError({ status: 404, message: 'fake' }), false);
  assert.equal(isApiNotFoundError(null), false);
  assert.equal(isApiNotFoundError(undefined), false);
  assert.equal(isApiNotFoundError('404'), false);
});

test('test_govtech_execution_filters_csv_map_lookup_and_copy_controls', () => {
  // (a) Round-trip de parseGovTechQueryState / buildGovTechQueryUrl com execQ
  const activeUrl = buildGovTechQueryUrl({ tab: 'execution', execQ: 'op-2026-merenda' });
  assert.equal(activeUrl, '/?tab=execution&execQ=op-2026-merenda');
  const parsedActive = parseGovTechQueryState(activeUrl);
  assert.equal(parsedActive.tab, 'execution');
  assert.equal(parsedActive.execQ, 'op-2026-merenda');

  // Preserva execQ ao alternar de aba e retornar
  const switchedUrl = buildGovTechQueryUrl(
    { tab: 'policies' },
    new URLSearchParams(activeUrl.slice(2)),
  );
  assert.equal(switchedUrl, '/?tab=policies&execQ=op-2026-merenda');
  assert.equal(parseGovTechQueryState(switchedUrl).execQ, 'op-2026-merenda');

  // Omite execQ vazio ou composto apenas por espaços
  assert.equal(buildGovTechQueryUrl({ tab: 'execution', execQ: '' }), '/?tab=execution');
  assert.equal(buildGovTechQueryUrl({ tab: 'execution', execQ: '   ' }), '/?tab=execution');
  assert.equal(
    buildGovTechQueryUrl({ tab: 'execution', execQ: '' }, new URLSearchParams(activeUrl.slice(2))),
    '/?tab=execution',
  );
  assert.equal(parseGovTechQueryState('?tab=execution&execQ=%20%20').execQ, '');

  // (b) filterGovExecutionReceipts e formatGovExecutionCsv com lookup O(1) em Map e neutralização de fórmula (=, +, -, @)
  const sampleCases = [
    { id: 'case-merenda-01', title: 'Aquisição de Merenda Escolar' },
    { id: 'case-saude-02', title: '=HYPERLINK("https://evil.test","clique")' },
    { id: 'case-obras-03', title: 'Reforma, "Bloco B"' },
  ];
  const casesById = new Map(sampleCases.map(c => [c.id, c]));
  const sampleReceipts = [
    {
      operationId: 'op-merenda-001',
      caseId: 'case-merenda-01',
      target: 'simulador-tesouro',
      total: 125000,
      at: '2026-04-10T12:00:00Z',
      externalEffect: false,
    },
    {
      operationId: '+1+1',
      caseId: 'case-saude-02',
      target: '-2+3',
      total: 50000,
      at: '@SUM(A1:A2)',
      externalEffect: false,
    },
    {
      operationId: 'op-obras-003',
      caseId: 'case-obras-03',
      target: 'simulador-obras',
      total: 890000,
      at: '2026-04-11T09:30:00Z',
      externalEffect: true,
    },
    {
      operationId: 'op-orphan-004',
      caseId: 'orphan1234567890',
      target: 'simulador-geral',
      total: 1000,
      at: '2026-04-12T08:00:00Z',
      externalEffect: false,
    },
  ];

  // Sem filtro ou apenas espaços retorna todos os recibos
  assert.equal(filterGovExecutionReceipts(sampleReceipts, '', casesById).length, 4);
  assert.equal(filterGovExecutionReceipts(sampleReceipts, '   ', casesById).length, 4);
  assert.equal(filterGovExecutionReceipts(sampleReceipts).length, 4);

  // Busca case-insensitive por operationId, caseId, caseTitle (via Map), target e at
  assert.deepEqual(
    filterGovExecutionReceipts(sampleReceipts, 'OP-MERENDA-001', casesById).map(r => r.operationId),
    ['op-merenda-001'],
  );
  assert.deepEqual(
    filterGovExecutionReceipts(sampleReceipts, 'MERENDA ESCOLAR', casesById).map(r => r.operationId),
    ['op-merenda-001'],
  );
  assert.deepEqual(
    filterGovExecutionReceipts(sampleReceipts, 'SIMULADOR-OBRAS', casesById).map(r => r.operationId),
    ['op-obras-003'],
  );
  assert.deepEqual(
    filterGovExecutionReceipts(sampleReceipts, 'ORPHAN1234', casesById).map(r => r.operationId),
    ['op-orphan-004'],
  );
  assert.deepEqual(
    filterGovExecutionReceipts(sampleReceipts, 'inexistente', casesById),
    [],
  );

  // Formatação CSV: cabeçalho canônico, RFC 4180 e neutralização fail-closed de =, +, -, @
  const csv = formatGovExecutionCsv(sampleReceipts, casesById);
  const lines = csv.split('\n');
  assert.equal(lines[0], 'operationId,caseId,caseTitle,target,total,at,externalEffect');
  assert.equal(lines.length, 5);
  assert.equal(
    lines[1],
    'op-merenda-001,case-merenda-01,Aquisição de Merenda Escolar,simulador-tesouro,125000,2026-04-10T12:00:00Z,false',
  );
  assert.equal(
    lines[2],
    '\'+1+1,case-saude-02,"\'=HYPERLINK(""https://evil.test"",""clique"")",\'-2+3,50000,\'@SUM(A1:A2),false',
  );
  assert.equal(
    lines[3],
    'op-obras-003,case-obras-03,"Reforma, ""Bloco B""",simulador-obras,890000,2026-04-11T09:30:00Z,true',
  );
  assert.equal(
    lines[4],
    'op-orphan-004,orphan1234567890,Processo orphan12,simulador-geral,1000,2026-04-12T08:00:00Z,false',
  );

  // (c) Verificação de consumidor em GovExecution, GovInspect e GovtechApp
  const operationsSrc = readFileSync(resolve(root, 'components/govtech-operations.tsx'), 'utf8');
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');

  const execStart = operationsSrc.indexOf('export function GovExecution');
  const controlsStart = operationsSrc.indexOf('const controls =');
  const inspectStart = operationsSrc.indexOf('export function GovInspect');
  assert.ok(execStart !== -1 && controlsStart > execStart && inspectStart > controlsStart);

  const govExecSrc = operationsSrc.slice(execStart, controlsStart);
  const govInspectSrc = operationsSrc.slice(inspectStart);

  // GovExecution: pré-indexa casesById com new Map, sem data.cases.find dentro de map
  assert.match(
    govExecSrc,
    /casesById\s*=\s*new Map(?:<[^>]+>)?\(data\.cases\.map\(/,
    'GovExecution deve pré-indexar casesById = new Map(data.cases.map(...)) em O(C)',
  );
  assert.doesNotMatch(
    govExecSrc,
    /data\.cases\.find\(/,
    'GovExecution não deve executar busca linear O(R × C) com data.cases.find()',
  );
  assert.match(
    govExecSrc,
    /filterGovExecutionReceipts\(/,
    'GovExecution deve filtrar recibos com filterGovExecutionReceipts',
  );
  assert.match(
    govExecSrc,
    /formatGovExecutionCsv\(/,
    'GovExecution deve formatar CSV com formatGovExecutionCsv',
  );
  assert.match(
    govExecSrc,
    /exportGovBlobWithFeedback\([\s\S]*?'arkhe-govtech-execucoes\.csv'/,
    'GovExecution deve exportar arkhe-govtech-execucoes.csv via exportGovBlobWithFeedback',
  );
  assert.match(
    govExecSrc,
    /disabled=\{filteredReceipts\.length === 0\}[\s\S]*?Exportar CSV/,
    'GovExecution deve desabilitar botão Exportar CSV quando filteredReceipts.length === 0',
  );
  assert.match(
    govExecSrc,
    /Limpar/,
    'GovExecution deve expor botão Limpar na barra de filtros',
  );
  assert.match(
    govExecSrc,
    /<GovCopyCode\s+label="OperationId"\s+value=\{r\.operationId\}\s*\/>/,
    'GovExecution deve usar <GovCopyCode label="OperationId" value={r.operationId} />',
  );
  assert.doesNotMatch(
    govExecSrc,
    /<code>\{r\.operationId\}<\/code>/,
    'GovExecution não deve manter <code>{r.operationId}</code> bruto',
  );

  // GovInspect: linha do tempo usa GovCopyCode para e.hash
  assert.match(
    govInspectSrc,
    /<GovCopyCode\s+label="Hash do evento"\s+value=\{e\.hash\}\s*\/>/,
    'GovInspect deve usar <GovCopyCode label="Hash do evento" value={e.hash} /> na linha do tempo',
  );
  assert.doesNotMatch(
    govInspectSrc,
    /<code>\{e\.hash\}<\/code>/,
    'GovInspect não deve manter <code>{e.hash}</code> bruto na linha do tempo',
  );

  // GovtechApp: sincroniza execQ via URL sem useState local
  assert.match(
    appSrc,
    /executionQuery\s*=\s*queryState\.execQ/,
    'GovtechApp deve derivar executionQuery de queryState.execQ',
  );
  assert.match(
    appSrc,
    /updateQuery\(\{\s*tab:\s*'execution',\s*execQ\s*\},\s*'replace'\)/,
    'GovtechApp deve atualizar execQ na URL com replace',
  );
});

test('govtech shell does not redirect to login on 5xx /api/me error and exposes inline retry', () => {
  // 1. Contrato compartilhado resolveSessionBootstrapState
  assert.equal(
    resolveSessionBootstrapState({
      isPending: false,
      isError: true,
      error: new ApiError(401, 'Não autenticado'),
      data: undefined,
    }),
    'unauthenticated',
  );
  assert.equal(
    resolveSessionBootstrapState({
      isPending: false,
      isError: true,
      error: new ApiError(502, 'Bad Gateway'),
      data: undefined,
    }),
    'session_error',
  );
  assert.equal(
    resolveSessionBootstrapState({
      isPending: false,
      isError: true,
      error: new ApiError(429, 'Muitas requisições'),
      data: { id: 'cached-gov-user' },
    }),
    'session_error',
  );

  // 2. Contrato de consumidor em apps/arkhe-govtech/components/govtech-shell.tsx
  const shellSrc = readFileSync(resolve(root, 'components/govtech-shell.tsx'), 'utf8');
  assert.match(
    shellSrc,
    /import\s*\{[^}]*\bresolveSessionBootstrapState\b[^}]*\}\s*from\s*['"]@intra\/lib\/client['"]/,
    'govtech-shell.tsx deve importar resolveSessionBootstrapState de @intra/lib/client',
  );
  assert.match(
    shellSrc,
    /import\s*\{[^}]*\bformatUiError\b[^}]*\}\s*from\s*['"]@intra\/lib\/client['"]/,
    'govtech-shell.tsx deve importar formatUiError de @intra/lib/client',
  );
  assert.match(
    shellSrc,
    /const\s+sessionState\s*=\s*resolveSessionBootstrapState\(\s*userQuery\s*\)/,
    'govtech-shell.tsx deve derivar sessionState via resolveSessionBootstrapState(userQuery)',
  );

  // Remoção do redirecionamento incondicional em qualquer userQuery.isError
  assert.equal(
    /if\s*\(\s*userQuery\.isError\s*\)/.test(shellSrc),
    false,
    'govtech-shell.tsx não deve redirecionar incondicionalmente em userQuery.isError',
  );
  const redirectEffectMatch = shellSrc.match(
    /useEffect\(\(\)\s*=>\s*\{([\s\S]*?)\},\s*\[[^\]]*\]\);/,
  );
  assert.ok(redirectEffectMatch, 'govtech-shell.tsx deve manter useEffect de redirecionamento para unauthenticated');
  assert.match(
    redirectEffectMatch[1],
    /if\s*\(\s*sessionState\s*===\s*'unauthenticated'\s*\)[\s\S]*?window\.location\.replace\(/,
    'govtech-shell.tsx deve chamar window.location.replace apenas quando sessionState === "unauthenticated"',
  );

  // Painel inline de erro operacional com role="alert" e retry
  const errorBranchMatch = shellSrc.match(
    /if\s*\(\s*sessionState\s*===\s*'session_error'\s*\)\s*\{\s*return\s*\(([\s\S]*?)\);\s*\}/,
  );
  assert.ok(
    errorBranchMatch,
    'govtech-shell.tsx deve renderizar painel explícito quando sessionState === "session_error"',
  );
  const errorBranch = errorBranchMatch[1];
  assert.match(errorBranch, /role="alert"/, 'painel session_error deve declarar role="alert"');
  assert.match(
    errorBranch,
    /formatUiError\(\s*userQuery\.error\s*,\s*'Não foi possível verificar sua sessão agora\.'\s*\)/,
    'painel session_error deve formatar userQuery.error com formatUiError',
  );
  assert.match(
    errorBranch,
    /<button[^>]*type="button"[^>]*disabled=\{userQuery\.isFetching\}[^>]*onClick=\{\(\)\s*=>\s*void\s+userQuery\.refetch\(\)\}[^>]*>[\s\S]*?Tentar novamente[\s\S]*?<\/button>/,
    'painel session_error deve expor botão Tentar novamente chamando userQuery.refetch() desabilitado durante userQuery.isFetching',
  );

  // 3. Conformidade WCAG 2.2 SC 4.1.2 / 1.3.1 e W3C ARIA in HTML (#el-main):
  // <main> não pode sobrescrever role=; os 3 ramos de bootstrap devem envolver .gov-loading em <main> e marcar ícones decorativos com aria-hidden="true".
  assert.doesNotMatch(
    shellSrc,
    /<main\b[^>]*\brole\s*=/i,
    'govtech-shell.tsx não deve sobrescrever role= diretamente em <main> (W3C ARIA in HTML #el-main)',
  );

  const loadingBranchMatch = shellSrc.match(
    /if\s*\(\s*sessionState\s*===\s*'loading'\s*\)\s*\{\s*return\s*\(([\s\S]*?)\);\s*\}/,
  );
  assert.ok(loadingBranchMatch, 'govtech-shell.tsx deve renderizar painel explícito quando sessionState === "loading"');
  assert.match(
    loadingBranchMatch[1],
    /<main\b[^>]*>\s*<div\s+className="gov-loading"\s+role="status"\s+aria-live="polite"\s+aria-atomic="true">/,
    'ramo loading de govtech-shell.tsx deve envolver .gov-loading em landmark <main>',
  );
  assert.match(
    loadingBranchMatch[1],
    /<ShieldCheck\s+size=\{28\}\s+aria-hidden="true"\s*\/>/,
    'ramo loading de govtech-shell.tsx deve marcar <ShieldCheck size={28} /> decorativo com aria-hidden="true"',
  );

  assert.match(
    errorBranch,
    /<main\b[^>]*>\s*<div\s+className="gov-loading"\s+role="alert"\s+aria-live="assertive"\s+aria-atomic="true">/,
    'ramo session_error de govtech-shell.tsx deve envolver .gov-loading em landmark <main>',
  );

  const unauthBranchMatch = shellSrc.match(
    /if\s*\(\s*sessionState\s*===\s*'unauthenticated'\s*\|\|\s*!userQuery\.data\s*\)\s*\{\s*return\s*\(([\s\S]*?)\);\s*\}/,
  );
  assert.ok(
    unauthBranchMatch,
    'govtech-shell.tsx deve renderizar painel explícito quando sessionState === "unauthenticated"',
  );
  assert.match(
    unauthBranchMatch[1],
    /<main\b[^>]*>\s*<div\s+className="gov-loading"\s+role="alert"\s+aria-live="assertive"\s+aria-atomic="true">/,
    'ramo unauthenticated de govtech-shell.tsx deve envolver .gov-loading em landmark <main>',
  );
});

test('test_govtech_queue_filters_url_sync_and_linear_grouping', () => {
  // 1. Round-trip de queueQ e queueAgency na URL + fallback fail-closed
  const activeUrl = buildGovTechQueryUrl({
    tab: 'queue',
    queueQ: 'merenda 2026',
    queueAgency: 'semed',
  });
  assert.equal(activeUrl, '/?tab=queue&queueQ=merenda+2026&queueAgency=semed');

  const parsedActive = parseGovTechQueryState(activeUrl);
  assert.equal(parsedActive.tab, 'queue');
  assert.equal(parsedActive.queueQ, 'merenda 2026');
  assert.equal(parsedActive.queueAgency, 'semed');

  // Preserva queueQ e queueAgency ao alternar de aba
  const switchedUrl = buildGovTechQueryUrl(
    { tab: 'policies' },
    new URLSearchParams(activeUrl.slice(2)),
  );
  assert.equal(switchedUrl, '/?tab=policies&queueQ=merenda+2026&queueAgency=semed');
  assert.equal(parseGovTechQueryState(switchedUrl).queueQ, 'merenda 2026');
  assert.equal(parseGovTechQueryState(switchedUrl).queueAgency, 'semed');

  // Sanitização fail-closed: valores vazios, apenas espaços ou 'all' são removidos da URL
  assert.equal(
    buildGovTechQueryUrl({ tab: 'queue', queueQ: '', queueAgency: DEFAULT_GOVTECH_FILTER_ALL }),
    '/?tab=queue',
  );
  assert.equal(
    buildGovTechQueryUrl({ tab: 'queue', queueQ: '   ', queueAgency: '  all  ' }),
    '/?tab=queue',
  );
  assert.equal(
    buildGovTechQueryUrl(
      { tab: 'queue', queueQ: '', queueAgency: DEFAULT_GOVTECH_FILTER_ALL },
      new URLSearchParams(activeUrl.slice(2)),
    ),
    '/?tab=queue',
  );

  const sanitized = parseGovTechQueryState('?tab=queue&queueQ=%20%20&queueAgency=all');
  assert.equal(sanitized.queueQ, '');
  assert.equal(sanitized.queueAgency, DEFAULT_GOVTECH_FILTER_ALL);

  const blankAgency = parseGovTechQueryState('?tab=queue&queueAgency=%20%20');
  assert.equal(blankAgency.queueAgency, DEFAULT_GOVTECH_FILTER_ALL);

  // 2. Contrato linear O(C + A): GOV_QUEUE_STAGES e groupGovQueueCases com Map
  assert.deepEqual(GOV_QUEUE_STAGES, ['review', 'revalidation_required', 'authorized', 'rejected']);

  const sampleAgencies = [
    { id: 'semed', short: 'SEMED', name: 'Secretaria de Educação' },
    { id: 'sesau', short: 'SESAU', name: 'Secretaria de Saúde' },
    { id: 'seinfra', short: 'SEINFRA', name: 'Secretaria de Infraestrutura' },
  ];
  const sampleCases = [
    { id: 'c1', title: 'Merenda Escolar Q2', reference: 'PROC-001', agency: 'semed', status: 'review' },
    { id: 'c2', title: 'Insumos Hospitalares', reference: 'PROC-002', agency: 'sesau', status: 'revalidation_required' },
    { id: 'c3', title: 'Reforma Escola Central', reference: 'PROC-003', agency: 'semed', status: 'authorized' },
    { id: 'c4', title: 'Pavimentação Lote 4', reference: 'PROC-004', agency: 'seinfra', status: 'rejected' },
    { id: 'c5', title: 'Rascunho Interno', reference: 'PROC-005', agency: 'semed', status: 'draft' },
    { id: 'c6', title: 'Contrato Executado', reference: 'PROC-006', agency: 'sesau', status: 'executed' },
  ];

  // Sem filtros: agrupa apenas as 4 etapas da fila (exclui draft e executed)
  const groupedAll = groupGovQueueCases(sampleCases, sampleAgencies, {
    query: '',
    agency: DEFAULT_GOVTECH_FILTER_ALL,
  });
  assert.ok(groupedAll.agenciesById instanceof Map);
  assert.ok(groupedAll.casesByStage instanceof Map);
  assert.equal(groupedAll.agenciesById.get('semed')?.short, 'SEMED');
  assert.equal(groupedAll.agenciesById.get('sesau')?.short, 'SESAU');
  assert.equal(groupedAll.filteredCount, 4);
  assert.deepEqual(groupedAll.casesByStage.get('review')?.map(c => c.id), ['c1']);
  assert.deepEqual(groupedAll.casesByStage.get('revalidation_required')?.map(c => c.id), ['c2']);
  assert.deepEqual(groupedAll.casesByStage.get('authorized')?.map(c => c.id), ['c3']);
  assert.deepEqual(groupedAll.casesByStage.get('rejected')?.map(c => c.id), ['c4']);

  // Filtro por órgão
  const groupedSemed = groupGovQueueCases(sampleCases, sampleAgencies, {
    query: '',
    agency: 'semed',
  });
  assert.equal(groupedSemed.filteredCount, 2);
  assert.deepEqual(groupedSemed.casesByStage.get('review')?.map(c => c.id), ['c1']);
  assert.deepEqual(groupedSemed.casesByStage.get('revalidation_required'), []);
  assert.deepEqual(groupedSemed.casesByStage.get('authorized')?.map(c => c.id), ['c3']);
  assert.deepEqual(groupedSemed.casesByStage.get('rejected'), []);

  // Filtro por texto case-insensitive (título, referência, sigla do órgão) + órgão combinado
  const groupedQuery = groupGovQueueCases(sampleCases, sampleAgencies, {
    query: 'PROC-002',
    agency: DEFAULT_GOVTECH_FILTER_ALL,
  });
  assert.equal(groupedQuery.filteredCount, 1);
  assert.deepEqual(groupedQuery.casesByStage.get('revalidation_required')?.map(c => c.id), ['c2']);

  const groupedCombined = groupGovQueueCases(sampleCases, sampleAgencies, {
    query: 'merenda',
    agency: 'semed',
  });
  assert.equal(groupedCombined.filteredCount, 1);
  assert.deepEqual(groupedCombined.casesByStage.get('review')?.map(c => c.id), ['c1']);

  const groupedEmpty = groupGovQueueCases(sampleCases, sampleAgencies, {
    query: 'inexistente',
    agency: 'semed',
  });
  assert.equal(groupedEmpty.filteredCount, 0);
  for (const stage of GOV_QUEUE_STAGES) {
    assert.deepEqual(groupedEmpty.casesByStage.get(stage), []);
  }

  // 3. Verificação de consumidor em GovQueue (govtech-operations.tsx) e GovtechApp (govtech-app.tsx)
  const operationsSrc = readFileSync(resolve(root, 'components/govtech-operations.tsx'), 'utf8');
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');

  const queueStart = operationsSrc.indexOf('export function GovQueue');
  const execStart = operationsSrc.indexOf('export function GovExecution');
  assert.ok(queueStart !== -1 && execStart > queueStart, 'GovQueue deve existir antes de GovExecution');
  const govQueueSrc = operationsSrc.slice(queueStart, execStart);

  // Remoção das varreduras aninhadas O(S × C + C × A)
  assert.doesNotMatch(
    govQueueSrc,
    /data\.cases\.filter\(/,
    'GovQueue não deve executar data.cases.filter() por coluna',
  );
  assert.doesNotMatch(
    govQueueSrc,
    /data\.cases\.some\(/,
    'GovQueue não deve executar data.cases.some() por coluna',
  );
  assert.doesNotMatch(
    govQueueSrc,
    /data\.agencies\.find\(/,
    'GovQueue não deve executar data.agencies.find() por cartão',
  );

  // Adoção de GOV_QUEUE_STAGES e groupGovQueueCases com lookups O(1) em Map
  assert.match(
    operationsSrc,
    /import\s*\{[^}]*\bGOV_QUEUE_STAGES\b[^}]*\bgroupGovQueueCases\b[^}]*\}\s*from\s*['"]@\/lib\/govtech-tabs['"]/,
    'govtech-operations.tsx deve importar GOV_QUEUE_STAGES e groupGovQueueCases de @/lib/govtech-tabs',
  );
  assert.match(
    govQueueSrc,
    /groupGovQueueCases\(\s*data\.cases\s*,\s*data\.agencies\s*,\s*\{\s*query\s*,\s*agency\s*\}\s*\)/,
    'GovQueue deve agrupar processos em passagem única via groupGovQueueCases',
  );
  assert.match(
    govQueueSrc,
    /GOV_QUEUE_STAGES\.map\(/,
    'GovQueue deve iterar sobre GOV_QUEUE_STAGES',
  );
  assert.match(
    govQueueSrc,
    /agenciesById\.get\(c\.agency\)/,
    'GovQueue deve resolver o órgão via agenciesById.get(c.agency)',
  );

  // Controles de filtro acessíveis (.gov-filters) e estado vazio com recuperação
  assert.match(govQueueSrc, /className="gov-filters"/, 'GovQueue deve reutilizar .gov-filters');
  assert.match(
    govQueueSrc,
    /aria-label="Buscar aprovações"/,
    'GovQueue deve expor campo de busca com aria-label="Buscar aprovações"',
  );
  assert.match(
    govQueueSrc,
    /aria-label="Filtrar órgão na fila"/,
    'GovQueue deve expor seletor de órgão com aria-label="Filtrar órgão na fila"',
  );
  assert.match(
    govQueueSrc,
    /aria-live="polite"/,
    'GovQueue deve expor contador com aria-live="polite"',
  );
  assert.match(govQueueSrc, /Limpar<\/button>/, 'GovQueue deve expor botão Limpar na barra de filtros');
  assert.match(
    govQueueSrc,
    /Limpar filtros/,
    'GovQueue deve expor botão Limpar filtros no estado vazio',
  );

  // GovtechApp: sincroniza queueQ e queueAgency via URL sem useState local
  assert.match(
    appSrc,
    /queueQuery\s*=\s*queryState\.queueQ/,
    'GovtechApp deve derivar queueQuery de queryState.queueQ',
  );
  assert.match(
    appSrc,
    /queueAgency\s*=\s*queryState\.queueAgency/,
    'GovtechApp deve derivar queueAgency de queryState.queueAgency',
  );
  assert.doesNotMatch(appSrc, /\[\s*queueQuery\s*,\s*setQueueQuery\s*\]\s*=\s*useState/);
  assert.doesNotMatch(appSrc, /\[\s*queueAgency\s*,\s*setQueueAgency\s*\]\s*=\s*useState/);
  assert.match(
    appSrc,
    /updateQuery\(\{\s*tab:\s*'queue',\s*queueQ\s*\},\s*'replace'\)/,
    'GovtechApp deve sincronizar queueQ na URL com replace',
  );
  assert.match(
    appSrc,
    /updateQuery\(\{\s*tab:\s*'queue',\s*queueAgency\s*\},\s*'replace'\)/,
    'GovtechApp deve sincronizar queueAgency na URL com replace',
  );
  assert.match(
    appSrc,
    /updateQuery\(\{\s*tab:\s*'queue',\s*queueQ:\s*'',\s*queueAgency:\s*DEFAULT_GOVTECH_FILTER_ALL\s*\},\s*'replace'\)/,
    'GovtechApp deve limpar queueQ e queueAgency na URL com replace',
  );
});

test('govtech error normalization, paginated empty state, GovConfirm button types, and O(C) groupGovCasesByStage', () => {
  // 1. Contrato comportamental de GOV_QUEUE_STAGES e groupGovCasesByStage em passagem única O(C)
  assert.deepEqual(GOV_QUEUE_STAGES, [
    'review',
    'revalidation_required',
    'authorized',
    'rejected',
  ]);

  const emptyGrouped = groupGovCasesByStage([]);
  assert.deepEqual(emptyGrouped, {
    review: [],
    revalidation_required: [],
    authorized: [],
    rejected: [],
  });

  const sampleCases = Object.freeze([
    { id: 'case-draft', status: 'draft' },
    { id: 'case-rev-1', status: 'review' },
    { id: 'case-reval-1', status: 'revalidation_required' },
    { id: 'case-auth-1', status: 'authorized' },
    { id: 'case-exec-1', status: 'executed' },
    { id: 'case-rej-1', status: 'rejected' },
    { id: 'case-rev-2', status: 'review' },
    { id: 'case-proto', status: '__proto__' },
    { id: 'case-unknown', status: 'unknown_stage' },
  ]);

  const grouped = groupGovCasesByStage(sampleCases);
  assert.deepEqual(grouped.review.map(c => c.id), ['case-rev-1', 'case-rev-2']);
  assert.deepEqual(grouped.revalidation_required.map(c => c.id), ['case-reval-1']);
  assert.deepEqual(grouped.authorized.map(c => c.id), ['case-auth-1']);
  assert.deepEqual(grouped.rejected.map(c => c.id), ['case-rej-1']);
  assert.deepEqual(Object.keys(grouped), [...GOV_QUEUE_STAGES]);

  // 2. Consumidores: normalização fail-closed via formatUiError em govtech-app.tsx, govtech-operations.tsx e govtech-forms.tsx
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');
  const operationsSrc = readFileSync(resolve(root, 'components/govtech-operations.tsx'), 'utf8');
  const formsSrc = readFileSync(resolve(root, 'components/govtech-forms.tsx'), 'utf8');

  assert.doesNotMatch(
    appSrc,
    /\b(?:e|err)\s+instanceof\s+Error\s*\?\s*(?:e|err)\.message/,
    'govtech-app.tsx não deve usar padrão cru `e instanceof Error ? e.message`',
  );
  assert.doesNotMatch(
    appSrc,
    /q\.error\?\.message/,
    'govtech-app.tsx não deve exibir q.error?.message cru na tela de erro !data',
  );
  assert.doesNotMatch(
    operationsSrc,
    /\b(?:e|err)\s+instanceof\s+Error\s*\?\s*(?:e|err)\.message/,
    'govtech-operations.tsx não deve usar padrão cru `err instanceof Error ? err.message`',
  );
  assert.doesNotMatch(
    formsSrc,
    /\b(?:e|err)\s+instanceof\s+Error\s*\?\s*(?:e|err)\.message/,
    'govtech-forms.tsx não deve usar padrão cru `err instanceof Error ? err.message`',
  );
  assert.match(
    operationsSrc,
    /import\s*\{[^}]*\bformatUiError\b[^}]*\}\s*from\s*['"]@intra\/lib\/client['"]/,
    'govtech-operations.tsx deve importar formatUiError de @intra/lib/client',
  );
  assert.match(
    formsSrc,
    /import\s*\{[^}]*\bformatUiError\b[^}]*\}\s*from\s*['"]@intra\/lib\/client['"]/,
    'govtech-forms.tsx deve importar formatUiError de @intra/lib/client',
  );
  assert.match(
    formsSrc,
    /formatUiError\(\s*err\s*,\s*'Dados inválidos\.'\s*\)/,
    'send() em govtech-forms.tsx deve normalizar erro com formatUiError',
  );
  assert.match(
    formsSrc,
    /formatUiError\(\s*err\s*,\s*'Falha ao ler fonte\.'\s*\)/,
    'onSourceFileChange() em govtech-forms.tsx deve normalizar erro com formatUiError',
  );
  assert.match(
    formsSrc,
    /formatUiError\(\s*err\s*,\s*'Valor inválido\.'\s*\)/,
    'onPolicySubmit() em govtech-forms.tsx deve normalizar erro com formatUiError',
  );
  assert.match(
    formsSrc,
    /formatUiError\(\s*err\s*,\s*'Chave inválida\.'\s*\)/,
    'onKeyFileChange() em govtech-forms.tsx deve normalizar erro com formatUiError',
  );
  const policyStart = formsSrc.indexOf('export function GovPolicy');
  const reviewStart = formsSrc.indexOf('export function GovReview');
  assert.ok(
    policyStart !== -1 && reviewStart > policyStart,
    'GovPolicy e GovReview devem existir na ordem esperada em components/govtech-forms.tsx',
  );
  const govPolicySrc = formsSrc.slice(policyStart, reviewStart);
  assert.match(
    govPolicySrc,
    /<p\s+role="alert"\s+className="gov-message error">\{error\}<\/p>/,
    'GovPolicy em govtech-forms.tsx deve renderizar alerta com className="gov-message error"',
  );
  assert.doesNotMatch(
    govPolicySrc,
    /<p\s+role="alert">\{error\}<\/p>/,
    'GovPolicy em govtech-forms.tsx não deve renderizar <p role="alert"> sem className="gov-message error"',
  );
  assert.match(
    appSrc,
    /formatUiError\(\s*e\s*,\s*'Falha na operação\.'\s*\)/,
    'run() em govtech-app.tsx deve normalizar erro com formatUiError',
  );
  assert.match(
    appSrc,
    /formatUiError\(\s*e\s*,\s*'Não foi possível carregar mais processos\.'\s*\)/,
    'loadMoreCases() em govtech-app.tsx deve normalizar erro com formatUiError',
  );
  assert.match(
    appSrc,
    /formatUiError\(\s*e\s*,\s*'Não foi possível carregar o processo do recibo\.'\s*\)/,
    'inspectReceipt() em govtech-app.tsx deve normalizar erro com formatUiError',
  );
  assert.match(
    appSrc,
    /formatUiError\(\s*q\.error\s*,\s*'Não foi possível carregar o ambiente\.'\s*\)/,
    'tela de erro !data em govtech-app.tsx deve normalizar q.error com formatUiError',
  );
  assert.match(
    appSrc,
    /formatUiError\(\s*err\s*,\s*'Arquivo inválido\.'\s*\)/,
    'upload de pacote verify em govtech-app.tsx deve normalizar erro com formatUiError',
  );

  // 3. Consistência de estado vazio sob paginação em list()
  const listMatch = appSrc.match(/const list = \(limit\?: number\) => \{[\s\S]*?\n  return <div className="gov-app">/);
  assert.ok(listMatch, 'list() deve existir em components/govtech-app.tsx');
  const listSrc = listMatch[0];
  assert.match(
    listSrc,
    /loadedCases\.length\s*\?\s*'Ajuste os filtros para encontrar um processo\.'/,
    'list() deve avaliar loadedCases.length para a mensagem de estado vazio sob paginação',
  );
  assert.match(
    listSrc,
    /!loadedCases\.length\s*&&\s*<button/,
    'list() deve avaliar !loadedCases.length para exibir o CTA Criar primeiro processo',
  );
  assert.doesNotMatch(
    listSrc,
    /data\.cases\.length/,
    'list() não deve consultar data.cases.length no estado vazio paginado',
  );

  // 4. Botões sem submit implícito em GovConfirm
  const confirmStart = operationsSrc.indexOf('export function GovConfirm');
  const queueStart = operationsSrc.indexOf('export function GovQueue');
  const execStart = operationsSrc.indexOf('export function GovExecution');
  const pilotStart = operationsSrc.indexOf('export function GovPilotScreen');
  const inspectStart = operationsSrc.indexOf('export function GovInspect');
  assert.ok(
    confirmStart !== -1 &&
      queueStart > confirmStart &&
      execStart > queueStart &&
      pilotStart > execStart &&
      inspectStart > pilotStart,
    'GovConfirm, GovQueue, GovExecution, GovPilotScreen e GovInspect devem existir na ordem esperada',
  );

  const govConfirmSrc = operationsSrc.slice(confirmStart, queueStart);
  const govQueueSrc = operationsSrc.slice(queueStart, execStart);
  const govPilotSrc = operationsSrc.slice(pilotStart, inspectStart);

  assert.match(
    govConfirmSrc,
    /<button[^>]*type="button"[^>]*onClick=\{close\}[^>]*>Voltar<\/button>/,
    'GovConfirm deve declarar type="button" no botão Voltar',
  );
  assert.match(
    govConfirmSrc,
    /<button[^>]*type="button"[^>]*onClick=\{confirm\}[^>]*>[\s\S]*?Confirmar operação[\s\S]*?<\/button>/,
    'GovConfirm deve declarar type="button" no botão Confirmar operação',
  );
  assert.match(
    govPilotSrc,
    /formatUiError\(\s*err\s*,\s*'Falha ao salvar\.'\s*\)/,
    'GovPilotScreen deve normalizar erro de catch com formatUiError',
  );

  // 5. Hot paths O(C + A + K): groupGovQueueCases e Maps O(1) em GovQueue e GovtechApp
  assert.match(
    govQueueSrc,
    /groupGovQueueCases\(\s*data\.cases\s*,\s*data\.agencies\s*,\s*\{\s*query\s*,\s*agency\s*\}\s*\)/,
    'GovQueue deve agrupar processos em passagem única com groupGovQueueCases(data.cases, data.agencies, { query, agency })',
  );
  assert.match(
    govQueueSrc,
    /GOV_QUEUE_STAGES\.map\(/,
    'GovQueue deve iterar sobre GOV_QUEUE_STAGES',
  );
  assert.match(
    govQueueSrc,
    /agenciesById\.get\(\s*c\.agency\s*\)/,
    'GovQueue deve resolver o órgão em O(1) via agenciesById.get(c.agency)',
  );
  assert.doesNotMatch(
    govQueueSrc,
    /data\.cases\.filter\(|data\.cases\.some\(|data\.agencies\.find\(/,
    'GovQueue não deve repetir data.cases.filter/some nem executar data.agencies.find em loop',
  );

  assert.match(
    appSrc,
    /agencyShortById\s*=\s*new Map(?:<[^>]+>)?\(data\.agencies\.map\(/,
    'GovtechApp deve pré-indexar agencyShortById = new Map(data.agencies.map(...)) em O(A)',
  );
  assert.match(
    appSrc,
    /kindById\s*=\s*new Map(?:<[^>]+>)?\(data\.kinds\.map\(/,
    'GovtechApp deve pré-indexar kindById = new Map(data.kinds.map(...)) em O(K)',
  );
  assert.doesNotMatch(
    appSrc,
    /data\.agencies\.find\(|data\.kinds\.find\(/,
    'GovtechApp não deve executar buscas lineares data.agencies.find() ou data.kinds.find()',
  );
});

test('test_govtech_queue_local_filters_and_linear_grouping', () => {
  // 1. Contrato fechado O(C + A) em groupGovQueueCases com Map e validação fail-closed de agency
  const sampleAgencies = Object.freeze([
    { id: 'semed', name: 'Secretaria Municipal de Educação', short: 'SEMED' },
    { id: 'sesau', name: 'Secretaria Municipal de Saúde', short: 'SESAU' },
    { id: 'seinf', name: 'Secretaria de Infraestrutura', short: 'SEINF' },
  ]);

  const sampleCases = Object.freeze([
    { id: 'c-draft', title: 'Rascunho merenda', reference: 'PROC-001', agency: 'semed', status: 'draft' },
    { id: 'c-rev-1', title: 'Aquisição de Merenda Escolar', reference: 'PROC-101', agency: 'semed', status: 'review' },
    { id: 'c-rev-2', title: 'Insumos Hospitalares', reference: 'PROC-102', agency: 'sesau', status: 'review' },
    { id: 'c-reval-1', title: 'Reforma Escolar Bloco A', reference: 'PROC-201', agency: 'semed', status: 'revalidation_required' },
    { id: 'c-auth-1', title: 'Pavimentação Avenida Norte', reference: 'PROC-301', agency: 'seinf', status: 'authorized' },
    { id: 'c-exec-1', title: 'Contrato Executado', reference: 'PROC-401', agency: 'sesau', status: 'executed' },
    { id: 'c-rej-1', title: 'Licitação Suspensa Saúde', reference: 'PROC-501', agency: 'sesau', status: 'rejected' },
    { id: 'c-proto', title: 'Status Proto', reference: 'PROC-999', agency: 'semed', status: '__proto__' },
  ]);

  // Sem filtros: retorna todas as etapas em ordem determinística, exclui draft/executed/__proto__
  const allResult = groupGovQueueCases(sampleCases, sampleAgencies);
  assert.ok(allResult.agenciesById instanceof Map, 'agenciesById deve ser Map');
  assert.ok(allResult.casesByStage instanceof Map, 'casesByStage deve ser Map');
  assert.equal(allResult.agenciesById.size, 3);
  assert.equal(allResult.agenciesById.get('semed')?.short, 'SEMED');
  assert.deepEqual([...allResult.casesByStage.keys()], [...GOV_QUEUE_STAGES]);
  assert.deepEqual(allResult.casesByStage.get('review')?.map(c => c.id), ['c-rev-1', 'c-rev-2']);
  assert.deepEqual(allResult.casesByStage.get('revalidation_required')?.map(c => c.id), ['c-reval-1']);
  assert.deepEqual(allResult.casesByStage.get('authorized')?.map(c => c.id), ['c-auth-1']);
  assert.deepEqual(allResult.casesByStage.get('rejected')?.map(c => c.id), ['c-rej-1']);
  assert.equal(allResult.queueTotalCount, 5);
  assert.equal(allResult.matchedCount, 5);
  assert.equal(allResult.normalizedAgency, DEFAULT_GOVTECH_FILTER_ALL);
  assert.equal(allResult.normalizedQuery, '');
  assert.equal(allResult.hasActiveFilters, false);

  // Filtro por órgão válido
  const semedOnly = groupGovQueueCases(sampleCases, sampleAgencies, {
    query: '',
    agency: 'semed',
  });
  assert.deepEqual(semedOnly.casesByStage.get('review')?.map(c => c.id), ['c-rev-1']);
  assert.deepEqual(semedOnly.casesByStage.get('revalidation_required')?.map(c => c.id), ['c-reval-1']);
  assert.deepEqual(semedOnly.casesByStage.get('authorized'), []);
  assert.deepEqual(semedOnly.casesByStage.get('rejected'), []);
  assert.equal(semedOnly.matchedCount, 2);
  assert.equal(semedOnly.queueTotalCount, 5);
  assert.equal(semedOnly.hasActiveFilters, true);

  // Busca textual case-insensitive em título, referência e sigla/nome do órgão
  const byTitle = groupGovQueueCases(sampleCases, sampleAgencies, {
    query: '  ESCOLAR ',
    agency: DEFAULT_GOVTECH_FILTER_ALL,
  });
  assert.deepEqual(byTitle.casesByStage.get('review')?.map(c => c.id), ['c-rev-1']);
  assert.deepEqual(byTitle.casesByStage.get('revalidation_required')?.map(c => c.id), ['c-reval-1']);
  assert.equal(byTitle.matchedCount, 2);
  assert.equal(byTitle.hasActiveFilters, true);

  const byRef = groupGovQueueCases(sampleCases, sampleAgencies, { query: 'proc-301' });
  assert.deepEqual(byRef.casesByStage.get('authorized')?.map(c => c.id), ['c-auth-1']);
  assert.equal(byRef.matchedCount, 1);

  const byAgencyShort = groupGovQueueCases(sampleCases, sampleAgencies, { query: 'SESAU' });
  assert.deepEqual(byAgencyShort.casesByStage.get('review')?.map(c => c.id), ['c-rev-2']);
  assert.deepEqual(byAgencyShort.casesByStage.get('rejected')?.map(c => c.id), ['c-rej-1']);
  assert.equal(byAgencyShort.matchedCount, 2);

  // Combinação de busca + órgão
  const combined = groupGovQueueCases(sampleCases, sampleAgencies, {
    query: 'merenda',
    agency: 'semed',
  });
  assert.deepEqual(combined.casesByStage.get('review')?.map(c => c.id), ['c-rev-1']);
  assert.equal(combined.matchedCount, 1);

  // Validação fail-closed de agency desconhecida ou chave de protótipo (nunca abre para todos os órgãos)
  for (const invalidAgency of ['orgao-inexistente', '__proto__', 'constructor', 'toString']) {
    const failClosed = groupGovQueueCases(sampleCases, sampleAgencies, {
      query: '',
      agency: invalidAgency,
    });
    assert.equal(
      failClosed.matchedCount,
      0,
      `agency inválida (${invalidAgency}) deve falhar fechado com 0 correspondências`,
    );
    assert.equal(failClosed.queueTotalCount, 5);
    assert.equal(failClosed.hasActiveFilters, true);
    for (const stage of GOV_QUEUE_STAGES) {
      assert.deepEqual(failClosed.casesByStage.get(stage), []);
    }
  }

  // 2. Consumidor GovQueue em govtech-operations.tsx (props sincronizadas com URL + agrupamento linear)
  const operationsSrc = readFileSync(resolve(root, 'components/govtech-operations.tsx'), 'utf8');
  const queueStart = operationsSrc.indexOf('export function GovQueue');
  const execStart = operationsSrc.indexOf('export function GovExecution');
  assert.ok(queueStart !== -1 && execStart > queueStart, 'GovQueue deve existir antes de GovExecution');
  const govQueueSrc = operationsSrc.slice(queueStart, execStart);

  assert.match(
    operationsSrc,
    /import\s*\{[^}]*\bgroupGovQueueCases\b[^}]*\}\s*from\s*'@\/lib\/govtech-tabs'/,
    'govtech-operations.tsx deve importar groupGovQueueCases de @/lib/govtech-tabs',
  );
  assert.match(
    govQueueSrc,
    /groupGovQueueCases\(\s*data\.cases\s*,\s*data\.agencies\s*,\s*\{\s*query\s*,\s*agency\s*\}\s*\)/,
    'GovQueue deve agrupar e filtrar via groupGovQueueCases(data.cases, data.agencies, { query, agency })',
  );
  assert.match(
    govQueueSrc,
    /casesByStage\.get\(\s*stage\s*\)/,
    'GovQueue deve ler colunas em O(1) via casesByStage.get(stage)',
  );
  assert.match(
    govQueueSrc,
    /agenciesById\.get\(\s*c\.agency\s*\)/,
    'GovQueue deve ler sigla do órgão em O(1) via agenciesById.get(c.agency)',
  );
  assert.match(
    govQueueSrc,
    /hasActiveFilters\s*&&\s*<button[^>]*type="button"[^>]*>[\s\S]*?Limpar<\/button>/,
    'GovQueue deve expor botão Limpar quando houver filtros ativos',
  );
  assert.doesNotMatch(
    govQueueSrc,
    /data\.cases\.filter\(|data\.cases\.some\(|data\.agencies\.find\(/,
    'GovQueue não deve usar data.cases.filter/some nem data.agencies.find inline',
  );
});

test('formatGovCasesCsv neutralizes formula injection and summarizeGovMetrics aggregates in single pass', () => {
  const agenciesById = new Map([
    ['semed', 'SEMED'],
    ['sesau', { short: 'SESAU', name: 'Secretaria de Saúde' }],
    ['inj', { short: '=HYPERLINK("https://evil.example","x")' }],
  ]);
  const kindsById = new Map([
    ['purchase', { name: 'Compra direta', target: 'Simulador' }],
    ['bidding', 'Licitação, "lote 1"'],
    ['tabkind', { name: '\tModalidade tab' }],
  ]);

  const sampleCases = Object.freeze([
    {
      id: 'case-1',
      reference: 'PROC-2026-001',
      title: '=SUM(A1:A2)',
      agency: 'semed',
      kind: 'purchase',
      status: 'review',
      revision: 2,
      createdAt: '2026-05-01T10:00:00Z',
      items: [{ amount: 15000 }, { amount: 25000 }],
    },
    {
      id: 'case-2',
      reference: '+2026-002',
      title: '-Ajuste, "orçamentário"',
      agency: 'sesau',
      kind: 'bidding',
      status: 'authorized',
      revision: 3,
      createdAt: '2026-05-02T11:00:00Z',
      items: [{ amount: 50000 }],
    },
    {
      id: 'case-3',
      reference: '@REF-003',
      title: '\rInjeção CR',
      agency: 'inj',
      kind: 'tabkind',
      status: 'revalidation_required',
      revision: 1,
      createdAt: '2026-05-03T12:00:00Z',
      items: [],
    },
    {
      id: 'case-4',
      reference: 'PROC-004',
      title: '  +Formula com espaco',
      agency: 'orgao-desconhecido',
      kind: 'modalidade-desconhecida',
      status: 'executed',
      revision: 4,
      createdAt: '2026-05-04T13:00:00Z',
      items: [{ amount: 1000 }, { amount: Number.NaN }],
    },
  ]);

  assert.equal(
    formatGovCasesCsv([], agenciesById, kindsById),
    'id,reference,title,agency,kind,status,total,revision,createdAt',
  );

  const csv = formatGovCasesCsv(sampleCases, agenciesById, kindsById);
  const lines = csv.split('\n');
  assert.equal(lines.length, 5);
  assert.equal(lines[0], 'id,reference,title,agency,kind,status,total,revision,createdAt');
  assert.equal(
    lines[1],
    "case-1,PROC-2026-001,'=SUM(A1:A2),SEMED,Compra direta,review,40000,2,2026-05-01T10:00:00Z",
  );
  assert.equal(
    lines[2],
    `case-2,'+2026-002,"'-Ajuste, ""orçamentário""",SESAU,"Licitação, ""lote 1""",authorized,50000,3,2026-05-02T11:00:00Z`,
  );
  assert.equal(
    lines[3],
    `case-3,'@REF-003,"'\rInjeção CR","'=HYPERLINK(""https://evil.example"",""x"")",'\tModalidade tab,revalidation_required,0,1,2026-05-03T12:00:00Z`,
  );
  assert.equal(
    lines[4],
    "case-4,PROC-004,'  +Formula com espaco,orgao-desconhecido,modalidade-desconhecida,executed,1000,4,2026-05-04T13:00:00Z",
  );

  // summarizeGovMetrics em passagem única O(C + R)
  assert.deepEqual(summarizeGovMetrics([], []), {
    totalCases: 0,
    draft: 0,
    review: 0,
    revalidationRequired: 0,
    authorized: 0,
    executed: 0,
    rejected: 0,
    receiptCount: 0,
    receiptTotal: 0,
    externalEffect: 0,
  });

  const summary = summarizeGovMetrics(
    [
      { status: 'draft' },
      { status: 'review' },
      { status: 'review' },
      { status: 'revalidation_required' },
      { status: 'authorized' },
      { status: 'authorized' },
      { status: 'authorized' },
      { status: 'executed' },
      { status: 'rejected' },
      { status: '__proto__' },
      { status: 'constructor' },
      { status: 'desconhecido' },
    ],
    [
      { total: 12000, externalEffect: false },
      { total: 35000, externalEffect: true },
      { total: Number.NaN, externalEffect: false },
      { total: 3000, externalEffect: true },
    ],
  );

  assert.deepEqual(summary, {
    totalCases: 12,
    draft: 1,
    review: 2,
    revalidationRequired: 1,
    authorized: 3,
    executed: 1,
    rejected: 1,
    receiptCount: 4,
    receiptTotal: 50000,
    externalEffect: 2,
  });
});

test('govtech_cases_evidence_execution_expose_csv_and_empty_clear_filters', () => {
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');
  const operationsSrc = readFileSync(resolve(root, 'components/govtech-operations.tsx'), 'utf8');

  // 1. GovtechApp importa e consome formatGovCasesCsv + summarizeGovMetrics sem count() redundante
  assert.match(
    appSrc,
    /import\s*\{[^}]*\bformatGovCasesCsv\b[^}]*\bsummarizeGovMetrics\b[^}]*\}\s*from\s*'@\/lib\/govtech-tabs'/,
    'govtech-app.tsx deve importar formatGovCasesCsv e summarizeGovMetrics de @/lib/govtech-tabs',
  );
  assert.match(
    appSrc,
    /const metrics = summarizeGovMetrics\(\s*loadedCases\s*,\s*data\.journal\s*\)/,
    'govtech-app.tsx deve calcular métricas em passagem única via summarizeGovMetrics(loadedCases, data.journal)',
  );
  assert.doesNotMatch(
    appSrc,
    /const count = \(s: string\) => loadedCases\.filter\(/,
    'govtech-app.tsx não deve manter helper redundante count = (s) => loadedCases.filter(...)',
  );
  assert.doesNotMatch(
    appSrc,
    /data\.journal\.some\(/,
    'govtech-app.tsx deve ler metrics.externalEffect em vez de varrer data.journal.some(...)',
  );
  assert.match(
    appSrc,
    /value:\s*metrics\.review/,
    'govtech-app.tsx deve usar metrics.review na métrica Aguardando revisão',
  );
  assert.match(
    appSrc,
    /value:\s*metrics\.executed/,
    'govtech-app.tsx deve usar metrics.executed na métrica Execuções locais',
  );

  // 2. Aba Processos: botão Exportar CSV desabilitado quando cases.length === 0 e conectado a formatGovCasesCsv
  assert.match(
    appSrc,
    /formatGovCasesCsv\(\s*cases\s*,\s*agencyShortById\s*,\s*kindById\s*\)/,
    'exportCasesCsv deve delegar para formatGovCasesCsv(cases, agencyShortById, kindById)',
  );
  const casesTabMatch = appSrc.match(/\{tab === 'cases' && !activeCase && !creating[\s\S]*?<\/section><\/\>}/);
  assert.ok(casesTabMatch, 'Bloco da aba Processos deve existir em govtech-app.tsx');
  assert.match(
    casesTabMatch[0],
    /<button[^>]*type="button"[^>]*disabled=\{cases\.length === 0\}[^>]*onClick=\{exportCasesCsv\}[^>]*>[\s\S]*?Exportar CSV<\/button>/,
    'Aba Processos deve expor botão Exportar CSV desabilitado quando cases.length === 0',
  );

  // 3. list(): botão Limpar filtros dentro de .gov-empty quando loadedCases.length > 0 && hasCaseFilters
  const listMatch = appSrc.match(/const list = \(limit\?: number\) => \{[\s\S]*?\n  return <div className="gov-app">/);
  assert.ok(listMatch, 'list() deve existir em govtech-app.tsx');
  assert.match(
    listMatch[0],
    /<div className="gov-empty">[\s\S]*?loadedCases\.length > 0 && hasCaseFilters && <button[^>]*type="button"[^>]*onClick=\{clearCaseFilters\}[^>]*>[\s\S]*?Limpar filtros<\/button>[\s\S]*?<\/div>/,
    'list() deve expor botão Limpar filtros dentro de .gov-empty quando loadedCases.length > 0 && hasCaseFilters',
  );

  // 4. Aba Evidências: botão Limpar filtros dentro de .gov-empty quando filtrado sem resultados
  const evidenceTabMatch = appSrc.match(/\{tab === 'evidence' && <>[\s\S]*?\{tab === 'connectors'/);
  assert.ok(evidenceTabMatch, 'Bloco da aba Evidências deve existir em govtech-app.tsx');
  assert.match(
    evidenceTabMatch[0],
    /!filteredEvents\.length && <div className="gov-empty">[\s\S]*?data\.events\.length > 0 && hasEvidenceFilters && <button[^>]*type="button"[^>]*onClick=\{\(\) => updateQuery\(\{ tab: 'evidence', evQ: '', evAction: DEFAULT_GOVTECH_FILTER_ALL \}, 'replace'\)\}[^>]*>[\s\S]*?Limpar filtros<\/button>[\s\S]*?<\/div>/,
    'Aba Evidências deve expor botão Limpar filtros dentro de .gov-empty quando filtrado sem resultados',
  );

  // 5. GovExecution em govtech-operations.tsx: summarizeGovMetrics em passagem única e Limpar filtros em .gov-empty
  const execStart = operationsSrc.indexOf('export function GovExecution');
  const pilotStart = operationsSrc.indexOf('export function GovPilotScreen');
  assert.ok(execStart !== -1 && pilotStart > execStart, 'GovExecution deve existir antes de GovPilotScreen');
  const govExecutionSrc = operationsSrc.slice(execStart, pilotStart);

  assert.match(
    operationsSrc,
    /import\s*\{[^}]*\bsummarizeGovMetrics\b[^}]*\}\s*from\s*'@\/lib\/govtech-tabs'/,
    'govtech-operations.tsx deve importar summarizeGovMetrics de @/lib/govtech-tabs',
  );
  assert.match(
    govExecutionSrc,
    /const metrics = summarizeGovMetrics\(\s*data\.cases\s*,\s*receipts\s*\)/,
    'GovExecution deve usar summarizeGovMetrics(data.cases, receipts) em passagem única',
  );
  assert.doesNotMatch(
    govExecutionSrc,
    /receipts\.reduce\(|data\.cases\.filter\(|receipts\.filter\(/,
    'GovExecution não deve manter varreduras .filter()/.reduce() redundantes sobre cases ou receipts',
  );
  assert.match(
    govExecutionSrc,
    /money\(metrics\.receiptTotal\)/,
    'GovExecution deve ler metrics.receiptTotal',
  );
  assert.match(
    govExecutionSrc,
    /<strong>\{metrics\.authorized\}<\/strong>/,
    'GovExecution deve ler metrics.authorized',
  );
  assert.match(
    govExecutionSrc,
    /metrics\.revalidationRequired/,
    'GovExecution deve ler metrics.revalidationRequired',
  );
  assert.match(
    govExecutionSrc,
    /<strong>\{metrics\.externalEffect\}<\/strong>/,
    'GovExecution deve ler metrics.externalEffect',
  );
  assert.match(
    govExecutionSrc,
    /receipts\.length > 0 && !filteredReceipts\.length && <div className="gov-empty">[\s\S]*?hasExecutionFilter && <button[^>]*type="button"[^>]*onClick=\{clearExecutionFilters\}[^>]*>[\s\S]*?Limpar filtros<\/button>[\s\S]*?<\/div>/,
    'GovExecution deve expor botão Limpar filtros dentro de .gov-empty quando filtrado sem resultados',
  );
});

test('govtech_filtered_empty_states_expose_clear_filters_cta', () => {
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');
  const operationsSrc = readFileSync(resolve(root, 'components/govtech-operations.tsx'), 'utf8');

  // 1. Contrato de callback onClearFilters em GovExecution com fallback O(1) para onQueryChange?.('')
  const execStart = operationsSrc.indexOf('export function GovExecution');
  const controlsStart = operationsSrc.indexOf('const controls =');
  assert.ok(execStart !== -1 && controlsStart > execStart, 'GovExecution deve existir antes de controls em govtech-operations.tsx');
  const govExecSrc = operationsSrc.slice(execStart, controlsStart);

  assert.match(
    govExecSrc,
    /onClearFilters\?:\s*\(\)\s*=>\s*void/,
    'GovExecution deve declarar callback opcional onClearFilters?: () => void',
  );
  assert.match(
    govExecSrc,
    /const clearExecutionFilters = \(\) => \{[\s\S]*?if \(onClearFilters\)\s*\{[\s\S]*?onClearFilters\(\);[\s\S]*?return;[\s\S]*?\}[\s\S]*?onQueryChange\?\.\(''\);[\s\S]*?\};/,
    "GovExecution deve definir clearExecutionFilters delegando para onClearFilters com fallback onQueryChange?.('')",
  );
  assert.match(
    appSrc,
    /<GovExecution[\s\S]*?onClearFilters=\{\(\) => updateQuery\(\{\s*tab:\s*'execution',\s*execQ:\s*''\s*\},\s*'replace'\)\}[\s\S]*?\/>/,
    'GovtechApp deve passar onClearFilters para GovExecution limpando execQ com replace',
  );

  // 2. Processos (govtech-app.tsx): empty state filtrado expõe botão Limpar filtros via clearCaseFilters
  const listMatch = appSrc.match(/const list = \(limit\?: number\) => \{[\s\S]*?\n  return <div className="gov-app">/);
  assert.ok(listMatch, 'list() deve existir em components/govtech-app.tsx');
  const listSrc = listMatch[0];

  assert.match(
    appSrc,
    /const clearCaseFilters = \(\) => updateQuery\(\{\s*tab:\s*'cases',\s*q:\s*'',\s*agency:\s*DEFAULT_GOVTECH_FILTER_ALL,\s*status:\s*DEFAULT_GOVTECH_FILTER_ALL\s*\},\s*'replace'\);/,
    'GovtechApp deve definir clearCaseFilters reutilizando updateQuery com replace',
  );
  assert.match(
    listSrc,
    /<div className="gov-empty">[\s\S]*?loadedCases\.length > 0 && hasCaseFilters && <button type="button" className="gov-secondary" onClick=\{clearCaseFilters\}><X size=\{14\} aria-hidden="true" \/>Limpar filtros<\/button>[\s\S]*?<\/div>/,
    'Empty state filtrado de Processos deve renderizar botão Limpar filtros condicionado a loadedCases.length > 0 && hasCaseFilters',
  );

  // 3. Evidências (govtech-app.tsx): empty state filtrado substitui texto estático sem CTA por botão Limpar filtros
  const evidenceStart = appSrc.indexOf("{tab === 'evidence'");
  const connectorsStart = appSrc.indexOf("{tab === 'connectors'");
  assert.ok(evidenceStart !== -1 && connectorsStart > evidenceStart, 'Aba evidence deve existir antes de connectors em govtech-app.tsx');
  const evidenceSrc = appSrc.slice(evidenceStart, connectorsStart);

  assert.match(
    evidenceSrc,
    /\{!filteredEvents\.length && <div className="gov-empty"><p>\{data\.events\.length \? 'Nenhum evento corresponde aos filtros aplicados\.' : 'A primeira proposta inicia sua trilha de evidência\.'\}<\/p>\{data\.events\.length > 0 && hasEvidenceFilters && <button type="button" className="gov-secondary" onClick=\{\(\) => updateQuery\(\{\s*tab:\s*'evidence',\s*evQ:\s*'',\s*evAction:\s*DEFAULT_GOVTECH_FILTER_ALL\s*\},\s*'replace'\)\}><X size=\{14\} aria-hidden="true" \/>Limpar filtros<\/button>\}<\/div>\}/,
    'Empty state filtrado de Evidências deve renderizar botão Limpar filtros condicionado a data.events.length > 0 && hasEvidenceFilters',
  );
  assert.doesNotMatch(
    evidenceSrc,
    /<div className="gov-empty">\{data\.events\.length \? 'Nenhum evento corresponde aos filtros aplicados\.' : 'A primeira proposta inicia sua trilha de evidência\.'\}<\/div>/,
    'Empty state de Evidências não deve manter texto estático sem CTA Limpar filtros',
  );

  // 4. Execuções (govtech-operations.tsx): empty state filtrado expõe botão Limpar filtros sem afetar o empty state inicial
  assert.match(
    govExecSrc,
    /\{receipts\.length > 0 && !filteredReceipts\.length && <div className="gov-empty"><Fingerprint size=\{30\} \/><h3>Nenhum recibo corresponde aos filtros aplicados<\/h3><p>Ajuste ou limpe a busca para visualizar os recibos do journal local\.<\/p>\{hasExecutionFilter && <button type="button" className="gov-secondary" onClick=\{clearExecutionFilters\}><X size=\{14\} aria-hidden="true" \/>Limpar filtros<\/button>\}<\/div>\}/,
    'Empty state filtrado de Execuções deve renderizar botão Limpar filtros via clearExecutionFilters',
  );
  assert.doesNotMatch(
    govExecSrc,
    /<h3>Nenhum recibo corresponde aos filtros aplicados<\/h3><p>Ajuste ou limpe a busca para visualizar os recibos do journal local\.<\/p><\/div>/,
    'Empty state filtrado de Execuções não deve encerrar sem o CTA Limpar filtros',
  );
  assert.match(
    govExecSrc,
    /\{!receipts\.length && <div className="gov-empty"><Fingerprint size=\{30\} \/><h3>O journal aguarda a primeira operação<\/h3><p>Revise e autorize uma proposta antes da execução local\.<\/p><\/div>\}/,
    'Empty state inicial de Execuções (sem recibos) não deve renderizar CTA Limpar filtros',
  );
});

test('test_govtech_blob_export_discriminated_result_and_checked_consumers', (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });

  const revoked = [];
  const successes = [];
  const errors = [];
  let clicked = 0;

  const mockEnv = {
    Blob: class MockBlob {
      constructor(parts, opts) {
        this.parts = parts;
        this.opts = opts;
      }
    },
    URL: {
      createObjectURL() {
        return 'blob:govtech-export-1';
      },
      revokeObjectURL(url) {
        revoked.push(url);
      },
    },
    document: {
      body: {
        appendChild() {},
      },
      createElement() {
        return {
          style: {},
          click() {
            clicked += 1;
          },
          remove() {},
        };
      },
    },
  };

  // 1. Caminho de sucesso retorna { ok: true }, chama apenas onSuccess e revoga ObjectURL assincronamente
  const okResult = exportGovBlobWithFeedback(
    'id,title\n1,Merenda',
    'text/csv;charset=utf-8',
    'arkhe-govtech-processos.csv',
    {
      env: mockEnv,
      successMessage: '1 processos exportados em CSV.',
      onSuccess: msg => successes.push(msg),
      onError: err => errors.push(err),
    },
  );
  assert.deepEqual(okResult, { ok: true });
  assert.equal(clicked, 1);
  assert.deepEqual(successes, ['1 processos exportados em CSV.']);
  assert.deepEqual(errors, []);
  assert.deepEqual(revoked, []);

  t.mock.timers.tick(DEFAULT_GOV_BLOB_REVOKE_DELAY_MS);
  assert.deepEqual(revoked, ['blob:govtech-export-1']);

  // 2. Ambiente sem suporte a Blob ou ObjectURL retorna { ok: false, error } e chama apenas onError
  const noBlobSuccesses = [];
  const noBlobErrors = [];
  const noBlobResult = exportGovBlobWithFeedback(
    'id,title\n1,Merenda',
    'text/csv;charset=utf-8',
    'arkhe-govtech-processos.csv',
    {
      env: { URL: mockEnv.URL, document: mockEnv.document },
      successMessage: 'Não deve ser anunciado',
      onSuccess: msg => noBlobSuccesses.push(msg),
      onError: err => noBlobErrors.push(err),
    },
  );
  assert.deepEqual(noBlobResult, { ok: false, error: GOV_BLOB_EXPORT_UNAVAILABLE_ERROR });
  assert.deepEqual(noBlobSuccesses, []);
  assert.deepEqual(noBlobErrors, [GOV_BLOB_EXPORT_UNAVAILABLE_ERROR]);

  const noUrlResult = exportGovBlobWithFeedback(
    '{"id":"c1"}',
    'application/json',
    'arkhe-govtech-c1.json',
    { env: {} },
  );
  assert.deepEqual(noUrlResult, { ok: false, error: GOV_BLOB_EXPORT_UNAVAILABLE_ERROR });

  // 3. Exceção síncrona em createObjectURL ou click() falha fechado com { ok: false, error }
  const throwingErrors = [];
  const throwingResult = exportGovBlobWithFeedback(
    '# Plano',
    'text/markdown;charset=utf-8',
    'arkhe-govtech-plano-piloto.md',
    {
      env: {
        ...mockEnv,
        URL: {
          createObjectURL() {
            throw new Error('QuotaExceededError');
          },
          revokeObjectURL() {},
        },
      },
      errorMessage: 'Falha ao exportar plano.',
      onError: err => throwingErrors.push(err),
    },
  );
  assert.deepEqual(throwingResult, { ok: false, error: 'Falha ao exportar plano.' });
  assert.deepEqual(throwingErrors, ['Falha ao exportar plano.']);

  // 4. Guardrail estático: nenhum componente em components/ chama triggerBlobDownload ou triggerGovBlobDownload diretamente
  const componentsDir = resolve(root, 'components');
  const componentFiles = readdirSync(componentsDir).filter(name => /\.(?:ts|tsx|js|jsx|mjs)$/.test(name));
  assert.ok(componentFiles.length > 0, 'components/ deve conter arquivos de componentes');
  for (const fileName of componentFiles) {
    const src = readFileSync(resolve(componentsDir, fileName), 'utf8');
    assert.doesNotMatch(
      src,
      /\btriggerBlobDownload\b/,
      `components/${fileName} não deve importar ou chamar triggerBlobDownload diretamente`,
    );
    assert.doesNotMatch(
      src,
      /\btriggerGovBlobDownload\b/,
      `components/${fileName} não deve chamar triggerGovBlobDownload diretamente sem resultado discriminado`,
    );
  }

  // 5. Todos os 5 pontos de exportação em govtech-app.tsx e govtech-operations.tsx usam exportGovBlobWithFeedback com tratamento de erro
  const appSrc = readFileSync(resolve(root, 'components/govtech-app.tsx'), 'utf8');
  const opsSrc = readFileSync(resolve(root, 'components/govtech-operations.tsx'), 'utf8');

  assert.match(
    appSrc,
    /exportGovBlobWithFeedback\([\s\S]*?`arkhe-govtech-\$\{c\.id\}\.json`[\s\S]*?if\s*\(!result\.ok\)/,
    'download(c) em govtech-app.tsx deve usar exportGovBlobWithFeedback e verificar !result.ok',
  );
  assert.match(
    appSrc,
    /exportGovBlobWithFeedback\([\s\S]*?'arkhe-govtech-evidencias\.csv'[\s\S]*?onError:/,
    'exportEvidenceCsv em govtech-app.tsx deve usar exportGovBlobWithFeedback com onError',
  );
  assert.match(
    appSrc,
    /exportGovBlobWithFeedback\([\s\S]*?'arkhe-govtech-processos\.csv'[\s\S]*?onError:/,
    'exportCasesCsv em govtech-app.tsx deve usar exportGovBlobWithFeedback com onError',
  );
  assert.match(
    opsSrc,
    /exportGovBlobWithFeedback\([\s\S]*?'arkhe-govtech-execucoes\.csv'[\s\S]*?onError:/,
    'exportExecutionCsv em govtech-operations.tsx deve usar exportGovBlobWithFeedback com onError',
  );
  assert.match(
    opsSrc,
    /exportGovBlobWithFeedback\([\s\S]*?'arkhe-govtech-plano-piloto\.md'[\s\S]*?onError:/,
    'report() em govtech-operations.tsx deve usar exportGovBlobWithFeedback com onError',
  );
  assert.match(
    appSrc,
    /<GovExecution[\s\S]*?onExportError=\{handleExportError\}[\s\S]*?\/>/,
    'GovtechApp deve conectar onExportError em GovExecution',
  );
  assert.match(
    appSrc,
    /<GovPilotScreen[\s\S]*?onExportError=\{handleExportError\}[\s\S]*?\/>/,
    'GovtechApp deve conectar onExportError em GovPilotScreen',
  );
});

test('A03 consumidor (arkhe-govtech): govAction exige mediação arkhe-runtime-client (/v1) fail-closed e govVerifyReceipt exige arkhe-verify-wasm', async () => {
  const { mkdtempSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { createHash } = await import('node:crypto');
  const prevDataDir = process.env.ARKHE_INTRA_DATA_DIR;
  const prevUrl = process.env.ARKHE_RUNTIME_URL;
  const prevToken = process.env.ARKHE_RUNTIME_BEARER_TOKEN;
  const prevWasm = process.env.ARKHE_VERIFY_WASM_MODULE;

  if (!process.env.ARKHE_INTRA_DATA_DIR) {
    process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-govtech-a03-'));
  }
  delete process.env.ARKHE_RUNTIME_URL;
  delete process.env.ARKHE_RUNTIME_BEARER_TOKEN;
  process.env.ARKHE_VERIFY_WASM_MODULE = '/nonexistent/arkhe_verify_wasm.js';

  try {
    const { govCreate, govAction, govVerifyReceipt } = await import('../../arkhe-intra/lib/govtech.mjs');
    assert.equal(typeof govVerifyReceipt, 'function', 'govtech.mjs deve exportar govVerifyReceipt');
    const author = { id: 'gov-author-a03', role: 'author' };
    const created = govCreate(author, {
      title: 'Processo A03 GovTech',
      reference: 'A03-2027/001',
      agency: 'inovacao',
      kind: 'despesa',
      body: 'Transição protegida do GovTech mediada pelo arkhe-runtime.',
      sourceDigest: createHash('sha256').update('a03-gov-source').digest('hex'),
      items: [{ label: 'Item A03', amount: 15000 }],
    });

    // (a) Sem arkhe-runtime configurado -> falha fechado (503)
    await assert.rejects(
      async () => govAction(author, created.id, { revision: created.revision, action: 'submit' }),
      (err) => err?.status === 503 && err?.code === 'RUNTIME_UNCONFIGURED',
    );

    // (b) Com arkhe-runtime admitindo via /v1/work -> persiste runtimeReceipt e verifica via arkhe-verify-wasm
    const calls = [];
    const recordHash = 'c'.repeat(64);
    const admittingClient = {
      async submitProtectedTransition(req) {
        calls.push(req);
        return {
          source: 'arkhe-runtime-client/v1',
          endpoint: '/v1/work',
          status: 'admitted',
          record_hash: recordHash,
          formal_verdict: 'ADMITTED',
          containment_gate: 'ALLOW',
          wormgraph_committed: true,
          admitted_at: new Date().toISOString(),
          evidence_digest: recordHash,
        };
      },
    };
    const submitted = await govAction(
      author,
      created.id,
      { revision: created.revision, action: 'submit' },
      { runtimeClient: admittingClient },
    );
    assert.equal(calls.length, 1);
    assert.equal(calls[0].app, 'arkhe-govtech');
    assert.equal(submitted.status, 'review');
    assert.equal(submitted.runtimeReceipt.record_hash, recordHash);

    // (c) Verificação de recibo falha fechado sem arkhe-verify-wasm
    await assert.rejects(
      async () => govVerifyReceipt(author, created.id),
      (err) => err?.status === 503 && err?.code === 'VERIFY_WASM_UNAVAILABLE',
    );

    // (d) Verificação com arkhe-verify-wasm retorna PASS com engine canônico
    let wasmCalls = 0;
    const mockWasm = {
      blake3_hex() {
        wasmCalls += 1;
        return 'd'.repeat(64);
      },
    };
    const verified = govVerifyReceipt(author, created.id, { verifyWasm: mockWasm });
    assert.equal(verified.engine, 'arkhe-verify-wasm');
    assert.equal(verified.verdict, 'PASS');
    assert.ok(wasmCalls >= 1);
  } finally {
    if (prevDataDir === undefined) delete process.env.ARKHE_INTRA_DATA_DIR;
    else process.env.ARKHE_INTRA_DATA_DIR = prevDataDir;
    if (prevUrl === undefined) delete process.env.ARKHE_RUNTIME_URL;
    else process.env.ARKHE_RUNTIME_URL = prevUrl;
    if (prevToken === undefined) delete process.env.ARKHE_RUNTIME_BEARER_TOKEN;
    else process.env.ARKHE_RUNTIME_BEARER_TOKEN = prevToken;
    if (prevWasm === undefined) delete process.env.ARKHE_VERIFY_WASM_MODULE;
    else process.env.ARKHE_VERIFY_WASM_MODULE = prevWasm;
  }
});

