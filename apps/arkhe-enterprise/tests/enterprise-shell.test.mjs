import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_ENTERPRISE_CORE_URL,
  MAX_ICP_PEM_BYTES,
  MAX_REPRESENTATION_CERT_PEM_BYTES,
  MAX_REPRESENTATION_KEY_PEM_BYTES,
  PROFILE_PREFERENCE_STORAGE_KEY,
  buildDocumentsDeepLink,
  buildEnterpriseMetricCards,
  buildExecutiveFocusRows,
  buildFinanceFocusRows,
  buildProfilesSearchHref,
  describeEvidenceVerdict,
  executeRepresentationFlow,
  filterEnterpriseProfiles,
  formatEnterpriseError,
  formatEvidenceJson,
  formatProfileStatusNote,
  formatShortDigest,
  mergeIntermediateFiles,
  mergeIntermediatePems,
  parseProfilesSearchQuery,
  persistProfilePreference,
  resolveEnterpriseCoreUrl,
  resolveEnterpriseDashboardViewState,
  resolveEvidenceDialogViewState,
  resolvePreviewHashCopyValue,
  validateCertificatePemFile,
  validatePemChainDraft,
  validatePrivateKeyPemFile,
  validateRepresentationPemInputs,
} from '../lib/onboarding-draft.ts';
import { ApiError, formatUiError, resolveSessionBootstrapState } from '../../arkhe-intra/lib/client.ts';
import { parseDocumentListQuery } from '../../arkhe-intra/lib/document-drafts.ts';
import { stateNames } from '../../arkhe-intra/lib/types.ts';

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

test('Vendored @arkhe/ui enterprise.css binds WCAG-compliant contrast tokens and fieldset reset', async () => {
  const { resolveVendoredUiTarball } = await import('../../../scripts/verify_arkhe_ui_tarball.mjs');
  const tgzPath = resolveVendoredUiTarball(repoRoot);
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

test('Arkhe Enterprise enforces XSS-Gate dynamic CSP and Trusted Types Report-Only exclusively in middleware.ts', () => {
  const nextConfig = readFileSync(join(root, 'next.config.mjs'), 'utf8');
  const middleware = readFileSync(join(root, 'middleware.ts'), 'utf8');
  assert.match(nextConfig, /productionBrowserSourceMaps:\s*false/);
  assert.doesNotMatch(nextConfig, /key:\s*['"]Content-Security-Policy['"]/);
  assert.doesNotMatch(nextConfig, /key:\s*['"]Content-Security-Policy-Report-Only['"]/);
  assert.match(nextConfig, /Reporting-Endpoints/);
  assert.match(middleware, /Content-Security-Policy-Report-Only/);
  assert.match(
    middleware,
    /require-trusted-types-for 'script'; trusted-types nextjs nextjs#bundler; report-to csp-endpoint/,
  );
  assert.match(middleware, /script-src-attr 'none'/);
  assert.match(middleware, /object-src 'none'/);
});

test('perfis search filter', () => {
  const sampleProfiles = [
    {
      id: 'technology',
      slug: 'tech-software',
      name: 'Tecnologia & Software',
      description: 'Integridade de artefatos e trilhas técnicas.',
    },
    {
      id: 'healthcare',
      slug: 'saude-clinica',
      name: 'Saúde & Clínicas',
      description: 'Prontuários médicos e conformidade LGPD.',
    },
    {
      id: 'generic',
      slug: 'generico',
      name: 'Genérico',
      description: 'Configuração padrão para implantação corporativa.',
    },
  ];

  // Busca vazia ou apenas espaços devolve todos os perfis sem mutar a entrada.
  assert.equal(filterEnterpriseProfiles(sampleProfiles, '').length, 3);
  assert.equal(filterEnterpriseProfiles(sampleProfiles, '   ').length, 3);

  // Busca case-insensitive e sem acentos (NFD) por nome, slug/id e descrição.
  assert.deepEqual(
    filterEnterpriseProfiles(sampleProfiles, 'SAUDE').map(item => item.id),
    ['healthcare'],
  );
  assert.deepEqual(
    filterEnterpriseProfiles(sampleProfiles, 'generico').map(item => item.id),
    ['generic'],
  );
  assert.deepEqual(
    filterEnterpriseProfiles(sampleProfiles, 'tech-software').map(item => item.id),
    ['technology'],
  );
  assert.deepEqual(
    filterEnterpriseProfiles(sampleProfiles, 'prontuarios').map(item => item.id),
    ['healthcare'],
  );
  assert.deepEqual(filterEnterpriseProfiles(sampleProfiles, 'setor-inexistente'), []);

  // Verifica contrato re-exportado e consumo na página /perfis.
  const ctxSource = readFileSync(join(root, 'components/enterprise-context.tsx'), 'utf8');
  assert.match(
    ctxSource,
    /export\s*\{[\s\S]*filterEnterpriseProfiles[\s\S]*\}/,
    'enterprise-context.tsx must export filterEnterpriseProfiles',
  );

  const perfisSource = readFileSync(join(root, 'app/perfis/page.tsx'), 'utf8');
  assert.match(
    perfisSource,
    /filterEnterpriseProfiles/,
    'app/perfis/page.tsx must use filterEnterpriseProfiles',
  );
  assert.match(
    perfisSource,
    /type="search"/,
    'app/perfis/page.tsx must render an <input type="search"> control',
  );
  assert.match(
    perfisSource,
    /<label\s+htmlFor="perfis-search"/,
    'app/perfis/page.tsx must associate an accessible <label> with the search input',
  );
  assert.match(
    perfisSource,
    /Limpar busca/,
    'app/perfis/page.tsx must render an empty state with a "Limpar busca" action',
  );
});

test('perfis save feedback status', () => {
  const stored = new Map();
  const memoryStorage = {
    getItem(key) {
      return stored.has(key) ? stored.get(key) : null;
    },
    setItem(key, value) {
      stored.set(key, String(value));
    },
    removeItem(key) {
      stored.delete(key);
    },
  };

  const okResult = persistProfilePreference(
    { available: ['compliance', 'engineering'], active: 'compliance' },
    memoryStorage,
  );
  assert.equal(okResult.persisted, true);
  assert.equal(okResult.error, undefined);
  assert.deepEqual(JSON.parse(stored.get(PROFILE_PREFERENCE_STORAGE_KEY)), {
    available: ['compliance', 'engineering'],
    active: 'compliance',
  });

  // Erro de quota/modo privado não pode ser descartado silenciosamente.
  const quotaStorage = {
    getItem() {
      return null;
    },
    setItem() {
      throw new Error('QuotaExceededError');
    },
    removeItem() {},
  };
  const failResult = persistProfilePreference(
    { available: ['compliance'], active: 'compliance' },
    quotaStorage,
  );
  assert.equal(failResult.persisted, false);
  assert.equal(failResult.appliedInSession, true);
  assert.match(failResult.error ?? '', /QuotaExceededError/);

  // Storage ausente também retorna erro estruturado.
  const missingResult = persistProfilePreference(
    { available: ['compliance'], active: 'compliance' },
    null,
  );
  assert.equal(missingResult.persisted, false);
  assert.ok(missingResult.error);

  // Contrato estruturado no EnterpriseContext e feedback acessível role="status" em /perfis.
  const ctxSource = readFileSync(join(root, 'components/enterprise-context.tsx'), 'utf8');
  assert.match(
    ctxSource,
    /Promise<ProfileSaveResult>/,
    'enterprise-context.tsx save contract must return Promise<ProfileSaveResult>',
  );
  assert.match(
    ctxSource,
    /persistProfilePreference/,
    'enterprise-context.tsx must persist preferences via persistProfilePreference',
  );
  assert.equal(
    /catch\s*\{\s*\}/.test(ctxSource),
    false,
    'enterprise-context.tsx must not contain silent empty catch blocks',
  );

  const perfisSource = readFileSync(join(root, 'app/perfis/page.tsx'), 'utf8');
  assert.match(
    perfisSource,
    /role="status"/,
    'app/perfis/page.tsx must render an accessible role="status" live region',
  );
  assert.match(
    perfisSource,
    /aria-live="polite"/,
    'app/perfis/page.tsx must set aria-live="polite" on the save feedback region',
  );
  assert.match(
    perfisSource,
    /aplicado e salvo/,
    'app/perfis/page.tsx must confirm when the profile is applied and saved',
  );
  assert.match(
    perfisSource,
    /Perfil aplicado nesta sessão, mas não foi possível salvar no navegador\./,
    'app/perfis/page.tsx must display an actionable fallback notice when browser storage fails',
  );
});

test('test_enterprise_dashboard_reflects_verified_representation_basis', () => {
  assert.equal(
    formatProfileStatusNote({ kind: 'ECnpj', powers_verified: true }),
    'Perfil local registrado. Representação legal verificada (ECnpj). Políticas e âncoras do preset ainda não são executadas pelo runtime.',
  );
  assert.equal(
    formatProfileStatusNote({ kind: 'PowerOfAttorney', powers_verified: true }),
    'Perfil local registrado. Representação legal verificada (PowerOfAttorney). Políticas e âncoras do preset ainda não são executadas pelo runtime.',
  );
  assert.equal(
    formatProfileStatusNote({ kind: 'Qsa', powers_verified: true }),
    'Perfil local registrado. Representação legal verificada (Qsa). Políticas e âncoras do preset ainda não são executadas pelo runtime.',
  );
  assert.equal(
    formatProfileStatusNote({ kind: '   ', powers_verified: true }),
    'Perfil local registrado. Representação legal verificada. Políticas e âncoras do preset ainda não são executadas pelo runtime.',
  );
  assert.equal(
    formatProfileStatusNote({ kind: 'ECnpj', powers_verified: false }),
    'Perfil local registrado. Representação legal não verificada. Políticas e âncoras do preset ainda não são executadas pelo runtime.',
  );
  assert.equal(
    formatProfileStatusNote(undefined),
    'Perfil local registrado. Representação legal não verificada. Políticas e âncoras do preset ainda não são executadas pelo runtime.',
  );
  assert.equal(
    formatProfileStatusNote(null),
    'Perfil local registrado. Representação legal não verificada. Políticas e âncoras do preset ainda não são executadas pelo runtime.',
  );

  const dashboardSource = readFileSync(join(root, 'components/enterprise-dashboard.tsx'), 'utf8');
  assert.equal(
    dashboardSource.includes('Perfil local registrado. Representação legal não verificada.'),
    false,
    'enterprise-dashboard.tsx must not render the static contradictory unverified representation note',
  );
  assert.match(
    dashboardSource,
    /export\s*\{[\s\S]*formatProfileStatusNote[\s\S]*\}/,
    'enterprise-dashboard.tsx must export formatProfileStatusNote',
  );
  assert.match(
    dashboardSource,
    /formatProfileStatusNote\(data\.profile\?\.representation_basis\)/,
    'enterprise-dashboard.tsx must derive the profile status note from data.profile?.representation_basis',
  );
  assert.match(
    dashboardSource,
    /data\.profile\?\.representation_basis\?\.powers_verified/,
    'enterprise-dashboard.tsx must preserve conditional derivation on representation_basis?.powers_verified',
  );
});

test('Arkhe Enterprise EvidenceDialog separates PASS, FAIL, and INCONCLUSIVE verdicts with ent-alert and role="alert"', () => {
  const passVerdict = describeEvidenceVerdict('PASS');
  assert.equal(passVerdict.tone, 'positive');
  assert.equal(passVerdict.className, 'ent-positive');
  assert.equal(passVerdict.role, undefined);
  assert.equal(passVerdict.title, 'Verificações concluídas');
  assert.match(passVerdict.description, /critérios de conteúdo, estado, assinaturas e recibo/i);

  const failVerdict = describeEvidenceVerdict('FAIL');
  assert.equal(failVerdict.tone, 'error');
  assert.equal(failVerdict.className, 'ent-alert');
  assert.equal(failVerdict.role, 'alert');
  assert.equal(failVerdict.title, 'Falha na verificação');
  assert.match(failVerdict.description, /critérios criptográficos ou estruturais falharam/i);
  assert.doesNotMatch(
    failVerdict.description,
    /inconclusiv/i,
    'FAIL verdict description must never describe a failure as inconclusive',
  );
  assert.deepEqual(describeEvidenceVerdict(' fail '), failVerdict);
  assert.deepEqual(describeEvidenceVerdict(' pass '), passVerdict);

  for (const raw of ['INCONCLUSIVE', undefined, null, '', 'UNKNOWN']) {
    const neutralVerdict = describeEvidenceVerdict(raw);
    assert.equal(neutralVerdict.tone, 'neutral');
    assert.equal(neutralVerdict.className, undefined);
    assert.equal(neutralVerdict.role, 'status');
    assert.equal(neutralVerdict.title, 'Verificação inconclusiva');
    assert.match(
      neutralVerdict.description,
      /Um resultado inconclusivo não comprova a validade da evidência\./,
    );
  }

  const dashboardSource = readFileSync(join(root, 'components/enterprise-dashboard.tsx'), 'utf8');
  assert.match(
    dashboardSource,
    /export\s*\{[\s\S]*describeEvidenceVerdict[\s\S]*\}/,
    'enterprise-dashboard.tsx must export describeEvidenceVerdict',
  );

  const dialogSection = dashboardSource.slice(
    dashboardSource.indexOf('function EvidenceDialog'),
    dashboardSource.indexOf('export function EnterpriseDashboard'),
  );
  assert.match(
    dialogSection,
    /describeEvidenceVerdict\(/,
    'EvidenceDialog must derive verdict presentation via describeEvidenceVerdict',
  );
  assert.match(
    dialogSection,
    /role=\{verdict\.role\}/,
    'EvidenceDialog must expose role={verdict.role} so FAIL renders role="alert" and INCONCLUSIVE renders role="status"',
  );
  assert.match(
    dialogSection,
    /verdict\.tone === 'error'[\s\S]*ent-alert/,
    'EvidenceDialog must apply ent-alert styling when verdict.tone === "error"',
  );
  assert.match(
    dialogSection,
    /verdict\.tone === 'positive'/,
    'EvidenceDialog must apply positive styling only when verdict.tone === "positive"',
  );
  assert.equal(
    dialogSection.includes("query.data?.verdict === 'PASS'"),
    false,
    'EvidenceDialog must not retain the legacy nested verdict ternaries',
  );
  assert.equal(
    dialogSection.includes('Um resultado inconclusivo não comprova a validade da evidência.'),
    false,
    'EvidenceDialog must not hardcode inconclusive copy across FAIL and INCONCLUSIVE branches',
  );
});

test('validatePemChainDraft valida contagem de blocos, ordem leaf -> intermediários e status de prontidão', () => {
  const leafPem = '-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----';
  const inter1Pem = '-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8B\n-----END CERTIFICATE-----';
  const inter2Pem = '-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8C\n-----END CERTIFICATE-----';

  // Estado vazio aguarda certificado titular (leaf) e bloqueia prontidão.
  const empty = validatePemChainDraft({ leaf: null, intermediates: [] });
  assert.equal(empty.ready, false);
  assert.equal(empty.status, 'empty');
  assert.equal(empty.blockCount, 0);
  assert.equal(empty.leafBlockCount, 0);
  assert.equal(empty.intermediateBlockCount, 0);
  assert.equal(empty.certificatePem, null);
  assert.deepEqual(empty.intermediatePems, []);
  assert.match(empty.statusLabel, /Aguardando certificado ICP-Brasil/i);

  // Intermediários sem titular (leaf) resultam em cadeia inválida.
  const noLeaf = validatePemChainDraft({
    leaf: null,
    intermediates: [{ name: 'ac-inter1.pem', sizeBytes: inter1Pem.length, pem: inter1Pem }],
  });
  assert.equal(noLeaf.ready, false);
  assert.equal(noLeaf.status, 'invalid');
  assert.equal(noLeaf.blockCount, 1);
  assert.match(noLeaf.orderSummary, /Titular \(leaf\): ausente → Intermediário 1: ac-inter1\.pem/);

  // PEM malformado, truncado, chave privada ou acima de 64 KiB são rejeitados fail-closed.
  const malformed = validatePemChainDraft({
    leaf: { name: 'invalido.pem', sizeBytes: 42, pem: '-----BEGIN CERTIFICATE-----\nTRUNCADO' },
    intermediates: [],
  });
  assert.equal(malformed.ready, false);
  assert.equal(malformed.status, 'invalid');
  assert.equal(malformed.blockCount, 0);
  assert.equal(malformed.certificatePem, null);

  const privateKeyAttempt = validatePemChainDraft({
    leaf: {
      name: 'chave.pem',
      sizeBytes: 64,
      pem: '-----BEGIN PRIVATE KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PRIVATE KEY-----',
    },
    intermediates: [],
  });
  assert.equal(privateKeyAttempt.ready, false);
  assert.equal(privateKeyAttempt.status, 'invalid');
  assert.match(privateKeyAttempt.errors[0] ?? '', /chaves privadas/i);

  const oversized = validatePemChainDraft({
    leaf: { name: 'grande.pem', sizeBytes: MAX_ICP_PEM_BYTES + 1, pem: leafPem },
    intermediates: [],
  });
  assert.equal(oversized.ready, false);
  assert.equal(oversized.status, 'invalid');
  assert.match(oversized.errors[0] ?? '', /64 KiB/);

  // Titular (leaf) com múltiplos blocos exige separação no campo de intermediários.
  const multiBlockLeaf = validatePemChainDraft({
    leaf: { name: 'bundle.pem', sizeBytes: 200, pem: `${leafPem}\n${inter1Pem}` },
    intermediates: [],
  });
  assert.equal(multiBlockLeaf.ready, false);
  assert.equal(multiBlockLeaf.status, 'invalid');
  assert.equal(multiBlockLeaf.leafBlockCount, 2);
  assert.match(multiBlockLeaf.errors[0] ?? '', /exatamente 1 bloco PEM CERTIFICATE/i);

  // Intermediário idêntico ao titular (leaf) é rejeitado.
  const duplicateLeafAsInter = validatePemChainDraft({
    leaf: { name: 'titular.pem', sizeBytes: leafPem.length, pem: leafPem },
    intermediates: [{ name: 'copia.pem', sizeBytes: leafPem.length, pem: leafPem }],
  });
  assert.equal(duplicateLeafAsInter.ready, false);
  assert.equal(duplicateLeafAsInter.status, 'invalid');
  assert.match(duplicateLeafAsInter.errors[0] ?? '', /repete o certificado titular/i);

  // Cadeia válida: leaf + 2 intermediários (um com 2 blocos) preserva ordem leaf -> intermediários.
  const validChain = validatePemChainDraft({
    leaf: { name: 'titular.pem', sizeBytes: leafPem.length, pem: leafPem },
    intermediates: [
      { name: 'ac-inter1.pem', sizeBytes: inter1Pem.length, pem: inter1Pem },
      { name: 'ac-inter2.pem', sizeBytes: inter2Pem.length, pem: inter2Pem },
    ],
  });
  assert.equal(validChain.ready, true);
  assert.equal(validChain.status, 'ready');
  assert.equal(validChain.blockCount, 3);
  assert.equal(validChain.leafBlockCount, 1);
  assert.equal(validChain.intermediateBlockCount, 2);
  assert.deepEqual(
    validChain.chainOrder.map(entry => ({ role: entry.role, name: entry.name, orderIndex: entry.orderIndex })),
    [
      { role: 'leaf', name: 'titular.pem', orderIndex: 0 },
      { role: 'intermediate', name: 'ac-inter1.pem', orderIndex: 1 },
      { role: 'intermediate', name: 'ac-inter2.pem', orderIndex: 2 },
    ],
  );
  assert.equal(
    validChain.orderSummary,
    'Titular (leaf): titular.pem → Intermediário 1: ac-inter1.pem → Intermediário 2: ac-inter2.pem',
  );
  assert.equal(validChain.certificatePem, leafPem);
  assert.deepEqual(validChain.intermediatePems, [inter1Pem, inter2Pem]);

  // mergeIntermediateFiles preserva acúmulo entre seleções sucessivas e deduplica arquivo idêntico.
  const f1 = { name: 'ac-inter1.pem', size: 100, lastModified: 1 };
  const f2 = { name: 'ac-inter2.pem', size: 120, lastModified: 2 };
  const afterFirst = mergeIntermediateFiles([], [f1]);
  const afterSecond = mergeIntermediateFiles(afterFirst, [f1, f2]);
  assert.deepEqual(
    afterSecond.map(item => item.name),
    ['ac-inter1.pem', 'ac-inter2.pem'],
  );
  const afterRemoveFirst = afterSecond.filter((_, idx) => idx !== 0);
  assert.deepEqual(
    afterRemoveFirst.map(item => item.name),
    ['ac-inter2.pem'],
  );
});

test('RepresentationDeclaration bloqueia assinatura até cadeia PEM válida, evita fetch em PEM inválido e acumula intermediários', () => {
  const source = readFileSync(join(root, 'components/enterprise-representation.tsx'), 'utf8');

  // Lógica legada inline substituída pelo contrato puro validatePemChainDraft.
  assert.equal(
    source.includes("includes('-----BEGIN CERTIFICATE-----')"),
    false,
    'enterprise-representation.tsx must delete legacy inline BEGIN CERTIFICATE check',
  );
  assert.equal(
    source.includes('onSelect={selected => setIntermediateFiles(selected)}'),
    false,
    'enterprise-representation.tsx must not overwrite intermediateFiles on new selections',
  );

  // Acúmulo cumulativo de intermediários e card visual de pré-validação (blocos, ordem, prontidão).
  assert.match(
    source,
    /setIntermediateFiles\(current => mergeIntermediatePems\(current, selected\)\)/,
    'enterprise-representation.tsx must accumulate intermediates via mergeIntermediatePems',
  );
  assert.match(
    source,
    /const pemChain = validatePemChainDraft\(pemDraft\);/,
    'enterprise-representation.tsx must derive pemChain via validatePemChainDraft',
  );
  assert.match(
    source,
    /Pré-validação da cadeia PEM/,
    'enterprise-representation.tsx must render the PEM chain pre-validation card',
  );
  assert.match(
    source,
    /Blocos PEM detectados/,
    'enterprise-representation.tsx must display PEM block count in the summary card',
  );
  assert.match(
    source,
    /Ordem \(leaf → intermediários\)/,
    'enterprise-representation.tsx must display leaf -> intermediates order in the summary card',
  );

  // Gate pré-challenge: botão desabilitado até pemChain.ready e validação executada antes de challenge.
  assert.match(
    source,
    /disabled=\{busy \|\| readingPem \|\| !pemChain\.ready\}/,
    'Challenge submit button must stay disabled until pemChain.ready is true',
  );
  const validateIdx = source.indexOf('if (!pemChain.ready || !pemChain.certificatePem)');
  const challengeIdx = source.indexOf("'enterprise/representation/challenge'");
  assert.ok(validateIdx !== -1, 'record() must verify validated pemChain before challenge');
  assert.ok(challengeIdx !== -1, 'record() must request enterprise/representation/challenge');
  assert.ok(
    validateIdx < challengeIdx,
    'PEM chain validation must execute before calling enterprise/representation/challenge (zero fetch on invalid PEM)',
  );

  // Simulação de consumidor: zero chamadas fetch quando PEM é inválido e preservação cumulativa de intermediários.
  let fetchCalls = 0;
  const invokeChallengeIfReady = draft => {
    const check = validatePemChainDraft(draft);
    if (!check.ready) return { blocked: true, check };
    fetchCalls += 1;
    return { blocked: false, check };
  };

  const invalidOutcome = invokeChallengeIfReady({
    leaf: { name: 'quebrado.pem', sizeBytes: 24, pem: 'NAO-E-UM-PEM' },
    intermediates: [],
  });
  assert.equal(invalidOutcome.blocked, true);
  assert.equal(fetchCalls, 0);

  const leafPem = '-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----';
  const inter1Pem = '-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8B\n-----END CERTIFICATE-----';
  const inter2Pem = '-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8C\n-----END CERTIFICATE-----';

  let accumulated = mergeIntermediateFiles([], [{ name: 'inter-1.pem', size: inter1Pem.length, pem: inter1Pem }]);
  accumulated = mergeIntermediateFiles(accumulated, [{ name: 'inter-2.pem', size: inter2Pem.length, pem: inter2Pem }]);
  assert.equal(accumulated.length, 2);

  const validOutcome = invokeChallengeIfReady({
    leaf: { name: 'leaf.pem', sizeBytes: leafPem.length, pem: leafPem },
    intermediates: accumulated.map(item => ({ name: item.name, sizeBytes: item.size, pem: item.pem })),
  });
  assert.equal(validOutcome.blocked, false);
  assert.equal(validOutcome.check.blockCount, 3);
  assert.equal(fetchCalls, 1);
});

test('mergeIntermediatePems acumula e deduplica intermediários preservando ordem até remoção explícita', () => {
  const interA = { name: 'ac-intermediaria-a.pem', size: 1420, lastModified: 1_700_000_000_001 };
  const interB = { name: 'ac-intermediaria-b.pem', size: 1580, lastModified: 1_700_000_000_002 };
  const interC = { name: 'ac-intermediaria-c.crt', size: 1610, lastModified: 1_700_000_000_003 };

  // Primeira seleção: anexa intermediário A.
  const step1 = mergeIntermediatePems([], [interA]);
  assert.deepEqual(step1, [interA]);

  // Segunda seleção: anexa intermediário B sem sobrescrever A.
  const step2 = mergeIntermediatePems(step1, [interB]);
  assert.deepEqual(step2, [interA, interB]);

  // Reseleção de A junto com C deduplica A e preserva ordem [A, B, C].
  const step3 = mergeIntermediatePems(step2, [{ ...interA }, interC, { ...interC }]);
  assert.deepEqual(
    step3.map(file => file.name),
    ['ac-intermediaria-a.pem', 'ac-intermediaria-b.pem', 'ac-intermediaria-c.crt'],
  );

  // Remoção explícita por índice remove apenas o item escolhido.
  const afterRemoveA = step3.filter((_, index) => index !== 0);
  assert.deepEqual(
    afterRemoveA.map(file => file.name),
    ['ac-intermediaria-b.pem', 'ac-intermediaria-c.crt'],
  );

  // Não muta os arrays de entrada.
  assert.equal(step1.length, 1);
  assert.equal(step2.length, 2);
});

test('executeRepresentationFlow valida certificado, intermediários e chave PEM antes de chamar fetch(/challenge)', async () => {
  const { readValidatedPemFile } = await import('../../arkhe-intra/lib/client.ts');

  const validCertPem =
    '-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n-----END CERTIFICATE-----';
  const validInterPem =
    '-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AINTERMEDIATE\n-----END CERTIFICATE-----';
  const validKeyPem =
    '-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIH8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n-----END PRIVATE KEY-----';

  const makePemFile = (name, content, overrides = {}) => ({
    name,
    type: '',
    size: content.length,
    text: async () => content,
    ...overrides,
  });
  const makeDocFile = content => ({
    size: content.length,
    arrayBuffer: async () => new TextEncoder().encode(content).buffer,
  });

  const baseFiles = {
    constitution: makeDocFile('contrato-social-pdf'),
    identity: makeDocFile('documento-identidade-pdf'),
  };

  // Instrumenta globalThis.fetch para comprovar que /challenge nunca é chamado em PEM inválido/vazio.
  const originalFetch = globalThis.fetch;
  const fetchCalls = [];
  globalThis.fetch = async (url, init) => {
    fetchCalls.push({ url: String(url), init });
    if (String(url).endsWith('enterprise/representation/challenge')) {
      return {
        ok: true,
        status: 200,
        headers: { get: () => 'application/json' },
        text: async () => JSON.stringify({ id: 'chal-1', statement: 'declaro-teste' }),
      };
    }
    return {
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      text: async () => JSON.stringify({ id: 'rep-ok-1' }),
    };
  };

  const requestChallengeViaFetch = async payload => {
    const res = await fetch('/api/enterprise/representation/challenge', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    return JSON.parse(await res.text());
  };
  const recordViaFetch = async payload => {
    const res = await fetch('/api/enterprise/representation/record', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    return JSON.parse(await res.text());
  };

  try {
    // (a1) Chave PEM vazia -> falha antes de fetch e nunca chama /challenge.
    await assert.rejects(
      () =>
        executeRepresentationFlow({
          supported: true,
          previewHash: 'hash-1',
          kind: 'ECnpj',
          capacity: 'administrator',
          accepted: true,
          required: ['constitution', 'identity'],
          files: baseFiles,
          certificateFile: makePemFile('icp.pem', validCertPem),
          intermediateFiles: [],
          keyFile: makePemFile('chave.pem', '', { size: 0 }),
          readPem: readValidatedPemFile,
          requestChallenge: requestChallengeViaFetch,
          signStatement: async () => 'sig-never',
          recordRepresentation: recordViaFetch,
        }),
      /vazio/i,
    );
    assert.equal(fetchCalls.length, 0, 'fetch não pode ser chamado para chave PEM vazia');

    // (a2) Chave PEM sem marcadores PRIVATE KEY (ex.: texto arbitrário ou certificado) -> falha antes de fetch.
    await assert.rejects(
      () =>
        executeRepresentationFlow({
          supported: true,
          previewHash: 'hash-1',
          kind: 'ECnpj',
          capacity: 'administrator',
          accepted: true,
          required: ['constitution', 'identity'],
          files: baseFiles,
          certificateFile: makePemFile('icp.pem', validCertPem),
          intermediateFiles: [],
          keyFile: makePemFile('chave.pem', validCertPem),
          readPem: readValidatedPemFile,
          requestChallenge: requestChallengeViaFetch,
          signStatement: async () => 'sig-never',
          recordRepresentation: recordViaFetch,
        }),
      /BEGIN PRIVATE KEY/,
    );
    assert.equal(fetchCalls.length, 0, 'fetch não pode ser chamado para chave PEM sem marcadores PKCS#8');

    // (a3) Chave com extensão/MIME inválido (.pdf / application/pdf) -> falha antes de fetch.
    await assert.rejects(
      () =>
        validatePrivateKeyPemFile(
          makePemFile('chave.pdf', validKeyPem, { type: 'application/pdf' }),
          { readPem: readValidatedPemFile },
        ),
      /\.pem válido/i,
    );

    // (a4) Chave excedendo 2 KiB -> rejeita via readValidatedPemFile sem chamar text().
    let oversizedKeyRead = false;
    await assert.rejects(
      () =>
        validatePrivateKeyPemFile(
          makePemFile('grande.pem', validKeyPem, {
            size: MAX_REPRESENTATION_KEY_PEM_BYTES + 1,
            text: async () => {
              oversizedKeyRead = true;
              return validKeyPem;
            },
          }),
          { readPem: readValidatedPemFile },
        ),
      /2 KiB/i,
    );
    assert.equal(oversizedKeyRead, false, 'chave > 2 KiB não deve chamar file.text()');

    // (a5) Certificado sem -----END CERTIFICATE----- ou tipo inválido -> falha antes de fetch.
    await assert.rejects(
      () =>
        executeRepresentationFlow({
          supported: true,
          previewHash: 'hash-1',
          kind: 'ECnpj',
          capacity: 'administrator',
          accepted: true,
          required: ['constitution', 'identity'],
          files: baseFiles,
          certificateFile: makePemFile('icp.pem', '-----BEGIN CERTIFICATE-----\nTRUNCADO'),
          intermediateFiles: [],
          keyFile: makePemFile('chave.pem', validKeyPem),
          readPem: readValidatedPemFile,
          requestChallenge: requestChallengeViaFetch,
          signStatement: async () => 'sig-never',
          recordRepresentation: recordViaFetch,
        }),
      /formato PEM válido/i,
    );
    assert.equal(fetchCalls.length, 0, 'fetch não pode ser chamado para certificado PEM truncado');

    await assert.rejects(
      () =>
        validateCertificatePemFile(
          makePemFile('cert.png', validCertPem, { type: 'image/png' }),
          { readPem: readValidatedPemFile },
        ),
      /\.pem, \.crt ou \.cer/i,
    );

    await assert.rejects(
      () =>
        validateCertificatePemFile(
          makePemFile('gigante.pem', validCertPem, {
            size: MAX_REPRESENTATION_CERT_PEM_BYTES + 1,
          }),
          { readPem: readValidatedPemFile },
        ),
      /64 KiB/i,
    );

    // (a6) Certificado intermediário inválido -> falha antes de fetch.
    await assert.rejects(
      () =>
        validateRepresentationPemInputs({
          certificateFile: makePemFile('icp.pem', validCertPem),
          intermediateFiles: [makePemFile('inter-bad.pem', 'NAO-E-PEM')],
          keyFile: makePemFile('chave.pem', validKeyPem),
          readPem: readValidatedPemFile,
        }),
      /intermediário/i,
    );
    assert.equal(fetchCalls.length, 0, 'fetch não pode ser chamado quando intermediário é inválido');

    // (a7) Fluxo completo válido: lê chave uma única vez ANTES de /challenge e conclui /record.
    let keyTextReads = 0;
    const result = await executeRepresentationFlow({
      supported: true,
      previewHash: 'hash-1',
      kind: 'ECnpj',
      capacity: 'administrator',
      accepted: true,
      required: ['constitution', 'identity'],
      files: baseFiles,
      certificateFile: makePemFile('icp.pem', validCertPem),
      intermediateFiles: [makePemFile('inter-a.pem', validInterPem)],
      keyFile: makePemFile('chave.pem', validKeyPem, {
        text: async () => {
          keyTextReads += 1;
          assert.equal(fetchCalls.length, 0, 'leitura da chave PEM deve ocorrer antes do challenge');
          return validKeyPem;
        },
      }),
      readPem: readValidatedPemFile,
      requestChallenge: requestChallengeViaFetch,
      signStatement: async (pem, statement) => {
        assert.equal(pem, validKeyPem);
        assert.equal(statement, 'declaro-teste');
        return 'assinatura-ed25519-base64';
      },
      recordRepresentation: recordViaFetch,
    });
    assert.equal(result.id, 'rep-ok-1');
    assert.equal(keyTextReads, 1, 'chave PEM deve ser lida uma única vez na pré-validação');
    assert.deepEqual(
      fetchCalls.map(call => call.url),
      ['/api/enterprise/representation/challenge', '/api/enterprise/representation/record'],
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('RepresentationDeclaration conecta validação PEM pré-challenge via readValidatedPemFile e append deduplicado de intermediários', () => {
  const source = readFileSync(join(root, 'components/enterprise-representation.tsx'), 'utf8');

  assert.match(
    source,
    /import\s*\{[^}]*\breadValidatedPemFile\b[^}]*\}\s*from\s*['"]@intra\/lib\/client['"]/,
    'enterprise-representation.tsx deve importar readValidatedPemFile de @intra/lib/client',
  );
  assert.match(
    source,
    /executeRepresentationFlow\s*\(\s*\{[\s\S]*?readPem:\s*readValidatedPemFile/,
    'enterprise-representation.tsx deve delegar record() para executeRepresentationFlow com readPem: readValidatedPemFile',
  );
  assert.equal(
    /\bawait\s+key\.text\s*\(\s*\)/.test(source),
    false,
    'enterprise-representation.tsx não pode manter leitura tardia inline await key.text()',
  );
  assert.equal(
    source.includes('key.size > 16384'),
    false,
    'enterprise-representation.tsx não pode manter guarda tardia key.size > 16384 pós-challenge',
  );
  assert.equal(
    /onSelect=\{\s*selected\s*=>\s*setIntermediateFiles\(\s*selected\s*\)\s*\}/.test(source),
    false,
    'enterprise-representation.tsx não pode sobrescrever intermediateFiles diretamente com setIntermediateFiles(selected)',
  );
  assert.match(
    source,
    /id="ent-cert-intermediates"[\s\S]*?multiple[\s\S]*?onSelect=\{\s*selected\s*=>\s*setIntermediateFiles\(\s*current\s*=>\s*mergeIntermediatePems\(\s*current,\s*selected\s*\)\s*\)\s*\}/,
    'input de certificados intermediários deve acumular e deduplicar seleções via mergeIntermediatePems',
  );
  assert.match(
    source,
    /event\.target\.value\s*=\s*''/,
    'AttachmentField deve limpar event.target.value para permitir reseleção',
  );
  assert.match(
    source,
    /role="alert"[\s\S]*?\{error\}/,
    'RepresentationDeclaration deve exibir erros de pré-validação em alerta acessível role="alert"',
  );
});

test('test_enterprise_onboarding_disables_inputs_while_busy', () => {
  const onboardingSrc = readFileSync(join(root, 'components/enterprise-onboarding.tsx'), 'utf8');

  const step1Start = onboardingSrc.indexOf('{step === 1 ?');
  const step2Start = onboardingSrc.indexOf('{step === 2 || step === 5 ?');
  const step3Start = onboardingSrc.indexOf('{step === 3 ?');
  const step4Start = onboardingSrc.indexOf('{step === 4 ?');
  assert.ok(
    step1Start !== -1 && step2Start > step1Start && step3Start > step2Start && step4Start > step3Start,
    'Etapas 1, 4 e 5 devem existir em components/enterprise-onboarding.tsx',
  );

  const step1Src = onboardingSrc.slice(step1Start, step2Start);
  const step5Src = onboardingSrc.slice(step2Start, step3Start);
  const step4Src = onboardingSrc.slice(step4Start);

  // Etapa 1: botão de sugestão e radios de setor devem respeitar disabled={busy}
  assert.match(
    step1Src,
    /<button[^<]*disabled=\{busy\}[^<]*>Usar sugestão:\s*\{suggestion\.name\}<\/button>/,
    'Etapa 1 deve aplicar disabled={busy} no botão "Usar sugestão"',
  );
  assert.match(
    step1Src,
    /<input[^<]*type="radio"[^<]*name="sector"[^<]*disabled=\{busy\}[^<]*\/>/,
    'Etapa 1 deve aplicar disabled={busy} nos inputs radio de setor',
  );

  // Etapa 4: checkboxes de integrações devem respeitar disabled={busy}
  assert.match(
    step4Src,
    /<input[^<]*type="checkbox"[^<]*checked=\{integrations\.includes\(item\.id\)\}[^<]*disabled=\{busy\}[^<]*\/>/,
    'Etapa 4 deve aplicar disabled={busy} nos checkboxes de integrações',
  );

  // Etapa 5: checkbox de confirmação final deve respeitar disabled={busy}
  assert.match(
    step5Src,
    /<input[^<]*type="checkbox"[^<]*checked=\{confirmed\}[^<]*disabled=\{busy\}[^<]*\/>/,
    'Etapa 5 deve aplicar disabled={busy} no checkbox de confirmação final',
  );
});

test('perfis disables department fieldset while saving', () => {
  const perfisSource = readFileSync(join(root, 'app/perfis/page.tsx'), 'utf8');

  assert.equal(
    perfisSource.includes('<fieldset className="ent-fieldset">'),
    false,
    'app/perfis/page.tsx não deve renderizar <fieldset className="ent-fieldset"> sem disabled={saving}',
  );
  assert.match(
    perfisSource,
    /<fieldset\b[^>]*\bclassName="ent-fieldset"[^>]*\bdisabled=\{saving\}[^>]*>/,
    'app/perfis/page.tsx deve aplicar disabled={saving} em <fieldset className="ent-fieldset">',
  );
});

test('validatePemChainDraft e bloco .ent-pem-* cumprem contrato anti-slop (sem travessão, font-size >= 13px e grade de 4px)', () => {
  const invalidDraft = validatePemChainDraft({
    leaf: { name: 'invalido.pem', sizeBytes: 12, pem: 'NAO-E-UM-PEM' },
    intermediates: [],
  });
  assert.equal(invalidDraft.status, 'invalid');
  assert.ok(
    invalidDraft.statusLabel.includes('Cadeia PEM inválida'),
    'statusLabel inválido deve preservar "Cadeia PEM inválida" para compatibilidade com E2E',
  );
  assert.equal(
    invalidDraft.statusLabel.includes('\u2014'),
    false,
    'statusLabel inválido não pode conter travessão Unicode em_dash (SLOP-I26)',
  );

  const a11yCss = readFileSync(join(root, 'app/enterprise-a11y.css'), 'utf8');
  const pemBlockMatches = [...a11yCss.matchAll(/\.ent-pem-[^{]*\{([^}]*)\}/g)];
  assert.ok(pemBlockMatches.length > 0, 'enterprise-a11y.css deve definir regras .ent-pem-*');

  for (const match of pemBlockMatches) {
    const ruleText = match[0];
    const body = match[1];

    for (const fontMatch of body.matchAll(/font-size\s*:\s*(\d+(?:\.\d+)?)px\b/g)) {
      const sizePx = Number(fontMatch[1]);
      assert.ok(
        sizePx >= 13,
        `Regra ${ruleText.split('{')[0].trim()} usa micro-texto font-size: ${sizePx}px (< 13px)`,
      );
    }

    for (const spacingMatch of body.matchAll(
      /(?:padding(?:-(?:top|right|bottom|left))?|margin(?:-(?:top|right|bottom|left))?|(?:row-|column-)?gap)\s*:\s*([^;]+);/g,
    )) {
      const value = spacingMatch[1];
      for (const pxMatch of value.matchAll(/(\d+(?:\.\d+)?)px\b/g)) {
        const px = Number(pxMatch[1]);
        assert.equal(
          px % 4,
          0,
          `Regra ${ruleText.split('{')[0].trim()} usa espaçamento fora da grade de 4px: ${spacingMatch[0].trim()}`,
        );
      }
    }
  }
});

test('resolveEvidenceDialogViewState cobre transições loading, error, refetching e ready', () => {
  // Carregamento inicial (pendente, buscando ou aguardando).
  assert.equal(
    resolveEvidenceDialogViewState({ isPending: true, isFetching: true, isError: false }),
    'loading',
  );
  assert.equal(
    resolveEvidenceDialogViewState({ isPending: true, isFetching: false, isError: false }),
    'loading',
  );

  // Falha estabilizada (isError && !isFetching).
  assert.equal(
    resolveEvidenceDialogViewState({ isPending: false, isFetching: false, isError: true }),
    'error',
  );

  // Nova tentativa (refetch) a partir de erro ou de dados carregados exibe loading.
  assert.equal(
    resolveEvidenceDialogViewState({ isPending: false, isFetching: true, isError: true }),
    'loading',
  );
  assert.equal(
    resolveEvidenceDialogViewState({ isPending: false, isFetching: true, isError: false }),
    'loading',
  );

  // Dados prontos e sem revalidação em curso.
  assert.equal(
    resolveEvidenceDialogViewState({ isPending: false, isFetching: false, isError: false }),
    'ready',
  );
});

test('Arkhe Enterprise EvidenceDialog exposes inline retry action and loading state on refetch', () => {
  const dashboardSource = readFileSync(join(root, 'components/enterprise-dashboard.tsx'), 'utf8');
  assert.match(
    dashboardSource,
    /export\s*\{[\s\S]*resolveEvidenceDialogViewState[\s\S]*\}/,
    'enterprise-dashboard.tsx must re-export resolveEvidenceDialogViewState',
  );

  const dialogSection = dashboardSource.slice(
    dashboardSource.indexOf('function EvidenceDialog'),
    dashboardSource.indexOf('export function EnterpriseDashboard'),
  );

  // Ternário legado deve ter sido removido (delete first, then add).
  assert.equal(
    dialogSection.includes('query.isPending ?'),
    false,
    'EvidenceDialog must remove legacy query.isPending ternary',
  );
  assert.equal(
    dialogSection.includes('query.isError ?'),
    false,
    'EvidenceDialog must remove legacy query.isError ternary',
  );

  // Contrato puro de exibição conectado ao EvidenceDialog.
  assert.match(
    dialogSection,
    /resolveEvidenceDialogViewState\(query\)/,
    'EvidenceDialog must derive viewState via resolveEvidenceDialogViewState(query)',
  );
  assert.match(
    dialogSection,
    /viewState === 'loading'\s*\?\s*\(\s*<p role="status">Verificando evidências…<\/p>/,
    'EvidenceDialog must render accessible loading status for both initial load and refetch',
  );
  assert.match(
    dialogSection,
    /viewState === 'error'\s*\?\s*\(\s*<div role="alert" className="ent-alert">/,
    'EvidenceDialog must render an accessible role="alert" container in the error branch',
  );
  assert.match(
    dialogSection,
    /<button[\s\S]*?type="button"[\s\S]*?className="ent-button secondary"[\s\S]*?disabled=\{query\.isFetching\}[\s\S]*?onClick=\{\(\) => void query\.refetch\(\)\}[\s\S]*?>\s*Tentar novamente\s*<\/button>/,
    'EvidenceDialog error branch must expose inline "Tentar novamente" button bound to query.refetch() and disabled={query.isFetching}',
  );
  assert.match(
    dialogSection,
    /onCancel=\{close\}/,
    'EvidenceDialog must preserve onCancel={close} accessibility behavior',
  );

  // Simulação de consumidor: falha -> refetch (loading) -> sucesso (ready).
  const states = [
    { isPending: true, isFetching: true, isError: false },
    { isPending: false, isFetching: false, isError: true },
    { isPending: false, isFetching: true, isError: true },
    { isPending: false, isFetching: false, isError: false },
  ];
  assert.deepEqual(
    states.map(state => resolveEvidenceDialogViewState(state)),
    ['loading', 'error', 'loading', 'ready'],
  );
});

function collectSourceFiles(dir) {
  const results = [];
  if (!existsSync(dir)) return results;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectSourceFiles(fullPath));
    } else if (/\.(tsx|jsx|html)$/i.test(entry.name)) {
      results.push(fullPath);
    }
  }
  return results;
}

function findGenericElementsWithProhibitedAriaLabel(source) {
  const violations = [];
  const tagPattern = /<(div|span)(?=[\s>/])/g;
  let match;
  while ((match = tagPattern.exec(source)) !== null) {
    const start = match.index;
    let i = start + match[0].length;
    let braceDepth = 0;
    let quote = null;
    while (i < source.length) {
      const ch = source[i];
      if (quote) {
        if (ch === '\\') {
          i += 2;
          continue;
        }
        if (ch === quote) quote = null;
      } else if (ch === '"' || ch === "'" || ch === '`') {
        quote = ch;
      } else if (ch === '{') {
        braceDepth += 1;
      } else if (ch === '}') {
        braceDepth = Math.max(0, braceDepth - 1);
      } else if (ch === '>' && braceDepth === 0) {
        break;
      }
      i += 1;
    }
    const openTag = source.slice(start, i + 1);
    const hasAriaName = /\baria-label(?:ledby)?\s*=/.test(openTag);
    const hasExplicitRole = /\brole\s*=/.test(openTag);
    if (hasAriaName && !hasExplicitRole) {
      const line = source.slice(0, start).split('\n').length;
      violations.push({ line, tag: match[1], openTag: openTag.replace(/\s+/g, ' ').trim() });
    }
  }
  return violations;
}

test('no generic <div>/<span> with aria-label or aria-labelledby without explicit role', () => {
  const files = [
    ...collectSourceFiles(join(root, 'app')),
    ...collectSourceFiles(join(root, 'components')),
  ];
  assert.ok(files.length > 0, 'Deve localizar arquivos TSX/JSX em app/ e components/');

  const violations = [];
  for (const filePath of files) {
    const content = readFileSync(filePath, 'utf8');
    const relPath = filePath.slice(root.length + 1);
    for (const hit of findGenericElementsWithProhibitedAriaLabel(content)) {
      violations.push(`${relPath}:${hit.line} — ${hit.openTag}`);
    }
  }

  assert.deepEqual(
    violations,
    [],
    `WCAG 2.2 SC 4.1.2 / WAI-ARIA 1.2 (#generic) aria-prohibited-attr: elementos <div>/<span> sem role explícito não podem usar aria-label/aria-labelledby:\n${violations.join('\n')}`,
  );
});

test('EnterpriseProvider: logout fail-closed via useLogoutAction e retry travado com isFetching', () => {
  const ctxSrc = readFileSync(join(root, 'components/enterprise-context.tsx'), 'utf8');

  assert.match(
    ctxSrc,
    /import\s*\{[^}]*\buseLogoutAction\b[^}]*\}\s*from\s*['"]@arkhe\/ui['"]/,
    'components/enterprise-context.tsx deve importar useLogoutAction de @arkhe/ui',
  );
  assert.doesNotMatch(
    ctxSrc,
    /\[\s*logoutBusy\s*,\s*setLogoutBusy\s*\]\s*=\s*useState/,
    'components/enterprise-context.tsx não deve duplicar estado local logoutBusy',
  );
  assert.doesNotMatch(
    ctxSrc,
    /\[\s*logoutError\s*,\s*setLogoutError\s*\]\s*=\s*useState/,
    'components/enterprise-context.tsx não deve duplicar estado local logoutError',
  );
  assert.match(
    ctxSrc,
    /const\s*\{[^}]*\blogoutBusy\b[^}]*\blogoutError\b[^}]*\bhandleLogout\b[^}]*\}\s*=\s*useLogoutAction\(\s*\{[\s\S]*?onLogout:\s*async\s*\(\)\s*=>\s*\{[\s\S]*?await\s+api\(\s*'logout'\s*,\s*\{\}\s*\)[\s\S]*?clearOnboardingDraft\(\)[\s\S]*?queryClient\.clear\(\)[\s\S]*?window\.location\.href\s*=/,
    'components/enterprise-context.tsx deve delegar logout fail-closed para useLogoutAction de @arkhe/ui',
  );
  assert.match(
    ctxSrc,
    /<button[\s\S]*?type="button"[\s\S]*?aria-label="Sair da conta"[\s\S]*?disabled=\{logoutBusy\}[\s\S]*?aria-busy=\{logoutBusy \|\| undefined\}[\s\S]*?onClick=\{\(\)\s*=>\s*void\s+handleLogout\(\)\}/,
    'botão Sair da conta em components/enterprise-context.tsx deve expor type="button", disabled={logoutBusy}, aria-busy={logoutBusy || undefined} e chamar handleLogout()',
  );
  assert.match(
    ctxSrc,
    /if\s*\(\s*enterpriseQuery\.isError\s*\)[\s\S]*?<button[\s\S]*?type="button"[\s\S]*?className="ent-button secondary"[\s\S]*?disabled=\{enterpriseQuery\.isFetching\}[\s\S]*?onClick=\{\(\)\s*=>\s*void\s+enterpriseQuery\.refetch\(\)\}[\s\S]*?>\s*\{enterpriseQuery\.isFetching\s*\?\s*'Tentando novamente…'\s*:\s*'Tentar novamente'\}\s*<\/button>/,
    'botão Tentar novamente no erro do portal em components/enterprise-context.tsx deve declarar type="button", disabled={enterpriseQuery.isFetching} e label condicional "Tentando novamente…"',
  );
});

test('test_enterprise_evidence_dialog_exposes_copy_actions_for_digest_and_json', () => {
  // Serialização determinística com ordenação de chaves em objetos aninhados e arrays preservados.
  const payloadA = {
    verdict: 'PASS',
    integrity: 'OK',
    meta: { z: 2, a: 1 },
    checks: [{ b: true, a: false }, 'local'],
  };
  const payloadB = {
    checks: [{ a: false, b: true }, 'local'],
    meta: { a: 1, z: 2 },
    integrity: 'OK',
    verdict: 'PASS',
  };
  const formattedA = formatEvidenceJson(payloadA);
  const formattedB = formatEvidenceJson(payloadB);
  assert.equal(formattedA, formattedB, 'formatEvidenceJson deve produzir saída determinística independente da ordem das chaves');
  assert.equal(
    formattedA,
    JSON.stringify(
      {
        checks: [{ a: false, b: true }, 'local'],
        integrity: 'OK',
        meta: { a: 1, z: 2 },
        verdict: 'PASS',
      },
      null,
      2,
    ),
  );

  // Referências compartilhadas não circulares devem serializar normalmente.
  const shared = { b: 2, a: 1 };
  assert.equal(
    formatEvidenceJson({ second: shared, first: shared }),
    JSON.stringify({ first: { a: 1, b: 2 }, second: { a: 1, b: 2 } }, null, 2),
  );

  // Fail-closed: dados indisponíveis ou não serializáveis retornam null (nunca texto vazio enganoso).
  assert.equal(formatEvidenceJson(undefined), null);
  assert.equal(formatEvidenceJson(null), null);
  assert.equal(formatEvidenceJson(() => {}), null);
  const circular = { verdict: 'PASS' };
  circular.self = circular;
  assert.equal(formatEvidenceJson(circular), null);

  // Verifica reutilização canônica de @intra/components/copy-button e contratos no EvidenceDialog.
  const dashboardSource = readFileSync(join(root, 'components/enterprise-dashboard.tsx'), 'utf8');
  assert.match(
    dashboardSource,
    /import\s*\{[^}]*\bCopyButton\b[^}]*\}\s*from\s*['"]@intra\/components\/copy-button['"]/,
    'enterprise-dashboard.tsx deve importar CopyButton de @intra/components/copy-button',
  );
  assert.match(
    dashboardSource,
    /export\s*\{[\s\S]*\bformatEvidenceJson\b[\s\S]*\}/,
    'enterprise-dashboard.tsx deve re-exportar formatEvidenceJson',
  );

  const dialogSection = dashboardSource.slice(
    dashboardSource.indexOf('function EvidenceDialog'),
    dashboardSource.indexOf('export function EnterpriseDashboard'),
  );

  const copyButtons = dialogSection.match(/<CopyButton\b[\s\S]*?\/>/g) ?? [];
  assert.equal(
    copyButtons.length,
    2,
    'EvidenceDialog deve expor exatamente 2 CopyButtons (digest do documento e JSON técnico)',
  );

  // Botão 1: Digest do documento ao lado do bloco DIGEST DO DOCUMENTO.
  assert.match(
    dialogSection,
    /DIGEST DO DOCUMENTO[\s\S]*?<CopyButton[\s\S]*?label="Copiar digest"[\s\S]*?copiedLabel="Digest copiado"[\s\S]*?className="ent-button secondary"[\s\S]*?onCopyError=/,
    'EvidenceDialog deve expor CopyButton para document.digest com rótulos pt-BR, className="ent-button secondary" e onCopyError',
  );

  // Botão 2: JSON técnico dentro de <details> vinculado a formatEvidenceJson(query.data).
  assert.match(
    dialogSection,
    /formatEvidenceJson\(query\.data\)/,
    'EvidenceDialog deve formatar o JSON técnico via formatEvidenceJson(query.data)',
  );
  assert.match(
    dialogSection,
    /<details>[\s\S]*?Resultado técnico JSON[\s\S]*?<CopyButton[\s\S]*?label="Copiar JSON"[\s\S]*?copiedLabel="JSON copiado"[\s\S]*?className="ent-button secondary"[\s\S]*?disabled=\{evidenceJson === null\}[\s\S]*?onCopyError=[\s\S]*?<\/details>/,
    'EvidenceDialog deve expor CopyButton para JSON técnico dentro de <details> com rótulos pt-BR, guarda fail-closed e onCopyError',
  );

  // Erro de clipboard fail-closed anunciado em role="alert".
  assert.match(
    dialogSection,
    /copyError[\s\S]*?role="alert"[\s\S]*?\{copyError\}/,
    'EvidenceDialog deve exibir erro de cópia fail-closed em elemento role="alert"',
  );
});

test('test_enterprise_evidence_dialog_exposes_digest_copy', async () => {
  const dashboardSrc = readFileSync(join(root, 'components/enterprise-dashboard.tsx'), 'utf8');
  const dialogSection = dashboardSrc.slice(
    dashboardSrc.indexOf('function EvidenceDialog'),
    dashboardSrc.indexOf('export function EnterpriseDashboard'),
  );

  // 1. Reutiliza CopyButton canônico de @intra/components/copy-button sem duplicar navigator.clipboard.
  assert.match(
    dashboardSrc,
    /import\s*\{[^}]*\bCopyButton\b[^}]*\}\s*from\s*['"]@intra\/components\/copy-button['"]/,
    'enterprise-dashboard.tsx deve importar CopyButton de @intra/components/copy-button',
  );
  assert.equal(
    dialogSection.includes('navigator.clipboard'),
    false,
    'EvidenceDialog deve delegar cópia para CopyButton sem chamar navigator.clipboard diretamente',
  );

  // 2. Expõe CopyButton para digest do documento (derivado de document.digest) e JSON técnico com rótulos e anúncios em pt-BR.
  const copyButtonMatches = dialogSection.match(/<CopyButton\b/g) ?? [];
  assert.equal(
    copyButtonMatches.length,
    2,
    'EvidenceDialog deve renderizar exatamente dois CopyButtons (digest do documento e JSON técnico)',
  );
  assert.match(
    dialogSection,
    /const digestValue = typeof document\.digest === 'string' \? document\.digest\.trim\(\) : '';[\s\S]*?<CopyButton[\s\S]*?value=\{digestValue\}[\s\S]*?\/>/,
    'EvidenceDialog deve vincular CopyButton do digest a digestValue derivado de document.digest',
  );
  assert.match(
    dialogSection,
    /<CopyButton[\s\S]*?label="Copiar digest"[\s\S]*?ariaLabel="Copiar digest do documento"[\s\S]*?copiedAnnouncement="Digest do documento copiado para a área de transferência\."[\s\S]*?failedAnnouncement="Não foi possível copiar o digest do documento\."[\s\S]*?className="ent-button secondary"[\s\S]*?\/>/,
    'CopyButton do digest em EvidenceDialog deve declarar rótulo, ariaLabel, anúncios em pt-BR e classe ent-button secondary',
  );

  // 3. Mantém o JSON acessível via Baixar pacote JSON e seleção manual no <pre> com serialização determinística.
  assert.match(
    dialogSection,
    /<pre aria-label="Resultado da verificação">\{evidenceJson\}<\/pre>/,
    'EvidenceDialog deve preservar o bloco <pre> com o JSON determinístico da verificação',
  );
  assert.match(
    dialogSection,
    /Baixar pacote JSON/,
    'EvidenceDialog deve preservar o botão Baixar pacote JSON',
  );

  // 4. Garante que a classe .sr-only exista em enterprise-a11y.css para a região role="status" do CopyButton.
  const a11yCss = readFileSync(join(root, 'app/enterprise-a11y.css'), 'utf8');
  assert.match(
    a11yCss,
    /\.sr-only\s*\{/,
    'enterprise-a11y.css deve definir .sr-only para manter a região live do CopyButton oculta visualmente',
  );

  // 5. Verificação funcional do mecanismo subjacente copyTextToClipboard com digest e falha fechada.
  const { copyTextToClipboard } = await import('../../arkhe-intra/lib/client.ts');
  const sampleDigest = 'blake3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
  let written = null;
  const okCopy = await copyTextToClipboard(sampleDigest, {
    writeText: async text => {
      written = text;
    },
  });
  assert.equal(okCopy.ok, true);
  assert.equal(written, sampleDigest);

  const failedCopy = await copyTextToClipboard(sampleDigest, {
    writeText: async () => {
      throw new Error('ClipboardDenied');
    },
  });
  assert.equal(failedCopy.ok, false);
});

test('resolveEnterpriseDashboardViewState cobre transições loading, error, empty e ready', () => {
  const transitions = [
    { isPending: true, isError: false, isFetching: true, data: undefined },
    { isPending: false, isError: true, isFetching: false, data: undefined },
    { isPending: false, isError: true, isFetching: true, data: undefined },
    { isPending: false, isError: false, isFetching: false, data: { documents: [] } },
    { isPending: false, isError: false, isFetching: false, data: { documents: [{ id: 'doc-1' }] } },
  ];
  assert.deepEqual(
    transitions.map(state => resolveEnterpriseDashboardViewState(state)),
    ['loading', 'error', 'error', 'empty', 'ready'],
  );
});

test('EnterpriseDashboard conecta resolveEnterpriseDashboardViewState, trava retry com isFetching e nunca exibe empty state em erro', () => {
  const dashboardSource = readFileSync(join(root, 'components/enterprise-dashboard.tsx'), 'utf8');
  assert.match(
    dashboardSource,
    /export\s*\{[\s\S]*resolveEnterpriseDashboardViewState[\s\S]*\}/,
    'enterprise-dashboard.tsx deve reexportar resolveEnterpriseDashboardViewState',
  );
  assert.match(
    dashboardSource,
    /export\s*\{[\s\S]*ENTERPRISE_DASHBOARD_ERROR_FALLBACK[\s\S]*\}/,
    'enterprise-dashboard.tsx deve reexportar ENTERPRISE_DASHBOARD_ERROR_FALLBACK',
  );

  const dashboardSection = dashboardSource.slice(
    dashboardSource.indexOf('export function EnterpriseDashboard'),
  );

  // Ternários legados e acesso direto a dashboard.error.message devem ter sido removidos.
  assert.equal(
    dashboardSection.includes('{dashboard.error.message}'),
    false,
    'EnterpriseDashboard não pode renderizar {dashboard.error.message} sem fallback seguro',
  );
  assert.equal(
    dashboardSection.includes(": 'Consultando…'"),
    false,
    'EnterpriseDashboard não pode manter ternários soltos caindo em "Consultando…"',
  );
  assert.equal(
    dashboardSection.includes('dashboard.isPending ?'),
    false,
    'EnterpriseDashboard deve substituir dashboard.isPending ? por resolveEnterpriseDashboardViewState(dashboard)',
  );

  // Máquina de estados fechada e mensagem segura com fallback.
  assert.match(
    dashboardSection,
    /resolveEnterpriseDashboardViewState\(dashboard\)/,
    'EnterpriseDashboard deve derivar viewState via resolveEnterpriseDashboardViewState(dashboard)',
  );
  assert.match(
    dashboardSection,
    /formatEnterpriseError\(dashboard\.error,\s*ENTERPRISE_DASHBOARD_ERROR_FALLBACK\)/,
    'EnterpriseDashboard deve formatar erros via formatEnterpriseError com ENTERPRISE_DASHBOARD_ERROR_FALLBACK',
  );

  // Alerta de erro e botão de retry desabilitado durante refetch com rótulo condicional.
  assert.match(
    dashboardSection,
    /\{dashboard\.isError\s*\?\s*\(\s*<div className="ent-alert" role="alert">[\s\S]*?<button[\s\S]*?type="button"[\s\S]*?disabled=\{dashboard\.isFetching\}[\s\S]*?onClick=\{\(\)\s*=>\s*void\s+dashboard\.refetch\(\)\}[\s\S]*?>\s*\{dashboard\.isFetching\s*\?\s*'Tentando novamente…'\s*:\s*'Tentar novamente'\}\s*<\/button>/,
    'Banner de erro em EnterpriseDashboard deve expor disabled={dashboard.isFetching} e rótulo "Tentando novamente…"',
  );

  // Badges de integridade e Rekor exibem "Indisponível" em erro em vez de "Consultando…".
  assert.match(
    dashboardSection,
    /auditIntegrityLabel[\s\S]*?viewState === 'loading'[\s\S]*?'Consultando…'[\s\S]*?viewState === 'error'[\s\S]*?'Indisponível'/,
    'Badge de integridade deve exibir "Indisponível" quando viewState === "error"',
  );
  assert.match(
    dashboardSection,
    /rekorLabel[\s\S]*?viewState === 'loading'[\s\S]*?'Consultando…'[\s\S]*?viewState === 'error'[\s\S]*?'Indisponível'/,
    'Badge de Rekor deve exibir "Indisponível" quando viewState === "error"',
  );

  // Seção Registros recentes: erro explícito separado de empty state de primeiro uso.
  assert.match(
    dashboardSection,
    /viewState === 'loading'\s*\?\s*\(\s*<p role="status">Carregando registros…<\/p>/,
    'Registros recentes deve exibir "Carregando registros…" quando viewState === "loading"',
  );
  assert.match(
    dashboardSection,
    /viewState === 'error'\s*\?\s*\(\s*<div className="ent-empty">[\s\S]*?Não foi possível carregar os registros[\s\S]*?disabled=\{dashboard\.isFetching\}[\s\S]*?'Tentando novamente…'/,
    'Registros recentes deve exibir estado explícito de falha com retry quando viewState === "error"',
  );
  assert.match(
    dashboardSection,
    /viewState === 'empty'\s*\?\s*\(\s*<div className="ent-empty">[\s\S]*?O primeiro registro começa aqui/,
    'Empty state "O primeiro registro começa aqui" só pode renderizar quando viewState === "empty"',
  );
  const errorBranchIdx = dashboardSection.indexOf("viewState === 'error' ?");
  const emptyBranchIdx = dashboardSection.indexOf("viewState === 'empty' ?");
  const firstRecordCopyIdx = dashboardSection.indexOf('O primeiro registro começa aqui');
  assert.ok(
    errorBranchIdx !== -1 && emptyBranchIdx > errorBranchIdx && firstRecordCopyIdx > emptyBranchIdx,
    'Em isError, o ramo de erro deve preceder e isolar o ramo viewState === "empty" ("O primeiro registro começa aqui")',
  );
});

test('perfis sincroniza termo de busca com URL (?q=) via parseProfilesSearchQuery e buildProfilesSearchHref', () => {
  // 1. parseProfilesSearchQuery: ausente, whitespace, normalizado e limite de 120 chars.
  assert.equal(parseProfilesSearchQuery(new URLSearchParams('')), '');
  assert.equal(parseProfilesSearchQuery(new URLSearchParams('tab=catalogo')), '');
  assert.equal(parseProfilesSearchQuery(new URLSearchParams('q=   ')), '');
  assert.equal(parseProfilesSearchQuery(new URLSearchParams('q=%20%20Sa%C3%BAde%20%20')), 'Saúde');
  const exact120 = 'a'.repeat(120);
  assert.equal(parseProfilesSearchQuery(new URLSearchParams(`q=${exact120}`)), exact120);
  const over120 = `${'b'.repeat(120)}extra-caracteres`;
  assert.equal(parseProfilesSearchQuery(new URLSearchParams(`q=${over120}`)).length, 120);
  assert.equal(parseProfilesSearchQuery(new URLSearchParams(`q=${over120}`)), 'b'.repeat(120));

  // 2. buildProfilesSearchHref: preserva outros params, define/remove q, sem '?' pendurado e sem mutar entrada.
  const originalParams = new URLSearchParams('tab=catalogo&origem=menu');
  assert.equal(
    buildProfilesSearchHref('/perfis', originalParams, '  saúde  '),
    '/perfis?tab=catalogo&origem=menu&q=sa%C3%BAde',
  );
  assert.equal(
    originalParams.toString(),
    'tab=catalogo&origem=menu',
    'buildProfilesSearchHref não deve mutar currentSearchParams',
  );

  // Limpar busca preserva outros parâmetros e remove apenas q.
  const withQueryAndOther = new URLSearchParams('tab=catalogo&q=saude');
  assert.equal(
    buildProfilesSearchHref('/perfis', withQueryAndOther, ''),
    '/perfis?tab=catalogo',
  );
  assert.equal(
    buildProfilesSearchHref('/perfis', withQueryAndOther, '   '),
    '/perfis?tab=catalogo',
  );

  // Quando q era o único parâmetro, remover q não deixa '?' pendurado.
  const onlyQuery = new URLSearchParams('q=saude');
  assert.equal(buildProfilesSearchHref('/perfis', onlyQuery, ''), '/perfis');
  assert.equal(buildProfilesSearchHref('/perfis', onlyQuery, '   '), '/perfis');

  // Termos acima de 120 chars são truncados deterministicamente na URL.
  const truncatedHref = buildProfilesSearchHref('/perfis', new URLSearchParams(), over120);
  assert.equal(truncatedHref, `/perfis?q=${'b'.repeat(120)}`);

  // 3. Verificação do consumidor em apps/arkhe-enterprise/app/perfis/page.tsx (falha ao deletar o controle).
  const perfisSource = readFileSync(join(root, 'app/perfis/page.tsx'), 'utf8');
  assert.equal(
    /const\s*\[\s*query\s*,\s*setQuery\s*\]\s*=\s*useState\(\s*''\s*\)/.test(perfisSource),
    false,
    'app/perfis/page.tsx deve remover o useState(\'\') isolado para query',
  );
  assert.match(
    perfisSource,
    /import\s*\{[^}]*\busePathname\b[^}]*\buseRouter\b[^}]*\buseSearchParams\b[^}]*\}\s*from\s*['"]next\/navigation['"]/,
    'app/perfis/page.tsx deve importar usePathname, useRouter e useSearchParams de next/navigation',
  );
  assert.match(
    perfisSource,
    /import\s*\{[^}]*\bbuildProfilesSearchHref\b[^}]*\bparseProfilesSearchQuery\b[^}]*\}\s*from\s*['"]@\/lib\/onboarding-draft['"]/,
    'app/perfis/page.tsx deve importar parseProfilesSearchQuery e buildProfilesSearchHref de @/lib/onboarding-draft',
  );
  assert.match(
    perfisSource,
    /parseProfilesSearchQuery\(searchParams\)/,
    'app/perfis/page.tsx deve hidratar o estado de busca via parseProfilesSearchQuery(searchParams)',
  );
  assert.match(
    perfisSource,
    /router\.replace\([\s\S]*buildProfilesSearchHref\([\s\S]*new URLSearchParams\(searchParams\.toString\(\)\)[\s\S]*\),\s*\{\s*scroll:\s*false\s*\},?\s*\)/,
    'app/perfis/page.tsx deve sincronizar a busca via router.replace(buildProfilesSearchHref(...), { scroll: false })',
  );
  assert.match(
    perfisSource,
    /<Suspense\s+fallback=\{[^}]+\}>/,
    'app/perfis/page.tsx deve envolver o conteúdo que usa useSearchParams() em <Suspense>',
  );
});

test('EnterpriseOnboarding expõe CopyButton fail-closed para previewHash na Etapa 5 e no perfil confirmado', async () => {
  // 1. Contrato determinístico fail-closed do helper resolvePreviewHashCopyValue.
  assert.equal(resolvePreviewHashCopyValue(undefined), '');
  assert.equal(resolvePreviewHashCopyValue(null), '');
  assert.equal(resolvePreviewHashCopyValue(''), '');
  assert.equal(resolvePreviewHashCopyValue('   \t\n  '), '');
  assert.equal(resolvePreviewHashCopyValue(/** @type {any} */ (12345)), '');
  const sampleHash = 'a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0';
  assert.equal(resolvePreviewHashCopyValue(sampleHash), sampleHash);
  assert.equal(resolvePreviewHashCopyValue(`  ${sampleHash}\n`), sampleHash);

  // 2. Contrato de consumidor em components/enterprise-onboarding.tsx.
  const onboardingSrc = readFileSync(join(root, 'components/enterprise-onboarding.tsx'), 'utf8');

  assert.match(
    onboardingSrc,
    /import\s*\{[^}]*\bCopyButton\b[^}]*\}\s*from\s*['"]@intra\/components\/copy-button['"]/,
    'enterprise-onboarding.tsx deve importar CopyButton de @intra/components/copy-button',
  );
  assert.match(
    onboardingSrc,
    /import\s*\{[^}]*\bresolvePreviewHashCopyValue\b[^}]*\}\s*from\s*['"]@\/lib\/onboarding-draft['"]/,
    'enterprise-onboarding.tsx deve importar resolvePreviewHashCopyValue de @/lib/onboarding-draft',
  );
  assert.equal(
    onboardingSrc.includes('navigator.clipboard'),
    false,
    'EnterpriseOnboarding deve delegar cópia ao CopyButton sem acessar navigator.clipboard diretamente',
  );
  assert.match(
    onboardingSrc,
    /const\s+previewHashValue\s*=\s*resolvePreviewHashCopyValue\(/,
    'EnterpriseOnboarding deve derivar previewHashValue via resolvePreviewHashCopyValue(...)',
  );

  const copyButtons = onboardingSrc.match(/<CopyButton\b[\s\S]*?\/>/g) ?? [];
  assert.equal(
    copyButtons.length,
    2,
    'EnterpriseOnboarding deve expor exatamente 2 CopyButtons (perfil confirmado e Etapa 5)',
  );

  // Ponto 1: visão de perfil imutável confirmado (SHA-256 DO PREVIEW CONFIRMADO).
  assert.match(
    onboardingSrc,
    /<div className="ent-section-title">\s*<p className="ent-label">SHA-256 DO PREVIEW CONFIRMADO<\/p>\s*<CopyButton[\s\S]*?value=\{previewHashValue\}[\s\S]*?label="Copiar SHA-256"[\s\S]*?copiedLabel="SHA-256 copiado"[\s\S]*?failedLabel="Falha ao copiar"[\s\S]*?ariaLabel="[^"]+"[\s\S]*?copiedAnnouncement="[^"]+"[\s\S]*?failedAnnouncement="[^"]+"[\s\S]*?className="ent-button secondary"[\s\S]*?disabled=\{!previewHashValue \|\| busy\}[\s\S]*?onCopySuccess=\{[\s\S]*?setCopyError\([\s\S]*?onCopyError=\{[\s\S]*?formatEnterpriseError\([\s\S]*?\/>\s*<\/div>/,
    'Perfil confirmado deve envolver SHA-256 DO PREVIEW CONFIRMADO e CopyButton fail-closed em .ent-section-title',
  );

  // Ponto 2: Etapa 5 (CÓDIGO DE VERIFICAÇÃO DA PRÉ-VISUALIZAÇÃO (SHA-256)).
  assert.match(
    onboardingSrc,
    /<div className="ent-section-title">\s*<p className="ent-label">CÓDIGO DE VERIFICAÇÃO DA PRÉ-VISUALIZAÇÃO \(SHA-256\)<\/p>\s*<CopyButton[\s\S]*?value=\{previewHashValue\}[\s\S]*?label="Copiar SHA-256"[\s\S]*?copiedLabel="SHA-256 copiado"[\s\S]*?failedLabel="Falha ao copiar"[\s\S]*?ariaLabel="[^"]+"[\s\S]*?copiedAnnouncement="[^"]+"[\s\S]*?failedAnnouncement="[^"]+"[\s\S]*?className="ent-button secondary"[\s\S]*?disabled=\{!previewHashValue \|\| busy\}[\s\S]*?onCopySuccess=\{[\s\S]*?setCopyError\([\s\S]*?onCopyError=\{[\s\S]*?formatEnterpriseError\([\s\S]*?\/>\s*<\/div>/,
    'Etapa 5 deve envolver CÓDIGO DE VERIFICAÇÃO DA PRÉ-VISUALIZAÇÃO (SHA-256) e CopyButton fail-closed em .ent-section-title',
  );

  // Estado copyError anunciado em <p className="ent-alert" role="alert"> em ambas as visões.
  const copyErrorAlerts =
    onboardingSrc.match(/\{copyError\s*\?\s*<p className="ent-alert" role="alert">\{copyError\}<\/p>\s*:\s*null\}/g) ?? [];
  assert.equal(
    copyErrorAlerts.length,
    2,
    'EnterpriseOnboarding deve renderizar copyError em <p className="ent-alert" role="alert"> no perfil confirmado e na Etapa 5',
  );

  // 3. Verificação funcional do mecanismo subjacente copyTextToClipboard com previewHash.
  const { copyTextToClipboard } = await import('../../arkhe-intra/lib/client.ts');
  let written = null;
  const okCopy = await copyTextToClipboard(resolvePreviewHashCopyValue(`  ${sampleHash}  `), {
    writeText: async text => {
      written = text;
    },
  });
  assert.equal(okCopy.ok, true);
  assert.equal(written, sampleHash);

  const failedCopy = await copyTextToClipboard(sampleHash, {
    writeText: async () => {
      throw new Error('ClipboardPermissionDenied');
    },
  });
  assert.equal(failedCopy.ok, false);
});

test('enterprise context renders session_error with retry instead of login CTA on 5xx /api/me failure', () => {
  // 1. Contrato compartilhado resolveSessionBootstrapState
  assert.equal(
    resolveSessionBootstrapState({ isPending: true, isError: false, data: undefined }),
    'loading',
  );
  assert.equal(
    resolveSessionBootstrapState({
      isPending: false,
      isError: true,
      error: new ApiError(401, 'Sessão expirada'),
      data: undefined,
    }),
    'unauthenticated',
  );
  assert.equal(
    resolveSessionBootstrapState({
      isPending: false,
      isError: true,
      error: new ApiError(503, 'Serviço indisponível'),
      data: undefined,
    }),
    'session_error',
  );
  assert.equal(
    resolveSessionBootstrapState({
      isPending: false,
      isError: true,
      error: new TypeError('Failed to fetch'),
      data: { id: 'cached' },
    }),
    'session_error',
  );

  // 2. Contrato de consumidor em apps/arkhe-enterprise/components/enterprise-context.tsx
  const ctxSrc = readFileSync(join(root, 'components/enterprise-context.tsx'), 'utf8');
  assert.match(
    ctxSrc,
    /import\s*\{[^}]*\bresolveSessionBootstrapState\b[^}]*\}\s*from\s*['"]@intra\/lib\/client['"]/,
    'enterprise-context.tsx deve importar resolveSessionBootstrapState de @intra/lib/client',
  );
  assert.match(
    ctxSrc,
    /import\s*\{[^}]*\bformatUiError\b[^}]*\}\s*from\s*['"]@intra\/lib\/client['"]/,
    'enterprise-context.tsx deve importar formatUiError de @intra/lib/client',
  );
  assert.equal(
    /if\s*\(\s*!userQuery\.data\s*\)/.test(ctxSrc),
    false,
    'enterprise-context.tsx não deve manter o fallback implícito if (!userQuery.data) sobre erro',
  );
  assert.match(
    ctxSrc,
    /const\s+sessionState\s*=\s*resolveSessionBootstrapState\(\s*userQuery\s*\)/,
    'enterprise-context.tsx deve derivar sessionState via resolveSessionBootstrapState(userQuery)',
  );

  const errorBranchMatch = ctxSrc.match(
    /if\s*\(\s*sessionState\s*===\s*'session_error'\s*\)\s*\{\s*return\s*\(([\s\S]*?)\);\s*\}/,
  );
  assert.ok(
    errorBranchMatch,
    'enterprise-context.tsx deve renderizar estado explícito sessionState === "session_error"',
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
  assert.equal(
    errorBranch.includes('Entrar no Arkhe Enterprise'),
    false,
    'painel session_error não deve renderizar CTA de login em falha 5xx/rede',
  );

  // 3. Conformidade WCAG 2.2 SC 4.1.2 / 1.3.1 e W3C ARIA in HTML (#el-main):
  // <main> não pode sobrescrever role=; todos os estados de bootstrap devem possuir <main> e ícones decorativos aria-hidden="true".
  assert.doesNotMatch(
    ctxSrc,
    /<main\b[^>]*\brole\s*=/i,
    'enterprise-context.tsx não deve sobrescrever role= diretamente em <main> (W3C ARIA in HTML #el-main)',
  );

  const loadingBranchMatch = ctxSrc.match(
    /if\s*\(\s*sessionState\s*===\s*'loading'\s*\)\s*\{\s*return\s*\(([\s\S]*?)\);\s*\}/,
  );
  assert.ok(loadingBranchMatch, 'enterprise-context.tsx deve tratar explicitamente sessionState === "loading"');
  assert.match(
    loadingBranchMatch[1],
    /<main\s+className="loading">\s*<div\s+role="status"\s+aria-live="polite"\s+aria-atomic="true">/,
    'ramo loading de enterprise-context.tsx deve manter <main className="loading"> com filho interno role="status" aria-live="polite" aria-atomic="true"',
  );
  assert.match(
    errorBranch,
    /<main\s+className="loading">\s*<div\s+role="alert"\s+aria-live="assertive"\s+aria-atomic="true">/,
    'ramo session_error de enterprise-context.tsx deve manter <main className="loading"> com filho interno role="alert" aria-live="assertive" aria-atomic="true"',
  );

  const unauthBranchMatch = ctxSrc.match(
    /if\s*\(\s*sessionState\s*===\s*'unauthenticated'\s*\|\|\s*!userQuery\.data\s*\)\s*\{([\s\S]*?)\n  \}/,
  );
  assert.ok(unauthBranchMatch, 'enterprise-context.tsx deve tratar explicitamente sessionState === "unauthenticated"');
  assert.match(
    unauthBranchMatch[1],
    /<ShieldCheck\s+size=\{40\}\s+aria-hidden="true"\s*\/>/,
    'ramo unauthenticated de enterprise-context.tsx deve marcar <ShieldCheck size={40} /> decorativo com aria-hidden="true"',
  );

  const entPendingMatch = ctxSrc.match(
    /if\s*\(\s*enterpriseQuery\.isPending\s*\)\s*\{\s*return\s*\(([\s\S]*?)\);\s*\}/,
  );
  assert.ok(entPendingMatch, 'enterprise-context.tsx deve tratar explicitamente enterpriseQuery.isPending');
  assert.match(
    entPendingMatch[1],
    /<main>\s*<div\s+className="enterprise-loading"\s+role="status"/,
    'ramo enterpriseQuery.isPending deve envolver .enterprise-loading em landmark <main>',
  );
  assert.match(
    entPendingMatch[1],
    /<span\s+className="spinner"\s+aria-hidden="true"\s*\/>/,
    'ramo enterpriseQuery.isPending deve marcar .spinner decorativo com aria-hidden="true"',
  );

  const entErrorMatch = ctxSrc.match(
    /if\s*\(\s*enterpriseQuery\.isError\s*\)\s*\{\s*return\s*\(([\s\S]*?)\);\s*\}/,
  );
  assert.ok(entErrorMatch, 'enterprise-context.tsx deve tratar explicitamente enterpriseQuery.isError');
  assert.match(
    entErrorMatch[1],
    /<main>\s*<div\s+className="enterprise-error"\s+role="alert"/,
    'ramo enterpriseQuery.isError deve envolver .enterprise-error em landmark <main>',
  );
});

test('EnterpriseProvider e EvidenceDialog normalizam erros via formatUiError/formatEnterpriseError sem .error.message cru', () => {
  // 1. Contrato unitário: Error('   ') e entradas inválidas retornam fallback pt-BR.
  const portalFallback = 'Não foi possível abrir o portal corporativo.';
  const evidenceFallback = 'Não foi possível verificar as evidências.';
  assert.equal(formatUiError(new Error('   '), portalFallback), portalFallback);
  assert.equal(formatUiError(new Error(''), portalFallback), portalFallback);
  assert.equal(formatUiError(undefined, portalFallback), portalFallback);
  assert.equal(formatUiError(new Error('  Serviço indisponível  '), portalFallback), 'Serviço indisponível');
  assert.equal(formatEnterpriseError(new Error('   '), evidenceFallback), evidenceFallback);
  assert.equal(formatEnterpriseError(null, evidenceFallback), evidenceFallback);
  assert.equal(
    formatEnterpriseError(new Error('  Falha criptográfica  '), evidenceFallback),
    'Falha criptográfica',
  );

  // 2. Contrato de consumidor em EnterpriseProvider (enterprise-context.tsx).
  const ctxSrc = readFileSync(join(root, 'components/enterprise-context.tsx'), 'utf8');
  assert.equal(
    ctxSrc.includes('enterpriseQuery.error.message'),
    false,
    'enterprise-context.tsx não pode renderizar enterpriseQuery.error.message cru',
  );
  assert.equal(
    ctxSrc.includes('mutation.error.message'),
    false,
    'enterprise-context.tsx não pode renderizar mutation.error.message cru',
  );
  assert.equal(
    /err instanceof Error && err\.message\.trim\(\)/.test(ctxSrc),
    false,
    'savePreferences em enterprise-context.tsx não deve duplicar checagem manual de Error.message',
  );
  assert.match(
    ctxSrc,
    /formatUiError\(\s*enterpriseQuery\.error\s*,/,
    'enterprise-context.tsx deve formatar enterpriseQuery.error via formatUiError',
  );
  assert.match(
    ctxSrc,
    /formatUiError\(\s*mutation\.error\s*,/,
    'enterprise-context.tsx deve formatar mutation.error via formatUiError',
  );
  assert.match(
    ctxSrc,
    /formatUiError\(\s*err\s*,/,
    'savePreferences em enterprise-context.tsx deve formatar err via formatUiError',
  );

  // 3. Contrato de consumidor em EvidenceDialog (enterprise-dashboard.tsx).
  const dashboardSrc = readFileSync(join(root, 'components/enterprise-dashboard.tsx'), 'utf8');
  const dialogSection = dashboardSrc.slice(
    dashboardSrc.indexOf('function EvidenceDialog'),
    dashboardSrc.indexOf('export function EnterpriseDashboard'),
  );
  assert.equal(
    /query\.error\??\.message/.test(dialogSection),
    false,
    'EvidenceDialog não pode renderizar query.error?.message cru',
  );
  assert.match(
    dialogSection,
    /formatEnterpriseError\(\s*query\.error\s*,\s*'Não foi possível verificar as evidências\.'\s*,?\s*\)/,
    'EvidenceDialog deve formatar query.error via formatEnterpriseError com fallback pt-BR',
  );
});

test('EnterpriseDashboard e EnterpriseOnboarding usam coreUrl normalizado sem interpolar urls.core cru', () => {
  // 1. Contrato unitário de resolveEnterpriseCoreUrl.
  assert.equal(DEFAULT_ENTERPRISE_CORE_URL, 'http://127.0.0.1:3003');
  assert.equal(resolveEnterpriseCoreUrl({ core: 'https://core.arkhe.br' }), 'https://core.arkhe.br');
  assert.equal(resolveEnterpriseCoreUrl({ core: 'https://core.arkhe.br/' }), 'https://core.arkhe.br');
  assert.equal(
    resolveEnterpriseCoreUrl({ core: '  https://core.arkhe.br///  ' }),
    'https://core.arkhe.br',
  );
  assert.equal(resolveEnterpriseCoreUrl({ core: '' }), DEFAULT_ENTERPRISE_CORE_URL);
  assert.equal(resolveEnterpriseCoreUrl({ core: '   ' }), DEFAULT_ENTERPRISE_CORE_URL);
  assert.equal(resolveEnterpriseCoreUrl({ core: '///' }), DEFAULT_ENTERPRISE_CORE_URL);
  assert.equal(resolveEnterpriseCoreUrl({ core: null }), DEFAULT_ENTERPRISE_CORE_URL);
  assert.equal(resolveEnterpriseCoreUrl({}), DEFAULT_ENTERPRISE_CORE_URL);
  assert.equal(resolveEnterpriseCoreUrl(undefined), DEFAULT_ENTERPRISE_CORE_URL);

  // 2. EnterpriseDashboard não interpola ${urls.core} cru e normaliza via resolveEnterpriseCoreUrl.
  const dashboardSrc = readFileSync(join(root, 'components/enterprise-dashboard.tsx'), 'utf8');
  assert.match(
    dashboardSrc,
    /const\s+coreUrl\s*=\s*resolveEnterpriseCoreUrl\(\s*urls\s*\)/,
    'EnterpriseDashboard deve derivar coreUrl via resolveEnterpriseCoreUrl(urls)',
  );
  assert.equal(
    dashboardSrc.includes('${urls.core}'),
    false,
    'EnterpriseDashboard não pode interpolar ${urls.core} cru em links',
  );
  for (const suffix of [
    '/documentos/novo',
    '/documentos',
    '/verificar',
    '/juridico',
    '/auditoria',
    '/desenvolvimento',
    '/credenciais',
  ]) {
    assert.ok(
      dashboardSrc.includes(`\${coreUrl}${suffix}`),
      `EnterpriseDashboard deve usar \${coreUrl}${suffix} normalizado`,
    );
  }

  // 3. EnterpriseOnboarding normaliza coreUrl via resolveEnterpriseCoreUrl.
  const onboardingSrc = readFileSync(join(root, 'components/enterprise-onboarding.tsx'), 'utf8');
  assert.equal(
    onboardingSrc.includes('resolveSurfaceUrls().core'),
    false,
    'EnterpriseOnboarding não pode usar resolveSurfaceUrls().core sem fallback',
  );
  assert.match(
    onboardingSrc,
    /const\s+coreUrl\s*=\s*resolveEnterpriseCoreUrl\(\s*resolveSurfaceUrls\(\)\s*\)/,
    'EnterpriseOnboarding deve derivar coreUrl via resolveEnterpriseCoreUrl(resolveSurfaceUrls())',
  );

  // 4. EnterpriseProvider também normaliza coreUrl via resolveEnterpriseCoreUrl.
  const ctxSrc = readFileSync(join(root, 'components/enterprise-context.tsx'), 'utf8');
  assert.match(
    ctxSrc,
    /const\s+coreUrl\s*=\s*resolveEnterpriseCoreUrl\(\s*urls\s*\)/,
    'EnterpriseProvider deve derivar coreUrl via resolveEnterpriseCoreUrl(urls)',
  );
});

test('PersonaFocus gera deep-links ?state=/?dept= e agrega documentos em passagem única O(D)', () => {
  const coreUrl = 'http://127.0.0.1:3003/';

  // 1. buildDocumentsDeepLink normaliza barra final, usa URLSearchParams e aplica fallback fail-closed.
  assert.equal(
    buildDocumentsDeepLink(coreUrl, { state: 'published' }),
    'http://127.0.0.1:3003/documentos?state=published',
  );
  assert.equal(
    buildDocumentsDeepLink('http://127.0.0.1:3003///', { dept: 'Jurídico & Compliance' }),
    'http://127.0.0.1:3003/documentos?dept=Jur%C3%ADdico+%26+Compliance',
  );
  assert.equal(
    buildDocumentsDeepLink('http://127.0.0.1:3003', {
      state: 'review',
      dept: '  Governança  ',
    }),
    'http://127.0.0.1:3003/documentos?state=review&dept=Governan%C3%A7a',
  );

  // Entradas inválidas ou vazias caem fail-closed em ${normalizedCoreUrl}/documentos.
  assert.equal(
    buildDocumentsDeepLink(coreUrl, { state: 'estado_invalido' }),
    'http://127.0.0.1:3003/documentos',
  );
  assert.equal(
    buildDocumentsDeepLink(coreUrl, { state: 'toString', dept: '   ' }),
    'http://127.0.0.1:3003/documentos',
  );
  assert.equal(
    buildDocumentsDeepLink(coreUrl, {}),
    'http://127.0.0.1:3003/documentos',
  );
  assert.equal(
    buildDocumentsDeepLink(coreUrl),
    'http://127.0.0.1:3003/documentos',
  );

  // 2. buildFinanceFocusRows agrega em passagem única O(D), mantém paridade com stateNames e gera ?state= compatível com parseDocumentListQuery.
  const sampleDocs = [
    { state: 'draft', department: 'Jurídico & Compliance' },
    { state: 'published', department: 'Jurídico & Compliance' },
    { state: 'published', department: 'Governança' },
    { state: 'review', department: 'Tecnologia' },
    { state: 'approved', department: 'Recursos Humanos' },
    { state: 'anchoring', department: 'Comunicação' },
    { state: 'published', department: 'Operações' },
    { state: 'draft', department: 'Auditoria Externa' },
    { state: 'unknown_state', department: '   ' },
  ];

  const financeRows = buildFinanceFocusRows(sampleDocs, coreUrl);
  const canonicalStates = Object.entries(stateNames);
  assert.equal(financeRows.length, canonicalStates.length);
  assert.deepEqual(
    financeRows.map(row => row.label),
    canonicalStates.map(([, label]) => label),
  );

  const expectedCounts = {
    draft: 2,
    review: 1,
    reviewed: 0,
    changes_requested: 0,
    approved: 1,
    anchoring: 1,
    published: 3,
  };
  canonicalStates.forEach(([state, label], index) => {
    const row = financeRows[index];
    assert.equal(row.label, label);
    assert.equal(row.detail, `${expectedCounts[state]} documento(s)`);
    assert.equal(row.href, `http://127.0.0.1:3003/documentos?state=${state}`);
    const parsed = parseDocumentListQuery(new URL(row.href).searchParams);
    assert.equal(parsed.state, state);
    assert.equal(parsed.dept, 'all');
  });

  // 3. buildExecutiveFocusRows agrega em passagem única O(D), limita a 6 departamentos em ordem determinística e gera ?dept= compatível com parseDocumentListQuery.
  const executiveRows = buildExecutiveFocusRows(sampleDocs, coreUrl);
  assert.equal(executiveRows.length, 6);
  assert.deepEqual(
    executiveRows.map(row => ({ label: row.label, detail: row.detail })),
    [
      { label: 'Jurídico & Compliance', detail: '1 publicado(s) / 2 documento(s)' },
      { label: 'Governança', detail: '1 publicado(s) / 1 documento(s)' },
      { label: 'Tecnologia', detail: '0 publicado(s) / 1 documento(s)' },
      { label: 'Recursos Humanos', detail: '0 publicado(s) / 1 documento(s)' },
      { label: 'Comunicação', detail: '0 publicado(s) / 1 documento(s)' },
      { label: 'Operações', detail: '1 publicado(s) / 1 documento(s)' },
    ],
  );
  assert.equal(
    executiveRows[0].href,
    'http://127.0.0.1:3003/documentos?dept=Jur%C3%ADdico+%26+Compliance',
  );
  const parsedLegal = parseDocumentListQuery(new URL(executiveRows[0].href).searchParams);
  assert.equal(parsedLegal.dept, 'Jurídico & Compliance');
  assert.equal(parsedLegal.state, 'all');

  const parsedGov = parseDocumentListQuery(new URL(executiveRows[1].href).searchParams);
  assert.equal(parsedGov.dept, 'Governança');

  assert.deepEqual(buildExecutiveFocusRows([], coreUrl), []);

  // 4. Contrato consumidor em apps/arkhe-enterprise/components/enterprise-persona-focus.tsx:
  // deve importar os helpers puros O(D), memoizar com useMemo e remover scans inline O(K×D) e links estáticos /documentos.
  const personaFocusSrc = readFileSync(
    join(root, 'components/enterprise-persona-focus.tsx'),
    'utf8',
  );
  assert.match(
    personaFocusSrc,
    /import\s*\{[^}]*\bbuildFinanceFocusRows\b[^}]*\}\s*from\s*['"]\.\.\/lib\/onboarding-draft['"]/,
    'enterprise-persona-focus.tsx deve importar buildFinanceFocusRows de ../lib/onboarding-draft',
  );
  assert.match(
    personaFocusSrc,
    /import\s*\{[^}]*\bbuildExecutiveFocusRows\b[^}]*\}\s*from\s*['"]\.\.\/lib\/onboarding-draft['"]/,
    'enterprise-persona-focus.tsx deve importar buildExecutiveFocusRows de ../lib/onboarding-draft',
  );
  assert.match(
    personaFocusSrc,
    /\buseMemo\s*\(/,
    'enterprise-persona-focus.tsx deve memoizar a agregação de PersonaFocus com useMemo',
  );
  assert.doesNotMatch(
    personaFocusSrc,
    /docs\.filter\(\s*doc\s*=>\s*doc\.state\s*===\s*state\s*\)/,
    'enterprise-persona-focus.tsx não deve manter scan O(S×D) inline docs.filter(doc => doc.state === state)',
  );
  assert.doesNotMatch(
    personaFocusSrc,
    /docs\.filter\(\s*doc\s*=>\s*doc\.department\s*===\s*department/,
    'enterprise-persona-focus.tsx não deve manter scans O(K×D) inline docs.filter(doc => doc.department === department ...)',
  );
  assert.doesNotMatch(
    personaFocusSrc,
    /href:\s*`\$\{coreUrl\}\/documentos`/,
    'enterprise-persona-focus.tsx não deve manter links estáticos `${coreUrl}/documentos` sem deep-link ?state=/?dept=',
  );
});

test('buildEnterpriseMetricCards maps KPI widgets to deterministic coreUrl deep-links', () => {
  const widgets = ['Pendências de revisão', 'Publicados verificáveis', 'Total de registros'];
  const counts = { pending: 4, published: 12, documents: 19 };

  const cards = buildEnterpriseMetricCards(widgets, counts, 'https://core.arkhe.br///');
  assert.equal(cards.length, 3);
  assert.deepEqual(cards, [
    {
      key: 'pending',
      label: 'Pendências de revisão',
      value: 4,
      displayValue: '4',
      href: 'https://core.arkhe.br/documentos?state=submitted',
      ariaLabel: 'Pendências de revisão: 4. Abrir documentos pendentes de revisão',
    },
    {
      key: 'published',
      label: 'Publicados verificáveis',
      value: 12,
      displayValue: '12',
      href: 'https://core.arkhe.br/documentos?state=published',
      ariaLabel: 'Publicados verificáveis: 12. Abrir documentos publicados',
    },
    {
      key: 'documents',
      label: 'Total de registros',
      value: 19,
      displayValue: '19',
      href: 'https://core.arkhe.br/documentos',
      ariaLabel: 'Total de registros: 19. Abrir biblioteca completa de documentos',
    },
  ]);

  // Fail-closed: coreUrl vazio, relativo ou esquema inválido cai em DEFAULT_ENTERPRISE_CORE_URL.
  for (const invalidCoreUrl of ['', '   ', '///', '/documentos', 'javascript:alert(1)', null, undefined]) {
    const fallbackCards = buildEnterpriseMetricCards(widgets, { pending: 0, published: null, documents: Number.NaN }, invalidCoreUrl);
    assert.equal(fallbackCards[0].href, `${DEFAULT_ENTERPRISE_CORE_URL}/documentos?state=submitted`);
    assert.equal(fallbackCards[0].value, 0);
    assert.equal(fallbackCards[0].displayValue, '0');
    assert.equal(fallbackCards[1].href, `${DEFAULT_ENTERPRISE_CORE_URL}/documentos?state=published`);
    assert.equal(fallbackCards[1].value, null);
    assert.equal(fallbackCards[1].displayValue, '-');
    assert.notEqual(fallbackCards[1].displayValue, '—');
    assert.equal(fallbackCards[2].href, `${DEFAULT_ENTERPRISE_CORE_URL}/documentos`);
    assert.equal(fallbackCards[2].value, null);
    assert.equal(fallbackCards[2].displayValue, '-');
    assert.notEqual(fallbackCards[2].displayValue, '—');
    assert.match(fallbackCards[1].ariaLabel, /indisponível/i);
  }

  // Complexidade O(1): limita a 3 cards mesmo com lista excedente e retorna [] quando vazio.
  assert.deepEqual(buildEnterpriseMetricCards([], counts, 'https://core.arkhe.br'), []);
  assert.deepEqual(buildEnterpriseMetricCards(null, counts, 'https://core.arkhe.br'), []);
  const single = buildEnterpriseMetricCards(['Pendências técnicas'], counts, 'https://core.arkhe.br');
  assert.equal(single.length, 1);
  assert.equal(single[0].href, 'https://core.arkhe.br/documentos?state=submitted');

  const extra = buildEnterpriseMetricCards(
    [...widgets, 'Extra 4', 'Extra 5'],
    counts,
    'https://core.arkhe.br',
  );
  assert.equal(extra.length, 3);
});

test('EnterpriseDashboard renders clickable KPI drill-down links and CopyButton for recent record digests', () => {
  const dashboardSrc = readFileSync(join(root, 'components/enterprise-dashboard.tsx'), 'utf8');
  const dashboardSection = dashboardSrc.slice(
    dashboardSrc.indexOf('export function EnterpriseDashboard'),
  );

  // 1. Delete-first: o card KPI <section> estático e o <code> cru sem ação de cópia devem ter sido removidos.
  assert.doesNotMatch(
    dashboardSection,
    /<section[^>]*className="ent-panel ent-metric"/,
    'EnterpriseDashboard não pode manter <section className="ent-panel ent-metric"> estático',
  );
  assert.equal(
    dashboardSection.includes('<code>{doc.digest.slice(0, 20)}…</code>'),
    false,
    'EnterpriseDashboard não pode manter <code>{doc.digest.slice(0, 20)}…</code> cru sem CopyButton',
  );

  // 2. Cards KPI clicáveis derivados de buildEnterpriseMetricCards com href e aria-label descritivo.
  assert.match(
    dashboardSrc,
    /import\s*\{[^}]*\bbuildEnterpriseMetricCards\b[^}]*\}\s*from\s*['"]@\/lib\/onboarding-draft['"]/,
    'enterprise-dashboard.tsx deve importar buildEnterpriseMetricCards de @/lib/onboarding-draft',
  );
  assert.match(
    dashboardSection,
    /const\s+metricCards\s*=\s*buildEnterpriseMetricCards\(\s*persona\.widgets\s*,\s*value\?\.counts\s*,\s*coreUrl\s*\)/,
    'EnterpriseDashboard deve derivar metricCards via buildEnterpriseMetricCards(persona.widgets, value?.counts, coreUrl)',
  );
  assert.match(
    dashboardSection,
    /<a\s+key=\{card\.key\}\s+className="ent-panel ent-metric"\s+href=\{card\.href\}\s+aria-label=\{card\.ariaLabel\}\s*>/,
    'EnterpriseDashboard deve renderizar <a className="ent-panel ent-metric" href={card.href} aria-label={card.ariaLabel}> para cada KPI',
  );

  // 3. Registros recentes: exibição truncada acompanhada de CopyButton fail-closed copiando fullDigest (doc.digest completo).
  const recordsSection = dashboardSection.slice(
    dashboardSection.indexOf('className="ent-records"'),
    dashboardSection.indexOf('<aside>'),
  );
  assert.match(
    recordsSection,
    /const\s+fullDigest\s*=\s*typeof\s+doc\.digest\s*===\s*'string'\s*\?\s*doc\.digest\.trim\(\)\s*:\s*''/,
    'Registros recentes deve normalizar doc.digest completo em fullDigest',
  );
  assert.match(
    recordsSection,
    /<code\s+title=\{fullDigest\s*\|\|\s*undefined\}>\{truncatedDigest\}<\/code>/,
    'Registros recentes deve renderizar o digest truncado em <code>',
  );
  assert.match(
    recordsSection,
    /<CopyButton[\s\S]*?value=\{fullDigest\}[\s\S]*?ariaLabel=\{`Copiar digest completo de \$\{doc\.title\}`\}[\s\S]*?disabled=\{!fullDigest\}[\s\S]*?onCopyError=\{/,
    'Registros recentes deve renderizar CopyButton fail-closed copiando fullDigest completo',
  );

  // 4. CSS de acessibilidade: :hover e :focus-visible em a.ent-metric e .ent-record-copy usando apenas tokens @arkhe/tokens.
  const a11yCss = readFileSync(join(root, 'app/enterprise-a11y.css'), 'utf8');
  assert.match(
    a11yCss,
    /a\.ent-metric:hover\s*\{[^}]*var\(--arkhe-primary\)/s,
    'enterprise-a11y.css deve estilizar a.ent-metric:hover com var(--arkhe-primary)',
  );
  assert.match(
    a11yCss,
    /a\.ent-metric:focus-visible\s*\{[^}]*outline:\s*2px solid var\(--arkhe-primary\)/s,
    'enterprise-a11y.css deve estilizar a.ent-metric:focus-visible com outline acessível',
  );
  assert.match(
    a11yCss,
    /@media\s*\(\s*prefers-reduced-motion\s*:\s*reduce\s*\)\s*\{[^}]*a\.ent-metric\s*\{[^}]*transition:\s*none/s,
    'enterprise-a11y.css deve desabilitar a transição de a.ent-metric sob prefers-reduced-motion: reduce',
  );
  assert.match(
    a11yCss,
    /\.ent-record-copy:focus-visible\s*\{[^}]*outline:\s*2px solid var\(--arkhe-primary\)/s,
    'enterprise-a11y.css deve estilizar .ent-record-copy:focus-visible com outline acessível',
  );
  const recordCopyMatch = a11yCss.match(/\.ent-record-copy\s*\{([^}]*)\}/);
  assert.ok(recordCopyMatch, 'enterprise-a11y.css deve definir a regra .ent-record-copy');
  const recordCopyBlock = recordCopyMatch[1];
  const fontSizeMatch = recordCopyBlock.match(/font-size:\s*(\d+(?:\.\d+)?)px\s*;/i);
  assert.ok(fontSizeMatch, '.ent-record-copy deve declarar font-size em px');
  assert.ok(
    Number(fontSizeMatch[1]) >= 13,
    `.ent-record-copy deve manter font-size >= 13px (SLOP micro_text), encontrado: ${fontSizeMatch[1]}px`,
  );
  for (const propMatch of recordCopyBlock.matchAll(/\b(gap|padding)\s*:\s*([^;]+);/gi)) {
    const propName = propMatch[1];
    const propValue = propMatch[2];
    const pxValues = [...propValue.matchAll(/(\d+(?:\.\d+)?)px/gi)].map(m => Number(m[1]));
    assert.ok(pxValues.length > 0, `.ent-record-copy ${propName} deve usar valores em px`);
    for (const px of pxValues) {
      assert.equal(
        px % 4,
        0,
        `.ent-record-copy ${propName} deve respeitar a grade de múltiplos de 4px (SLOP off_scale_spacing), encontrado: ${propValue.trim()}`,
      );
    }
  }
  assert.equal(
    /#[0-9a-fA-F]{3,8}\b/.test(a11yCss),
    false,
    'enterprise-a11y.css não pode conter cores hex cruas',
  );
});

test('EnterpriseDashboard exposes CopyButton for recent record digests', async () => {
  // 1. Contrato unitário O(1) e fail-closed de formatShortDigest.
  const fullDigest = 'blake3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
  assert.equal(formatShortDigest(fullDigest), `${fullDigest.slice(0, 20)}…`);
  assert.equal(formatShortDigest(`  ${fullDigest}\n`), `${fullDigest.slice(0, 20)}…`);
  assert.equal(formatShortDigest('0123456789abcdef0123'), '0123456789abcdef0123');
  assert.equal(formatShortDigest('abc123'), 'abc123');
  assert.equal(formatShortDigest(fullDigest, 12), `${fullDigest.slice(0, 12)}…`);
  assert.equal(formatShortDigest(fullDigest, 0), `${fullDigest.slice(0, 20)}…`);
  assert.equal(formatShortDigest(fullDigest, -5), `${fullDigest.slice(0, 20)}…`);
  assert.equal(formatShortDigest(fullDigest, Number.NaN), `${fullDigest.slice(0, 20)}…`);
  assert.equal(formatShortDigest(''), '');
  assert.equal(formatShortDigest('   \t\n '), '');
  assert.equal(formatShortDigest(null), '');
  assert.equal(formatShortDigest(undefined), '');
  assert.equal(formatShortDigest(/** @type {any} */ (42)), '');

  // 2. Contrato de consumidor em EnterpriseDashboard (components/enterprise-dashboard.tsx).
  const dashboardSrc = readFileSync(join(root, 'components/enterprise-dashboard.tsx'), 'utf8');
  assert.match(
    dashboardSrc,
    /import\s*\{[^}]*\bformatShortDigest\b[^}]*\}\s*from\s*['"]@\/lib\/onboarding-draft['"]/,
    'enterprise-dashboard.tsx deve importar formatShortDigest de @/lib/onboarding-draft',
  );
  assert.match(
    dashboardSrc,
    /export\s*\{[\s\S]*\bformatShortDigest\b[\s\S]*\}/,
    'enterprise-dashboard.tsx deve reexportar formatShortDigest',
  );

  const dashboardSection = dashboardSrc.slice(
    dashboardSrc.indexOf('export function EnterpriseDashboard'),
  );

  // Delete first: o <code>{doc.digest.slice(0, 20)}…</code> isolado não pode mais existir.
  assert.equal(
    dashboardSection.includes('doc.digest.slice(0, 20)'),
    false,
    'EnterpriseDashboard deve remover o <code>{doc.digest.slice(0, 20)}…</code> inline isolado',
  );
  assert.equal(
    dashboardSection.includes('navigator.clipboard'),
    false,
    'EnterpriseDashboard deve delegar cópia para CopyButton sem chamar navigator.clipboard diretamente',
  );

  // O par truncado + CopyButton deve renderizar dentro da lista de registros recentes (.ent-records).
  const recordsSection = dashboardSection.slice(
    dashboardSection.indexOf('className="ent-records"'),
    dashboardSection.indexOf('<aside>'),
  );
  assert.match(
    recordsSection,
    /formatShortDigest\(/,
    'Lista de registros recentes deve formatar o digest truncado via formatShortDigest',
  );
  assert.match(
    recordsSection,
    /<code\s+title=\{fullDigest\s*\|\|\s*undefined\}>\{truncatedDigest\}<\/code>/,
    'Lista de registros recentes deve exibir o digest truncado em <code>',
  );
  assert.match(
    recordsSection,
    /<CopyButton[\s\S]*?value=\{fullDigest\}[\s\S]*?label="Copiar digest"[\s\S]*?copiedLabel="Digest copiado"[\s\S]*?failedLabel="Falha ao copiar"[\s\S]*?ariaLabel=\{`Copiar digest completo de \$\{doc\.title\}`\}[\s\S]*?copiedAnnouncement=\{`Digest completo de \$\{doc\.title\} copiado para a área de transferência\.`\}[\s\S]*?failedAnnouncement=\{`Não foi possível copiar o digest de \$\{doc\.title\}\.`\}[\s\S]*?disabled=\{!fullDigest\}[\s\S]*?stopPropagation[\s\S]*?\/>/,
    'Lista de registros recentes deve expor CopyButton vinculado ao digest completo (fullDigest), com rótulos/anúncios pt-BR, guarda disabled={!fullDigest} e stopPropagation',
  );

  // 3. Verificação funcional O(1) e fail-closed de copyTextToClipboard e contrato role="status" de CopyButton/useClipboardCopy.
  const copyButtonSrc = readFileSync(
    join(repoRoot, 'apps/arkhe-intra/components/copy-button.tsx'),
    'utf8',
  );
  assert.match(
    copyButtonSrc,
    /useClipboardCopy/,
    'CopyButton deve reutilizar useClipboardCopy',
  );
  assert.match(
    copyButtonSrc,
    /\{\.\.\.liveRegionProps\}/,
    'CopyButton deve expor a região live de useClipboardCopy',
  );
  const clipboardHookSrc = readFileSync(
    join(repoRoot, 'apps/arkhe-intra/lib/use-clipboard-copy.ts'),
    'utf8',
  );
  assert.match(
    clipboardHookSrc,
    /role:\s*'status'[\s\S]*?'aria-live':\s*'polite'/,
    'useClipboardCopy deve anunciar status fail-closed em role="status" com aria-live="polite"',
  );

  const { copyTextToClipboard } = await import('../../arkhe-intra/lib/client.ts');
  let copiedText = null;
  const okResult = await copyTextToClipboard(fullDigest, {
    writeText: async text => {
      copiedText = text;
    },
  });
  assert.equal(okResult.ok, true);
  assert.equal(copiedText, fullDigest);
  assert.notEqual(copiedText, formatShortDigest(fullDigest));

  const failResult = await copyTextToClipboard(fullDigest, {
    writeText: async () => {
      throw new Error('ClipboardDenied');
    },
  });
  assert.equal(failResult.ok, false);
});

test('Arkhe Enterprise mantém ratchet zerado (micro_text === 0, off_scale_spacing === 0, em_dashes === 0 e tell_score_raw === 0)', () => {
  const a11yCss = readFileSync(join(root, 'app/enterprise-a11y.css'), 'utf8');
  const microTextHits = [...a11yCss.matchAll(/font-size\s*:\s*(\d+(?:\.\d+)?)px/gi)]
    .filter(match => Number(match[1]) > 0 && Number(match[1]) < 13)
    .map(match => match[0]);
  assert.deepEqual(
    microTextHits,
    [],
    `enterprise-a11y.css não pode conter font-size < 13px (encontrado: ${microTextHits.join(', ')})`,
  );

  const offScaleSpacingHits = [];
  for (const decl of a11yCss.matchAll(/\b(?:padding|padding-(?:top|right|bottom|left)|gap)\s*:\s*([^;{}]+)/gi)) {
    const offValues = [...decl[1].matchAll(/(\d+(?:\.\d+)?)px/gi)]
      .map(match => Number(match[1]))
      .filter(px => px > 0 && px % 4 !== 0);
    if (offValues.length > 0) offScaleSpacingHits.push(decl[0].trim());
  }
  assert.deepEqual(
    offScaleSpacingHits,
    [],
    `enterprise-a11y.css não pode conter padding/gap fora da grade de 4px (encontrado: ${offScaleSpacingHits.join(', ')})`,
  );

  for (const relPath of [
    'lib/onboarding-draft.ts',
    'components/enterprise-dashboard.tsx',
    'components/enterprise-onboarding.tsx',
  ]) {
    const source = readFileSync(join(root, relPath), 'utf8');
    assert.equal(
      source.includes('—'),
      false,
      `${relPath} não pode conter travessão U+2014 (em_dashes deve permanecer 0)`,
    );
  }

  const baseline = JSON.parse(readFileSync(join(repoRoot, 'packages/tokens/slop_baseline.json'), 'utf8'));
  const metrics = baseline.targets?.['apps/arkhe-enterprise']?.metrics;
  assert.ok(metrics, 'slop_baseline.json deve declarar métricas para apps/arkhe-enterprise');
  assert.equal(metrics.micro_text, 0, 'baseline apps/arkhe-enterprise.micro_text deve estar zerado');
  assert.equal(metrics.off_scale_spacing, 0, 'baseline apps/arkhe-enterprise.off_scale_spacing deve estar zerado');
  assert.equal(metrics.em_dashes, 0, 'baseline apps/arkhe-enterprise.em_dashes deve estar zerado');

  const slopGateScript = join(repoRoot, 'packages/tokens/scripts/slop-gate.mjs');
  const res = spawnSync(
    process.execPath,
    [slopGateScript, '--strict', '--skip-build', '--target=apps/arkhe-enterprise'],
    { cwd: repoRoot, encoding: 'utf8', env: { ...process.env, SLOP_GATE_IN_G0: '1' } },
  );
  assert.equal(
    res.status,
    0,
    `slop-gate --strict deve passar em apps/arkhe-enterprise: ${res.stdout}\n${res.stderr}`,
  );
  assert.match(res.stdout, /micro_text:\s*0\b/);
  assert.match(res.stdout, /off_scale_spacing:\s*0\b/);
  assert.match(res.stdout, /em_dashes:\s*0\b/);
  assert.match(res.stdout, /tell_score_raw:\s*0\b/);
});

test('Contrato SEO: todas as rotas em sitemap.ts de arkhe-enterprise possuem metadata própria com canonical autorreferente e title <= 60 chars', () => {
  const sitemapSrc = readFileSync(join(root, 'app/sitemap.ts'), 'utf8');
  const sitemapRoutes = [...sitemapSrc.matchAll(/\$\{BASE_URL\}(\/[^`'"\s}]*)/g)].map(m => m[1]);
  assert.ok(sitemapRoutes.length >= 2, 'app/sitemap.ts deve declarar rotas indexáveis');

  function extractRouteMetadataSource(routePath) {
    const dir = routePath === '/' ? join(root, 'app') : join(root, 'app', routePath.slice(1));
    const candidates = [join(dir, 'page.tsx'), join(dir, 'layout.tsx')].filter(p => existsSync(p));
    for (const candidate of candidates) {
      const src = readFileSync(candidate, 'utf8');
      if (/export\s+const\s+metadata\b/.test(src)) {
        return { file: candidate, src };
      }
    }
    return null;
  }

  for (const routePath of sitemapRoutes) {
    const meta = extractRouteMetadataSource(routePath);
    assert.ok(meta, `Rota ${routePath} de sitemap.ts deve exportar metadata própria em page.tsx ou layout.tsx`);

    const canonicalMatch = meta.src.match(/alternates\s*:\s*\{\s*canonical\s*:\s*['"]([^'"]+)['"]/);
    assert.ok(canonicalMatch, `Rota ${routePath} (${meta.file}) deve declarar alternates.canonical`);
    const canonical = canonicalMatch[1];
    assert.equal(
      canonical,
      routePath,
      `Rota ${routePath} (${meta.file}) deve declarar alternates.canonical autorreferente igual a '${routePath}', obtido '${canonical}'`,
    );
    if (routePath !== '/') {
      assert.notEqual(
        canonical,
        '/',
        `Sub-rota ${routePath} (${meta.file}) não pode reutilizar canonical '/'`,
      );
    }

    const stringTitleMatch = meta.src.match(/\btitle\s*:\s*['"]([^'"]+)['"]/);
    const objectTitleMatch = meta.src.match(/\btitle\s*:\s*\{[^}]*\bdefault\s*:\s*['"]([^'"]+)['"]/s);
    const resolvedTitle = stringTitleMatch?.[1] ?? objectTitleMatch?.[1] ?? '';
    assert.ok(resolvedTitle.length > 0, `Rota ${routePath} (${meta.file}) deve declarar title não vazio`);
    assert.ok(
      resolvedTitle.length <= 60,
      `Rota ${routePath} (${meta.file}) deve manter title <= 60 chars (atual: ${resolvedTitle.length}: "${resolvedTitle}")`,
    );

    assert.match(
      meta.src,
      /\bdescription\s*:\s*['"][^'"]+['"]/,
      `Rota ${routePath} (${meta.file}) deve declarar description específica`,
    );
  }
});

test('A03 consumidor (arkhe-enterprise): commitEnterprise exige mediação arkhe-runtime-client (/v1) fail-closed e verifyEnterpriseProfileReceipt exige arkhe-verify-wasm', async () => {
  const { mkdtempSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const prevDataDir = process.env.ARKHE_INTRA_DATA_DIR;
  const prevUrl = process.env.ARKHE_RUNTIME_URL;
  const prevToken = process.env.ARKHE_RUNTIME_BEARER_TOKEN;
  const prevWasm = process.env.ARKHE_VERIFY_WASM_MODULE;

  if (!process.env.ARKHE_INTRA_DATA_DIR) {
    process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-enterprise-a03-'));
  }
  delete process.env.ARKHE_RUNTIME_URL;
  delete process.env.ARKHE_RUNTIME_BEARER_TOKEN;
  process.env.ARKHE_VERIFY_WASM_MODULE = '/nonexistent/arkhe_verify_wasm.js';

  try {
    const { verifyEnterpriseProfileReceipt } = await import('../../arkhe-intra/lib/enterprise.mjs');
    const { createRuntimeClientFromEnv, verifyRuntimeReceiptWithWasm } = await import(
      '../../arkhe-intra/lib/runtime-client.mjs'
    );
    assert.equal(
      typeof verifyEnterpriseProfileReceipt,
      'function',
      'enterprise.mjs deve exportar verifyEnterpriseProfileReceipt',
    );

    // (a) Sem arkhe-runtime configurado -> createRuntimeClientFromEnv falha fechado (503)
    assert.throws(
      () => createRuntimeClientFromEnv(),
      (err) => err?.status === 503 && err?.code === 'RUNTIME_UNCONFIGURED',
    );

    // (b) verifyRuntimeReceiptWithWasm falha fechado se arkhe-verify-wasm estiver indisponível
    const receipt = {
      source: 'arkhe-runtime-client/v1',
      endpoint: '/v1/work',
      status: 'admitted',
      record_hash: 'e'.repeat(64),
      formal_verdict: 'ADMITTED',
      containment_gate: 'ALLOW',
      wormgraph_committed: true,
      admitted_at: new Date().toISOString(),
      evidence_digest: 'e'.repeat(64),
    };
    assert.throws(
      () => verifyRuntimeReceiptWithWasm({ receipt }),
      (err) => err?.status === 503 && err?.code === 'VERIFY_WASM_UNAVAILABLE',
    );

    // (c) Com arkhe-verify-wasm injetado -> retorna PASS exclusivamente pelo motor WASM
    let wasmCalls = 0;
    const verified = verifyRuntimeReceiptWithWasm({
      receipt,
      wasm: {
        blake3_hex() {
          wasmCalls += 1;
          return 'f'.repeat(64);
        },
      },
    });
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

