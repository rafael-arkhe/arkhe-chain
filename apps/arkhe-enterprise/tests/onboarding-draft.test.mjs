import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ONBOARDING_DRAFT_STORAGE_KEY,
  clearOnboardingDraft,
  isPreviewExpired,
  loadOnboardingDraft,
  resolveRestoredStep,
  saveOnboardingDraft,
} from '../lib/onboarding-draft.ts';
import {
  evaluateOnboardingReadiness,
  evaluateStep5CommitReadiness,
} from '../lib/onboarding-readiness.ts';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function createMemoryStorage() {
  const map = new Map();
  return {
    getItem(key) {
      return map.has(key) ? map.get(key) : null;
    },
    setItem(key, value) {
      map.set(key, String(value));
    },
    removeItem(key) {
      map.delete(key);
    },
  };
}

test('onboarding draft persists Steps 0-4 metadata, excludes Step 5 secrets, and exposes inline preview refresh', () => {
  const storage = createMemoryStorage();
  const baseDraft = {
    step: 4,
    company: 'Arkhe Serviços Ltda',
    cnpj: '11.222.333/0001-81',
    cnae: '6201-5/01',
    sectorId: 'technology',
    departments: ['legal', 'engineering'],
    integrations: ['sso'],
  };

  // Round-trip Steps 0-4 metadata while stripping Step 5 secrets if passed.
  const saved = saveOnboardingDraft(
    {
      ...baseDraft,
      key: '-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----',
      files: { constitution: { name: 'contrato.pdf' } },
      representationId: 'rep-123',
      confirmed: true,
      certificatePem: '-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----',
      intermediatePems: ['-----BEGIN CERTIFICATE-----\nINTER\n-----END CERTIFICATE-----'],
    },
    storage,
  );
  assert.equal(saved, true);

  const rawStored = storage.getItem(ONBOARDING_DRAFT_STORAGE_KEY);
  assert.ok(rawStored);
  const parsedStored = JSON.parse(rawStored);
  assert.deepEqual(parsedStored, baseDraft);
  assert.equal('key' in parsedStored, false);
  assert.equal('files' in parsedStored, false);
  assert.equal('representationId' in parsedStored, false);
  assert.equal('confirmed' in parsedStored, false);
  assert.equal('certificatePem' in parsedStored, false);
  assert.equal('intermediatePems' in parsedStored, false);

  const loaded = loadOnboardingDraft(storage);
  assert.deepEqual(loaded, baseDraft);

  // Reject .pem private key material embedded in metadata fields.
  const rejectedPem = saveOnboardingDraft(
    {
      ...baseDraft,
      company: '-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----',
    },
    storage,
  );
  assert.equal(rejectedPem, false);

  // Drop malformed JSON and tampered PEM payloads safely on load.
  storage.setItem(ONBOARDING_DRAFT_STORAGE_KEY, '{not-valid-json');
  assert.equal(loadOnboardingDraft(storage), null);
  assert.equal(storage.getItem(ONBOARDING_DRAFT_STORAGE_KEY), null);

  storage.setItem(
    ONBOARDING_DRAFT_STORAGE_KEY,
    JSON.stringify({
      ...baseDraft,
      cnpj: '-----BEGIN ENCRYPTED PRIVATE KEY-----\nABC\n-----END ENCRYPTED PRIVATE KEY-----',
    }),
  );
  assert.equal(loadOnboardingDraft(storage), null);
  assert.equal(storage.getItem(ONBOARDING_DRAFT_STORAGE_KEY), null);

  // Guard private-browsing / quota errors without throwing.
  const throwingStorage = {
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
  assert.equal(saveOnboardingDraft(baseDraft, throwingStorage), false);
  assert.equal(loadOnboardingDraft(throwingStorage), null);
  assert.doesNotThrow(() => clearOnboardingDraft(throwingStorage));

  // Clear draft removes stored value.
  saveOnboardingDraft(baseDraft, storage);
  clearOnboardingDraft(storage);
  assert.equal(loadOnboardingDraft(storage), null);

  // Preview expiry checks and step clamping when preview is missing or expired.
  const now = 1_700_000_000_000;
  const activePreview = { expiresAt: now + 60_000 };
  const expiredPreview = { expiresAt: now - 1_000 };
  assert.equal(isPreviewExpired(null, now), true);
  assert.equal(isPreviewExpired(expiredPreview, now), true);
  assert.equal(isPreviewExpired(activePreview, now), false);

  assert.equal(resolveRestoredStep({ ...baseDraft, step: 5 }, activePreview, now), 5);
  assert.equal(resolveRestoredStep({ ...baseDraft, step: 5 }, null, now), 4);
  assert.equal(resolveRestoredStep({ ...baseDraft, step: 5 }, expiredPreview, now), 4);
  assert.equal(resolveRestoredStep({ ...baseDraft, step: 2 }, null, now), 4);
  assert.equal(resolveRestoredStep({ ...baseDraft, step: 5, sectorId: '' }, null, now), 1);
  assert.equal(resolveRestoredStep({ ...baseDraft, step: 2, sectorId: '' }, expiredPreview, now), 1);
  assert.equal(resolveRestoredStep({ ...baseDraft, step: 3 }, null, now), 3);

  // Consumer verification: inline preview refresh and logout cleanup wired in UI components.
  const onboardingSource = readFileSync(
    join(root, 'components/enterprise-onboarding.tsx'),
    'utf8',
  );
  assert.match(onboardingSource, /Atualizar preview/);
  assert.match(onboardingSource, /onClick=\{\(\) => void generate\(5\)\}/);
  assert.match(onboardingSource, /clearOnboardingDraft\(\)/);
  assert.match(onboardingSource, /isPreviewExpired/);
  assert.equal(
    onboardingSource.includes('Se expirar, volte e gere outro.'),
    false,
    'Backtrack-only expiry copy must be replaced with inline refresh guidance',
  );

  const contextSource = readFileSync(join(root, 'components/enterprise-context.tsx'), 'utf8');
  const clearIndex = contextSource.indexOf('clearOnboardingDraft()');
  const queryClearIndex = contextSource.indexOf('queryClient.clear()');
  assert.ok(clearIndex !== -1, 'Logout handler must call clearOnboardingDraft()');
  assert.ok(
    clearIndex < queryClearIndex,
    'clearOnboardingDraft() must run before queryClient.clear() on logout',
  );
});

test('onboarding draft excludes certificatePem and intermediatePems secrets from sessionStorage', () => {
  const storage = createMemoryStorage();
  const baseDraft = {
    step: 4,
    company: 'Arkhe Serviços Ltda',
    cnpj: '11.222.333/0001-81',
    cnae: '6201-5/01',
    sectorId: 'technology',
    departments: ['legal'],
    integrations: [],
  };

  const sampleCertPem = '-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----';

  assert.equal(
    saveOnboardingDraft(
      {
        ...baseDraft,
        certificatePem: sampleCertPem,
        intermediatePems: [sampleCertPem],
        representationId: 'rep-icp-01',
      },
      storage,
    ),
    true,
  );
  const stored = JSON.parse(storage.getItem(ONBOARDING_DRAFT_STORAGE_KEY));
  assert.equal('certificatePem' in stored, false);
  assert.equal('intermediatePems' in stored, false);
  assert.equal('representationId' in stored, false);
  assert.deepEqual(stored, baseDraft);

  // Strip certificatePem and intermediatePems if injected directly into storage.
  storage.setItem(
    ONBOARDING_DRAFT_STORAGE_KEY,
    JSON.stringify({
      ...baseDraft,
      certificatePem: sampleCertPem,
      intermediatePems: [sampleCertPem],
    }),
  );
  const loaded = loadOnboardingDraft(storage);
  assert.deepEqual(loaded, baseDraft);

  // Reject PEM certificate blocks embedded in draft text fields.
  assert.equal(
    saveOnboardingDraft({ ...baseDraft, company: sampleCertPem }, storage),
    false,
  );
});

test('evaluateOnboardingReadiness and evaluateStep5CommitReadiness enforce all server and form prerequisites', () => {
  const allMissing = evaluateOnboardingReadiness({
    registryConfigured: false,
    representationPolicy: {
      phase: 'external',
      implemented: ['ECnpj', 'PowerOfAttorney'],
      pending: ['Qsa'],
      gatewayConfigured: false,
      custodyConfigured: false,
      powersVerified: false,
    },
  });
  assert.equal(allMissing.ready, false);
  assert.equal(allMissing.previewOnly, true);
  assert.deepEqual(
    allMissing.missingServices.map(item => item.id),
    ['serpro', 'gateway', 'custody'],
  );
  assert.match(allMissing.summary, /Modo somente pré-visualização/);

  const partialMissing = evaluateOnboardingReadiness({
    registryConfigured: true,
    representationPolicy: {
      phase: 'external',
      implemented: ['ECnpj', 'PowerOfAttorney'],
      pending: ['Qsa'],
      gatewayConfigured: false,
      custodyConfigured: true,
      powersVerified: false,
    },
  });
  assert.equal(partialMissing.ready, false);
  assert.equal(partialMissing.previewOnly, true);
  assert.deepEqual(
    partialMissing.missingServices.map(item => item.id),
    ['gateway'],
  );

  const allReady = evaluateOnboardingReadiness({
    registryConfigured: true,
    representationPolicy: {
      phase: 'external',
      implemented: ['ECnpj', 'PowerOfAttorney'],
      pending: ['Qsa'],
      gatewayConfigured: true,
      custodyConfigured: true,
      powersVerified: true,
    },
  });
  assert.equal(allReady.ready, true);
  assert.equal(allReady.previewOnly, false);
  assert.deepEqual(allReady.missingServices, []);

  // Step 5 commit stays disabled whenever any prerequisite is missing.
  assert.equal(
    evaluateStep5CommitReadiness({
      readiness: allMissing,
      representationId: 'rep-1',
      confirmed: true,
      previewExpired: false,
    }).canCommit,
    false,
  );
  assert.equal(
    evaluateStep5CommitReadiness({
      readiness: partialMissing,
      representationId: 'rep-1',
      confirmed: true,
      previewExpired: false,
    }).canCommit,
    false,
  );
  assert.equal(
    evaluateStep5CommitReadiness({
      readiness: allReady,
      representationId: '',
      confirmed: true,
      previewExpired: false,
    }).canCommit,
    false,
  );
  assert.equal(
    evaluateStep5CommitReadiness({
      readiness: allReady,
      representationId: 'rep-1',
      confirmed: false,
      previewExpired: false,
    }).canCommit,
    false,
  );
  assert.equal(
    evaluateStep5CommitReadiness({
      readiness: allReady,
      representationId: 'rep-1',
      confirmed: true,
      previewExpired: true,
    }).canCommit,
    false,
  );

  const readyToCommit = evaluateStep5CommitReadiness({
    readiness: allReady,
    representationId: 'rep-1',
    confirmed: true,
    previewExpired: false,
  });
  assert.equal(readyToCommit.canCommit, true);
  assert.deepEqual(readyToCommit.pending, []);
});

test('onboarding preflight gate, Step 5 readiness/representation guards, and plain pt-BR copy', () => {
  const onboardingSource = readFileSync(
    join(root, 'components/enterprise-onboarding.tsx'),
    'utf8',
  );
  const representationSource = readFileSync(
    join(root, 'components/enterprise-representation.tsx'),
    'utf8',
  );
  const contextSource = readFileSync(join(root, 'components/enterprise-context.tsx'), 'utf8');

  // Preflight gate driven by server onboardingReadiness with session-local preview-only opt-in.
  assert.match(onboardingSource, /const readiness = data\.onboardingReadiness/);
  assert.match(onboardingSource, /if \(!readiness\.canCommit && !previewOnlyAccepted\)/);
  assert.match(onboardingSource, /Continuar em modo de pré-visualização/);
  assert.match(onboardingSource, /readiness\.blockers\.map/);

  // Step 5 submit guard and disabled Confirmar perfil button require readiness.canCommit + representationId.
  assert.match(
    onboardingSource,
    /if \(!readiness\.canCommit \|\| !representationId \|\| !preview \|\| !confirmed \|\| isPreviewExpired\(preview\) \|\| busy\) return;/,
  );
  assert.match(
    onboardingSource,
    /\(step === 5 && \(!readiness\.canCommit \|\| !representationId \|\| !confirmed \|\| previewExpired\)\)/,
  );

  // Plain pt-BR copy in onboarding and footer.
  assert.match(onboardingSource, /PRÉ-VISUALIZAÇÃO OBRIGATÓRIA/);
  assert.match(onboardingSource, /CÓDIGO DE VERIFICAÇÃO DA PRÉ-VISUALIZAÇÃO \(SHA-256\)/);
  assert.match(
    onboardingSource,
    /A confirmação exige consulta cadastral ativa na Receita Federal \(Serpro\) com dados coincidentes\./,
  );
  assert.match(
    contextSource,
    /Arkhe Enterprise · Evidência verificável · A visualização se adapta ao seu perfil\./,
  );

  // Representation UI removes legacy phase/generic gating and supports ICP-Brasil ECnpj + PowerOfAttorney.
  assert.equal(
    representationSource.includes("policy.phase === 'internal'"),
    false,
    'Legacy phase === internal gate must be removed',
  );
  assert.equal(
    representationSource.includes("sectorId === 'generic'"),
    false,
    'Legacy sectorId === generic gate must be removed',
  );
  assert.equal(
    representationSource.includes('Poderes legais não verificados'),
    false,
    'Stale unverified powers message must be replaced',
  );
  assert.match(representationSource, /policy\.gatewayConfigured/);
  assert.match(representationSource, /policy\.custodyConfigured/);
  assert.match(representationSource, /policy\.powersVerified/);
  assert.match(representationSource, /value="ECnpj"/);
  assert.match(representationSource, /value="PowerOfAttorney"/);
  assert.match(
    representationSource,
    /capacity === 'attorney' \|\| kind === 'PowerOfAttorney'/,
  );
  assert.match(representationSource, /certificatePem/);
  assert.match(representationSource, /intermediatePems/);
  assert.match(representationSource, /setCertificateFile\(null\)/);
  assert.match(representationSource, /setIntermediateFiles\(\[\]\)/);
  assert.match(representationSource, /RFC 3161/);

  // Zero internal jargon across all enterprise UI components.
  const componentsDir = join(root, 'components');
  for (const entry of readdirSync(componentsDir)) {
    if (!entry.endsWith('.tsx') && !entry.endsWith('.ts')) continue;
    const source = readFileSync(join(componentsDir, entry), 'utf8');
    for (const forbidden of ['ADR-010', 'ADR-008', 'CATÁLOGO NÃO ASSINADO', 'O commit']) {
      assert.equal(
        source.includes(forbidden),
        false,
        `${entry} must not contain user-facing internal jargon: ${forbidden}`,
      );
    }
  }
});
