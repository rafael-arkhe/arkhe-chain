import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ENTERPRISE_DASHBOARD_ERROR_FALLBACK,
  ENTERPRISE_ERROR_FALLBACK,
  MAX_REPRESENTATION_CERT_PEM_BYTES,
  ONBOARDING_DRAFT_STORAGE_KEY,
  REPRESENTATION_ERROR_FALLBACK,
  REPRESENTATION_UNKNOWN_ERROR,
  canJumpToOnboardingStep,
  clearOnboardingDraft,
  formatAttachmentSize,
  formatAttachmentSummary,
  formatEnterpriseError,
  formatRepresentationError,
  indexById,
  isPreviewExpired,
  loadOnboardingDraft,
  readPemFileDraft,
  resolveEnterpriseDashboardViewState,
  resolveRestoredStep,
  saveOnboardingDraft,
  validatePemChainDraft,
} from '../lib/onboarding-draft.ts';
import { formatUiError } from '../../arkhe-intra/lib/client.ts';
import { sectors as catalogSectors } from '../../arkhe-intra/lib/enterprise-catalog.mjs';
import {
  evaluateOnboardingReadiness,
  evaluateStep5CommitReadiness,
  filterOnboardingSectors,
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

  // Step 5 submit guard preserves fresh expiry check; Confirmar perfil button delegates disabled to step5Readiness.canCommit.
  assert.match(
    onboardingSource,
    /if \(!readiness\.canCommit \|\| !representationId \|\| !preview \|\| !confirmed \|\| isPreviewExpired\(preview\) \|\| busy\) return;/,
  );
  assert.equal(
    onboardingSource.includes(
      '(step === 5 && (!readiness.canCommit || !representationId || !confirmed || previewExpired))',
    ),
    false,
    'Expressão booleana inline duplicada no passo 5 deve ser removida em favor de step5Readiness.canCommit',
  );
  assert.match(
    onboardingSource,
    /\(step === 5 && !step5Readiness\.canCommit\)/,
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

test('canJumpToOnboardingStep permite apenas etapas concluídas e preserva invariante de preview expirado', () => {
  // Permite voltar para qualquer etapa anterior (< currentStep).
  assert.equal(canJumpToOnboardingStep(1, 0), true);
  assert.equal(canJumpToOnboardingStep(5, 0), true);
  assert.equal(canJumpToOnboardingStep(5, 4), true);
  assert.equal(canJumpToOnboardingStep(3, 2), true);

  // Bloqueia etapa atual, etapas futuras e valores fora do intervalo/não inteiros.
  assert.equal(canJumpToOnboardingStep(0, 0), false);
  assert.equal(canJumpToOnboardingStep(3, 3), false);
  assert.equal(canJumpToOnboardingStep(2, 3), false);
  assert.equal(canJumpToOnboardingStep(0, 5), false);
  assert.equal(canJumpToOnboardingStep(5, -1), false);
  assert.equal(canJumpToOnboardingStep(6, 2), false);
  assert.equal(canJumpToOnboardingStep(3, 1.5), false);
  assert.equal(canJumpToOnboardingStep(Number.NaN, 0), false);

  // Mantém invariante de limpeza/rebaixamento quando o preview está expirado ao restaurar rascunho.
  const now = 1_700_000_000_000;
  const expiredPreview = { expiresAt: now - 5_000 };
  const draftAtStep5 = {
    step: 5,
    company: 'Arkhe Serviços Ltda',
    cnpj: '11.222.333/0001-81',
    cnae: '6201-5/01',
    sectorId: 'technology',
    departments: ['legal'],
    integrations: [],
  };
  assert.equal(resolveRestoredStep(draftAtStep5, expiredPreview, now), 4);
  assert.equal(resolveRestoredStep({ ...draftAtStep5, step: 2 }, expiredPreview, now), 4);
  assert.equal(
    resolveRestoredStep({ ...draftAtStep5, step: 2, sectorId: '' }, expiredPreview, now),
    1,
  );
});

test('formatAttachmentSize e formatAttachmentSummary formatam metadados sem vazar PEM para storage', () => {
  assert.equal(formatAttachmentSize(0), '0 B');
  assert.equal(formatAttachmentSize(512), '512 B');
  assert.equal(formatAttachmentSize(1024), '1,0 KiB');
  assert.equal(formatAttachmentSize(1536), '1,5 KiB');
  assert.equal(formatAttachmentSize(2 * 1024 * 1024 + 512 * 1024), '2,5 MiB');
  assert.equal(formatAttachmentSize(-10), '0 B');
  assert.equal(formatAttachmentSize(Number.NaN), '0 B');

  const pdfSummary = formatAttachmentSummary({ name: 'contrato-social.pdf', size: 245_760 });
  assert.deepEqual(pdfSummary, {
    name: 'contrato-social.pdf',
    sizeBytes: 245_760,
    formattedSize: '240,0 KiB',
    label: 'contrato-social.pdf (240,0 KiB)',
  });

  // Nome contendo bloco PEM nunca é propagado em claro.
  const pemInName = formatAttachmentSummary({
    name: '-----BEGIN PRIVATE KEY-----secret.pem',
    size: 2048,
  });
  assert.equal(pemInName.name, 'arquivo-sem-nome');
  assert.equal(pemInName.formattedSize, '2,0 KiB');

  // Remoção individual de anexo em lista em memória e garantia de que nenhum PEM/anexo vaza ao storage.
  const attachments = [
    { name: 'intermediario-1.pem', size: 1800 },
    { name: 'intermediario-2.pem', size: 2200 },
  ];
  const remaining = attachments.filter((_, idx) => idx !== 0).map(formatAttachmentSummary);
  assert.equal(remaining.length, 1);
  assert.equal(remaining[0].name, 'intermediario-2.pem');

  const storage = createMemoryStorage();
  const baseDraft = {
    step: 5,
    company: 'Arkhe Serviços Ltda',
    cnpj: '11.222.333/0001-81',
    cnae: '6201-5/01',
    sectorId: 'technology',
    departments: ['legal'],
    integrations: [],
  };
  assert.equal(
    saveOnboardingDraft(
      {
        ...baseDraft,
        attachments: remaining,
        attachmentSummaries: remaining,
        key: '-----BEGIN PRIVATE KEY-----\nTOPSECRET\n-----END PRIVATE KEY-----',
        certificatePem: '-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----',
      },
      storage,
    ),
    true,
  );
  const rawStored = storage.getItem(ONBOARDING_DRAFT_STORAGE_KEY);
  assert.ok(rawStored);
  assert.equal(rawStored.includes('BEGIN PRIVATE KEY'), false);
  assert.equal(rawStored.includes('BEGIN CERTIFICATE'), false);
  assert.equal(rawStored.includes('intermediario-2.pem'), false);
  const parsed = JSON.parse(rawStored);
  assert.equal('attachments' in parsed, false);
  assert.equal('attachmentSummaries' in parsed, false);
});

test('UI de onboarding e representação conecta stepper clicável e controles de anexo com remoção e reset', () => {
  const onboardingSource = readFileSync(
    join(root, 'components/enterprise-onboarding.tsx'),
    'utf8',
  );
  assert.match(onboardingSource, /canJumpToOnboardingStep\(step, index\)/);
  assert.match(onboardingSource, /className="ent-step-button"/);
  assert.match(onboardingSource, /onClick=\{\(\) => go\(index\)\}/);

  const representationSource = readFileSync(
    join(root, 'components/enterprise-representation.tsx'),
    'utf8',
  );
  assert.match(representationSource, /formatAttachmentSummary/);
  assert.match(representationSource, /function AttachmentField/);
  assert.match(representationSource, /event\.target\.value = ''/);
  assert.match(representationSource, /resetFileInputs\(\)/);
  assert.match(representationSource, /Remover/);
});

test('readPemFileDraft rejeita arquivo vazio ou acima de 64 KiB sem invocar file.text() e enterprise-representation usa formatRepresentationError', async () => {
  const validPem =
    '-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----';

  // Arquivo vazio (0 bytes) não pode invocar file.text().
  let emptyTextCalled = false;
  const emptyDraft = await readPemFileDraft({
    name: 'vazio.pem',
    size: 0,
    text: async () => {
      emptyTextCalled = true;
      return validPem;
    },
  });
  assert.equal(emptyTextCalled, false, 'file.text() não deve ser invocado para arquivo vazio');
  assert.deepEqual(emptyDraft, { name: 'vazio.pem', sizeBytes: 0, pem: '' });
  const emptyChain = validatePemChainDraft({ leaf: emptyDraft, intermediates: [] });
  assert.equal(emptyChain.ready, false);
  assert.equal(emptyChain.status, 'invalid');
  assert.ok(
    emptyChain.errors.includes('O certificado ICP-Brasil PEM deve ter entre 1 byte e 64 KiB.'),
  );

  // Arquivo acima de 64 KiB não pode invocar file.text().
  let oversizedTextCalled = false;
  const oversizedDraft = await readPemFileDraft({
    name: 'gigante.pem',
    size: MAX_REPRESENTATION_CERT_PEM_BYTES + 1,
    text: async () => {
      oversizedTextCalled = true;
      return validPem;
    },
  });
  assert.equal(
    oversizedTextCalled,
    false,
    'file.text() não deve ser invocado para arquivo acima de 64 KiB',
  );
  assert.deepEqual(oversizedDraft, {
    name: 'gigante.pem',
    sizeBytes: MAX_REPRESENTATION_CERT_PEM_BYTES + 1,
    pem: '',
  });
  const oversizedChain = validatePemChainDraft({ leaf: oversizedDraft, intermediates: [] });
  assert.equal(oversizedChain.ready, false);
  assert.equal(oversizedChain.status, 'invalid');
  assert.ok(
    oversizedChain.errors.includes('O certificado ICP-Brasil PEM deve ter entre 1 byte e 64 KiB.'),
  );

  // Tamanho negativo ou não finito também bloqueia file.text().
  let nanTextCalled = false;
  const nanDraft = await readPemFileDraft({
    name: 'nan.pem',
    size: Number.NaN,
    text: async () => {
      nanTextCalled = true;
      return validPem;
    },
  });
  assert.equal(nanTextCalled, false);
  assert.equal(nanDraft.pem, '');

  // Arquivo dentro do limite (inclusive exatamente 64 KiB) lê via file.text().
  let validTextCalled = 0;
  const validDraft = await readPemFileDraft({
    name: 'titular.pem',
    size: MAX_REPRESENTATION_CERT_PEM_BYTES,
    text: async () => {
      validTextCalled += 1;
      return validPem;
    },
  });
  assert.equal(validTextCalled, 1);
  assert.deepEqual(validDraft, {
    name: 'titular.pem',
    sizeBytes: MAX_REPRESENTATION_CERT_PEM_BYTES,
    pem: validPem,
  });
  assert.equal(validatePemChainDraft({ leaf: validDraft, intermediates: [] }).ready, true);

  // Falha de leitura em file.text() retorna pem vazio sem lançar exceção.
  const failedReadDraft = await readPemFileDraft({
    name: 'erro-leitura.pem',
    size: 128,
    text: async () => {
      throw new Error('NotReadableError');
    },
  });
  assert.deepEqual(failedReadDraft, { name: 'erro-leitura.pem', sizeBytes: 128, pem: '' });

  // formatRepresentationError trata Error, strings e valores não-Error sem acesso inseguro.
  assert.equal(REPRESENTATION_UNKNOWN_ERROR, REPRESENTATION_ERROR_FALLBACK);
  assert.equal(formatRepresentationError(new Error('  Falha no servidor  ')), 'Falha no servidor');
  assert.equal(formatRepresentationError(new Error('   ')), REPRESENTATION_ERROR_FALLBACK);
  assert.equal(formatRepresentationError('Erro textual'), 'Erro textual');
  assert.equal(formatRepresentationError('   '), REPRESENTATION_ERROR_FALLBACK);
  assert.equal(formatRepresentationError(null), REPRESENTATION_ERROR_FALLBACK);
  assert.equal(formatRepresentationError(undefined), REPRESENTATION_ERROR_FALLBACK);
  assert.equal(formatRepresentationError({ message: 'nao-error' }), REPRESENTATION_ERROR_FALLBACK);
  assert.equal(formatRepresentationError({ code: 500 }), REPRESENTATION_ERROR_FALLBACK);

  // Verificação de consumidor em enterprise-representation.tsx.
  const representationSource = readFileSync(
    join(root, 'components/enterprise-representation.tsx'),
    'utf8',
  );
  assert.equal(
    /function\s+readPemFileDraft\b/.test(representationSource),
    false,
    'enterprise-representation.tsx não deve manter cópia local de readPemFileDraft',
  );
  assert.equal(
    representationSource.includes('(failure as Error).message'),
    false,
    'enterprise-representation.tsx não pode usar cast inseguro (failure as Error).message',
  );
  assert.match(
    representationSource,
    /import\s*\{[\s\S]*\breadPemFileDraft\b[\s\S]*\}\s*from\s*['"]@\/lib\/onboarding-draft['"]/,
    'enterprise-representation.tsx deve importar readPemFileDraft de @/lib/onboarding-draft',
  );
  assert.match(
    representationSource,
    /import\s*\{[\s\S]*\bformatRepresentationError\b[\s\S]*\}\s*from\s*['"]@\/lib\/onboarding-draft['"]/,
    'enterprise-representation.tsx deve importar formatRepresentationError de @/lib/onboarding-draft',
  );
  assert.match(
    representationSource,
    /setError\(formatRepresentationError\(failure\)\)/,
    'enterprise-representation.tsx deve formatar erros no catch via formatRepresentationError(failure)',
  );
  assert.doesNotMatch(
    representationSource,
    /\.map\(readPemFileDraft\)/,
    'map não deve passar o índice do array como maxBytes para readPemFileDraft',
  );

  const recordStart = representationSource.indexOf('async function record()');
  const recordEnd = representationSource.indexOf('return (', recordStart);
  assert.ok(recordStart !== -1 && recordEnd > recordStart, 'record() deve existir no componente');
  const recordBody = representationSource.slice(recordStart, recordEnd);
  assert.equal(
    recordBody.includes('readPemFileDraft'),
    false,
    'record() não deve reler certificateFile/intermediateFiles via readPemFileDraft',
  );
  assert.match(
    recordBody,
    /if\s*\(\s*readingPem\s*\)/,
    'record() deve bloquear execução enquanto readingPem estiver ativo',
  );
  assert.match(
    recordBody,
    /if\s*\(\s*!pemChain\.ready\s*\|\|\s*!pemChain\.certificatePem\s*\)/,
    'record() deve reutilizar pemChain já validado antes de chamar executeRepresentationFlow',
  );
  assert.match(
    representationSource,
    /disabled=\{busy \|\| readingPem \|\| !pemChain\.ready\}/,
    'botão de envio deve permanecer desabilitado enquanto busy ou readingPem estiver ativo',
  );
});

test('formatUiError e formatEnterpriseError: fail-closed em pt-BR e zero casts inseguros em enterprise-onboarding.tsx', () => {
  const fallback = 'Não foi possível concluir o onboarding da organização.';

  for (const [label, fn] of [
    ['formatUiError', formatUiError],
    ['formatEnterpriseError', formatEnterpriseError],
  ]) {
    assert.equal(fn(new Error('Falha no Serpro'), fallback), 'Falha no Serpro', `${label} Error('msg')`);
    assert.equal(fn(new Error('   '), fallback), fallback, `${label} Error('   ')`);
    assert.equal(fn(new Error(''), fallback), fallback, `${label} Error('')`);
    assert.equal(fn('Erro textual', fallback), 'Erro textual', `${label} string`);
    assert.equal(fn('   ', fallback), fallback, `${label} string vazia`);
    assert.equal(fn({ message: 'objeto-nao-error' }, fallback), fallback, `${label} objeto`);
    assert.equal(fn(undefined, fallback), fallback, `${label} undefined`);
    assert.equal(fn(null, fallback), fallback, `${label} null`);
  }
  assert.equal(formatEnterpriseError(undefined, '   '), ENTERPRISE_ERROR_FALLBACK);

  const onboardingSource = readFileSync(
    join(root, 'components/enterprise-onboarding.tsx'),
    'utf8',
  );
  assert.equal(
    onboardingSource.includes('as Error).message'),
    false,
    'enterprise-onboarding.tsx não pode usar cast inseguro as Error).message',
  );
  assert.match(
    onboardingSource,
    /import\s*\{[\s\S]*\bformatEnterpriseError\b[\s\S]*\}\s*from\s*['"]@\/lib\/onboarding-draft['"]/,
    'enterprise-onboarding.tsx deve importar formatEnterpriseError de @/lib/onboarding-draft',
  );
  assert.match(
    onboardingSource,
    /\bformatEnterpriseError\s*\(\s*failure\s*,/,
    'enterprise-onboarding.tsx deve formatar erros via formatEnterpriseError(failure, ...)',
  );
});

test('filterOnboardingSectors filtra os 13 setores por nome e retenção preservando imutabilidade', () => {
  assert.equal(catalogSectors.length, 13, 'Catálogo canônico deve conter os 13 setores');

  // Busca vazia ou apenas espaços devolve todos os 13 setores sem mutar a lista original.
  const allFromEmpty = filterOnboardingSectors(catalogSectors, '');
  const allFromSpaces = filterOnboardingSectors(catalogSectors, '   ');
  assert.equal(allFromEmpty.length, 13);
  assert.equal(allFromSpaces.length, 13);
  assert.notEqual(allFromEmpty, catalogSectors);

  // Busca case-insensitive e sem acentos por nome.
  assert.deepEqual(
    filterOnboardingSectors(catalogSectors, 'saude').map(item => item.id),
    ['health'],
  );
  assert.deepEqual(
    filterOnboardingSectors(catalogSectors, 'EDUCACAO').map(item => item.id),
    ['education'],
  );
  assert.deepEqual(
    filterOnboardingSectors(catalogSectors, 'generico').map(item => item.id),
    ['generic'],
  );

  // Busca por política de retenção proposta.
  assert.deepEqual(
    filterOnboardingSectors(catalogSectors, '20 anos').map(item => item.id),
    ['health'],
  );
  assert.deepEqual(
    filterOnboardingSectors(catalogSectors, 'permanente').map(item => item.id),
    ['education'],
  );
  assert.deepEqual(
    filterOnboardingSectors(catalogSectors, '5 anos').map(item => item.id),
    ['legal', 'manufacturing', 'technology', 'retail'],
  );

  // Consulta sem correspondência retorna lista vazia.
  assert.deepEqual(filterOnboardingSectors(catalogSectors, 'setor-inexistente'), []);
});

test('evaluateStep5CommitReadiness aceita readiness do servidor e enterprise-onboarding.tsx conecta blockers e filtro de setor', () => {
  const blockedServer = evaluateStep5CommitReadiness({
    readiness: {
      canCommit: false,
      mode: 'preview_only',
      blockers: [
        {
          code: 'serpro_unconfigured',
          title: 'Consulta cadastral Serpro',
          detail: 'Consulta cadastral na Receita Federal (Serpro) não configurada no servidor.',
        },
      ],
    },
    representationId: '',
    confirmed: false,
    previewExpired: true,
  });
  assert.equal(blockedServer.canCommit, false);
  assert.equal(blockedServer.blockers.length, 4);
  assert.deepEqual(blockedServer.blockers, blockedServer.pending);
  assert.ok(blockedServer.blockers.some(item => /Serpro/i.test(item)));
  assert.ok(blockedServer.blockers.some(item => /ICP-Brasil/i.test(item)));
  assert.ok(blockedServer.blockers.some(item => /expirou/i.test(item)));
  assert.ok(blockedServer.blockers.some(item => /caixa de revisão/i.test(item)));

  const readyServer = evaluateStep5CommitReadiness({
    readiness: {
      canCommit: true,
      mode: 'ready',
      blockers: [],
    },
    representationId: 'rep-server-1',
    confirmed: true,
    previewExpired: false,
  });
  assert.equal(readyServer.canCommit, true);
  assert.deepEqual(readyServer.blockers, []);
  assert.deepEqual(readyServer.pending, []);

  // Verificação em consumidor: falha imediatamente se o controle for removido de enterprise-onboarding.tsx.
  const onboardingSource = readFileSync(
    join(root, 'components/enterprise-onboarding.tsx'),
    'utf8',
  );
  assert.match(
    onboardingSource,
    /import\s*\{[\s\S]*\bevaluateStep5CommitReadiness\b[\s\S]*\}\s*from\s*['"]@\/lib\/onboarding-readiness['"]/,
    'enterprise-onboarding.tsx deve importar evaluateStep5CommitReadiness de @/lib/onboarding-readiness',
  );
  assert.match(
    onboardingSource,
    /import\s*\{[\s\S]*\bfilterOnboardingSectors\b[\s\S]*\}\s*from\s*['"]@\/lib\/onboarding-readiness['"]/,
    'enterprise-onboarding.tsx deve importar filterOnboardingSectors de @/lib/onboarding-readiness',
  );
  assert.match(
    onboardingSource,
    /const\s+step5Readiness\s*=\s*evaluateStep5CommitReadiness\(/,
    'enterprise-onboarding.tsx deve derivar step5Readiness via evaluateStep5CommitReadiness(...)',
  );
  assert.match(
    onboardingSource,
    /disabled=\{[^}]*step === 5 && !step5Readiness\.canCommit[^}]*\}/,
    'botão "Confirmar perfil" deve derivar disabled de !step5Readiness.canCommit',
  );
  assert.match(
    onboardingSource,
    /role="status"[^>]*aria-label="Requisitos pendentes para confirmar o perfil"/,
    'passo 5 deve expor os requisitos pendentes em região acessível com role="status" e aria-label',
  );
  assert.match(
    onboardingSource,
    /step5Readiness\.blockers\.map\(/,
    'passo 5 deve listar explicitamente cada item de step5Readiness.blockers',
  );
  assert.match(
    onboardingSource,
    /filterOnboardingSectors\(data\.sectors,\s*sectorQuery\)/,
    'passo 1 deve filtrar os setores via filterOnboardingSectors(data.sectors, sectorQuery)',
  );
  assert.match(
    onboardingSource,
    /type="search"/,
    'passo 1 deve renderizar campo de busca <input type="search"> para os setores',
  );
});

test('resolveEnterpriseDashboardViewState separa loading, error, empty e ready com fallback seguro de erro', () => {
  // Carregamento inicial sem dados.
  assert.equal(
    resolveEnterpriseDashboardViewState({
      isPending: true,
      isError: false,
      isFetching: true,
      data: undefined,
    }),
    'loading',
  );
  assert.equal(
    resolveEnterpriseDashboardViewState({
      isPending: true,
      isError: false,
      isFetching: false,
      data: null,
    }),
    'loading',
  );

  // Erro sem dados (inclusive durante refetch em curso): nunca cai em empty state.
  assert.equal(
    resolveEnterpriseDashboardViewState({
      isPending: false,
      isError: true,
      isFetching: false,
      data: undefined,
    }),
    'error',
  );
  assert.equal(
    resolveEnterpriseDashboardViewState({
      isPending: false,
      isError: true,
      isFetching: true,
      data: undefined,
    }),
    'error',
  );

  // Erro com mensagem vazia ou ausente usa fallback seguro em pt-BR.
  assert.equal(
    ENTERPRISE_DASHBOARD_ERROR_FALLBACK,
    'Não foi possível carregar o painel corporativo.',
  );
  assert.equal(
    formatEnterpriseError(new Error(''), ENTERPRISE_DASHBOARD_ERROR_FALLBACK),
    'Não foi possível carregar o painel corporativo.',
  );
  assert.equal(
    formatEnterpriseError(new Error('   '), ENTERPRISE_DASHBOARD_ERROR_FALLBACK),
    'Não foi possível carregar o painel corporativo.',
  );
  assert.equal(
    formatEnterpriseError(undefined, ENTERPRISE_DASHBOARD_ERROR_FALLBACK),
    'Não foi possível carregar o painel corporativo.',
  );
  assert.equal(
    formatEnterpriseError(new Error('Serviço de auditoria indisponível'), ENTERPRISE_DASHBOARD_ERROR_FALLBACK),
    'Serviço de auditoria indisponível',
  );

  // Dados presentes sem documentos -> empty state legítimo.
  assert.equal(
    resolveEnterpriseDashboardViewState({
      isPending: false,
      isError: false,
      isFetching: false,
      data: { documents: [] },
    }),
    'empty',
  );

  // Dados presentes com documentos -> ready (mesmo se refetch em background falhar).
  assert.equal(
    resolveEnterpriseDashboardViewState({
      isPending: false,
      isError: false,
      isFetching: false,
      data: { documents: [{ id: 'doc-1' }] },
    }),
    'ready',
  );
  assert.equal(
    resolveEnterpriseDashboardViewState({
      isPending: false,
      isError: true,
      isFetching: false,
      data: { documents: [{ id: 'doc-1' }] },
    }),
    'ready',
  );
});

test('indexOnboardingCatalogById resolve personas e integrações em O(1) sem perda de itens', () => {
  const personas = [
    { id: 'legal', name: 'Jurídico' },
    { id: 'compliance', name: 'Compliance' },
    { id: 'engineering', name: 'Engenharia' },
    { id: 'legal', name: 'Jurídico duplicado' },
  ];
  const integrations = [
    { id: 'sso', name: 'SSO / OIDC' },
    { id: 'siem', name: 'SIEM Corporativo' },
  ];

  const personasById = indexById(personas);
  const integrationsById = indexById(integrations);

  assert.ok(personasById instanceof Map);
  assert.ok(integrationsById instanceof Map);
  assert.equal(personasById.size, 3);
  assert.equal(integrationsById.size, 2);

  // Preserva a primeira ocorrência (paridade semântica com Array.prototype.find).
  assert.equal(personasById.get('legal')?.name, 'Jurídico');
  assert.equal(personasById.get('compliance')?.name, 'Compliance');
  assert.equal(personasById.get('engineering')?.name, 'Engenharia');
  assert.equal(personasById.get('inexistente'), undefined);

  assert.equal(integrationsById.get('sso')?.name, 'SSO / OIDC');
  assert.equal(integrationsById.get('siem')?.name, 'SIEM Corporativo');
  assert.equal(integrationsById.get('erp'), undefined);

  // Entradas vazias/nulas retornam Map vazio sem lançar exceção.
  assert.equal(indexById([]).size, 0);
  assert.equal(indexById(null).size, 0);
  assert.equal(indexById(undefined).size, 0);

  // Contrato de consumidor em enterprise-onboarding.tsx: zero .find() aninhado em .map().
  const onboardingSource = readFileSync(
    join(root, 'components/enterprise-onboarding.tsx'),
    'utf8',
  );
  assert.match(
    onboardingSource,
    /import\s*\{[\s\S]*\bindexById\b[\s\S]*\}\s*from\s*['"]@\/lib\/onboarding-draft['"]/,
    'enterprise-onboarding.tsx deve importar indexById de @/lib/onboarding-draft',
  );
  assert.match(
    onboardingSource,
    /const\s+personasById\s*=\s*indexById\(\s*data\.personas\s*\)/,
    'enterprise-onboarding.tsx deve pré-indexar data.personas via indexById',
  );
  assert.match(
    onboardingSource,
    /const\s+integrationsById\s*=\s*indexById\(\s*data\.integrations\s*\)/,
    'enterprise-onboarding.tsx deve pré-indexar data.integrations via indexById',
  );
  assert.equal(
    onboardingSource.includes('data.personas.find('),
    false,
    'enterprise-onboarding.tsx não pode manter varredura O(D*P) data.personas.find() dentro de .map()',
  );
  assert.equal(
    onboardingSource.includes('data.integrations.find('),
    false,
    'enterprise-onboarding.tsx não pode manter varredura O(I*T) data.integrations.find() dentro de .map()',
  );
  assert.equal(
    (onboardingSource.match(/personasById\.get\(/g) ?? []).length >= 2,
    true,
    'enterprise-onboarding.tsx deve consultar personasById.get() no perfil confirmado e na Etapa 5',
  );
  assert.equal(
    (onboardingSource.match(/integrationsById\.get\(/g) ?? []).length >= 2,
    true,
    'enterprise-onboarding.tsx deve consultar integrationsById.get() no perfil confirmado e na Etapa 5',
  );
});
