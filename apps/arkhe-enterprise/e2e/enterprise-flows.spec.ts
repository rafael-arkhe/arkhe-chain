import { expect, type Page, test } from '@playwright/test';
import { ENTERPRISE_EXPECTED_ROUTES } from '../playwright.config';

const SYNTHETIC_USER = {
  id: 'usr-e2e-01',
  name: 'Ana Paula Silva',
  email: 'ana.silva@arkhe.local',
  role: 'owner',
};

const SYNTHETIC_SECTOR = {
  id: 'technology',
  name: 'Tecnologia & Software',
  version: '0.2',
  cnaePrefixes: ['62', '63'],
  retention: '5 anos',
  keys: 'Ed25519 + ML-DSA-65',
  batch: 'Diário',
  review: 'Semestral',
  documentsPerMonth: 1500,
  evidence: ['Relatório de conformidade', 'Trilha de assinaturas'],
  anchors: 'MMR local',
  status: 'proposed',
};

const SYNTHETIC_ENTERPRISE_STATE = {
  sectors: [
    SYNTHETIC_SECTOR,
    {
      ...SYNTHETIC_SECTOR,
      id: 'generic',
      name: 'Genérico',
      cnaePrefixes: [],
      documentsPerMonth: null,
    },
  ],
  personas: [
    {
      id: 'compliance',
      name: 'Compliance & Jurídico',
      description: 'Controle de evidências, assinaturas e conformidade documental.',
      widgets: ['Pendências de revisão', 'Publicados verificáveis', 'Total de registros'],
      preferredExports: ['json', 'pdf'],
      vocabulary: {
        document: 'Registro de conformidade',
        documents: 'Registros de conformidade',
      },
    },
    {
      id: 'engineering',
      name: 'Engenharia',
      description: 'Integridade de artefatos, pipelines e trilhas técnicas.',
      widgets: ['Pendências técnicas', 'Artefatos selados', 'Total de artefatos'],
      preferredExports: ['json'],
      vocabulary: {
        document: 'Artefato',
        documents: 'Artefatos',
      },
    },
  ],
  integrations: [
    { id: 'sso', name: 'SSO corporativo (OIDC)' },
    { id: 'siem', name: 'Exportação SIEM' },
  ],
  profile: {
    company: 'Arkhe Serviços Ltda',
    cnpj: '11.222.333/0001-81',
    cnae: '6201-5/01',
    sectorId: 'technology',
    sectorVersion: '0.2',
    sectorHash: 'a'.repeat(64),
    sectorSnapshot: SYNTHETIC_SECTOR,
    departments: ['compliance', 'engineering'],
    integrations: ['sso'],
    policyStatus: 'confirmed',
    confirmedAt: '2026-12-01T12:00:00Z',
    confirmedBy: 'ana.silva@arkhe.local',
    previewHash: 'b'.repeat(64),
  },
  pendingPreview: null,
  preferences: {
    available: ['compliance', 'engineering'],
    active: 'compliance',
  },
  canConfigure: true,
  catalogStatus: 'local',
  registryConfigured: false,
  representationPolicy: {
    phase: 'external',
    implemented: ['ECnpj', 'PowerOfAttorney'],
    pending: ['Qsa'],
    gatewayConfigured: false,
    custodyConfigured: false,
    powersVerified: false,
  },
  onboardingReadiness: {
    canCommit: false,
    mode: 'preview_only',
    blockers: [
      {
        code: 'serpro_unconfigured',
        title: 'Consulta cadastral Receita Federal (Serpro) não configurada',
        detail: 'Configure as credenciais Serpro para habilitar a confirmação definitiva.',
      },
    ],
  },
};

const SYNTHETIC_DOCUMENT = {
  id: 'doc-e2e-001',
  title: 'Política de Retenção de Evidências 2026',
  state: 'published',
  digest: 'c'.repeat(64),
  updatedAt: '2026-12-10T10:00:00Z',
  signatures: [
    {
      signer: 'ana.silva@arkhe.local',
      role: 'owner',
      signedAt: '2026-12-10T10:00:00Z',
    },
  ],
  receipt: {
    id: 'rcpt-e2e-001',
    anchoredAt: '2026-12-10T10:05:00Z',
  },
};

const SYNTHETIC_DASHBOARD = {
  counts: {
    pending: 1,
    published: 4,
    documents: 5,
  },
  recent: [SYNTHETIC_DOCUMENT],
  documents: [SYNTHETIC_DOCUMENT],
  events: [],
};

const SYNTHETIC_VERIFY = {
  verdict: 'PASS',
  integrity: 'PASS',
  state: 'PASS',
  signatures: 'PASS',
  anchor: 'PASS',
};

async function installSyntheticApi(
  page: Page,
  {
    authenticated = true,
    profile = SYNTHETIC_ENTERPRISE_STATE.profile,
  }: { authenticated?: boolean; profile?: typeof SYNTHETIC_ENTERPRISE_STATE.profile | null } = {},
) {
  await page.route('**/api/**', async (route) => {
    const url = new URL(route.request().url());
    const apiPath = url.pathname.replace(/^\/api\//, '');

    if (apiPath === 'me') {
      if (!authenticated) {
        await route.fulfill({
          status: 401,
          contentType: 'application/json',
          body: JSON.stringify({ error: 'Sessão não autenticada.' }),
        });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(SYNTHETIC_USER),
      });
      return;
    }

    if (apiPath === 'enterprise') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ ...SYNTHETIC_ENTERPRISE_STATE, profile }),
      });
      return;
    }

    if (apiPath === 'dashboard') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(SYNTHETIC_DASHBOARD),
      });
      return;
    }

    if (apiPath.startsWith('documents/') && apiPath.endsWith('/verify')) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(SYNTHETIC_VERIFY),
      });
      return;
    }

    if (apiPath === 'enterprise/personas') {
      const payload = route.request().postDataJSON() || SYNTHETIC_ENTERPRISE_STATE.preferences;
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(payload),
      });
      return;
    }

    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ ok: true }),
    });
  });
}

test.describe('Arkhe Enterprise — fluxos determinísticos de rotas e evidências', () => {
  test('exibe estado não autenticado na rota raiz sem erros de runtime', async ({ page }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await installSyntheticApi(page, { authenticated: false });

    const meResponse = page.waitForResponse((res) => res.url().endsWith('/api/me'));
    const response = await page.goto(ENTERPRISE_EXPECTED_ROUTES[0], {
      waitUntil: 'domcontentloaded',
    });
    expect(response?.status()).toBeLessThan(400);
    await meResponse;

    await expect(page.getByRole('heading', { name: 'Arkhe Enterprise', level: 1 })).toBeVisible();
    expect(pageErrors).toEqual([]);
  });

  test('cobre painel autenticado, modal de evidências, perfis, onboarding e 404', async ({
    page,
    browserName,
  }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await installSyntheticApi(page, { authenticated: true });

    // 1. Painel autenticado (/) e EvidenceDialog
    const dashboardResponse = page.waitForResponse((res) => res.url().endsWith('/api/dashboard'));
    await page.goto(ENTERPRISE_EXPECTED_ROUTES[0], { waitUntil: 'domcontentloaded' });
    await dashboardResponse;
    await expect(page.getByRole('main')).toBeVisible();

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await page.screenshot({ path: '/tmp/e2e-enterprise-dashboard.png', fullPage: true });
    }

    const inspectBtn = page.getByRole('button', {
      name: `Inspecionar evidências de ${SYNTHETIC_DOCUMENT.title}`,
    });
    await expect(inspectBtn).toBeVisible();

    const verifyResponse = page.waitForResponse((res) =>
      res.url().includes(`/api/documents/${SYNTHETIC_DOCUMENT.id}/verify`),
    );
    await inspectBtn.click();
    await verifyResponse;

    const dialog = page.locator('dialog.ent-dialog[open]');
    await expect(dialog).toBeVisible();
    await expect(dialog.getByText('Verificações concluídas')).toBeVisible();

    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);
    await expect(inspectBtn).toBeFocused();

    // 2. Rota /perfis
    await page.goto(ENTERPRISE_EXPECTED_ROUTES[1], { waitUntil: 'domcontentloaded' });
    await expect(
      page.getByRole('heading', { name: 'Seu setor. Sua perspectiva.', level: 1 }),
    ).toBeVisible();
    await expect(page.locator('fieldset.ent-fieldset > legend').first()).toBeVisible();

    // 3. Rota /onboarding (portão de pré-requisitos -> pré-visualização -> etapa 1)
    await page.unroute('**/api/**');
    await installSyntheticApi(page, { authenticated: true, profile: null });
    await page.goto(ENTERPRISE_EXPECTED_ROUTES[2], { waitUntil: 'domcontentloaded' });

    const previewBtn = page.getByRole('button', {
      name: /Continuar em modo de pré-visualização/i,
    });
    await expect(previewBtn).toBeVisible();
    await previewBtn.click();

    await expect(page.getByLabel('Razão social')).toBeVisible();
    await page.getByLabel('Razão social').fill('Arkhe Serviços Ltda');
    await page.getByLabel('CNPJ numérico ou alfanumérico').fill('11.222.333/0001-81');
    await page.getByLabel('CNAE principal').fill('6201-5/01');
    await page.getByRole('button', { name: 'Continuar', exact: true }).click();
    await expect(page.locator('fieldset.ent-fieldset > legend').first()).toBeVisible();

    // 4. Rota 404 (/rota-inexistente)
    const notFoundRes = await page.goto(ENTERPRISE_EXPECTED_ROUTES[3], {
      waitUntil: 'domcontentloaded',
    });
    expect(notFoundRes?.status()).toBe(404);
    await expect(
      page.getByRole('heading', { name: 'Este endereço não está ativo neste portal' }),
    ).toBeVisible();

    expect(pageErrors).toEqual([]);
  });

  test('etapa 5 exibe pré-validação da cadeia PEM, bloqueia assinatura sem cadeia válida, zera fetch em PEM inválido e acumula intermediários', async ({
    page,
    browserName,
  }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    const representationRequests: string[] = [];
    const activePreview = {
      previewHash: 'd'.repeat(64),
      expiresAt: Date.now() + 10 * 60_000,
      sectorVersion: '0.2',
      sectorHash: 'a'.repeat(64),
      configuration: {
        company: 'Arkhe Serviços Ltda',
        cnpj: '11.222.333/0001-81',
        cnae: '6201-5/01',
        sectorId: 'technology',
        sectorSnapshot: SYNTHETIC_SECTOR,
        departments: ['compliance'],
        integrations: ['sso'],
      },
      sector: SYNTHETIC_SECTOR,
    };

    await page.addInitScript(() => {
      window.sessionStorage.setItem(
        'arkhe.enterprise.onboarding.draft.v1',
        JSON.stringify({
          step: 5,
          company: 'Arkhe Serviços Ltda',
          cnpj: '11.222.333/0001-81',
          cnae: '6201-5/01',
          sectorId: 'technology',
          departments: ['compliance'],
          integrations: ['sso'],
        }),
      );
    });

    await page.route('**/api/**', async (route) => {
      const url = new URL(route.request().url());
      const apiPath = url.pathname.replace(/^\/api\//, '');

      if (apiPath.startsWith('enterprise/representation/')) {
        representationRequests.push(apiPath);
        await route.fulfill({
          status: 500,
          contentType: 'application/json',
          body: JSON.stringify({ error: 'Não deveria chamar challenge com PEM inválido.' }),
        });
        return;
      }

      if (apiPath === 'me') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(SYNTHETIC_USER),
        });
        return;
      }

      if (apiPath === 'enterprise') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            ...SYNTHETIC_ENTERPRISE_STATE,
            profile: null,
            pendingPreview: activePreview,
            registryConfigured: true,
            representationPolicy: {
              phase: 'external',
              implemented: ['ECnpj', 'PowerOfAttorney'],
              pending: ['Qsa'],
              gatewayConfigured: true,
              custodyConfigured: true,
              powersVerified: true,
            },
            onboardingReadiness: {
              canCommit: true,
              mode: 'ready',
              blockers: [],
            },
          }),
        });
        return;
      }

      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ ok: true }),
      });
    });

    await page.goto(ENTERPRISE_EXPECTED_ROUTES[2], { waitUntil: 'domcontentloaded' });

    const summaryCard = page.locator('.ent-pem-summary');
    const signButton = page.getByRole('button', {
      name: 'Verificar representação ICP-Brasil e selar RFC 3161',
    });

    // 1. Estado inicial: botão desabilitado e card aguardando leaf (0 blocos).
    await expect(summaryCard).toBeVisible();
    await expect(summaryCard).toContainText('Aguardando certificado ICP-Brasil (leaf)');
    await expect(summaryCard).toContainText('0 (0 titular · 0 intermediário(s))');
    await expect(signButton).toBeDisabled();

    // 2. PEM inválido mantém botão bloqueado e gera zero chamadas fetch ao endpoint de challenge.
    const certInput = page.locator('#ent-cert-icp');
    await certInput.setInputFiles({
      name: 'invalido.pem',
      mimeType: 'application/x-pem-file',
      buffer: Buffer.from('CONTEUDO-INVALIDO-SEM-BLOCO-PEM', 'utf8'),
    });
    await expect(summaryCard).toContainText('Cadeia PEM inválida');
    await expect(signButton).toBeDisabled();
    expect(representationRequests).toEqual([]);

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await summaryCard.scrollIntoViewIfNeeded();
      await page.screenshot({ path: '/tmp/pem-chain-invalid.png', fullPage: true });
    }

    // 3. Certificado titular (leaf) válido habilita o botão e registra 1 bloco.
    const leafPem =
      '-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n';
    const inter1Pem =
      '-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8B\n-----END CERTIFICATE-----\n';
    const inter2Pem =
      '-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8C\n-----END CERTIFICATE-----\n';

    await certInput.setInputFiles({
      name: 'titular-ecnpj.pem',
      mimeType: 'application/x-pem-file',
      buffer: Buffer.from(leafPem, 'utf8'),
    });
    await expect(summaryCard).toContainText('Cadeia PEM pronta para assinatura do challenge');
    await expect(summaryCard).toContainText('1 (1 titular · 0 intermediário(s))');
    await expect(signButton).toBeEnabled();

    // 4. Acúmulo cumulativo de intermediários em duas seleções separadas (ordem leaf -> inter1 -> inter2).
    const interInput = page.locator('#ent-cert-intermediates');
    await interInput.setInputFiles({
      name: 'ac-intermediaria-1.pem',
      mimeType: 'application/x-pem-file',
      buffer: Buffer.from(inter1Pem, 'utf8'),
    });
    await expect(summaryCard).toContainText('2 (1 titular · 1 intermediário(s))');

    await interInput.setInputFiles({
      name: 'ac-intermediaria-2.pem',
      mimeType: 'application/x-pem-file',
      buffer: Buffer.from(inter2Pem, 'utf8'),
    });
    await expect(summaryCard).toContainText('3 (1 titular · 2 intermediário(s))');
    await expect(summaryCard).toContainText(
      'Titular (leaf): titular-ecnpj.pem → Intermediário 1: ac-intermediaria-1.pem → Intermediário 2: ac-intermediaria-2.pem',
    );
    await expect(signButton).toBeEnabled();

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await summaryCard.scrollIntoViewIfNeeded();
      await page.screenshot({ path: '/tmp/pem-chain-ready.png', fullPage: true });
    }

    // 5. Remoção individual preserva o segundo intermediário e mantém prontidão.
    await page
      .getByRole('button', {
        name: 'Remover ac-intermediaria-1.pem de Certificados intermediários ICP-Brasil (.pem, opcional)',
      })
      .click();
    await expect(summaryCard).toContainText('2 (1 titular · 1 intermediário(s))');
    await expect(summaryCard).toContainText(
      'Titular (leaf): titular-ecnpj.pem → Intermediário 1: ac-intermediaria-2.pem',
    );
    await expect(signButton).toBeEnabled();

    // 6. Intermediário inválido rebloqueia o botão com zero chamadas fetch.
    await interInput.setInputFiles({
      name: 'chave-vazada.pem',
      mimeType: 'application/x-pem-file',
      buffer: Buffer.from(
        '-----BEGIN PRIVATE KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8D\n-----END PRIVATE KEY-----\n',
        'utf8',
      ),
    });
    await expect(summaryCard).toContainText('Cadeia PEM inválida');
    await expect(summaryCard).toContainText('Não envie chaves privadas');
    await expect(signButton).toBeDisabled();
    expect(representationRequests).toEqual([]);
    expect(pageErrors).toEqual([]);
  });
});
