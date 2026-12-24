import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import AxeBuilder from '@axe-core/playwright';
import { chromium } from 'playwright';

const appRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const requireApp = createRequire(join(appRoot, 'package.json'));

export const WCAG22_AA_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];

const SYNTHETIC_USER = {
  id: 'usr-a11y-01',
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
  id: 'doc-a11y-001',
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
    id: 'rcpt-a11y-001',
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

export function formatAxeViolations(routeLabel, violations) {
  return violations
    .map(violation => {
      const targets = violation.nodes.map(node => node.target.join(' ')).join('; ');
      const tags = (violation.tags || []).filter(tag => tag.startsWith('wcag')).join(', ');
      return `[${violation.impact || 'unknown'}] ${violation.id} (${tags || 'wcag'}): ${violation.help} — ${targets}`;
    })
    .join('\n');
}

export function assertNoWcagViolations(routeLabel, violations) {
  if (!violations || violations.length === 0) {
    return;
  }
  const seriousOrCritical = violations.filter(
    violation => violation.impact === 'serious' || violation.impact === 'critical',
  );
  const summary = formatAxeViolations(routeLabel, violations);
  assert.fail(
    `axe-core WCAG 2.2 A/AA falhou em "${routeLabel}" (${violations.length} violação(ões), ${seriousOrCritical.length} serious/critical):\n${summary}`,
  );
}

function ensureProductionBuild() {
  if (existsSync(join(appRoot, '.next', 'BUILD_ID'))) {
    return;
  }
  const result = spawnSync(process.execPath, [join(appRoot, 'scripts', 'build.mjs')], {
    cwd: appRoot,
    stdio: 'inherit',
  });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, 'Build de produção de @arkhe/enterprise deve concluir com sucesso');
}

async function launchChromium() {
  try {
    return await chromium.launch({ headless: true });
  } catch (error) {
    const candidates = [
      process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH,
      '/usr/bin/google-chrome',
      '/usr/bin/chromium',
      '/usr/bin/chromium-browser',
    ].filter(Boolean);
    for (const executablePath of candidates) {
      if (existsSync(executablePath)) {
        return await chromium.launch({
          headless: true,
          executablePath,
          args: ['--no-sandbox', '--disable-dev-shm-usage'],
        });
      }
    }
    throw error;
  }
}

async function installSyntheticApi(
  page,
  {
    authenticated = true,
    profile = SYNTHETIC_ENTERPRISE_STATE.profile,
    pendingPreview = SYNTHETIC_ENTERPRISE_STATE.pendingPreview,
    registryConfigured = SYNTHETIC_ENTERPRISE_STATE.registryConfigured,
    representationPolicy = SYNTHETIC_ENTERPRISE_STATE.representationPolicy,
    onboardingReadiness = SYNTHETIC_ENTERPRISE_STATE.onboardingReadiness,
  } = {},
) {
  await page.route('**/api/**', async route => {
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
        body: JSON.stringify({
          ...SYNTHETIC_ENTERPRISE_STATE,
          profile,
          pendingPreview,
          registryConfigured,
          representationPolicy,
          onboardingReadiness,
        }),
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

async function auditPage(page, routeLabel, { screenshotName, includeSelector } = {}) {
  let builder = new AxeBuilder({ page }).withTags(WCAG22_AA_TAGS);
  if (includeSelector) {
    builder = builder.include(includeSelector);
  }
  const results = await builder.analyze();
  if (screenshotName && process.env.ARKHE_A11Y_SCREENSHOT_DIR) {
    mkdirSync(process.env.ARKHE_A11Y_SCREENSHOT_DIR, { recursive: true });
    await page.screenshot({
      path: join(process.env.ARKHE_A11Y_SCREENSHOT_DIR, `${screenshotName}.png`),
      fullPage: true,
      animations: 'disabled',
    });
  }
  const prohibitedAttrIncomplete = (results.incomplete || []).filter(
    item => item.id === 'aria-prohibited-attr',
  );
  assertNoWcagViolations(routeLabel, [...results.violations, ...prohibitedAttrIncomplete]);
  return results;
}

test('assertNoWcagViolations fails closed on serious, critical, and any WCAG 2.2 A/AA violation', () => {
  assert.doesNotThrow(() => assertNoWcagViolations('/ok', []));
  assert.throws(
    () =>
      assertNoWcagViolations('/broken', [
        {
          id: 'color-contrast',
          impact: 'serious',
          help: 'Elements must meet minimum color contrast ratio thresholds',
          tags: ['wcag2aa', 'wcag143'],
          nodes: [{ target: ['.ent-choice small'] }],
        },
      ]),
    /serious\/critical[\s\S]*color-contrast/,
  );
  assert.throws(
    () =>
      assertNoWcagViolations('/critical', [
        {
          id: 'button-name',
          impact: 'critical',
          help: 'Buttons must have discernible text',
          tags: ['wcag2a', 'wcag412'],
          nodes: [{ target: ['button.ent-icon'] }],
        },
      ]),
    /button-name/,
  );
});

test('passes_wcag22_aa_axe_audit_on_rendered_routes', async () => {
  ensureProductionBuild();

  const dataDir = mkdtempSync(join(tmpdir(), 'arkhe-enterprise-a11y-'));
  const previousDataDir = process.env.ARKHE_INTRA_DATA_DIR;
  process.env.ARKHE_INTRA_DATA_DIR = dataDir;

  const next = requireApp('next');
  const app = next({ dev: false, dir: appRoot });
  let server;
  let browser;

  try {
    await app.prepare();
    server = createServer(app.getRequestHandler());
    await new Promise((resolveListen, rejectListen) => {
      server.once('error', rejectListen);
      server.listen(0, '127.0.0.1', resolveListen);
    });
    const { port } = server.address();
    const origin = `http://127.0.0.1:${port}`;

    browser = await launchChromium();
    const pageErrors = [];

    // 1. Estado não autenticado (/)
    const unauthContext = await browser.newContext({
      viewport: { width: 1280, height: 900 },
      locale: 'pt-BR',
      reducedMotion: 'reduce',
    });
    const unauthPage = await unauthContext.newPage();
    unauthPage.on('pageerror', err => pageErrors.push(err.message));
    await installSyntheticApi(unauthPage, { authenticated: false });
    await unauthPage.goto(`${origin}/`, { waitUntil: 'domcontentloaded' });
    await unauthPage.getByRole('heading', { name: 'Arkhe Enterprise', level: 1 }).waitFor();
    await auditPage(unauthPage, '/ (não autenticado)', { screenshotName: 'enterprise-unauth' });
    await unauthContext.close();

    // 2. Rotas autenticadas (/, EvidenceDialog, /perfis, /onboarding, /rota-inexistente)
    const context = await browser.newContext({
      viewport: { width: 1280, height: 900 },
      locale: 'pt-BR',
      reducedMotion: 'reduce',
    });
    const page = await context.newPage();
    page.on('pageerror', err => pageErrors.push(err.message));
    await installSyntheticApi(page, { authenticated: true });

    // 2a. Dashboard (/) + skip link e landmark main#conteudo no DOM real
    await page.goto(`${origin}/`, { waitUntil: 'domcontentloaded' });
    await page.locator('main#conteudo[tabindex="-1"]').waitFor();
    assert.equal(await page.locator('a.skip[href="#conteudo"]').count(), 1);
    await auditPage(page, '/ (painel autenticado)', { screenshotName: 'enterprise-dashboard' });

    // 2b. Modal EvidenceDialog aberto + auditoria axe + restauração de foco no Escape
    const inspectBtn = page.getByRole('button', {
      name: `Inspecionar evidências de ${SYNTHETIC_DOCUMENT.title}`,
    });
    await inspectBtn.click();
    const dialog = page.locator('dialog.ent-dialog[open]');
    await dialog.waitFor();
    await dialog.getByText('Verificações concluídas').waitFor();
    await auditPage(page, '/ (EvidenceDialog aberto)', { screenshotName: 'enterprise-dialog' });
    await page.keyboard.press('Escape');
    await dialog.waitFor({ state: 'detached' });
    assert.equal(
      await inspectBtn.evaluate(el => el === document.activeElement),
      true,
      'Fechar EvidenceDialog com Escape deve restaurar o foco no botão acionador',
    );

    // 2c. /perfis + verificação real de <fieldset class="ent-fieldset"><legend>
    await page.goto(`${origin}/perfis`, { waitUntil: 'domcontentloaded' });
    await page.getByRole('heading', { name: 'Seu setor. Sua perspectiva.', level: 1 }).waitFor();
    assert.ok(
      (await page.locator('fieldset.ent-fieldset > legend').count()) >= 1,
      '/perfis deve renderizar agrupamento nativo <fieldset class="ent-fieldset"><legend>',
    );
    await auditPage(page, '/perfis', { screenshotName: 'enterprise-perfis' });

    // 2d. /onboarding (portão de pré-requisitos + modo pré-visualização com fieldset/legend)
    await page.unroute('**/api/**');
    await installSyntheticApi(page, { authenticated: true, profile: null });
    await page.goto(`${origin}/onboarding`, { waitUntil: 'domcontentloaded' });
    const previewBtn = page.getByRole('button', { name: /Continuar em modo de pré-visualização/i });
    await previewBtn.waitFor();
    await auditPage(page, '/onboarding (portão de pré-requisitos)', {
      screenshotName: 'enterprise-onboarding-gate',
    });
    await previewBtn.click();
    await page.getByLabel('Razão social').waitFor();
    await auditPage(page, '/onboarding (etapa 0 — dados cadastrais)', {
      screenshotName: 'enterprise-onboarding-step0',
    });
    await page.getByLabel('Razão social').fill('Arkhe Serviços Ltda');
    await page.getByLabel('CNPJ numérico ou alfanumérico').fill('11.222.333/0001-81');
    await page.getByLabel('CNAE principal').fill('6201-5/01');
    await page.getByRole('button', { name: 'Continuar', exact: true }).click();
    await page.locator('fieldset.ent-fieldset > legend').first().waitFor();
    await auditPage(page, '/onboarding (etapa 1 — setor principal)', {
      screenshotName: 'enterprise-onboarding-step1',
    });

    // 2e. Página 404 (not-found.tsx)
    await page.goto(`${origin}/rota-inexistente`, { waitUntil: 'domcontentloaded' });
    await page.getByRole('heading', { name: 'Este endereço não está ativo neste portal' }).waitFor();
    await auditPage(page, '/rota-inexistente (404)', { screenshotName: 'enterprise-404' });

    await context.close();
    assert.deepEqual(pageErrors, [], `Erros de runtime no navegador: ${pageErrors.join('; ')}`);
  } finally {
    await browser?.close();
    if (server) {
      await new Promise(resolveClose => server.close(resolveClose));
    }
    if (previousDataDir === undefined) {
      delete process.env.ARKHE_INTRA_DATA_DIR;
    } else {
      process.env.ARKHE_INTRA_DATA_DIR = previousDataDir;
    }
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('representation tab with active representationPolicy has zero WCAG 2.2 axe violations', async () => {
  ensureProductionBuild();

  const dataDir = mkdtempSync(join(tmpdir(), 'arkhe-enterprise-a11y-rep-'));
  const previousDataDir = process.env.ARKHE_INTRA_DATA_DIR;
  process.env.ARKHE_INTRA_DATA_DIR = dataDir;

  const next = requireApp('next');
  const app = next({ dev: false, dir: appRoot });
  let server;
  let browser;

  try {
    await app.prepare();
    server = createServer(app.getRequestHandler());
    await new Promise((resolveListen, rejectListen) => {
      server.once('error', rejectListen);
      server.listen(0, '127.0.0.1', resolveListen);
    });
    const { port } = server.address();
    const origin = `http://127.0.0.1:${port}`;

    browser = await launchChromium();
    const pageErrors = [];

    const context = await browser.newContext({
      viewport: { width: 1280, height: 900 },
      locale: 'pt-BR',
      reducedMotion: 'reduce',
    });
    const page = await context.newPage();
    page.on('pageerror', err => pageErrors.push(err.message));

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

    await installSyntheticApi(page, {
      authenticated: true,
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
    });

    await page.goto(`${origin}/onboarding`, { waitUntil: 'domcontentloaded' });
    const pemSummary = page.locator('.ent-pem-summary');
    await pemSummary.waitFor({ state: 'visible' });

    await auditPage(page, '/onboarding (etapa 5 — representação ICP-Brasil ativa / .ent-pem-summary)', {
      screenshotName: 'enterprise-representation-active',
    });

    await context.close();
    assert.deepEqual(pageErrors, [], `Erros de runtime no navegador: ${pageErrors.join('; ')}`);
  } finally {
    await browser?.close();
    if (server) {
      await new Promise(resolveClose => server.close(resolveClose));
    }
    if (previousDataDir === undefined) {
      delete process.env.ARKHE_INTRA_DATA_DIR;
    } else {
      process.env.ARKHE_INTRA_DATA_DIR = previousDataDir;
    }
    rmSync(dataDir, { recursive: true, force: true });
  }
});
