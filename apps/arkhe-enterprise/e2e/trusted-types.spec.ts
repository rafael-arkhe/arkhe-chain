import { expect, type Page, test } from '@playwright/test';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const APP_ROOT = resolve(__dirname, '..');
const EVIDENCE_SCHEMA = 'arkhe-enterprise/trusted-types-e2e/v1' as const;
const EVIDENCE_PATH =
  process.env.ARKHE_TT_EVIDENCE_PATH ||
  resolve(APP_ROOT, 'test-results', 'trusted-types-evidence.json');

const REQUIRED_POLICIES = ['nextjs', 'nextjs#bundler'] as const;
const ENTERPRISE_ROUTES = ['/', '/perfis', '/onboarding'] as const;

/**
 * Contrato do artefato `test-results/trusted-types-evidence.json` emitido pela
 * suíte E2E de @arkhe/enterprise para composição da promoção em 3 fontes
 * independentes (`static_gate`, `e2e_playwright`, `telemetry_7d`).
 */
type TrustedTypesEvidenceArtifact = {
  schema: typeof EVIDENCE_SCHEMA;
  app: 'arkhe-enterprise';
  timestamp: string;
  browser: string;
  mode: 'enforce' | 'report-only';
  routes_checked: string[];
  hydration_violations: number;
  isolated_worlds: {
    iframe_about_blank_probed: boolean;
    inner_html_blocked: boolean;
    script_text_blocked: boolean;
    worker_plain_string_blocked: boolean;
    without_tt: number;
  };
  csp_header_enforced: boolean;
  csp_header_report_only: boolean;
  policies_named: string[];
  allow_duplicates: boolean;
  trusted_types_eval: boolean;
  importmap_count: number;
};

type ViolationEntry = {
  source: string;
  violatedDirective: string;
  effectiveDirective: string;
  blockedURI: string;
  sample: string;
  disposition: string;
  documentURI: string;
};

type WorkerCallEntry = {
  isTrustedScriptURL: boolean;
  type: string;
};

type TrustedTypesProbeApi = {
  getViolations: () => ViolationEntry[];
  getTrustedTypeViolations: () => ViolationEntry[];
  getWorkerCalls: () => WorkerCallEntry[];
};

declare global {
  interface Window {
    __ttProbe?: TrustedTypesProbeApi;
    __ttCrossRealmBypass?: boolean;
    trustedTypes?: {
      isScriptURL?: (value: unknown) => boolean;
    };
  }
}

function parseTrustedTypesPolicies(cspHeader: string): string[] {
  if (!cspHeader) return [];
  const match = cspHeader.match(/trusted-types\s+([^;]+)/i);
  if (!match) return [];
  return match[1].trim().split(/\s+/).filter(Boolean);
}

async function installSyntheticEnterpriseApi(page: Page) {
  await page.route('**/api/**', async (route) => {
    const url = new URL(route.request().url());
    const apiPath = url.pathname.replace(/^\/api\//, '');

    if (apiPath === 'csp-report') {
      await route.fulfill({ status: 204, body: '' });
      return;
    }

    if (apiPath === 'me') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'usr-tt-e2e',
          name: 'Ana Paula Silva',
          email: 'ana.silva@arkhe.local',
          role: 'owner',
        }),
      });
      return;
    }

    if (apiPath === 'enterprise') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          sectors: [
            {
              id: 'technology',
              name: 'Tecnologia & Software',
              version: '0.2',
              cnaePrefixes: ['62'],
              retention: '5 anos',
              keys: 'Ed25519 + ML-DSA-65',
              batch: 'Diário',
              review: 'Semestral',
              documentsPerMonth: 1500,
              evidence: ['Trilha de assinaturas'],
              anchors: 'MMR local',
              status: 'proposed',
            },
          ],
          personas: [
            {
              id: 'compliance',
              name: 'Compliance & Jurídico',
              description: 'Controle de evidências e conformidade documental.',
              widgets: ['Pendências de revisão'],
              preferredExports: ['json'],
              vocabulary: {
                document: 'Registro de conformidade',
                documents: 'Registros de conformidade',
              },
            },
          ],
          integrations: [{ id: 'sso', name: 'SSO corporativo (OIDC)' }],
          profile: {
            company: 'Arkhe Serviços Ltda',
            cnpj: '11.222.333/0001-81',
            cnae: '6201-5/01',
            sectorId: 'technology',
            sectorVersion: '0.2',
            sectorHash: 'a'.repeat(64),
            departments: ['compliance'],
            integrations: ['sso'],
            policyStatus: 'confirmed',
          },
          pendingPreview: null,
          preferences: { available: ['compliance'], active: 'compliance' },
          canConfigure: true,
          catalogStatus: 'local',
          registryConfigured: false,
          representationPolicy: {
            phase: 'external',
            implemented: ['ECnpj'],
            pending: ['Qsa'],
            gatewayConfigured: false,
            custodyConfigured: false,
            powersVerified: false,
          },
          onboardingReadiness: {
            canCommit: false,
            mode: 'preview_only',
            blockers: [],
          },
        }),
      });
      return;
    }

    if (apiPath === 'dashboard') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          counts: { pending: 0, published: 1, documents: 1 },
          recent: [],
          documents: [],
          events: [],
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
}

test.describe('Arkhe Enterprise - Trusted Types na hidratação, fonte única CSP-Report-Only e isolamento cross-realm', () => {
  test('garante 0 violações de hidratação, cabeçalho CSP-Report-Only único e isolamento em iframe about:blank', async ({
    page,
    browserName,
  }) => {
    await installSyntheticEnterpriseApi(page);

    // Instrumentação pré-hidratação: escuta securitypolicyviolation em document/window
    // e audita instanciação de Worker sem TrustedScriptURL.
    await page.addInitScript(() => {
      const violations: ViolationEntry[] = [];
      const seen = new Set<string>();
      const workerCalls: WorkerCallEntry[] = [];

      const recordViolation = (source: string, event: SecurityPolicyViolationEvent) => {
        const entry: ViolationEntry = {
          source,
          violatedDirective: event.violatedDirective || '',
          effectiveDirective: event.effectiveDirective || '',
          blockedURI: event.blockedURI || '',
          sample: event.sample || '',
          disposition: event.disposition || '',
          documentURI: event.documentURI || '',
        };
        const dedupKey = `${entry.violatedDirective}|${entry.effectiveDirective}|${entry.blockedURI}|${entry.sample}|${entry.disposition}`;
        if (!seen.has(dedupKey)) {
          seen.add(dedupKey);
          violations.push(entry);
        }
      };

      document.addEventListener('securitypolicyviolation', (event) => {
        recordViolation('document', event);
      });
      window.addEventListener('securitypolicyviolation', (event) => {
        recordViolation('window', event);
      });

      const NativeWorker = window.Worker;
      if (typeof NativeWorker === 'function') {
        window.Worker = new Proxy(NativeWorker, {
          construct(target, args, newTarget) {
            const scriptUrl = args[0];
            const isTrustedScriptURL =
              typeof window.trustedTypes !== 'undefined' &&
              typeof window.trustedTypes.isScriptURL === 'function' &&
              window.trustedTypes.isScriptURL(scriptUrl);
            workerCalls.push({
              isTrustedScriptURL,
              type: typeof scriptUrl,
            });
            return Reflect.construct(target, args, newTarget);
          },
        });
      }

      window.__ttProbe = {
        getViolations: () => violations.slice(),
        getTrustedTypeViolations: () =>
          violations.filter((v) => {
            const directive = `${v.violatedDirective} ${v.effectiveDirective}`.toLowerCase();
            return directive.includes('trusted-types') || directive.includes('require-trusted-types-for');
          }),
        getWorkerCalls: () => workerCalls.slice(),
      };
    });

    const routeSummaries: Array<{
      route: string;
      status: number;
      hydration_violations: number;
      importmap_count: number;
    }> = [];
    let observedPolicies: string[] = [];
    let observedEnforced = false;
    let observedReportOnly = false;
    let observedAllowDuplicates = false;
    let observedTrustedTypesEval = false;
    let totalImportMaps = 0;

    const cspConsoleErrors: string[] = [];
    let captureConsoleCspErrors = true;
    page.on('console', (msg) => {
      if (captureConsoleCspErrors && msg.type() === 'error' && msg.text().includes('Content Security Policy')) {
        cspConsoleErrors.push(msg.text());
      }
    });

    for (const route of ENTERPRISE_ROUTES) {
      const consoleErrorsBefore = cspConsoleErrors.length;
      const response = await page.goto(route, { waitUntil: 'domcontentloaded' });
      expect(response, `Resposta ausente na rota ${route}`).not.toBeNull();
      expect(response!.status(), `Rota ${route} retornou erro HTTP`).toBeLessThan(400);
      await expect(page.locator('body')).toBeVisible();
      await page.waitForLoadState('load');

      const rawHeaders = await response!.headersArray();
      const reportOnlyHeaders = rawHeaders.filter(
        (h) => h.name.toLowerCase() === 'content-security-policy-report-only',
      );
      expect(
        reportOnlyHeaders.length,
        `Rota ${route}: Content-Security-Policy-Report-Only deve ter fonte única (middleware.ts), sem duplicata`,
      ).toBe(1);

      const headers = response!.headers();
      const enforceCsp = headers['content-security-policy'] || '';
      const reportOnlyCsp = reportOnlyHeaders[0]?.value || '';
      const combinedCsp = `${enforceCsp}; ${reportOnlyCsp}`;

      const hasEnforcedRequireTt = /require-trusted-types-for\s+'script'/i.test(enforceCsp);
      const hasReportOnlyRequireTt = /require-trusted-types-for\s+'script'/i.test(reportOnlyCsp);
      const hasAllowDuplicates = /allow-duplicates/i.test(combinedCsp);
      const hasTrustedTypesEval = /'trusted-types-eval'/i.test(combinedCsp);

      expect(
        reportOnlyCsp.match(/require-trusted-types-for\s+'script'/gi)?.length ?? 0,
        `Rota ${route}: require-trusted-types-for 'script' não pode estar duplicado em CSP-Report-Only (${reportOnlyCsp})`,
      ).toBe(1);
      expect(
        headers['reporting-endpoints'],
        `Rota ${route}: Reporting-Endpoints deve apontar para /api/csp-report`,
      ).toBe('csp-endpoint="/api/csp-report"');

      const policies = parseTrustedTypesPolicies(hasEnforcedRequireTt ? enforceCsp : reportOnlyCsp);
      expect(hasAllowDuplicates, `Rota ${route}: allow-duplicates é proibido`).toBe(false);
      expect(hasTrustedTypesEval, `Rota ${route}: 'trusted-types-eval' é proibido`).toBe(false);
      expect(
        policies.includes('default'),
        `Rota ${route}: política wildcard 'default' não deve estar declarada (${policies.join(' ')})`,
      ).toBe(false);
      for (const requiredPolicy of REQUIRED_POLICIES) {
        expect(
          policies.includes(requiredPolicy),
          `Rota ${route}: política obrigatória '${requiredPolicy}' ausente (${policies.join(' ')})`,
        ).toBe(true);
      }

      observedEnforced = hasEnforcedRequireTt;
      observedReportOnly = hasReportOnlyRequireTt;
      observedPolicies = policies;
      observedAllowDuplicates = observedAllowDuplicates || hasAllowDuplicates;
      observedTrustedTypesEval = observedTrustedTypesEval || hasTrustedTypesEval;

      const audit = await page.evaluate(() => {
        const ttViolations = window.__ttProbe ? window.__ttProbe.getTrustedTypeViolations() : [];
        const workerCalls = window.__ttProbe ? window.__ttProbe.getWorkerCalls() : [];
        const importMaps = document.querySelectorAll('script[type="importmap"]').length;
        return { ttViolations, workerCalls, importMaps };
      });

      totalImportMaps += audit.importMaps;

      expect(
        audit.ttViolations,
        `Violações de Trusted Types na hidratação da rota ${route}: ${JSON.stringify(audit.ttViolations)}`,
      ).toEqual([]);
      expect(audit.importMaps, `Rota ${route}: nenhum <script type="importmap"> é permitido`).toBe(0);
      expect(
        audit.workerCalls.filter((call) => !call.isTrustedScriptURL),
        `Rota ${route}: Worker instanciado sem TrustedScriptURL`,
      ).toEqual([]);
      expect(
        cspConsoleErrors.slice(consoleErrorsBefore),
        `Rota ${route}: erros de CSP no console durante hidratação`,
      ).toEqual([]);

      routeSummaries.push({
        route,
        status: response!.status(),
        hydration_violations: audit.ttViolations.length,
        importmap_count: audit.importMaps,
      });
    }

    // Sonda de isolamento cross-realm em iframe about:blank e auditoria de Worker sem TrustedScriptURL
    captureConsoleCspErrors = false;
    await page.goto('/', { waitUntil: 'domcontentloaded' });
    await expect(page.getByRole('main')).toBeVisible();
    await page.waitForLoadState('load');

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await page.screenshot({ path: '/tmp/trusted-types-enterprise-chromium.png', fullPage: true });
    }

    const crossRealmProbe = await page.evaluate(async () => {
      const hasTrustedTypesApi = typeof window.trustedTypes !== 'undefined';
      const iframe = document.createElement('iframe');
      iframe.setAttribute('src', 'about:blank');
      iframe.setAttribute('title', 'Sonda de isolamento cross-realm Trusted Types');
      iframe.style.display = 'none';
      document.body.appendChild(iframe);

      const iframeViolations: Array<{ effectiveDirective: string; sample: string; disposition: string }> = [];
      const parentViolations: Array<{ effectiveDirective: string; sample: string; disposition: string }> = [];
      let iframeInnerHtmlBlocked = false;
      let iframeScriptTextBlocked = false;
      let iframeScriptExecuted = false;
      let workerPlainStringBlocked = false;
      let iframeHasTrustedTypes = false;

      const onParentViolation = (event: SecurityPolicyViolationEvent) => {
        parentViolations.push({
          effectiveDirective: event.effectiveDirective || event.violatedDirective || '',
          sample: event.sample || '',
          disposition: event.disposition || '',
        });
      };
      document.addEventListener('securitypolicyviolation', onParentViolation);

      try {
        const childWin = iframe.contentWindow;
        const childDoc = iframe.contentDocument;
        iframeHasTrustedTypes = Boolean(childWin && typeof childWin.trustedTypes !== 'undefined');

        const onChildViolation = (event: SecurityPolicyViolationEvent) => {
          iframeViolations.push({
            effectiveDirective: event.effectiveDirective || event.violatedDirective || '',
            sample: event.sample || '',
            disposition: event.disposition || '',
          });
        };
        childDoc?.addEventListener('securitypolicyviolation', onChildViolation);
        childWin?.addEventListener('securitypolicyviolation', onChildViolation);

        // 1) innerHTML sem TrustedHTML no realm isolado about:blank
        try {
          if (childDoc?.body) {
            childDoc.body.innerHTML = '<img src="x" alt="probe">';
          }
        } catch (err) {
          if (err instanceof Error && err.name === 'TypeError') {
            iframeInnerHtmlBlocked = true;
          }
        }

        // 2) <script> com texto puro sem TrustedScript no realm isolado about:blank
        try {
          if (childDoc) {
            const scriptEl = childDoc.createElement('script');
            scriptEl.text = 'window.__ttCrossRealmBypass = true;';
            childDoc.head.appendChild(scriptEl);
            iframeScriptExecuted = Boolean(childWin?.__ttCrossRealmBypass);
          }
        } catch (err) {
          if (err instanceof Error && err.name === 'TypeError') {
            iframeScriptTextBlocked = true;
          }
        }

        // 3) new Worker(string) sem TrustedScriptURL
        try {
          const w = new Worker('/untrusted-worker-probe.js');
          w.terminate();
        } catch (err) {
          if (err instanceof Error && err.name === 'TypeError') {
            workerPlainStringBlocked = true;
          }
        }

        // Aguarda despacho assíncrono dos eventos securitypolicyviolation em modo Report-Only
        await new Promise((resolve) => setTimeout(resolve, 150));
      } finally {
        document.removeEventListener('securitypolicyviolation', onParentViolation);
        iframe.remove();
      }

      const isTtDirective = (d: string) =>
        d.toLowerCase().includes('require-trusted-types-for') || d.toLowerCase().includes('trusted-types');

      const iframeInnerHtmlDetected =
        iframeInnerHtmlBlocked ||
        iframeViolations.some((v) => isTtDirective(v.effectiveDirective) && /innerHTML/i.test(v.sample));
      const iframeScriptTextDetected =
        iframeScriptTextBlocked ||
        iframeViolations.some((v) => isTtDirective(v.effectiveDirective) && /HTMLScriptElement/i.test(v.sample));
      const workerPlainStringDetected =
        workerPlainStringBlocked ||
        parentViolations.some((v) => isTtDirective(v.effectiveDirective) && /Worker/i.test(v.sample));

      const withoutTt =
        (iframeInnerHtmlDetected ? 0 : 1) +
        (iframeScriptTextDetected ? 0 : 1) +
        (workerPlainStringDetected ? 0 : 1);

      return {
        hasTrustedTypesApi,
        iframeHasTrustedTypes,
        iframeInnerHtmlDetected,
        iframeScriptTextBlocked,
        iframeScriptTextDetected,
        iframeScriptExecuted,
        workerPlainStringDetected,
        withoutTt,
        iframeViolations,
        parentViolations,
      };
    });

    if (browserName === 'chromium') {
      expect(crossRealmProbe.hasTrustedTypesApi, 'Chromium deve expor window.trustedTypes').toBe(true);
      expect(
        crossRealmProbe.iframeHasTrustedTypes,
        'iframe about:blank deve herdar window.trustedTypes',
      ).toBe(true);
      expect(
        crossRealmProbe.iframeInnerHtmlDetected,
        `innerHTML sem TrustedHTML no iframe about:blank deve ser interceptado por Trusted Types (${JSON.stringify(crossRealmProbe.iframeViolations)})`,
      ).toBe(true);
      expect(
        crossRealmProbe.iframeScriptTextDetected,
        `HTMLScriptElement.text sem TrustedScript no iframe about:blank deve ser interceptado por Trusted Types (${JSON.stringify(crossRealmProbe.iframeViolations)})`,
      ).toBe(true);
      if (crossRealmProbe.iframeScriptTextBlocked) {
        expect(
          crossRealmProbe.iframeScriptExecuted,
          'Script inline bloqueado em modo Enforce no iframe about:blank nunca pode executar',
        ).toBe(false);
      }
      expect(
        crossRealmProbe.workerPlainStringDetected,
        `new Worker(string) sem TrustedScriptURL deve ser interceptado por Trusted Types (${JSON.stringify(crossRealmProbe.parentViolations)})`,
      ).toBe(true);
      expect(
        crossRealmProbe.withoutTt,
        'Nenhum sink ou realm isolado pode escapar da política Trusted Types (withoutTt === 0)',
      ).toBe(0);

      const evidence: TrustedTypesEvidenceArtifact = {
        schema: EVIDENCE_SCHEMA,
        app: 'arkhe-enterprise',
        timestamp: new Date().toISOString(),
        browser: browserName,
        mode: observedEnforced ? 'enforce' : 'report-only',
        routes_checked: routeSummaries.map((r) => r.route),
        hydration_violations: routeSummaries.reduce((acc, r) => acc + r.hydration_violations, 0),
        isolated_worlds: {
          iframe_about_blank_probed: true,
          inner_html_blocked: crossRealmProbe.iframeInnerHtmlDetected,
          script_text_blocked: crossRealmProbe.iframeScriptTextDetected,
          worker_plain_string_blocked: crossRealmProbe.workerPlainStringDetected,
          without_tt: crossRealmProbe.withoutTt,
        },
        csp_header_enforced: observedEnforced,
        csp_header_report_only: observedReportOnly,
        policies_named: observedPolicies,
        allow_duplicates: observedAllowDuplicates,
        trusted_types_eval: observedTrustedTypesEval,
        importmap_count: totalImportMaps,
      };
      mkdirSync(dirname(EVIDENCE_PATH), { recursive: true });
      writeFileSync(EVIDENCE_PATH, `${JSON.stringify(evidence, null, 2)}\n`, 'utf8');

      expect(
        existsSync(EVIDENCE_PATH),
        `Artefato de evidência Trusted Types deve ser gravado em ${EVIDENCE_PATH}`,
      ).toBe(true);
      const persistedEvidence = JSON.parse(
        readFileSync(EVIDENCE_PATH, 'utf8'),
      ) as TrustedTypesEvidenceArtifact;
      expect(persistedEvidence.schema).toBe(EVIDENCE_SCHEMA);
      expect(persistedEvidence.app).toBe('arkhe-enterprise');
      expect(persistedEvidence.browser).toBe('chromium');
      expect(persistedEvidence.routes_checked).toEqual([...ENTERPRISE_ROUTES]);
      expect(persistedEvidence.hydration_violations).toBe(0);
      expect(persistedEvidence.isolated_worlds.iframe_about_blank_probed).toBe(true);
      expect(persistedEvidence.isolated_worlds.inner_html_blocked).toBe(true);
      expect(persistedEvidence.isolated_worlds.script_text_blocked).toBe(true);
      expect(persistedEvidence.isolated_worlds.worker_plain_string_blocked).toBe(true);
      expect(persistedEvidence.isolated_worlds.without_tt).toBe(0);
    }
  });
});
