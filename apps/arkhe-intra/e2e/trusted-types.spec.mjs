import { test, expect } from '@playwright/test';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loginAs } from './helpers.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const APP_ROOT = resolve(__dirname, '..');
const EVIDENCE_PATH =
  process.env.ARKHE_TT_EVIDENCE_PATH ||
  resolve(APP_ROOT, 'test-results', 'trusted-types-evidence.json');

const CORE_ROUTES = [
  '/login',
  '/',
  '/usf',
  '/documentos',
  '/auditoria',
  '/assistente',
  '/verificar',
  '/offline/index.html',
];

const REQUIRED_POLICIES = ['nextjs', 'nextjs#bundler', 'app-html'];

function parseTrustedTypesPolicies(cspHeader) {
  if (!cspHeader) return [];
  const match = cspHeader.match(/trusted-types\s+([^;]+)/i);
  if (!match) return [];
  return match[1].trim().split(/\s+/).filter(Boolean);
}

test.describe('Trusted Types — hidratação React 19.3, isolamento cross-realm e contrato CSP', () => {
  test('garante 0 violações na hidratação, políticas explícitas sem default/allow-duplicates/trusted-types-eval e isolamento em iframe about:blank', async ({
    page,
    browserName,
  }) => {
    // Instrumentação pré-hidratação via page.addInitScript:
    // registra listeners em document e window para securitypolicyviolation
    // e monitora instanciação de Worker sem TrustedScriptURL.
    await page.addInitScript(() => {
      const violations = [];
      const seen = new Set();
      const workerCalls = [];

      const recordViolation = (source, event) => {
        const entry = {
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
            const d = `${v.violatedDirective} ${v.effectiveDirective}`.toLowerCase();
            return d.includes('trusted-types') || d.includes('require-trusted-types-for');
          }),
        getWorkerCalls: () => workerCalls.slice(),
      };
    });

    const routeSummaries = [];
    const cspConsoleErrors = [];
    const routePageErrors = [];
    let captureConsoleCspErrors = true;
    page.on('console', (msg) => {
      if (
        captureConsoleCspErrors &&
        msg.type() === 'error' &&
        /Content Security Policy|TrustedScript|TrustedScriptURL|TrustedHTML|Trusted Types/i.test(msg.text())
      ) {
        cspConsoleErrors.push(msg.text());
      }
    });
    page.on('pageerror', (err) => {
      if (captureConsoleCspErrors) {
        routePageErrors.push({ name: err.name, message: err.message });
      }
    });
    let observedPolicies = [];
    let observedEnforced = false;
    let observedAllowDuplicates = false;
    let observedTrustedTypesEval = false;
    let totalImportMaps = 0;

    const inspectRoute = async (route) => {
      const consoleErrorsBefore = cspConsoleErrors.length;
      const pageErrorsBefore = routePageErrors.length;
      const response = await page.goto(route, { waitUntil: 'domcontentloaded' });
      expect(response, `Resposta ausente na rota ${route}`).not.toBeNull();
      expect(response.status(), `Rota ${route} retornou erro HTTP`).toBeLessThan(400);
      await expect(page.locator('body')).toBeVisible();
      await expect(page.getByRole('main')).toBeVisible();
      await page.waitForLoadState('load');

      const headers = response.headers();
      const enforceCsp = headers['content-security-policy'] || '';
      const reportOnlyCsp = headers['content-security-policy-report-only'] || '';
      const combinedCsp = `${enforceCsp}; ${reportOnlyCsp}`;

      const hasEnforcedRequireTt = /require-trusted-types-for\s+'script'/i.test(enforceCsp);
      const policies = parseTrustedTypesPolicies(enforceCsp);
      const hasAllowDuplicates = /allow-duplicates/i.test(combinedCsp);
      const hasTrustedTypesEval = /'trusted-types-eval'/i.test(combinedCsp);

      expect(
        hasEnforcedRequireTt,
        `Rota ${route}: require-trusted-types-for 'script' deve estar em Content-Security-Policy (Enforce)`,
      ).toBe(true);
      expect(
        hasAllowDuplicates,
        `Rota ${route}: diretiva allow-duplicates é proibida`,
      ).toBe(false);
      expect(
        hasTrustedTypesEval,
        `Rota ${route}: diretiva 'trusted-types-eval' é proibida`,
      ).toBe(false);
      expect(
        policies.includes('default'),
        `Rota ${route}: política wildcard 'default' não deve estar declarada em trusted-types (${policies.join(' ')})`,
      ).toBe(false);
      for (const requiredPolicy of REQUIRED_POLICIES) {
        expect(
          policies.includes(requiredPolicy),
          `Rota ${route}: política nomeada obrigatória '${requiredPolicy}' ausente (${policies.join(' ')})`,
        ).toBe(true);
      }

      observedEnforced = hasEnforcedRequireTt;
      observedPolicies = policies;
      observedAllowDuplicates = observedAllowDuplicates || hasAllowDuplicates;
      observedTrustedTypesEval = observedTrustedTypesEval || hasTrustedTypesEval;

      const audit = await page.evaluate(() => {
        const ttViolations = window.__ttProbe ? window.__ttProbe.getTrustedTypeViolations() : [];
        const workerCalls = window.__ttProbe ? window.__ttProbe.getWorkerCalls() : [];
        const importMaps = document.querySelectorAll('script[type="importmap"]').length;
        const inlineScripts = Array.from(document.querySelectorAll('script:not([src])')).map(
          (el) => el.textContent || '',
        );
        const unsafeDynamicImport = inlineScripts.some((src) =>
          /\bimport\s*\(\s*(?:location|window\.location|document\.URL|params|searchParams|new\s+URLSearchParams)/i.test(
            src,
          ),
        );
        return {
          ttViolations,
          workerCalls,
          importMaps,
          unsafeDynamicImport,
        };
      });

      totalImportMaps += audit.importMaps;

      expect(
        audit.ttViolations,
        `Violações de Trusted Types na hidratação da rota ${route}: ${JSON.stringify(audit.ttViolations)}`,
      ).toEqual([]);
      expect(
        audit.importMaps,
        `Rota ${route}: nenhum <script type="importmap"> é permitido`,
      ).toBe(0);
      expect(
        audit.unsafeDynamicImport,
        `Rota ${route}: import() dinâmico com especificador controlado por usuário detectado`,
      ).toBe(false);
      expect(
        audit.workerCalls.filter((call) => !call.isTrustedScriptURL),
        `Rota ${route}: Worker instanciado sem TrustedScriptURL`,
      ).toEqual([]);
      expect(
        cspConsoleErrors.slice(consoleErrorsBefore),
        `Rota ${route}: erros de Content Security Policy / TrustedScript no console durante hidratação`,
      ).toEqual([]);
      expect(
        routePageErrors.slice(pageErrorsBefore),
        `Rota ${route}: erros não capturados (pageerror) durante hidratação`,
      ).toEqual([]);

      routeSummaries.push({
        route,
        status: response.status(),
        hydration_violations: audit.ttViolations.length,
        importmap_count: audit.importMaps,
      });
    };

    // 1. Rota pública /login antes da autenticação
    await inspectRoute('/login');

    // 2. Autentica como owner para cobrir todas as rotas SSR/CSR protegidas (incluindo /auditoria)
    await loginAs(page, 'owner');

    for (const route of CORE_ROUTES.filter((r) => r !== '/login')) {
      await inspectRoute(route);
    }

    // 3. Prova de isolamento cross-realm em iframe about:blank e bloqueio de Worker sem TrustedScriptURL
    captureConsoleCspErrors = false;
    await page.goto('/', { waitUntil: 'domcontentloaded' });
    await expect(page.locator('main')).toBeVisible();
    await page.waitForLoadState('load');

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await page.screenshot({ path: '/tmp/trusted-types-e2e-chromium.png', fullPage: true });
    }

    const crossRealmProbe = await page.evaluate(() => {
      const hasTrustedTypesApi = typeof window.trustedTypes !== 'undefined';
      const iframe = document.createElement('iframe');
      iframe.setAttribute('src', 'about:blank');
      iframe.setAttribute('title', 'Sonda de isolamento cross-realm Trusted Types');
      iframe.style.display = 'none';
      document.body.appendChild(iframe);

      let iframeInnerHtmlBlocked = false;
      let iframeScriptTextBlocked = false;
      let workerPlainStringBlocked = false;
      let iframeHasTrustedTypes = false;
      let withoutTt = 0;

      try {
        const childWin = iframe.contentWindow;
        const childDoc = iframe.contentDocument;
        iframeHasTrustedTypes = Boolean(childWin && typeof childWin.trustedTypes !== 'undefined');

        // Tentativa 1: innerHTML sem TrustedHTML no realm do iframe about:blank
        try {
          childDoc.body.innerHTML = '<img src="x" alt="probe">';
          // Se não lançou TypeError sob Enforce, o realm permitiu sink sem Trusted Type
          withoutTt += 1;
        } catch (err) {
          if (err && err.name === 'TypeError') {
            iframeInnerHtmlBlocked = true;
          } else {
            withoutTt += 1;
          }
        }

        // Tentativa 2: criação de <script> com texto puro sem TrustedScript no realm do iframe about:blank
        try {
          const scriptEl = childDoc.createElement('script');
          scriptEl.text = 'window.__ttCrossRealmBypass = true;';
          childDoc.head.appendChild(scriptEl);
          if (childWin && childWin.__ttCrossRealmBypass) {
            withoutTt += 1;
          } else {
            // Mesmo sem executar, não lançar TypeError indica falta de enforcement de TrustedScript
            withoutTt += 1;
          }
        } catch (err) {
          if (err && err.name === 'TypeError') {
            iframeScriptTextBlocked = true;
          } else {
            withoutTt += 1;
          }
        }

        // Tentativa 3: Worker com string simples (sem TrustedScriptURL)
        try {
          const w = new Worker('/untrusted-worker-probe.js');
          w.terminate();
          withoutTt += 1;
        } catch (err) {
          if (err && err.name === 'TypeError') {
            workerPlainStringBlocked = true;
          } else {
            withoutTt += 1;
          }
        }
      } finally {
        iframe.remove();
      }

      return {
        hasTrustedTypesApi,
        iframeHasTrustedTypes,
        iframeInnerHtmlBlocked,
        iframeScriptTextBlocked,
        workerPlainStringBlocked,
        withoutTt,
      };
    });

    if (browserName === 'chromium') {
      expect(crossRealmProbe.hasTrustedTypesApi, 'Chromium deve expor window.trustedTypes').toBe(true);
      expect(
        crossRealmProbe.iframeHasTrustedTypes,
        'iframe about:blank deve herdar window.trustedTypes',
      ).toBe(true);
      expect(
        crossRealmProbe.iframeInnerHtmlBlocked,
        'Escrita em contentDocument.body.innerHTML no iframe about:blank deve ser bloqueada sem TrustedHTML',
      ).toBe(true);
      expect(
        crossRealmProbe.iframeScriptTextBlocked,
        'Criação de <script> sem TrustedScript no iframe about:blank deve ser bloqueada',
      ).toBe(true);
      expect(
        crossRealmProbe.workerPlainStringBlocked,
        'new Worker(string) sem TrustedScriptURL deve ser bloqueado com TypeError',
      ).toBe(true);
      expect(
        crossRealmProbe.withoutTt,
        'Nenhum realm isolado ou sink pode escapar de Trusted Types (without_tt === 0)',
      ).toBe(0);

      const evidence = {
        schema: 'arkhe-intra/trusted-types-e2e/v1',
        timestamp: new Date().toISOString(),
        browser: browserName,
        routes_checked: routeSummaries.map((r) => r.route),
        hydration_violations: routeSummaries.reduce((acc, r) => acc + r.hydration_violations, 0),
        isolated_worlds: {
          iframe_about_blank_probed: true,
          inner_html_blocked: crossRealmProbe.iframeInnerHtmlBlocked,
          script_text_blocked: crossRealmProbe.iframeScriptTextBlocked,
          worker_plain_string_blocked: crossRealmProbe.workerPlainStringBlocked,
          without_tt: crossRealmProbe.withoutTt,
        },
        csp_header_enforced: observedEnforced,
        policies_named: observedPolicies,
        allow_duplicates: observedAllowDuplicates,
        trusted_types_eval: observedTrustedTypesEval,
        importmap_count: totalImportMaps,
      };
      mkdirSync(dirname(EVIDENCE_PATH), { recursive: true });
      writeFileSync(EVIDENCE_PATH, `${JSON.stringify(evidence, null, 2)}\n`, 'utf8');
    }
  });

  test('registra o Service Worker em /offline/index.html via TrustedScriptURL (app-html) ao clicar em #prepare sem violações nem TypeError', async ({
    page,
    browserName,
  }) => {
    await page.addInitScript(() => {
      const violations = [];
      const swCalls = [];
      const unhandledErrors = [];

      const recordViolation = (source, event) => {
        violations.push({
          source,
          violatedDirective: event.violatedDirective || '',
          effectiveDirective: event.effectiveDirective || '',
          blockedURI: event.blockedURI || '',
          sample: event.sample || '',
          disposition: event.disposition || '',
        });
      };

      document.addEventListener('securitypolicyviolation', (event) => {
        recordViolation('document', event);
      });
      window.addEventListener('securitypolicyviolation', (event) => {
        recordViolation('window', event);
      });
      window.addEventListener('unhandledrejection', (event) => {
        const reason = event.reason;
        unhandledErrors.push({
          kind: 'unhandledrejection',
          name: reason?.name || typeof reason,
          message: reason?.message || String(reason),
        });
      });

      if (navigator.serviceWorker && typeof navigator.serviceWorker.register === 'function') {
        const originalRegister = navigator.serviceWorker.register.bind(navigator.serviceWorker);
        navigator.serviceWorker.register = function patchedRegister(scriptUrl, options) {
          const isTrustedScriptURL =
            typeof window.trustedTypes !== 'undefined' &&
            typeof window.trustedTypes.isScriptURL === 'function' &&
            window.trustedTypes.isScriptURL(scriptUrl);
          const entry = {
            isTrustedScriptURL,
            scriptUrlText: String(scriptUrl),
            argType: typeof scriptUrl,
            scope: options?.scope || null,
            errorName: null,
            errorMessage: null,
          };
          swCalls.push(entry);
          try {
            const result = originalRegister(scriptUrl, options);
            return Promise.resolve(result).catch((err) => {
              entry.errorName = err?.name || 'Error';
              entry.errorMessage = err?.message || String(err);
              throw err;
            });
          } catch (err) {
            entry.errorName = err?.name || 'Error';
            entry.errorMessage = err?.message || String(err);
            throw err;
          }
        };
      }

      window.__offlineSwProbe = {
        getViolations: () => violations.slice(),
        getSwCalls: () => swCalls.slice(),
        getUnhandledErrors: () => unhandledErrors.slice(),
      };
    });

    const pageErrors = [];
    const cspConsoleErrors = [];
    page.on('pageerror', (err) => {
      pageErrors.push({ name: err.name, message: err.message });
    });
    page.on('console', (msg) => {
      if (msg.type() === 'error' && /Content Security Policy|TrustedScriptURL|Trusted Types/i.test(msg.text())) {
        cspConsoleErrors.push(msg.text());
      }
    });

    const response = await page.goto('/offline/index.html', { waitUntil: 'domcontentloaded' });
    expect(response, 'Resposta ausente em /offline/index.html').not.toBeNull();
    expect(response.status(), '/offline/index.html retornou erro HTTP').toBeLessThan(400);
    await page.waitForLoadState('load');

    const prepareButton = page.locator('#prepare');
    const offlineStatus = page.locator('#offline-status');
    await expect(prepareButton).toBeVisible();

    // Primeiro clique: registra o Service Worker via política app-html
    await prepareButton.click();
    await expect(offlineStatus).toHaveText(/Verificador (offline preparado|instalado)\./);

    // Segundo clique: confirma reuso singleton da política app-html sem allow-duplicates
    await prepareButton.click();
    await expect(offlineStatus).toHaveText(/Verificador (offline preparado|instalado)\./);

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await page.screenshot({ path: '/tmp/offline-sw-trusted-types-chromium.png', fullPage: true });
    }

    const probe = await page.evaluate(() => ({
      hasTrustedTypes: typeof window.trustedTypes !== 'undefined',
      violations: window.__offlineSwProbe ? window.__offlineSwProbe.getViolations() : [],
      swCalls: window.__offlineSwProbe ? window.__offlineSwProbe.getSwCalls() : [],
      unhandledErrors: window.__offlineSwProbe ? window.__offlineSwProbe.getUnhandledErrors() : [],
    }));

    expect(
      probe.violations,
      `Eventos securitypolicyviolation inesperados ao clicar em #prepare: ${JSON.stringify(probe.violations)}`,
    ).toEqual([]);
    expect(
      cspConsoleErrors,
      `Erros de CSP/Trusted Types no console ao clicar em #prepare: ${JSON.stringify(cspConsoleErrors)}`,
    ).toEqual([]);
    expect(
      pageErrors,
      `Erros não capturados (incluindo TypeError) ao clicar em #prepare: ${JSON.stringify(pageErrors)}`,
    ).toEqual([]);
    expect(
      probe.unhandledErrors,
      `Rejeições não tratadas ao clicar em #prepare: ${JSON.stringify(probe.unhandledErrors)}`,
    ).toEqual([]);
    expect(probe.swCalls.length, 'navigator.serviceWorker.register deve ser chamado ao clicar em #prepare').toBeGreaterThanOrEqual(2);

    for (const call of probe.swCalls) {
      expect(call.scriptUrlText).toBe('/offline/sw.js');
      expect(call.scope).toBe('/offline/');
      expect(call.errorName, `Registro do Service Worker falhou com ${call.errorName}: ${call.errorMessage}`).toBeNull();
      if (browserName === 'chromium' && probe.hasTrustedTypes) {
        expect(
          call.isTrustedScriptURL,
          `navigator.serviceWorker.register deve receber TrustedScriptURL no Chromium (recebeu ${call.argType})`,
        ).toBe(true);
      }
    }
  });

  test('expõe /manifest.webmanifest, registra /sw.js na raiz via TrustedScriptURL (app-html) sem violações e sinaliza modo offline', async ({
    page,
    context,
    browserName,
  }) => {
    const manifestResponse = await page.request.get('/manifest.webmanifest');
    expect(manifestResponse.status(), '/manifest.webmanifest deve responder HTTP 200').toBe(200);
    const manifestJson = await manifestResponse.json();
    expect(manifestJson.lang).toBe('pt-BR');
    expect(manifestJson.start_url).toBe('/');
    expect(manifestJson.scope).toBe('/');

    await page.addInitScript(() => {
      const violations = [];
      const swCalls = [];
      const unhandledErrors = [];

      const recordViolation = (source, event) => {
        violations.push({
          source,
          violatedDirective: event.violatedDirective || '',
          effectiveDirective: event.effectiveDirective || '',
          blockedURI: event.blockedURI || '',
          sample: event.sample || '',
          disposition: event.disposition || '',
        });
      };

      document.addEventListener('securitypolicyviolation', (event) => {
        recordViolation('document', event);
      });
      window.addEventListener('securitypolicyviolation', (event) => {
        recordViolation('window', event);
      });
      window.addEventListener('unhandledrejection', (event) => {
        const reason = event.reason;
        unhandledErrors.push({
          kind: 'unhandledrejection',
          name: reason?.name || typeof reason,
          message: reason?.message || String(reason),
        });
      });

      if (navigator.serviceWorker && typeof navigator.serviceWorker.register === 'function') {
        const originalRegister = navigator.serviceWorker.register.bind(navigator.serviceWorker);
        navigator.serviceWorker.register = function patchedRootRegister(scriptUrl, options) {
          const isTrustedScriptURL =
            typeof window.trustedTypes !== 'undefined' &&
            typeof window.trustedTypes.isScriptURL === 'function' &&
            window.trustedTypes.isScriptURL(scriptUrl);
          const entry = {
            isTrustedScriptURL,
            scriptUrlText: String(scriptUrl),
            argType: typeof scriptUrl,
            scope: options?.scope || null,
            updateViaCache: options?.updateViaCache || null,
            errorName: null,
            errorMessage: null,
          };
          swCalls.push(entry);
          try {
            const result = originalRegister(scriptUrl, options);
            return Promise.resolve(result).catch((err) => {
              entry.errorName = err?.name || 'Error';
              entry.errorMessage = err?.message || String(err);
              throw err;
            });
          } catch (err) {
            entry.errorName = err?.name || 'Error';
            entry.errorMessage = err?.message || String(err);
            throw err;
          }
        };
      }

      window.__rootSwProbe = {
        getViolations: () => violations.slice(),
        getSwCalls: () => swCalls.slice(),
        getUnhandledErrors: () => unhandledErrors.slice(),
      };
    });

    const pageErrors = [];
    const cspConsoleErrors = [];
    page.on('pageerror', (err) => {
      pageErrors.push({ name: err.name, message: err.message });
    });
    page.on('console', (msg) => {
      if (msg.type() === 'error' && /Content Security Policy|TrustedScriptURL|Trusted Types/i.test(msg.text())) {
        cspConsoleErrors.push(msg.text());
      }
    });

    const response = await page.goto('/login', { waitUntil: 'domcontentloaded' });
    expect(response, 'Resposta ausente em /login').not.toBeNull();
    expect(response.status(), '/login retornou erro HTTP').toBeLessThan(400);
    await page.getByRole('main').waitFor({ state: 'visible', timeout: 10000 });

    await page.waitForFunction(
      () => Boolean(window.__rootSwProbe && window.__rootSwProbe.getSwCalls().length >= 1),
      null,
      { timeout: 10000 },
    );

    const probe = await page.evaluate(() => ({
      hasTrustedTypes: typeof window.trustedTypes !== 'undefined',
      violations: window.__rootSwProbe ? window.__rootSwProbe.getViolations() : [],
      swCalls: window.__rootSwProbe ? window.__rootSwProbe.getSwCalls() : [],
      unhandledErrors: window.__rootSwProbe ? window.__rootSwProbe.getUnhandledErrors() : [],
    }));

    expect(probe.violations).toEqual([]);
    expect(cspConsoleErrors).toEqual([]);
    expect(pageErrors).toEqual([]);
    expect(probe.unhandledErrors).toEqual([]);

    const rootCall = probe.swCalls.find((call) => call.scriptUrlText === '/sw.js');
    expect(rootCall, 'navigator.serviceWorker.register deve ser chamado para /sw.js').toBeTruthy();
    expect(rootCall.scope).toBe('/');
    expect(rootCall.updateViaCache).toBe('none');
    expect(rootCall.errorName).toBeNull();
    if (browserName === 'chromium' && probe.hasTrustedTypes) {
      expect(
        rootCall.isTrustedScriptURL,
        `registro de /sw.js deve receber TrustedScriptURL no Chromium (recebeu ${rootCall.argType})`,
      ).toBe(true);
    }

    // Simula modo offline e confirma sinalização explícita (τ: HOLD) na UI
    await context.setOffline(true);
    await page.evaluate(() => window.dispatchEvent(new Event('offline')));
    const offlineBanner = page.getByTestId('offline-mode-banner');
    await expect(offlineBanner).toBeVisible();
    await expect(offlineBanner).toHaveAttribute('data-connectivity-tau', 'HOLD');
    await expect(offlineBanner).toContainText('Modo offline · τ: HOLD');
    await expect(offlineBanner).toContainText('/api/*');

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await page.screenshot({ path: '/tmp/root-sw-offline-banner-chromium.png', fullPage: true });
    }

    await context.setOffline(false);
    await page.evaluate(() => window.dispatchEvent(new Event('online')));
    await expect(offlineBanner).toBeHidden();
  });
});
