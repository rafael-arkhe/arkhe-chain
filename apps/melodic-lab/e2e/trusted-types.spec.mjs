import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const APP_ROOT = resolve(__dirname, '..');
const APP_SCOPE = 'melodic-lab';
const EVIDENCE_SCHEMA = 'melodic-lab/trusted-types-e2e/v1';
const EVIDENCE_PATH =
  process.env.ARKHE_TT_EVIDENCE_PATH ||
  resolve(APP_ROOT, 'test-results', 'trusted-types-evidence.json');
const SERVER_ENTRY = resolve(APP_ROOT, 'dist', 'app', 'server', 'server.mjs');
const REQUIRED_POLICIES = ['angular', 'angular#bundler', 'arkhe-worker', 'angular#components'];
const ROUTES_TO_CHECK = ['/'];

function loadPlaywright() {
  const req = createRequire(import.meta.url);
  const searchPaths = [
    APP_ROOT,
    resolve(APP_ROOT, '..', 'arkhe-enterprise'),
    resolve(APP_ROOT, '..', 'arkhe-intra'),
    resolve(APP_ROOT, '..', '..'),
  ];
  const resolved = req.resolve('playwright', { paths: searchPaths });
  return req(resolved);
}

function getFreePort() {
  return new Promise((resolvePort, reject) => {
    const srv = createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(() => resolvePort(port));
    });
  });
}

async function waitForHealth(baseUrl, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/api/health`);
      if (res.ok) return;
      lastError = new Error(`HTTP ${res.status}`);
    } catch (err) {
      lastError = err;
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(
    `Servidor SSR de ${APP_SCOPE} não respondeu em ${baseUrl}/api/health após ${timeoutMs}ms: ${String(lastError)}`,
  );
}

function parseTrustedTypesPolicies(cspHeader) {
  if (!cspHeader) return [];
  const match = cspHeader.match(/trusted-types\s+([^;]+)/i);
  if (!match) return [];
  return match[1].trim().split(/\s+/).filter(Boolean);
}

test('Melodic Lab — Trusted Types na hidratação Angular SSR, cabeçalhos CSP e isolamento cross-realm (Chromium)', async () => {
  assert.equal(
    existsSync(SERVER_ENTRY),
    true,
    `Build SSR ausente em ${SERVER_ENTRY}. Execute "pnpm --filter @arkhe/melodic-lab run build" antes da sonda E2E.`,
  );

  const { chromium } = loadPlaywright();
  const executablePath =
    process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ||
    (existsSync('/usr/bin/google-chrome') ? '/usr/bin/google-chrome' : undefined);

  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const tempDataDir = mkdtempSync(join(tmpdir(), 'arkhe-melodic-tt-e2e-'));
  const serverLogs = [];

  const serverProc = spawn(process.execPath, [SERVER_ENTRY], {
    cwd: APP_ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      ARKHE_CSP_REPORT_DB_PATH: join(tempDataDir, 'csp-reports.sqlite'),
      ARKHE_MELODIC_REPORT_DIR: join(tempDataDir, 'reports'),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  serverProc.stdout.on('data', (chunk) => serverLogs.push(chunk.toString('utf8')));
  serverProc.stderr.on('data', (chunk) => serverLogs.push(chunk.toString('utf8')));

  let browser;
  try {
    await waitForHealth(baseUrl);

    browser = await chromium.launch({
      headless: true,
      executablePath,
      args: ['--no-sandbox'],
    });
    const context = await browser.newContext({
      locale: 'pt-BR',
      viewport: { width: 1280, height: 800 },
    });
    const page = await context.newPage();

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
    let captureConsoleCspErrors = true;
    page.on('console', (msg) => {
      const text = msg.text();
      if (
        captureConsoleCspErrors &&
        msg.type() === 'error' &&
        text.includes('Content Security Policy') &&
        !text.includes(`"base-uri 'none'"`)
      ) {
        cspConsoleErrors.push(text);
      }
    });

    let observedEnforced = false;
    let observedReportOnly = false;
    let observedPolicies = [];
    let observedAllowDuplicates = false;
    let observedTrustedTypesEval = false;
    let totalImportMaps = 0;

    for (const route of ROUTES_TO_CHECK) {
      const consoleErrorsBefore = cspConsoleErrors.length;
      const response = await page.goto(`${baseUrl}${route}`, { waitUntil: 'domcontentloaded' });
      assert.ok(response, `Resposta ausente na rota ${route}`);
      assert.ok(response.status() < 400, `Rota ${route} retornou status HTTP ${response.status()}`);
      await page.locator('body').waitFor({ state: 'visible' });
      await page.waitForLoadState('load');

      const rawHeaders = await response.headersArray();
      const reportOnlyHeaders = rawHeaders.filter(
        (h) => h.name.toLowerCase() === 'content-security-policy-report-only',
      );
      const headers = response.headers();
      const enforceCsp = headers['content-security-policy'] || '';
      const reportOnlyCsp = reportOnlyHeaders[0]?.value || '';
      const combinedCsp = `${enforceCsp}; ${reportOnlyCsp}`;

      const hasEnforcedRequireTt = /require-trusted-types-for\s+'script'/i.test(enforceCsp);
      const hasReportOnlyRequireTt = /require-trusted-types-for\s+'script'/i.test(reportOnlyCsp);
      assert.ok(
        hasEnforcedRequireTt || hasReportOnlyRequireTt,
        `Rota ${route}: require-trusted-types-for 'script' ausente em CSP/CSP-Report-Only`,
      );
      if (!hasEnforcedRequireTt) {
        assert.equal(
          reportOnlyHeaders.length,
          1,
          `Rota ${route}: Content-Security-Policy-Report-Only deve ter fonte única`,
        );
      }

      assert.equal(headers['x-content-type-options'], 'nosniff');
      assert.equal(headers['cache-control'], 'no-store');
      assert.match(headers['vary'] || '', /Cookie/i);
      assert.match(headers['vary'] || '', /Authorization/i);
      assert.equal(headers['reporting-endpoints'], 'csp-endpoint="/api/csp-report"');
      assert.match(enforceCsp, /script-src[^;]*'nonce-[0-9a-f]{32}'/);
      assert.doesNotMatch(enforceCsp, /script-src[^;]*'unsafe-inline'/);

      const hasAllowDuplicates = /allow-duplicates/i.test(combinedCsp);
      const hasTrustedTypesEval = /'trusted-types-eval'/i.test(combinedCsp);
      const policies = parseTrustedTypesPolicies(hasEnforcedRequireTt ? enforceCsp : reportOnlyCsp);

      assert.equal(hasAllowDuplicates, false, `Rota ${route}: allow-duplicates é proibido`);
      assert.equal(hasTrustedTypesEval, false, `Rota ${route}: 'trusted-types-eval' é proibido`);
      assert.equal(
        policies.includes('default'),
        false,
        `Rota ${route}: política wildcard 'default' proibida (${policies.join(' ')})`,
      );
      for (const requiredPolicy of REQUIRED_POLICIES) {
        assert.equal(
          policies.includes(requiredPolicy),
          true,
          `Rota ${route}: política obrigatória '${requiredPolicy}' ausente (${policies.join(' ')})`,
        );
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
      assert.deepEqual(
        audit.ttViolations,
        [],
        `Violações de Trusted Types na hidratação da rota ${route}: ${JSON.stringify(audit.ttViolations)}`,
      );
      assert.equal(audit.importMaps, 0, `Rota ${route}: nenhum <script type="importmap"> é permitido`);
      assert.deepEqual(
        audit.workerCalls.filter((call) => !call.isTrustedScriptURL),
        [],
        `Rota ${route}: Worker instanciado sem TrustedScriptURL`,
      );
      assert.deepEqual(
        cspConsoleErrors.slice(consoleErrorsBefore),
        [],
        `Rota ${route}: erros de CSP no console durante hidratação`,
      );

      routeSummaries.push({
        route,
        status: response.status(),
        hydration_violations: audit.ttViolations.length,
        importmap_count: audit.importMaps,
      });
    }

    if (process.env.ARKHE_E2E_SCREENSHOTS) {
      await page.screenshot({ path: '/tmp/trusted-types-melodic-lab-chromium.png', fullPage: true });
    }

    captureConsoleCspErrors = false;
    const crossRealmProbe = await page.evaluate(async () => {
      const hasTrustedTypesApi = typeof window.trustedTypes !== 'undefined';
      const iframe = document.createElement('iframe');
      iframe.setAttribute('src', 'about:blank');
      iframe.setAttribute('title', 'Sonda de isolamento cross-realm Trusted Types');
      iframe.style.display = 'none';
      document.body.appendChild(iframe);

      const iframeViolations = [];
      const parentViolations = [];
      let iframeInnerHtmlBlocked = false;
      let iframeScriptTextBlocked = false;
      let iframeScriptExecuted = false;
      let workerPlainStringBlocked = false;
      let iframeHasTrustedTypes = false;

      const onParentViolation = (event) => {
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

        const onChildViolation = (event) => {
          iframeViolations.push({
            effectiveDirective: event.effectiveDirective || event.violatedDirective || '',
            sample: event.sample || '',
            disposition: event.disposition || '',
          });
        };
        childDoc?.addEventListener('securitypolicyviolation', onChildViolation);
        childWin?.addEventListener('securitypolicyviolation', onChildViolation);

        try {
          if (childDoc?.body) {
            childDoc.body.innerHTML = '<img src="x" alt="probe">';
          }
        } catch (err) {
          if (err instanceof Error && err.name === 'TypeError') {
            iframeInnerHtmlBlocked = true;
          }
        }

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

        try {
          const w = new Worker('/untrusted-worker-probe.js');
          w.terminate();
        } catch (err) {
          if (err instanceof Error && err.name === 'TypeError') {
            workerPlainStringBlocked = true;
          }
        }

        await new Promise((r) => setTimeout(r, 150));
      } finally {
        document.removeEventListener('securitypolicyviolation', onParentViolation);
        iframe.remove();
      }

      const isTtDirective = (d) =>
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

    assert.equal(crossRealmProbe.hasTrustedTypesApi, true, 'Chromium deve expor window.trustedTypes');
    assert.equal(crossRealmProbe.iframeHasTrustedTypes, true, 'iframe about:blank deve herdar window.trustedTypes');
    assert.equal(
      crossRealmProbe.iframeInnerHtmlDetected,
      true,
      `innerHTML sem TrustedHTML no iframe about:blank deve ser interceptado (${JSON.stringify(crossRealmProbe.iframeViolations)})`,
    );
    assert.equal(
      crossRealmProbe.iframeScriptTextDetected,
      true,
      `HTMLScriptElement.text sem TrustedScript no iframe about:blank deve ser interceptado (${JSON.stringify(crossRealmProbe.iframeViolations)})`,
    );
    if (crossRealmProbe.iframeScriptTextBlocked) {
      assert.equal(crossRealmProbe.iframeScriptExecuted, false);
    }
    assert.equal(
      crossRealmProbe.workerPlainStringDetected,
      true,
      `new Worker(string) sem TrustedScriptURL deve ser interceptado (${JSON.stringify(crossRealmProbe.parentViolations)})`,
    );
    assert.equal(crossRealmProbe.withoutTt, 0, 'Nenhum realm isolado ou sink pode escapar de Trusted Types');

    const evidence = {
      schema: EVIDENCE_SCHEMA,
      app: APP_SCOPE,
      timestamp: new Date().toISOString(),
      browser: 'chromium',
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

    const persisted = JSON.parse(readFileSync(EVIDENCE_PATH, 'utf8'));
    assert.equal(persisted.schema, EVIDENCE_SCHEMA);
    assert.equal(persisted.app, APP_SCOPE);
    assert.equal(persisted.hydration_violations, 0);
    assert.equal(persisted.isolated_worlds.without_tt, 0);
  } catch (err) {
    if (serverLogs.length > 0) {
      console.error(`[${APP_SCOPE} SSR logs]\n${serverLogs.join('')}`);
    }
    throw err;
  } finally {
    if (browser) await browser.close();
    serverProc.kill('SIGTERM');
    rmSync(tempDataDir, { recursive: true, force: true });
  }
});
