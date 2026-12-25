import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  DEFAULT_TRUSTED_TYPES_POLICIES,
  canonicalizeJcs,
  parseCsp,
  validateTrustedTypesE2eEvidenceV1,
} from '@arkhe/offline-web-policy';

const __dirname = dirname(fileURLToPath(import.meta.url));
const APP_ROOT = resolve(__dirname, '..');
const APP_SCOPE = 'melodic-lab';
const SERVER_ENTRY = resolve(APP_ROOT, 'dist', 'app', 'server', 'server.mjs');
const EVIDENCE_PATH =
  process.env.ARKHE_TT_EVIDENCE_PATH ||
  resolve(APP_ROOT, 'test-results', 'trusted-types-evidence.json');
const REQUIRED_POLICIES = [...DEFAULT_TRUSTED_TYPES_POLICIES, 'angular#components'];
const CORE_ROUTES = ['/'];

async function loadPlaywrightChromium() {
  try {
    const mod = await import('playwright');
    if (mod?.chromium) return mod.chromium;
  } catch {
    // Fallback para resolução hoisted no monorepo pnpm.
  }
  const candidates = [
    resolve(APP_ROOT, '../../node_modules/.pnpm/node_modules/playwright/index.mjs'),
    resolve(APP_ROOT, '../arkhe-enterprise/node_modules/playwright/index.mjs'),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      const mod = await import(pathToFileURL(candidate).href);
      if (mod?.chromium) return mod.chromium;
    }
  }
  throw new Error(
    'FAIL_CLOSED: pacote playwright não encontrado para executar a sonda Chromium Trusted Types.',
  );
}

async function launchChromium(chromium) {
  const candidates = [
    process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH,
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean);

  for (const executablePath of candidates) {
    if (existsSync(executablePath)) {
      return chromium.launch({
        headless: true,
        executablePath,
        args: ['--no-sandbox', '--disable-dev-shm-usage'],
      });
    }
  }
  return chromium.launch({
    headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });
}

function reserveEphemeralPort() {
  return new Promise((resolvePort, rejectPort) => {
    const server = createServer();
    server.unref();
    server.once('error', rejectPort);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (!address || typeof address === 'string') {
        server.close(() => rejectPort(new Error('Falha ao reservar porta efêmera.')));
        return;
      }
      const { port } = address;
      server.close((err) => (err ? rejectPort(err) : resolvePort(port)));
    });
  });
}

async function waitForHealth(baseUrl, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  let lastError = '';
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/api/health`);
      if (res.ok) return;
      lastError = `HTTP ${res.status}`;
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Servidor SSR melodic-lab não respondeu em ${baseUrl}/api/health: ${lastError}`);
}

test('Trusted Types Enforce (Chromium) — hidratação Angular 21 SSR/CSR, isolamento iframe about:blank, Worker e importmap === 0', async () => {
  assert.ok(
    existsSync(SERVER_ENTRY),
    `Build SSR ausente em ${SERVER_ENTRY}. Execute "pnpm --filter @arkhe/melodic-lab run build" antes de test:e2e:tt.`,
  );

  const port = await reserveEphemeralPort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const tempDataDir = mkdtempSync(join(tmpdir(), 'arkhe-melodic-tt-e2e-'));
  const serverLogs = [];

  const serverProc = spawn(process.execPath, [SERVER_ENTRY], {
    cwd: APP_ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      ARKHE_TRUSTED_TYPES_PHASE: 'enforce',
      ARKHE_CSP_REPORT_DB_PATH: join(tempDataDir, 'csp-reports.sqlite'),
      ARKHE_MELODIC_REPORT_DIR: join(tempDataDir, 'reports'),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  serverProc.stdout.on('data', (chunk) => serverLogs.push(chunk.toString('utf8')));
  serverProc.stderr.on('data', (chunk) => serverLogs.push(chunk.toString('utf8')));

  const chromium = await loadPlaywrightChromium();
  let browser;
  try {
    await waitForHealth(baseUrl);
    browser = await launchChromium(chromium);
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

    const ttConsoleErrors = [];
    let captureConsoleTtErrors = true;
    page.on('console', (msg) => {
      if (
        captureConsoleTtErrors &&
        msg.type() === 'error' &&
        /Trusted Types|TrustedHTML|TrustedScript|TrustedScriptURL|require-trusted-types-for|trusted-types/i.test(
          msg.text(),
        )
      ) {
        ttConsoleErrors.push(msg.text());
      }
    });

    let observedPolicies = [];
    let observedEnforced = false;
    let totalHydrationViolations = 0;
    let totalImportMaps = 0;

    for (const route of CORE_ROUTES) {
      const response = await page.goto(`${baseUrl}${route}`, { waitUntil: 'domcontentloaded' });
      assert.ok(response, `Resposta HTTP ausente na rota ${route}`);
      assert.ok(response.status() < 400, `Rota ${route} retornou HTTP ${response.status()}`);
      await page.locator('app-root').waitFor({ state: 'visible', timeout: 15_000 });
      await page.waitForLoadState('load');

      const headers = response.headers();
      const enforceCsp = headers['content-security-policy'] || '';
      const reportOnlyCsp = headers['content-security-policy-report-only'] || '';
      const combinedCsp = `${enforceCsp}; ${reportOnlyCsp}`;
      const directives = parseCsp(enforceCsp);

      assert.equal(headers['x-content-type-options'], 'nosniff');
      assert.equal(headers['cache-control'], 'no-store');
      assert.match(headers['vary'] || '', /Cookie/i);
      assert.match(headers['vary'] || '', /Authorization/i);
      assert.equal(headers['reporting-endpoints'], 'csp-endpoint="/api/csp-report"');
      assert.match(enforceCsp, /script-src[^;]*'nonce-[0-9a-f]{32}'/);
      assert.doesNotMatch(enforceCsp, /script-src[^;]*'unsafe-inline'/);

      const requireTt = directives.get('require-trusted-types-for') ?? [];
      const policies = directives.get('trusted-types') ?? [];
      const hasEnforcedRequireTt = requireTt.includes("'script'");
      const hasAllowDuplicates = /allow-duplicates/i.test(combinedCsp);
      const hasTrustedTypesEval = /'trusted-types-eval'/i.test(combinedCsp);

      assert.equal(
        hasEnforcedRequireTt,
        true,
        `Rota ${route}: require-trusted-types-for 'script' deve estar em Content-Security-Policy (Enforce)`,
      );
      assert.equal(hasAllowDuplicates, false, `Rota ${route}: allow-duplicates é proibido`);
      assert.equal(hasTrustedTypesEval, false, `Rota ${route}: 'trusted-types-eval' é proibido`);
      assert.equal(
        policies.includes('default') || policies.includes('*'),
        false,
        `Rota ${route}: política wildcard/default proibida em trusted-types (${policies.join(' ')})`,
      );
      for (const requiredPolicy of REQUIRED_POLICIES) {
        assert.ok(
          policies.includes(requiredPolicy),
          `Rota ${route}: política obrigatória '${requiredPolicy}' ausente em trusted-types (${policies.join(' ')})`,
        );
      }

      observedEnforced = hasEnforcedRequireTt;
      observedPolicies = policies;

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
        return { ttViolations, workerCalls, importMaps, unsafeDynamicImport };
      });

      totalHydrationViolations += audit.ttViolations.length;
      totalImportMaps += audit.importMaps;

      assert.deepEqual(
        audit.ttViolations,
        [],
        `Violações de Trusted Types na hidratação Angular 21 da rota ${route}: ${JSON.stringify(audit.ttViolations)}`,
      );
      assert.equal(audit.importMaps, 0, `Rota ${route}: script[type="importmap"] deve ser 0`);
      assert.equal(
        audit.unsafeDynamicImport,
        false,
        `Rota ${route}: import() dinâmico controlado por usuário detectado`,
      );
      assert.deepEqual(
        audit.workerCalls.filter((call) => !call.isTrustedScriptURL),
        [],
        `Rota ${route}: Worker instanciado sem TrustedScriptURL`,
      );
      assert.deepEqual(
        ttConsoleErrors,
        [],
        `Rota ${route}: erros de Trusted Types no console: ${JSON.stringify(ttConsoleErrors)}`,
      );
    }

    if (process.env.ARKHE_E2E_SCREENSHOTS) {
      await page.screenshot({
        path: '/tmp/melodic-lab-trusted-types-chromium.png',
        fullPage: true,
      });
    }

    // Sonda cross-realm em iframe about:blank e Worker sem TrustedScriptURL
    captureConsoleTtErrors = false;
    const crossRealmProbe = await page.evaluate(() => {
      const hasTrustedTypesApi = typeof window.trustedTypes !== 'undefined';
      const iframe = document.createElement('iframe');
      iframe.setAttribute('src', 'about:blank');
      iframe.setAttribute('title', 'Sonda de isolamento cross-realm Trusted Types');
      iframe.style.display = 'none';
      document.body.appendChild(iframe);

      let iframeHasTrustedTypes = false;
      let iframeInnerHtmlBlocked = false;
      let iframeScriptTextBlocked = false;
      let workerPlainStringBlocked = false;
      let withoutTt = 0;

      try {
        const childWin = iframe.contentWindow;
        const childDoc = iframe.contentDocument;
        iframeHasTrustedTypes = Boolean(childWin && typeof childWin.trustedTypes !== 'undefined');

        // 1) innerHTML sem TrustedHTML no iframe about:blank
        try {
          childDoc.body.innerHTML = '<img src="x" alt="probe">';
          withoutTt += 1;
        } catch (err) {
          if (err && err.name === 'TypeError') {
            iframeInnerHtmlBlocked = true;
          } else {
            withoutTt += 1;
          }
        }

        // 2) <script> com texto puro sem TrustedScript no iframe about:blank
        try {
          const scriptEl = childDoc.createElement('script');
          scriptEl.text = 'window.__ttCrossRealmBypass = true;';
          childDoc.head.appendChild(scriptEl);
          withoutTt += 1;
        } catch (err) {
          if (err && err.name === 'TypeError') {
            iframeScriptTextBlocked = true;
          } else {
            withoutTt += 1;
          }
        }

        // 3) new Worker('/untrusted-worker-probe.js') sem TrustedScriptURL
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

    assert.equal(crossRealmProbe.hasTrustedTypesApi, true, 'Chromium deve expor window.trustedTypes');
    assert.equal(
      crossRealmProbe.iframeHasTrustedTypes,
      true,
      'iframe about:blank deve herdar window.trustedTypes',
    );
    assert.equal(
      crossRealmProbe.iframeInnerHtmlBlocked,
      true,
      'innerHTML sem TrustedHTML no iframe about:blank deve lançar TypeError',
    );
    assert.equal(
      crossRealmProbe.iframeScriptTextBlocked,
      true,
      '<script> sem TrustedScript no iframe about:blank deve lançar TypeError',
    );
    assert.equal(
      crossRealmProbe.workerPlainStringBlocked,
      true,
      'new Worker("/untrusted-worker-probe.js") sem TrustedScriptURL deve lançar TypeError',
    );
    assert.equal(crossRealmProbe.withoutTt, 0, 'Nenhum realm ou sink pode escapar de Trusted Types');

    const evidence = validateTrustedTypesE2eEvidenceV1(
      {
        schema: `${APP_SCOPE}/trusted-types-e2e/v1`,
        app_scope: APP_SCOPE,
        browser: 'chromium',
        routes_checked: CORE_ROUTES,
        hydration_violations: totalHydrationViolations,
        isolated_worlds: {
          iframe_about_blank_probed: true,
          inner_html_blocked: crossRealmProbe.iframeInnerHtmlBlocked,
          script_text_blocked: crossRealmProbe.iframeScriptTextBlocked,
          worker_plain_string_blocked: crossRealmProbe.workerPlainStringBlocked,
          without_tt: crossRealmProbe.withoutTt,
        },
        csp_header_enforced: observedEnforced,
        policies_named: observedPolicies,
        allow_duplicates: false,
        trusted_types_eval: false,
        importmap_count: totalImportMaps,
      },
      APP_SCOPE,
    );

    mkdirSync(dirname(EVIDENCE_PATH), { recursive: true });
    writeFileSync(EVIDENCE_PATH, `${canonicalizeJcs(evidence)}\n`, 'utf8');
  } catch (err) {
    if (serverLogs.length > 0) {
      console.error('Logs do servidor SSR melodic-lab:\n', serverLogs.join(''));
    }
    throw err;
  } finally {
    if (browser) {
      await browser.close();
    }
    serverProc.kill('SIGTERM');
    rmSync(tempDataDir, { recursive: true, force: true });
  }
});
