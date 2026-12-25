import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, readdirSync, readFileSync, rmSync, statSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';

const appRoot = resolve(import.meta.dirname, '..');
const srcRoot = join(appRoot, 'src');

function collectSourceFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir)) {
    const fullPath = join(dir, entry);
    const stats = statSync(fullPath);
    if (stats.isDirectory()) {
      results.push(...collectSourceFiles(fullPath));
    } else if (
      (entry.endsWith('.html') || entry.endsWith('.ts')) &&
      !entry.endsWith('.spec.ts')
    ) {
      results.push(fullPath);
    }
  }
  return results;
}

function loadRegisteredIconKeys(registryFile: string): Set<string> {
  const source = readFileSync(registryFile, 'utf-8');
  const keys = new Set<string>();
  const matches = source.matchAll(/^\s+([a-z0-9_]+):\s*(?:\r?\n\s*)?(?:svg\(|['"]<svg\b)/gm);
  for (const match of matches) {
    keys.add(match[1]);
  }
  return keys;
}

test('index.html blocks external Google Fonts and Material Icons CDN links', () => {
  const indexHtml = readFileSync(join(srcRoot, 'index.html'), 'utf-8');
  assert.doesNotMatch(indexHtml, /fonts\.googleapis\.com/i);
  assert.doesNotMatch(indexHtml, /fonts\.gstatic\.com/i);
  assert.doesNotMatch(indexHtml, /Material\+Icons/i);
});

test('styles.css imports @arkhe/tokens and maps offline typography variables', () => {
  const stylesCss = readFileSync(join(srcRoot, 'styles.css'), 'utf-8');
  assert.match(stylesCss, /@import\s+["']@arkhe\/tokens\/tokens\.css["'];/);
  assert.match(stylesCss, /--font-sans:\s*var\(--arkhe-font-sans\)/);
  assert.match(stylesCss, /--font-mono:\s*var\(--arkhe-font-mono\)/);
});

function parseCspDirectives(header: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const part of header.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const [name, ...values] = trimmed.split(/\s+/);
    directives.set(name.toLowerCase(), values);
  }
  return directives;
}

test('server.ts enforces Content-Security-Policy without unsafe-inline in script-src and rotates 32-hex nonce per request', async () => {
  const serverTs = readFileSync(join(srcRoot, 'server.ts'), 'utf-8');
  const securityHeadersTs = readFileSync(join(srcRoot, 'security-headers.ts'), 'utf-8');
  const appRoutesServerTs = readFileSync(join(srcRoot, 'app', 'app.routes.server.ts'), 'utf-8');
  const appConfigServerTs = readFileSync(join(srcRoot, 'app', 'app.config.server.ts'), 'utf-8');
  const {OFFLINE_CSP, securityHeadersMiddleware} = await import('../src/security-headers.ts');
  assert.match(serverTs, /securityHeadersMiddleware/);
  assert.match(serverTs, /cspNonce/);
  assert.match(securityHeadersTs, /Content-Security-Policy/);
  assert.match(
    appRoutesServerTs,
    /renderMode:\s*RenderMode\.Server\b/,
    'app.routes.server.ts deve usar RenderMode.Server para rotacionar CSP_NONCE por requisição',
  );
  if (appConfigServerTs.includes('CSP_NONCE')) {
    assert.doesNotMatch(
      appRoutesServerTs,
      /\bRenderMode\.Prerender\b/,
      'RenderMode.Prerender é proibido quando CSP_NONCE está configurado em app.config.server.ts',
    );
  }

  const staticDirectives = parseCspDirectives(OFFLINE_CSP);
  const staticScriptSrc = staticDirectives.get('script-src') ?? [];
  assert.ok(staticScriptSrc.includes("'self'"), 'OFFLINE_CSP script-src deve conter \'self\'');
  assert.ok(
    !staticScriptSrc.includes("'unsafe-inline'"),
    'OFFLINE_CSP script-src não deve conter \'unsafe-inline\'',
  );
  assert.deepEqual(staticDirectives.get('font-src'), ["'self'"]);
  assert.deepEqual(staticDirectives.get('script-src-attr'), ["'none'"]);
  assert.deepEqual(staticDirectives.get('object-src'), ["'none'"]);
  assert.deepEqual(staticDirectives.get('base-uri'), ["'none'"]);
  assert.deepEqual(staticDirectives.get('frame-ancestors'), ["'none'"]);

  const invokeMiddleware = () => {
    const headers = new Map<string, string>();
    const locals: Record<string, unknown> = {};
    let nextCalled = false;
    securityHeadersMiddleware(
      {} as never,
      {
        locals,
        setHeader(name: string, value: string) {
          headers.set(name.toLowerCase(), value);
        },
      } as never,
      () => {
        nextCalled = true;
      },
    );
    return {headers, locals, nextCalled};
  };

  const first = invokeMiddleware();
  const second = invokeMiddleware();

  assert.equal(first.nextCalled, true);
  assert.equal(second.nextCalled, true);

  for (const res of [first, second]) {
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.equal(res.headers.get('vary'), 'Cookie, Authorization');
    const csp = res.headers.get('content-security-policy');
    assert.ok(csp, 'Cabeçalho Content-Security-Policy obrigatório');
    const directives = parseCspDirectives(csp);
    const scriptSrc = directives.get('script-src') ?? [];
    assert.ok(scriptSrc.includes("'self'"), 'script-src deve conter \'self\'');
    assert.ok(
      !scriptSrc.includes("'unsafe-inline'"),
      'script-src não deve conter \'unsafe-inline\'',
    );
    assert.deepEqual(directives.get('script-src-attr'), ["'none'"]);
    assert.deepEqual(directives.get('object-src'), ["'none'"]);
    assert.deepEqual(directives.get('base-uri'), ["'none'"]);
    assert.deepEqual(directives.get('frame-ancestors'), ["'none'"]);
    assert.deepEqual(directives.get('font-src'), ["'self'"]);
  }

  const extractNonce = (csp: string): string => {
    const scriptSrc = parseCspDirectives(csp).get('script-src') ?? [];
    const nonceToken = scriptSrc.find((token) => /^'nonce-[0-9a-f]{32}'$/.test(token));
    assert.ok(nonceToken, `Esperado nonce 32-hex em script-src, obtido: ${scriptSrc.join(' ')}`);
    return nonceToken.slice("'nonce-".length, -1);
  };

  const nonce1 = extractNonce(first.headers.get('content-security-policy') ?? '');
  const nonce2 = extractNonce(second.headers.get('content-security-policy') ?? '');
  assert.match(nonce1, /^[0-9a-f]{32}$/);
  assert.match(nonce2, /^[0-9a-f]{32}$/);
  assert.notEqual(nonce1, nonce2, 'Cada requisição deve gerar um nonce CSP distinto');
  assert.equal(first.locals['cspNonce'], nonce1);
  assert.equal(second.locals['cspNonce'], nonce2);
});

test('security-headers.ts emite Content-Security-Policy-Report-Only com Trusted Types nomeadas sem allow-duplicates', async () => {
  const {securityHeadersMiddleware} = await import('../src/security-headers.ts');
  const headers = new Map<string, string>();
  securityHeadersMiddleware(
    {} as never,
    {
      locals: {},
      setHeader(name: string, value: string) {
        headers.set(name.toLowerCase(), value);
      },
    } as never,
    () => undefined,
  );

  const reportOnly = headers.get('content-security-policy-report-only');
  assert.ok(reportOnly, 'Cabeçalho Content-Security-Policy-Report-Only obrigatório');
  const directives = parseCspDirectives(reportOnly);
  assert.deepEqual(directives.get('require-trusted-types-for'), ["'script'"]);
  const trustedTypes = directives.get('trusted-types') ?? [];
  assert.deepEqual(trustedTypes, ['angular', 'angular#bundler', 'arkhe-worker', 'angular#components']);
  assert.ok(
    !trustedTypes.includes("'allow-duplicates'") && !trustedTypes.includes('allow-duplicates'),
    'trusted-types não pode conter allow-duplicates',
  );
  assert.ok(
    !trustedTypes.includes("'trusted-types-eval'") && !trustedTypes.includes('trusted-types-eval'),
    'trusted-types não pode conter trusted-types-eval',
  );
  assert.deepEqual(
    directives.get('report-uri'),
    ['/api/csp-report'],
    'Content-Security-Policy-Report-Only deve declarar report-uri /api/csp-report',
  );
  assert.deepEqual(
    directives.get('report-to'),
    ['csp-endpoint'],
    'Content-Security-Policy-Report-Only deve declarar report-to csp-endpoint',
  );
  assert.equal(
    headers.get('reporting-endpoints'),
    'csp-endpoint="/api/csp-report"',
    'Cabeçalho Reporting-Endpoints obrigatório apontando para /api/csp-report',
  );

  // Contrato de promoção determinística para Enforce via buildRequestCsp
  const {buildRequestCsp} = await import('../src/security-headers.ts');
  const sampleNonce = '0123456789abcdef0123456789abcdef';
  const enforcedCsp = buildRequestCsp(sampleNonce, {enforceTrustedTypes: true});
  const enforcedDirectives = parseCspDirectives(enforcedCsp);
  assert.deepEqual(enforcedDirectives.get('require-trusted-types-for'), ["'script'"]);
  assert.deepEqual(enforcedDirectives.get('trusted-types'), [
    'angular',
    'angular#bundler',
    'arkhe-worker',
    'angular#components',
  ]);
  assert.deepEqual(enforcedDirectives.get('report-uri'), ['/api/csp-report']);
  assert.deepEqual(enforcedDirectives.get('report-to'), ['csp-endpoint']);

  // Contrato de sonda E2E Chromium e integração com XSS-Gate em package.json
  const pkg = JSON.parse(readFileSync(join(appRoot, 'package.json'), 'utf-8'));
  assert.equal(pkg.scripts?.['test:e2e:tt'], 'node --test e2e/trusted-types.spec.mjs');
  assert.match(String(pkg.scripts?.['xss:gate'] ?? ''), /--app-scope melodic-lab/);
  assert.ok(
    statSync(join(appRoot, 'e2e', 'trusted-types.spec.mjs')).isFile(),
    'e2e/trusted-types.spec.mjs obrigatório em apps/melodic-lab',
  );
});

test('POST /api/csp-report retorna 204, deduplica em 10min e rejeita payload > 64KiB', async () => {
  const serverTs = readFileSync(join(srcRoot, 'server.ts'), 'utf-8');
  assert.match(
    serverTs,
    /['"]\/api\/csp-report['"]/,
    'server.ts deve registrar /api/csp-report no conjunto de rotas de createPrometheusMetrics',
  );
  assert.match(
    serverTs,
    /ARKHE_CSP_REPORT_DB_PATH/,
    'server.ts deve ler ARKHE_CSP_REPORT_DB_PATH para persistência SQLite de relatórios CSP',
  );
  assert.match(
    serverTs,
    /app\.post\(\s*(?:REPORT_URI|['"]\/api\/csp-report['"])\s*,\s*createCspReportHandler\(\s*\{[\s\S]*?appScope:\s*['"]melodic-lab['"][\s\S]*?storePath:\s*cspReportDbPath[\s\S]*?\}\s*\)\s*,?\s*\)/,
    'server.ts deve montar POST /api/csp-report com createCspReportHandler({ appScope: "melodic-lab", storePath })',
  );
  const cspPostIdx = serverTs.indexOf('createCspReportHandler');
  const expressJsonIdx = serverTs.indexOf('express.json(');
  assert.ok(
    cspPostIdx !== -1 && expressJsonIdx !== -1 && cspPostIdx < expressJsonIdx,
    'POST /api/csp-report deve ser registrado antes de express.json para enforçar o teto de 64 KiB',
  );

  const {default: express} = await import('express');
  const {
    DEDUP_WINDOW_MS,
    MAX_CSP_REPORT_BYTES,
    REPORT_URI,
    createCspReportHandler,
  } = await import('@arkhe/offline-web-policy');
  const {securityHeadersMiddleware} = await import('../src/security-headers.ts');
  const {createPrometheusMetrics} = await import('../src/metrics.ts');

  let currentTime = 1_700_000_000_000;
  const recorded: Array<{appScope: string; category: string; fingerprint: string}> = [];
  const metrics = createPrometheusMetrics('arkhe-melodic-lab', new Set(['/metrics', '/api/csp-report']));
  const app = express();
  app.use(securityHeadersMiddleware);
  app.use(metrics.middleware);
  app.get('/metrics', metrics.handler);
  app.post(
    REPORT_URI,
    createCspReportHandler({
      appScope: 'melodic-lab',
      now: () => currentTime,
      onReport: (record) => recorded.push(record),
    }),
  );
  app.use(express.json({limit: '2mb'}));

  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolveListen) => server.once('listening', resolveListen));
  const port = (server.address() as {port: number}).port;
  const endpoint = `http://127.0.0.1:${port}${REPORT_URI}`;

  try {
    const reportBody = JSON.stringify({
      'csp-report': {
        'document-uri': 'http://127.0.0.1:3001/',
        'violated-directive': "require-trusted-types-for 'script'",
        'blocked-uri': 'trusted-types-sink',
        'script-sample': 'el.innerHTML = payload',
      },
    });

    const firstRes = await fetch(endpoint, {
      method: 'POST',
      headers: {'Content-Type': 'application/csp-report'},
      body: reportBody,
    });
    assert.equal(firstRes.status, 204);
    assert.equal(
      firstRes.headers.get('reporting-endpoints'),
      'csp-endpoint="/api/csp-report"',
    );
    assert.equal(recorded.length, 1);
    assert.equal(recorded[0].appScope, 'melodic-lab');
    assert.equal(recorded[0].category, 'legitimate');

    // Repetição dentro de 10 minutos: 204 fire-and-forget, deduplicado
    currentTime += DEDUP_WINDOW_MS - 1;
    const dedupRes = await fetch(endpoint, {
      method: 'POST',
      headers: {'Content-Type': 'application/csp-report'},
      body: reportBody,
    });
    assert.equal(dedupRes.status, 204);
    assert.equal(recorded.length, 1);

    // Após 10 minutos: aceita novamente via application/json
    currentTime += 1;
    const afterWindowRes = await fetch(endpoint, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: reportBody,
    });
    assert.equal(afterWindowRes.status, 204);
    assert.equal(recorded.length, 2);

    // Reporting API v1 (application/reports+json) com ruído de extensão
    const reportingApiRes = await fetch(endpoint, {
      method: 'POST',
      headers: {'Content-Type': 'application/reports+json'},
      body: JSON.stringify([
        {
          type: 'csp-violation',
          url: 'http://127.0.0.1:3001/',
          body: {
            documentURL: 'http://127.0.0.1:3001/',
            effectiveDirective: 'trusted-types',
            blockedURL: 'chrome-extension://ext-id/content.js',
            sample: 'ext-hook',
          },
        },
      ]),
    });
    assert.equal(reportingApiRes.status, 204);
    assert.equal(recorded.length, 3);
    assert.equal(recorded[2].category, 'extension');

    // Payload > 64 KiB -> 413 e nenhuma persistência
    const oversizedPayload = JSON.stringify({
      'csp-report': {
        'document-uri': 'http://127.0.0.1:3001/',
        'violated-directive': 'require-trusted-types-for',
        'script-sample': 'x'.repeat(MAX_CSP_REPORT_BYTES + 64),
      },
    });
    const oversizedRes = await fetch(endpoint, {
      method: 'POST',
      headers: {'Content-Type': 'application/csp-report'},
      body: oversizedPayload,
    });
    assert.equal(oversizedRes.status, 413);
    assert.equal(recorded.length, 3);

    // JSON malformado -> fail-closed sem crash nem persistência espúria
    const malformedRes = await fetch(endpoint, {
      method: 'POST',
      headers: {'Content-Type': 'application/csp-report'},
      body: '{invalid-json',
    });
    assert.equal(malformedRes.status, 400);
    assert.equal(recorded.length, 3);

    const metricsRes = await fetch(`http://127.0.0.1:${port}/metrics`);
    const metricsText = await metricsRes.text();
    assert.match(metricsText, /path="\/api\/csp-report",status="204"/);
    assert.match(metricsText, /path="\/api\/csp-report",status="413"/);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
  }
});

test('POST /api/csp-report persiste em SQLite 7d entre reinícios, exporta telemetria JCS e bloqueia cross-app scope spoofing', async () => {
  const {default: express} = await import('express');
  const {
    DEDUP_WINDOW_MS,
    REPORT_URI,
    canonicalizeJcs,
    createCspReportHandler,
    exportCspTelemetry7d,
  } = await import('@arkhe/offline-web-policy');

  const tempDir = mkdtempSync(join(tmpdir(), 'arkhe-melodic-csp-7d-'));
  const dbPath = join(tempDir, 'melodic-lab-csp-reports.sqlite');
  let currentTime = Date.UTC(2026, 11, 1, 12, 0, 0);

  const legitimateBody = JSON.stringify({
    'csp-report': {
      'document-uri':
        'http://operador:segredo@127.0.0.1:3001/?email=usuario@corp.br&cpf=123.456.789-01&token=secret_tok_99#secao',
      'violated-directive': "require-trusted-types-for 'script'",
      'blocked-uri': 'trusted-types-sink',
      'script-sample': 'el.innerHTML = payload /* usuario@corp.br 123.456.789-01 */',
    },
  });
  const extensionBody = JSON.stringify([
    {
      type: 'csp-violation',
      url: 'http://127.0.0.1:3001/',
      body: {
        documentURL: 'http://127.0.0.1:3001/',
        effectiveDirective: 'trusted-types',
        blockedURL: 'chrome-extension://ext-id/content.js',
        sample: 'ext-hook',
      },
    },
  ]);

  try {
    // 1) Primeira instância: envia 1 legítima + 1 de extensão + 1 spoofed cross-app (preflight)
    const handler1 = createCspReportHandler({
      appScope: 'melodic-lab',
      storePath: dbPath,
      now: () => currentTime,
    });
    const app1 = express();
    app1.post(REPORT_URI, handler1);
    const server1 = app1.listen(0, '127.0.0.1');
    await new Promise<void>((resolveListen) => server1.once('listening', resolveListen));
    const endpoint1 = `http://127.0.0.1:${(server1.address() as {port: number}).port}${REPORT_URI}`;

    try {
      const rLegit = await fetch(endpoint1, {
        method: 'POST',
        headers: {'Content-Type': 'application/csp-report'},
        body: legitimateBody,
      });
      assert.equal(rLegit.status, 204);

      const rExt = await fetch(endpoint1, {
        method: 'POST',
        headers: {'Content-Type': 'application/reports+json'},
        body: extensionBody,
      });
      assert.equal(rExt.status, 204);

      const rSpoof = await fetch(endpoint1, {
        method: 'POST',
        headers: {'Content-Type': 'application/csp-report'},
        body: JSON.stringify({
          app_scope: 'preflight',
          'csp-report': {
            'document-uri': 'http://127.0.0.1:3000/',
            'violated-directive': "require-trusted-types-for 'script'",
            'blocked-uri': 'trusted-types-sink',
            'script-sample': 'spoofed',
          },
        }),
      });
      assert.equal(rSpoof.status, 403);
    } finally {
      server1.closeAllConnections();
      await new Promise<void>((resolveClose) => server1.close(() => resolveClose()));
      handler1.close();
    }

    // 2) Segunda instância (reinício com mesmo SQLite): reenvia legítima na janela de 10min -> deduplicada
    currentTime += DEDUP_WINDOW_MS - 1_000;
    const afterRestart: Array<{appScope: string}> = [];
    const handler2 = createCspReportHandler({
      appScope: 'melodic-lab',
      storePath: dbPath,
      now: () => currentTime,
      onReport: (record) => afterRestart.push(record),
    });
    const app2 = express();
    app2.post(REPORT_URI, handler2);
    const server2 = app2.listen(0, '127.0.0.1');
    await new Promise<void>((resolveListen) => server2.once('listening', resolveListen));
    const endpoint2 = `http://127.0.0.1:${(server2.address() as {port: number}).port}${REPORT_URI}`;

    try {
      const rDup = await fetch(endpoint2, {
        method: 'POST',
        headers: {'Content-Type': 'application/csp-report'},
        body: legitimateBody,
      });
      assert.equal(rDup.status, 204);
      assert.equal(afterRestart.length, 0, 'Deduplicação deve persistir após reinício');
    } finally {
      server2.closeAllConnections();
      await new Promise<void>((resolveClose) => server2.close(() => resolveClose()));
      handler2.close();
    }

    const telemetry = exportCspTelemetry7d({
      appScope: 'melodic-lab',
      storePath: dbPath,
      now: currentTime,
    });
    assert.equal(telemetry.schema, 'melodic-lab/trusted-types-telemetry-7d/v1');
    assert.equal(telemetry.app_scope, 'melodic-lab');
    assert.equal(telemetry.violations_legitimate, 1);
    assert.equal(telemetry.eligible_for_enforce, false);
    assert.deepEqual(telemetry.sources_independent, ['csp_report_sqlite']);
    assert.equal(
      canonicalizeJcs(telemetry),
      '{"app_scope":"melodic-lab","eligible_for_enforce":false,"schema":"melodic-lab/trusted-types-telemetry-7d/v1","sources_independent":["csp_report_sqlite"],"violations_legitimate":1,"window_days":0}',
    );

    const {DatabaseSync} = await import('node:sqlite');
    const sqliteDb = new DatabaseSync(dbPath);
    try {
      const persistedRows = sqliteDb
        .prepare(
          'SELECT document_uri, script_sample FROM csp_report_events WHERE app_scope = ? AND category = ?',
        )
        .all('melodic-lab', 'legitimate') as Array<{document_uri: string; script_sample: string}>;
      assert.equal(persistedRows.length, 1);
      assert.equal(persistedRows[0].document_uri, 'http://127.0.0.1:3001/');
      assert.doesNotMatch(
        JSON.stringify(persistedRows[0]),
        /operador:segredo|email=|cpf=|token=|#secao|usuario@corp\.br|123\.456\.789-01/,
        'Relatórios CSP persistidos em SQLite devem chegar já redigidos (LGPD)',
      );
    } finally {
      sqliteDb.close();
    }
  } finally {
    rmSync(tempDir, {recursive: true, force: true});
  }
});

test('Web Workers em Melodic Lab encapsulam URL com política TrustedScriptURL arkhe-worker (sem new Worker(new URL(...)) direto)', () => {
  const allSrcFiles = collectSourceFiles(srcRoot);
  const directWorkerPattern = /\bnew\s+Worker\s*\(\s*new\s+URL\s*\(/;
  for (const file of allSrcFiles) {
    const content = readFileSync(file, 'utf-8');
    assert.doesNotMatch(
      content,
      directWorkerPattern,
      `Chamada direta new Worker(new URL(...)) sem wrapper TrustedScriptURL encontrada em ${file}`,
    );
  }

  const mediaIngestionSource = readFileSync(
    join(srcRoot, 'app', 'services', 'media-ingestion.service.ts'),
    'utf-8',
  );
  assert.match(
    mediaIngestionSource,
    /\bcreateTrustedWorkerScriptUrl\s*\(/,
    'media-ingestion.service.ts deve encapsular a URL do Worker com createTrustedWorkerScriptUrl',
  );
});

test('all <mat-icon> usages in Melodic Lab use registered svgIcon names with zero ligatures', () => {
  const registered = loadRegisteredIconKeys(
    join(srcRoot, 'app', 'icons', 'melodic-lab-icons.ts'),
  );
  assert.ok(registered.size >= 54, `Expected >= 54 registered icons, got ${registered.size}`);

  const files = collectSourceFiles(join(srcRoot, 'app'));
  let matIconCount = 0;

  for (const file of files) {
    const content = readFileSync(file, 'utf-8');
    for (const match of content.matchAll(/<mat-icon\b([^>]*)>([\s\S]*?)<\/mat-icon>/g)) {
      matIconCount += 1;
      const attrs = match[1];
      const inner = match[2].trim();

      assert.equal(
        inner,
        '',
        `Found non-empty <mat-icon> ligature "${inner}" in ${file}`,
      );
      assert.match(
        attrs,
        /(\[svgIcon\]|svgIcon)=/,
        `Found <mat-icon> without svgIcon binding in ${file}`,
      );

      const staticMatch = attrs.match(/\bsvgIcon="([a-z0-9_]+)"/);
      if (staticMatch) {
        const iconName = staticMatch[1];
        assert.ok(
          registered.has(iconName),
          `Unregistered static svgIcon "${iconName}" in ${file}`,
        );
      }

      const dynamicMatch = attrs.match(/\[svgIcon\]="([^"]+)"/);
      if (dynamicMatch) {
        const expr = dynamicMatch[1];
        for (const ternaryMatch of expr.matchAll(/[?:]\s*'([a-z0-9_]+)'/g)) {
          const iconName = ternaryMatch[1];
          assert.ok(
            registered.has(iconName),
            `Unregistered dynamic svgIcon "${iconName}" in ${file}`,
          );
        }
      }
    }

    for (const leadingMatch of content.matchAll(/leadingIcon="([a-z0-9_]+)"/g)) {
      const iconName = leadingMatch[1];
      assert.ok(
        registered.has(iconName),
        `Unregistered leadingIcon "${iconName}" in ${file}`,
      );
    }
  }

  assert.ok(
    matIconCount >= 88,
    `Expected >= 88 <mat-icon> usages in Melodic Lab with zero unregistered ligatures, found ${matIconCount}`,
  );
});

test('bypassSecurityTrustHtml is restricted to static literal SVGs in melodic-lab-icons.ts', () => {
  const allowlistedIconsFile = join(srcRoot, 'app', 'icons', 'melodic-lab-icons.ts');
  const allSrcFiles = collectSourceFiles(srcRoot);

  for (const file of allSrcFiles) {
    const content = readFileSync(file, 'utf-8');
    if (content.includes('bypassSecurityTrustHtml')) {
      assert.equal(
        file,
        allowlistedIconsFile,
        `Unexpected bypassSecurityTrustHtml usage outside allowlisted icon module: ${file}`,
      );
    }
  }

  const iconsSource = readFileSync(allowlistedIconsFile, 'utf-8');
  assert.doesNotMatch(
    iconsSource,
    /\$\{/,
    'melodic-lab-icons.ts must not use template interpolation (${...}) for SVG literals',
  );

  const trustCalls = [...iconsSource.matchAll(/bypassSecurityTrustHtml\(([^)]+)\)/g)];
  assert.equal(trustCalls.length, 1, 'Expected exactly one bypassSecurityTrustHtml call in melodic-lab-icons.ts');
  assert.equal(trustCalls[0][1].trim(), 'MELODIC_LAB_ICONS[name]');

  const registryMatch = iconsSource.match(
    /export const MELODIC_LAB_ICONS\s*=\s*\{([\s\S]*?)\}\s*as const\b/,
  );
  assert.ok(registryMatch, 'Expected MELODIC_LAB_ICONS to be declared with `as const`');

  const registryBody = registryMatch[1];
  assert.doesNotMatch(registryBody, /`/, 'MELODIC_LAB_ICONS must use static string literals, not template strings');

  const literalEntries = [...registryBody.matchAll(/^\s+([a-z0-9_]+):\s*\r?\n?\s*'(<svg\b[^']*<\/svg>)',/gm)];
  const registeredKeys = loadRegisteredIconKeys(allowlistedIconsFile);
  assert.equal(
    literalEntries.length,
    registeredKeys.size,
    `Expected all ${registeredKeys.size} MELODIC_LAB_ICONS entries to be static '<svg ...>...</svg>' literals, found ${literalEntries.length}`,
  );

  const forbiddenSvgPatterns: readonly [string, RegExp][] = [
    ['<script', /<script\b/i],
    ['inline event handler (on*=)', /\bon[a-z]+\s*=/i],
    ['javascript: URI', /javascript:/i],
    ['<foreignObject', /<foreignobject\b/i],
    ['template interpolation (${...})', /\$\{/],
  ];

  for (const [, iconName, svgMarkup] of literalEntries) {
    for (const [label, pattern] of forbiddenSvgPatterns) {
      assert.doesNotMatch(
        svgMarkup,
        pattern,
        `Forbidden ${label} found in static SVG icon "${iconName}"`,
      );
    }
  }
});

test('security-headers.ts suporta ARKHE_TRUSTED_TYPES_PHASE=enforce mantendo report-only como padrão seguro', async () => {
  const {buildRequestCsp, resolveTrustedTypesPhase, securityHeadersMiddleware} = await import(
    '../src/security-headers.ts'
  );
  const {buildOfflineCsp} = await import('@arkhe/offline-web-policy');

  assert.equal(resolveTrustedTypesPhase({}), 'report-only');
  assert.equal(resolveTrustedTypesPhase({ARKHE_TRUSTED_TYPES_PHASE: 'report-only'}), 'report-only');
  assert.equal(resolveTrustedTypesPhase({ARKHE_TRUSTED_TYPES_PHASE: 'invalid'}), 'report-only');
  assert.equal(resolveTrustedTypesPhase({ARKHE_TRUSTED_TYPES_PHASE: 'enforce'}), 'enforce');

  const sampleNonce = '0123456789abcdef0123456789abcdef';
  const enforcedCsp = buildRequestCsp(sampleNonce, {enforceTrustedTypes: true});
  const directives = parseCspDirectives(enforcedCsp);
  assert.deepEqual(directives.get('require-trusted-types-for'), ["'script'"]);
  assert.deepEqual(directives.get('trusted-types'), [
    'angular',
    'angular#bundler',
    'arkhe-worker',
    'angular#components',
  ]);

  // Bloqueio fail-closed de allow-duplicates e trusted-types-eval em modo enforce
  assert.throws(
    () =>
      buildOfflineCsp({
        scriptNonce: sampleNonce,
        enforceTrustedTypes: true,
        trustedTypesPolicies: ['angular', "'allow-duplicates'"],
      }),
    /proibido/i,
  );
  assert.throws(
    () =>
      buildOfflineCsp({
        scriptNonce: sampleNonce,
        enforceTrustedTypes: true,
        trustedTypesPolicies: ['angular', "'trusted-types-eval'"],
      }),
    /proibido/i,
  );

  const prevPhase = process.env['ARKHE_TRUSTED_TYPES_PHASE'];
  try {
    process.env['ARKHE_TRUSTED_TYPES_PHASE'] = 'enforce';
    const headers = new Map<string, string>();
    securityHeadersMiddleware(
      {} as never,
      {
        locals: {},
        setHeader(name: string, value: string) {
          headers.set(name.toLowerCase(), value);
        },
      } as never,
      () => undefined,
    );
    const enforceHeader = headers.get('content-security-policy') ?? '';
    const enforceDirectives = parseCspDirectives(enforceHeader);
    assert.deepEqual(enforceDirectives.get('require-trusted-types-for'), ["'script'"]);
    assert.deepEqual(enforceDirectives.get('trusted-types'), [
      'angular',
      'angular#bundler',
      'arkhe-worker',
      'angular#components',
    ]);
    assert.equal(headers.has('content-security-policy-report-only'), false);
  } finally {
    if (prevPhase === undefined) {
      delete process.env['ARKHE_TRUSTED_TYPES_PHASE'];
    } else {
      process.env['ARKHE_TRUSTED_TYPES_PHASE'] = prevPhase;
    }
  }
});

test('rejects promotion when e2e_playwright source is missing or hydration_violations > 0', async () => {
  const {evaluateTrustedTypesPromotion3Sources} = await import('@arkhe/offline-web-policy');

  const staticScan = {
    schema: 'melodic-lab/trusted-types-static-scan/v1' as const,
    app_scope: 'melodic-lab',
    passed: true,
    direct_worker_violations: 0,
    unsafe_sink_violations: 0,
    forbidden_policy_tokens: 0,
  };
  const validE2e = {
    schema: 'melodic-lab/trusted-types-e2e/v1' as const,
    app_scope: 'melodic-lab',
    browser: 'chromium' as const,
    routes_checked: ['/'],
    hydration_violations: 0,
    isolated_worlds: {
      iframe_about_blank_probed: true,
      inner_html_blocked: true,
      script_text_blocked: true,
      worker_plain_string_blocked: true,
      without_tt: 0,
    },
    csp_header_enforced: true,
    policies_named: ['angular', 'angular#bundler', 'arkhe-worker'],
    allow_duplicates: false as const,
    trusted_types_eval: false as const,
    importmap_count: 0,
  };
  const validCsp7d = {
    schema: 'melodic-lab/trusted-types-telemetry-7d/v1' as const,
    app_scope: 'melodic-lab',
    window_days: 7,
    violations_legitimate: 0,
    sources_independent: ['csp_report_sqlite'],
    eligible_for_enforce: true,
  };

  // 1) Ausência de e2e_playwright bloqueia promoção (fail-closed)
  const withoutE2e = evaluateTrustedTypesPromotion3Sources({
    appScope: 'melodic-lab',
    staticScan,
    e2ePlaywright: null,
    cspReport7d: validCsp7d,
  });
  assert.equal(withoutE2e.decision.eligible_for_enforce, false);
  assert.ok(withoutE2e.decision.blocking_reasons.includes('e2e_playwright:missing'));

  // 2) hydration_violations > 0 bloqueia promoção (fail-closed)
  const withHydrationViolation = evaluateTrustedTypesPromotion3Sources({
    appScope: 'melodic-lab',
    staticScan,
    e2ePlaywright: {...validE2e, hydration_violations: 1},
    cspReport7d: validCsp7d,
  });
  assert.equal(withHydrationViolation.decision.eligible_for_enforce, false);
  assert.ok(
    withHydrationViolation.decision.blocking_reasons.includes(
      'e2e_playwright:hydration_violations',
    ),
  );

  // 3) Com as 3 fontes independentes íntegras, aprova em JCS canônico
  const promoted = evaluateTrustedTypesPromotion3Sources({
    appScope: 'melodic-lab',
    staticScan,
    e2ePlaywright: validE2e,
    cspReport7d: validCsp7d,
  });
  assert.equal(promoted.decision.eligible_for_enforce, true);
  assert.deepEqual(promoted.decision.sources_independent, [
    'static_scan',
    'e2e_playwright',
    'csp_report_7d',
  ]);
  assert.equal(
    promoted.canonicalJson,
    '{"app_scope":"melodic-lab","blocking_reasons":[],"eligible_for_enforce":true,"schema":"melodic-lab/trusted-types-promotion-decision/v1","sources_independent":["static_scan","e2e_playwright","csp_report_7d"]}',
  );
});
