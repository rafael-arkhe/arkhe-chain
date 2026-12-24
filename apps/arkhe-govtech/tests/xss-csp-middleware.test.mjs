import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { checkRootLayoutSource } from '../../arkhe-intra/scripts/check-root-layout-dynamic.mjs';
import {
  DAY_MS,
  MAX_CSP_REPORT_BYTES,
  closeCspReportStore,
  flushPendingReports,
  persistSummaryRecord,
  readPersistedSummaries,
} from '../../arkhe-intra/lib/csp-report.mjs';
import { exportTelemetry7d } from '../../arkhe-intra/scripts/xss-gate.mjs';
import {
  OFFLINE_VERIFIER_CONTRACT,
  OFFLINE_VERIFIER_STATES,
} from '../lib/govtech-tabs.ts';
import {
  initOfflineVerifier,
  verifyOfflineBundleText,
} from '../public/govtech/offline-verifier.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_ROOT = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(APP_ROOT, '..', '..');
const require = createRequire(import.meta.url);

async function loadMiddlewareModule() {
  const middlewarePath = path.join(APP_ROOT, 'middleware.ts');
  assert.equal(fs.existsSync(middlewarePath), true, 'apps/arkhe-govtech/middleware.ts deve existir');
  const source = fs.readFileSync(middlewarePath, 'utf8');
  const ts = require(require.resolve('typescript', { paths: [APP_ROOT, REPO_ROOT] }));
  const nextServerUrl = pathToFileURL(
    require.resolve('next/server.js', { paths: [APP_ROOT, REPO_ROOT] }),
  ).href;
  const transpiled = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.ESNext,
      target: ts.ScriptTarget.ES2022,
    },
    fileName: 'middleware.ts',
  }).outputText.replace(/from\s+['"]next\/server['"]/g, `from '${nextServerUrl}'`);
  const dataUrl = `data:text/javascript;base64,${Buffer.from(transpiled, 'utf8').toString('base64')}`;
  return { mod: await import(dataUrl), source, nextServerUrl };
}

async function loadCspReportRoute() {
  const routePath = path.join(APP_ROOT, 'app', 'api', 'csp-report', 'route.ts');
  assert.equal(
    fs.existsSync(routePath),
    true,
    'apps/arkhe-govtech/app/api/csp-report/route.ts deve existir para evitar 403 do catch-all',
  );
  const source = fs.readFileSync(routePath, 'utf8');
  const ts = require(require.resolve('typescript', { paths: [APP_ROOT, REPO_ROOT] }));
  const intraRouteUrl = pathToFileURL(
    path.join(REPO_ROOT, 'apps', 'arkhe-intra', 'app', 'api', 'csp-report', 'route.ts'),
  ).href;
  const intraLibUrl = pathToFileURL(
    path.join(REPO_ROOT, 'apps', 'arkhe-intra', 'lib', 'csp-report.mjs'),
  ).href;
  const transpiled = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.ESNext,
      target: ts.ScriptTarget.ES2022,
    },
    fileName: 'route.ts',
  }).outputText
    .replace(/from\s+['"]@intra\/app\/api\/csp-report\/route(?:\.ts)?['"]/g, `from '${intraRouteUrl}'`)
    .replace(/from\s+['"]@intra\/lib\/csp-report\.mjs['"]/g, `from '${intraLibUrl}'`);
  const dataUrl = `data:text/javascript;base64,${Buffer.from(transpiled, 'utf8').toString('base64')}`;
  return await import(dataUrl);
}

test('G4/G10/G11/G14: middleware.ts emite nonce 32-hex distinto, CSP estrito sem unsafe-inline/unsafe-eval, anti-cache-poisoning e Reporting-Endpoints', async () => {
  const { mod, source, nextServerUrl } = await loadMiddlewareModule();
  const { NextRequest } = await import(nextServerUrl);

  assert.equal(typeof mod.middleware, 'function', 'middleware.ts deve exportar middleware()');
  assert.ok(mod.config && Array.isArray(mod.config.matcher), 'middleware.ts deve exportar config.matcher');
  assert.match(
    source,
    /crypto\.getRandomValues\s*\(\s*new Uint8Array\s*\(\s*16\s*\)\s*\)/,
    'nonce deve usar crypto.getRandomValues(new Uint8Array(16))',
  );

  const prevNodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  try {
    const res1 = await mod.middleware(new NextRequest('http://127.0.0.1:3012/'));
    const res2 = await mod.middleware(new NextRequest('http://127.0.0.1:3012/'));

    const csp1 = res1.headers.get('content-security-policy') || '';
    const csp2 = res2.headers.get('content-security-policy') || '';
    const nonceMatch1 = csp1.match(/script-src[^;]*'nonce-([0-9a-f]{32})'/);
    const nonceMatch2 = csp2.match(/script-src[^;]*'nonce-([0-9a-f]{32})'/);
    assert.ok(nonceMatch1, `resposta 1 deve incluir nonce de 32 hex em script-src: ${csp1}`);
    assert.ok(nonceMatch2, `resposta 2 deve incluir nonce de 32 hex em script-src: ${csp2}`);
    assert.match(nonceMatch1[1], /^[0-9a-f]{32}$/);
    assert.match(nonceMatch2[1], /^[0-9a-f]{32}$/);
    assert.notEqual(nonceMatch1[1], nonceMatch2[1], 'requisições consecutivas devem receber nonces distintos');

    const scriptSrc = csp1.split(';').map(d => d.trim()).find(d => d.startsWith('script-src ')) || '';
    assert.match(scriptSrc, /'self'/);
    assert.match(scriptSrc, new RegExp(`'nonce-${nonceMatch1[1]}'`));
    assert.match(scriptSrc, /'strict-dynamic'/);
    assert.equal(scriptSrc.includes("'unsafe-inline'"), false, `script-src não pode conter unsafe-inline: ${scriptSrc}`);
    assert.equal(scriptSrc.includes("'unsafe-eval'"), false, `script-src não pode conter unsafe-eval em produção: ${scriptSrc}`);

    assert.match(csp1, /script-src-attr\s+'none'/);
    assert.match(csp1, /object-src\s+'none'/);
    assert.match(csp1, /base-uri\s+'none'/);
    assert.match(csp1, /form-action\s+'self'/);
    assert.match(csp1, /frame-ancestors\s+'none'/);

    assert.equal(
      res1.headers.get('x-middleware-request-x-nonce'),
      nonceMatch1[1],
      'middleware deve propagar x-nonce nos headers da requisição',
    );
    assert.match(res1.headers.get('cache-control') || '', /\bno-store\b/i);
    assert.match(res1.headers.get('vary') || '', /\bCookie\b/i);
    assert.match(res1.headers.get('vary') || '', /\bAuthorization\b/i);

    assert.equal(
      res1.headers.get('reporting-endpoints'),
      'csp-endpoint="/api/csp-report"',
      'middleware deve emitir Reporting-Endpoints apontando para /api/csp-report',
    );
    const reportOnly = res1.headers.get('content-security-policy-report-only') || '';
    assert.match(reportOnly, /require-trusted-types-for\s+'script'/);
    assert.match(reportOnly, /trusted-types\s+nextjs\s+nextjs#bundler/);
    assert.match(reportOnly, /report-to\s+csp-endpoint/);
  } finally {
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;
  }

  const matcherSources = mod.config.matcher
    .map(entry => (typeof entry === 'string' ? entry : entry.source))
    .join(' ');
  for (const excluded of ['_next/static', '_next/image', 'favicon', 'govtech/offline']) {
    assert.ok(matcherSources.includes(excluded), `config.matcher deve excluir ${excluded}`);
  }
});

test('G4/G11: next.config.mjs remove CSP estático e CSP-Report-Only duplicado em /:path*, configura Reporting-Endpoints e aplica script-src self em /govtech/offline.html', async () => {
  const nextConfigPath = path.join(APP_ROOT, 'next.config.mjs');
  const nextConfigSource = fs.readFileSync(nextConfigPath, 'utf8');
  const { default: nextConfig } = await import(pathToFileURL(nextConfigPath).href);
  const rules = await nextConfig.headers();

  const catchAllRule = rules.find(r => r.source === '/:path*');
  assert.ok(catchAllRule, 'next.config.mjs deve definir regra para /:path*');
  const catchAllHeaders = new Map(catchAllRule.headers.map(h => [h.key, h.value]));

  assert.equal(
    catchAllHeaders.has('Content-Security-Policy'),
    false,
    'next.config.mjs não deve definir cabeçalho estático Content-Security-Policy para /:path*',
  );
  assert.equal(
    catchAllHeaders.has('Content-Security-Policy-Report-Only'),
    false,
    'next.config.mjs não deve duplicar Content-Security-Policy-Report-Only em /:path* (fonte única em middleware.ts)',
  );
  assert.equal(catchAllHeaders.get('X-Content-Type-Options'), 'nosniff');
  assert.equal(catchAllHeaders.get('Reporting-Endpoints'), 'csp-endpoint="/api/csp-report"');

  assert.doesNotMatch(
    nextConfigSource,
    /script-src[^;'"`]*'unsafe-inline'/,
    'next.config.mjs não deve emitir script-src unsafe-inline em nenhuma rota',
  );

  // Verifica que public/govtech/offline.html não possui <script> inline e carrega /govtech/offline-verifier.js sob 'self'
  const offlineHtmlPath = path.join(APP_ROOT, 'public', 'govtech', 'offline.html');
  const offlineHtml = fs.readFileSync(offlineHtmlPath, 'utf8');
  assert.doesNotMatch(
    offlineHtml,
    /<script(?![^>]*\bsrc=)[^>]*>[\s\S]*?<\/script>/i,
    'public/govtech/offline.html não deve conter bloco <script> inline',
  );
  assert.match(
    offlineHtml,
    /<script\s+type="module"\s+src="\/govtech\/offline-verifier\.js"><\/script>/,
    'public/govtech/offline.html deve carregar /govtech/offline-verifier.js como módulo externo',
  );
  assert.match(
    offlineHtml,
    /<button[^>]*id="verify"[^>]*aria-busy="false"/,
    'public/govtech/offline.html deve declarar aria-busy no botão #verify',
  );

  const offlineRule = rules.find(r => r.source === '/govtech/offline.html');
  assert.ok(offlineRule, 'next.config.mjs deve definir regra para /govtech/offline.html');
  const offlineHeaders = new Map(offlineRule.headers.map(h => [h.key, h.value]));
  const offlineCsp = offlineHeaders.get('Content-Security-Policy') || '';
  assert.ok(
    /(?:^|;\s*)script-src\s+'self'(?:\s*;|$)/.test(offlineCsp),
    `/govtech/offline.html CSP deve permitir apenas script-src 'self', obtido: ${offlineCsp}`,
  );
  assert.equal(
    /script-src[^;]*'unsafe-inline'/.test(offlineCsp),
    false,
    `/govtech/offline.html CSP não pode usar script-src 'unsafe-inline': ${offlineCsp}`,
  );
  assert.match(
    offlineCsp,
    /require-trusted-types-for\s+'script'/,
    `/govtech/offline.html CSP em next.config.mjs deve exigir require-trusted-types-for 'script', obtido: ${offlineCsp}`,
  );

  const metaCspMatch = offlineHtml.match(
    /<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"/,
  );
  assert.ok(metaCspMatch, 'public/govtech/offline.html deve conter meta Content-Security-Policy');
  const metaCsp = metaCspMatch[1];
  assert.ok(
    /(?:^|;\s*)script-src\s+'self'(?:\s*;|$)/.test(metaCsp),
    `meta CSP de offline.html deve permitir apenas script-src 'self', obtido: ${metaCsp}`,
  );
  assert.equal(
    /script-src[^;]*'unsafe-inline'/.test(metaCsp),
    false,
    `meta CSP de offline.html não pode usar script-src 'unsafe-inline': ${metaCsp}`,
  );
  assert.match(
    metaCsp,
    /require-trusted-types-for\s+'script'/,
    `meta CSP de public/govtech/offline.html deve exigir require-trusted-types-for 'script', obtido: ${metaCsp}`,
  );
});

test('offline-verifier.js: verifyOfflineBundleText valida arquivo vazio, JSON inválido e cadeia SHA-256 com erros sanitizados em pt-BR', async () => {
  // 1) Arquivo vazio ou apenas espaços deve falhar em pt-BR
  for (const emptyInput of ['', '   ', '\n\t  ', null, undefined]) {
    await assert.rejects(
      () => verifyOfflineBundleText(emptyInput),
      err => {
        assert.match(err.message, /vazio/i);
        assert.doesNotMatch(err.message, /Unexpected|JSON\.parse|SyntaxError/i);
        return true;
      },
    );
  }

  // 2) JSON inválido deve falhar com mensagem sanitizada em pt-BR (sem SyntaxError cru)
  for (const invalidJson of ['{invalido', '{"a": }', 'nao-e-json', '{']) {
    await assert.rejects(
      () => verifyOfflineBundleText(invalidJson),
      err => {
        assert.match(err.message, /Pacote JSON inválido/i);
        assert.doesNotMatch(err.message, /Unexpected|SyntaxError|position/i);
        return true;
      },
    );
  }

  // 3) JSON válido que não é objeto na raiz deve falhar em pt-BR
  for (const nonObject of ['[]', 'null', '123', '"texto"']) {
    await assert.rejects(
      () => verifyOfflineBundleText(nonObject),
      err => {
        assert.match(err.message, /objeto na raiz/i);
        return true;
      },
    );
  }

  // 4) Pacote sintético válido verifica cadeia SHA-256 e rejeita checkpoint divergente
  const sha256 = value => crypto.createHash('sha256').update(value, 'utf8').digest('hex');
  const proposal = {
    id: 'case-offline-01',
    agency: 'inovacao',
    kind: 'despesa',
    title: 'Contrato de teste offline',
    reference: 'OFF-001',
    body: 'Verificação determinística local.',
    items: [{ label: 'Item 1', amount: 1000 }],
    sourceDigest: sha256('fonte-offline'),
    authorId: 'author-1',
    status: 'draft',
  };
  proposal.digest = sha256(
    JSON.stringify({
      domain: 'arkhe-govtech/proposal/v1',
      id: proposal.id,
      agency: proposal.agency,
      kind: proposal.kind,
      title: proposal.title,
      reference: proposal.reference,
      body: proposal.body,
      items: proposal.items,
      sourceDigest: proposal.sourceDigest,
      authorId: proposal.authorId,
    }),
  );
  const payload = JSON.stringify({
    caseId: proposal.id,
    action: 'created',
    status: 'draft',
    proposalDigest: proposal.digest,
    caseDigest: sha256(JSON.stringify(proposal)),
  });
  const previous = '0'.repeat(64);
  const hash = sha256(`${previous}\n${payload}`);
  const bundle = {
    format: 'arkhe-govtech/local-evidence/v1',
    checkpoint: hash,
    events: [{ seq: 1, previous, payload, hash }],
    case: proposal,
  };
  const rawBundle = JSON.stringify(bundle);

  const verified = await verifyOfflineBundleText(rawBundle, hash);
  assert.equal(verified.valid, true);
  assert.equal(verified.events, 1);
  assert.equal(verified.status, 'draft');
  assert.equal(verified.proposalDigest, proposal.digest);

  await assert.rejects(
    () => verifyOfflineBundleText(rawBundle, 'f'.repeat(64)),
    /Checkpoint divergente\./,
  );
});

test('G14: app/layout.tsx passa no verificador AST exigindo await headers()', () => {
  const layoutPath = path.join(APP_ROOT, 'app', 'layout.tsx');
  const layoutSource = fs.readFileSync(layoutPath, 'utf8');
  const res = checkRootLayoutSource(layoutSource, 'layout.tsx');
  assert.equal(res.ok, true, res.message || 'app/layout.tsx deve passar em checkRootLayoutSource');
  assert.equal(res.hasAwaitHeaders, true, 'app/layout.tsx deve chamar await headers()');
});

test('POST /api/csp-report responde 204 (application/csp-report), 415 (application/json), 413 (> 64 KiB) e persiste via lib/csp-report.mjs', async () => {
  const { POST, runtime, dynamic } = await loadCspReportRoute();
  assert.equal(typeof POST, 'function', 'app/api/csp-report/route.ts deve exportar POST');
  assert.equal(runtime, 'nodejs');
  assert.equal(dynamic, 'force-dynamic');

  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'arkhe-govtech-csp-'));
  const prevDir = process.env.ARKHE_INTRA_DATA_DIR;
  process.env.ARKHE_INTRA_DATA_DIR = dataDir;

  try {
    const endpoint = 'https://govtech.arkhe.local/api/csp-report';

    // 1) Content-Type inválido (application/json) -> 415
    const unsupportedRes = await POST(
      new Request(endpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ 'csp-report': {} }),
      }),
    );
    assert.equal(unsupportedRes.status, 415);

    // 2) Payload > 64 KiB -> 413
    const oversizedBody = 'x'.repeat(MAX_CSP_REPORT_BYTES + 1);
    const oversizedRes = await POST(
      new Request(endpoint, {
        method: 'POST',
        headers: {
          'content-type': 'application/csp-report',
          'content-length': String(Buffer.byteLength(oversizedBody)),
        },
        body: oversizedBody,
      }),
    );
    assert.equal(oversizedRes.status, 413);

    // 3) Relatório válido com application/csp-report -> 204 + persistência em SQLite
    const validRes = await POST(
      new Request(endpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/csp-report' },
        body: JSON.stringify({
          'csp-report': {
            'document-uri': 'https://govtech.arkhe.local/',
            'effective-directive': 'script-src',
            'blocked-uri': 'https://govtech.arkhe.local/static/blocked.js',
          },
        }),
      }),
    );
    assert.equal(validRes.status, 204);
    await flushPendingReports();

    const summaries = readPersistedSummaries({ dataDir });
    const persisted = summaries.find(
      row =>
        row.directive === 'script-src' &&
        row.documentUri === 'https://govtech.arkhe.local/',
    );
    assert.ok(persisted, 'relatório CSP enviado ao endpoint govtech deve ser persistido via lib/csp-report.mjs');
    assert.equal(persisted.classification, 'LEGITIMATE_FIRST_PARTY');
  } finally {
    closeCspReportStore(dataDir);
    if (prevDir === undefined) delete process.env.ARKHE_INTRA_DATA_DIR;
    else process.env.ARKHE_INTRA_DATA_DIR = prevDir;
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

function createMockElement(initialAttrs = {}) {
  const attrs = new Map(Object.entries(initialAttrs));
  const listeners = new Map();
  return {
    className: '',
    textContent: '',
    disabled: false,
    files: [],
    value: '',
    addEventListener(type, handler) {
      listeners.set(type, handler);
    },
    getListener(type) {
      return listeners.get(type) ?? null;
    },
    setAttribute(name, value) {
      attrs.set(name, String(value));
    },
    getAttribute(name) {
      return attrs.has(name) ? attrs.get(name) : null;
    },
    removeAttribute(name) {
      attrs.delete(name);
    },
  };
}

test('Verificador offline (offline.html + offline-verifier.js): contrato de estados, validação prévia em pt-BR sem SyntaxError, role="alert" e restauração de disabled/aria-busy em finally', async () => {
  assert.deepEqual(OFFLINE_VERIFIER_STATES, [
    'idle',
    'verifying',
    'verified',
    'invalid_input',
    'parse_error',
  ]);
  assert.equal(OFFLINE_VERIFIER_CONTRACT.minFileBytes, 1);
  assert.equal(OFFLINE_VERIFIER_CONTRACT.maxFileBytes, 8388608);

  const offlineHtmlPath = path.join(APP_ROOT, 'public', 'govtech', 'offline.html');
  const offlineHtml = fs.readFileSync(offlineHtmlPath, 'utf8');

  // Marcação inicial de acessibilidade e estado
  assert.match(
    offlineHtml,
    /<button id="verify"[^>]*aria-busy="false"[^>]*>/,
    'Botão #verify deve iniciar com aria-busy="false"',
  );
  assert.match(
    offlineHtml,
    /<output id="result"[^>]*role="status"[^>]*aria-live="polite"[^>]*aria-atomic="true"[^>]*data-state="idle"[^>]*>/,
    'Região #result deve iniciar com role="status", aria-live="polite", aria-atomic="true" e data-state="idle"',
  );

  // Execução de initOfflineVerifier em DOM simulado
  const verifyBtn = createMockElement({ 'aria-busy': 'false' });
  const resultEl = createMockElement({
    role: 'status',
    'aria-live': 'polite',
    'aria-atomic': 'true',
    'data-state': 'idle',
  });
  const fileInput = createMockElement();
  const checkpointInput = createMockElement();
  const mockDocument = {
    querySelector(selector) {
      if (selector === '#verify') return verifyBtn;
      if (selector === '#result') return resultEl;
      if (selector === '#file') return fileInput;
      if (selector === '#checkpoint') return checkpointInput;
      return null;
    },
  };

  initOfflineVerifier(mockDocument);
  const onClick = verifyBtn.getListener('click');
  assert.equal(typeof onClick, 'function', 'initOfflineVerifier deve registrar listener click em #verify');

  // Caso 1: Arquivo vazio (0 bytes) -> rejeita antes de file.text(), role="alert", restaura botão
  let emptyTextCalled = false;
  fileInput.files = [
    {
      size: 0,
      text: async () => {
        emptyTextCalled = true;
        return '';
      },
    },
  ];
  await onClick();
  assert.equal(emptyTextCalled, false, 'Arquivo de 0 bytes não deve invocar file.text()');
  assert.equal(resultEl.className, 'bad');
  assert.equal(resultEl.getAttribute('role'), OFFLINE_VERIFIER_CONTRACT.errorRole);
  assert.equal(resultEl.getAttribute('aria-live'), OFFLINE_VERIFIER_CONTRACT.errorLive);
  assert.equal(resultEl.getAttribute('data-state'), 'invalid_input');
  assert.match(resultEl.textContent, /vazio/i);
  assert.doesNotMatch(resultEl.textContent, /SyntaxError|Unexpected token|Unexpected end/i);
  assert.equal(verifyBtn.disabled, false, 'Botão deve ser reabilitado em finally após arquivo vazio');
  assert.equal(verifyBtn.getAttribute('aria-busy'), 'false', 'aria-busy deve retornar a false em finally');

  // Caso 2: Arquivo maior que 8 MiB -> rejeita antes de file.text(), role="alert", restaura botão
  let largeTextCalled = false;
  fileInput.files = [
    {
      size: OFFLINE_VERIFIER_CONTRACT.maxFileBytes + 1,
      text: async () => {
        largeTextCalled = true;
        return '{}';
      },
    },
  ];
  await onClick();
  assert.equal(largeTextCalled, false, 'Arquivo > 8 MiB não deve invocar file.text()');
  assert.equal(resultEl.className, 'bad');
  assert.equal(resultEl.getAttribute('role'), OFFLINE_VERIFIER_CONTRACT.errorRole);
  assert.equal(resultEl.getAttribute('data-state'), 'invalid_input');
  assert.match(resultEl.textContent, /8 MiB/);
  assert.equal(verifyBtn.disabled, false);
  assert.equal(verifyBtn.getAttribute('aria-busy'), 'false');

  // Caso 3: JSON truncado com verificação do estado intermediário (disabled + aria-busy="true") e restauração em finally
  let resolveTruncated;
  let truncatedReads = 0;
  fileInput.files = [
    {
      size: 11,
      text: () => {
        truncatedReads += 1;
        return new Promise(resolve => {
          resolveTruncated = resolve;
        });
      },
    },
  ];
  const pendingRun = onClick();
  assert.equal(verifyBtn.disabled, true, 'Botão #verify deve ficar disabled durante verificação');
  assert.equal(fileInput.disabled, true, 'Input #file deve ficar disabled durante verificação');
  assert.equal(checkpointInput.disabled, true, 'Input #checkpoint deve ficar disabled durante verificação');
  assert.equal(
    verifyBtn.getAttribute('aria-busy'),
    'true',
    'Botão #verify deve expor aria-busy="true" durante verificação',
  );
  assert.equal(resultEl.getAttribute('role'), OFFLINE_VERIFIER_CONTRACT.statusRole);
  assert.equal(resultEl.getAttribute('data-state'), 'verifying');

  // Clique concorrente enquanto verificação está pendente deve ser ignorado
  await onClick();
  assert.equal(truncatedReads, 1, 'Clique concorrente em #verify não deve reiniciar file.text()');

  resolveTruncated('{"format":');
  await pendingRun;

  assert.equal(resultEl.className, 'bad');
  assert.equal(resultEl.getAttribute('role'), OFFLINE_VERIFIER_CONTRACT.errorRole);
  assert.equal(resultEl.getAttribute('aria-live'), OFFLINE_VERIFIER_CONTRACT.errorLive);
  assert.equal(resultEl.getAttribute('data-state'), 'parse_error');
  assert.match(resultEl.textContent, /JSON inválido/i);
  assert.doesNotMatch(
    resultEl.textContent,
    /SyntaxError|Unexpected token|Unexpected end/i,
    'Mensagem de erro não pode vazar SyntaxError/Unexpected token bruto do motor JS',
  );
  assert.equal(verifyBtn.disabled, false, 'Botão deve ser reabilitado em finally após JSON truncado');
  assert.equal(fileInput.disabled, false, 'Input #file deve ser reabilitado em finally após JSON truncado');
  assert.equal(
    checkpointInput.disabled,
    false,
    'Input #checkpoint deve ser reabilitado em finally após JSON truncado',
  );
  assert.equal(
    verifyBtn.getAttribute('aria-busy'),
    'false',
    'aria-busy deve retornar a false em finally após JSON truncado',
  );

  // Caso 4: JSON com raiz não-objeto (array/null) -> invalid_input em pt-BR com role="alert"
  for (const nonObject of ['null', '[]']) {
    fileInput.files = [{ size: nonObject.length, text: async () => nonObject }];
    await onClick();
    assert.equal(resultEl.className, 'bad');
    assert.equal(resultEl.getAttribute('role'), OFFLINE_VERIFIER_CONTRACT.errorRole);
    assert.equal(resultEl.getAttribute('data-state'), 'invalid_input');
    assert.match(resultEl.textContent, /objeto na raiz/i);
    assert.equal(verifyBtn.disabled, false);
    assert.equal(verifyBtn.getAttribute('aria-busy'), 'false');
  }
});

test('G10/G16 consumidor @arkhe/govtech: exportTelemetry7d isola appScope arkhe-govtech de violações de arkhe-intra e emite schema próprio', () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'arkhe-govtech-telemetry-data-'));
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'arkhe-govtech-telemetry-out-'));
  const outFile = path.join(outDir, 'trusted-types-telemetry-7d.json');
  const t0 = Date.UTC(2026, 11, 1, 0, 0, 0);
  const tDay7 = t0 + 7 * DAY_MS;

  try {
    // 1) Ruído legítimo de extensão em arkhe-govtech ao longo de 7 dias
    persistSummaryRecord(
      {
        'effective-directive': 'script-src',
        'blocked-uri': 'inline',
        'source-file': 'chrome-extension://govtech-ext/content.js',
        'document-uri': 'https://govtech.arkhe.local/?tab=policies',
      },
      'https://govtech.arkhe.local',
      { dataDir, now: t0, appScope: 'arkhe-govtech' },
    );

    // 2) Violação legítima em arkhe-intra no mesmo banco SQLite não deve contaminar arkhe-govtech
    persistSummaryRecord(
      {
        'effective-directive': 'require-trusted-types-for',
        'blocked-uri': 'trusted-types-sink',
        'source-file': 'https://intra.arkhe.local/_next/static/chunks/app.js',
        'document-uri': 'https://intra.arkhe.local/assistente',
      },
      'https://intra.arkhe.local',
      { dataDir, now: t0 + 2 * DAY_MS, appScope: 'arkhe-intra' },
    );
    closeCspReportStore(dataDir);

    const exported = exportTelemetry7d({
      dataDir,
      appDir: APP_ROOT,
      appScope: 'arkhe-govtech',
      outputPath: outFile,
      now: tDay7,
    });
    assert.equal(exported.payload.schema, 'arkhe-govtech/trusted-types-telemetry-7d/v1');
    assert.equal(exported.payload.app_scope, 'arkhe-govtech');
    assert.equal(exported.payload.violations_legitimate, 0);
    assert.equal(exported.payload.eligible_for_enforce, true);
    assert.equal(fs.existsSync(outFile), true);
  } finally {
    closeCspReportStore(dataDir);
    fs.rmSync(dataDir, { recursive: true, force: true });
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});
