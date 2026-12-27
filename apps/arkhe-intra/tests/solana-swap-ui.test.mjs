import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { stripTypeScriptTypes } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(import.meta.dirname, '..');

test('UI /verificar/solana-swap: arquivos de rota, componente WASM, proxy seguro e link no hub existem', () => {
  const pagePath = resolve(ROOT, 'app/verificar/solana-swap/page.tsx');
  const compPath = resolve(ROOT, 'components/solana-swap-verifier.tsx');
  const apiPath = resolve(ROOT, 'app/api/solana-swap/route.ts');
  const hubPath = resolve(ROOT, 'app/verificar/page.tsx');
  const wasmJs = resolve(ROOT, 'public/verifier/arkhe_verify_wasm.js');
  const wasmBin = resolve(ROOT, 'public/verifier/arkhe_verify_wasm_bg.wasm');

  for (const p of [pagePath, compPath, apiPath, hubPath, wasmJs, wasmBin]) {
    assert.ok(existsSync(p), `expected file to exist: ${p}`);
  }

  const comp = readFileSync(compPath, 'utf8');
  assert.ok(comp.includes('compile_solana_swap_message_v0'));
  assert.ok(comp.includes('evaluate_solana_swap_message_v0'));
  assert.ok(comp.includes('reconcile_solana_swap_confirmation'));
  assert.equal(/ARKHE_SOLANA_SWAP_TOKEN/.test(comp), false, 'client component must never reference server token');

  const api = readFileSync(apiPath, 'utf8');
  assert.ok(api.includes("case 'health':"));
  assert.ok(api.includes("case 'verify-bundle':"));
  assert.ok(api.includes('SAFE_ID'));
  assert.ok(api.includes("Authorization: `Bearer ${cfg.token}`"));

  const hub = readFileSync(hubPath, 'utf8');
  assert.ok(hub.includes('/verificar/solana-swap'));

  const wasmGlue = readFileSync(wasmJs, 'utf8');
  assert.ok(wasmGlue.includes('compile_solana_swap_message_v0'));
  assert.ok(wasmGlue.includes('evaluate_solana_swap_message_v0'));
  assert.ok(wasmGlue.includes('reconcile_solana_swap_confirmation'));
});

test('UI pt-BR: rótulos do verificador de swap e LiveStatus do shell não expõem termos em inglês', async () => {
  const comp = readFileSync(resolve(ROOT, 'components/solana-swap-verifier.tsx'), 'utf8');
  assert.ok(comp.includes('Navegador · arkhe-verify-wasm (compile_solana_swap_message_v0)'));
  assert.ok(comp.includes('Navegador · arkhe-verify-wasm (evaluate_solana_swap_message_v0)'));
  assert.ok(comp.includes('Navegador · arkhe-verify-wasm (reconcile_solana_swap_confirmation'));
  assert.ok(comp.includes('Saúde e Contadores'));
  assert.ok(comp.includes('ID do Recibo'));
  assert.equal(comp.includes('Browser · arkhe-verify-wasm'), false);
  assert.equal(comp.includes('Health &amp; Contadores'), false);
  assert.equal(comp.includes('Receipt ID'), false);
  assert.match(
    comp,
    /import\s*\{[^}]*\bformatUiError\b[^}]*\}\s*from\s*['"](?:@\/|\.\.\/)lib\/client['"]/,
    'SolanaSwapVerifier deve importar formatUiError de lib/client',
  );
  assert.equal(
    comp.includes('cause instanceof Error ? cause.message : String(cause)'),
    false,
    'SolanaSwapVerifier não deve expor cause.message cru nem String(cause)',
  );
  assert.ok(
    (comp.match(/\bformatUiError\(\s*cause\s*,/g) || []).length >= 4,
    'SolanaSwapVerifier deve normalizar os 4 blocos catch (cause) com formatUiError',
  );

  const shell = readFileSync(resolve(ROOT, 'components/shell.tsx'), 'utf8');
  assert.ok(shell.includes('resolveShellStatusBannerState('));
  assert.ok(shell.includes('<LiveStatus message={bannerState.liveMessage}>'));
  assert.ok(shell.includes('<Badge verdict={bannerState.verdict} />'));
  assert.ok(shell.includes('ESPAÇO DE TRABALHO FIDUCIÁRIO'));
  assert.ok(shell.includes('Espaço de trabalho digital · Evidência antes da autoridade'));
  assert.equal(shell.includes('WORKPLACE FIDUCIÁRIO'), false);
  assert.equal(shell.includes('Digital workplace'), false);

  const client = readFileSync(resolve(ROOT, 'lib/client.ts'), 'utf8');
  assert.ok(client.includes('export function resolveShellStatusBannerState'));
  assert.ok(client.includes("'Aprovado'"));
  assert.ok(client.includes("'Reprovado'"));
  assert.ok(client.includes("'PASS'"));
  assert.ok(client.includes("'FAIL'"));
  assert.ok(client.includes("'INCONCLUSIVE'"));

  const { resolveShellStatusBannerState } = await import('../lib/client.ts');
  const passBanner = resolveShellStatusBannerState({
    data: { auditIntegrity: true, counts: { events: 7 } },
    isError: false,
  });
  assert.equal(passBanner.verdict, 'PASS');
  assert.ok(passBanner.liveMessage.includes('Aprovado'));
  assert.equal(passBanner.liveMessage.includes('PASS'), false);

  const failBanner = resolveShellStatusBannerState({
    data: { auditIntegrity: false, counts: { events: 3 } },
    isError: false,
  });
  assert.equal(failBanner.verdict, 'FAIL');
  assert.ok(failBanner.liveMessage.includes('Reprovado'));
  assert.equal(failBanner.liveMessage.includes('FAIL'), false);

  const loadingBanner = resolveShellStatusBannerState({ data: null, isError: false });
  assert.equal(loadingBanner.verdict, 'INCONCLUSIVE');
  assert.ok(loadingBanner.liveMessage.includes('Consultando…'));
  assert.equal(loadingBanner.liveMessage.includes('INCONCLUSIVE'), false);
});

test('Verificadores públicos usam formatUiError sem expor String(cause) ou prefixo duplicado', () => {
  const solanaSwap = readFileSync(resolve(ROOT, 'components/solana-swap-verifier.tsx'), 'utf8');
  const pix = readFileSync(resolve(ROOT, 'components/pix-verifier.tsx'), 'utf8');
  const e02 = readFileSync(resolve(ROOT, 'components/e02-verifier.tsx'), 'utf8');

  for (const [name, src] of [
    ['solana-swap-verifier.tsx', solanaSwap],
    ['pix-verifier.tsx', pix],
    ['e02-verifier.tsx', e02],
  ]) {
    assert.match(src, /\bformatUiError\b/, `${name} deve importar e usar formatUiError`);
    assert.doesNotMatch(
      src,
      /cause\s+instanceof\s+Error\s*\?\s*cause\.message/,
      `${name} não deve usar ternário cause instanceof Error ? cause.message`,
    );
    assert.doesNotMatch(
      src,
      /\bString\(cause\)/,
      `${name} não deve expor String(cause) diretamente na UI`,
    );
  }

  assert.ok(
    (solanaSwap.match(/formatUiError\(cause,/g) || []).length >= 4,
    'solana-swap-verifier.tsx deve migrar os 4 blocos catch para formatUiError(cause, ...)',
  );
  assert.match(
    solanaSwap,
    /\(data as \{ error: string \}\)\.error\.trim\(\)/,
    'solana-swap-verifier.tsx deve aplicar .trim() em payloadError antes de preferi-lo ao fallback HTTP',
  );

  assert.match(
    pix,
    /setError\(formatUiError\(cause,\s*'Falha ao verificar recibo Pix\.'\)\)/,
    'pix-verifier.tsx deve usar formatUiError com fallback pt-BR específico',
  );
  assert.equal(
    pix.includes('<Notice error>Não verificável. {error}</Notice>'),
    false,
    'pix-verifier.tsx não deve prefixar incondicionalmente "Não verificável." gerando duplicação',
  );
  assert.match(
    pix,
    /error\.startsWith\('Não verificável\.'\)/,
    'pix-verifier.tsx deve evitar duplicar o prefixo "Não verificável." no <Notice error>',
  );

  assert.ok(
    (e02.match(/formatUiError\(cause,/g) || []).length >= 3,
    'e02-verifier.tsx deve migrar os 3 blocos catch para formatUiError(cause, ...)',
  );
  assert.doesNotMatch(
    e02,
    /t\('error\.wasmLoadDetail',\s*\{\s*message:\s*cause\.message\s*\}\)/,
    'e02-verifier.tsx não deve interpolar cause.message bruto em error.wasmLoadDetail',
  );
});

test('proxy POST /api/solana-swap exige Origin permitido e sessão arkhe_session válida', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'arkhe-solana-swap-'));
  const prevEnv = {
    ARKHE_INTRA_DATA_DIR: process.env.ARKHE_INTRA_DATA_DIR,
    ARKHE_INTRA_ORIGIN: process.env.ARKHE_INTRA_ORIGIN,
    ARKHE_SOLANA_SWAP_GATEWAY_URL: process.env.ARKHE_SOLANA_SWAP_GATEWAY_URL,
    ARKHE_SOLANA_SWAP_TOKEN: process.env.ARKHE_SOLANA_SWAP_TOKEN,
  };

  let upstreamRequests = 0;
  let lastAuthHeader = null;
  let lastUrl = null;
  const server = createServer((req, res) => {
    upstreamRequests += 1;
    lastAuthHeader = req.headers.authorization ?? null;
    lastUrl = req.url ?? null;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, items: [] }));
  });

  await new Promise(resolveListen => server.listen(0, '127.0.0.1', resolveListen));
  const { port } = server.address();

  try {
    process.env.ARKHE_INTRA_DATA_DIR = dataDir;
    process.env.ARKHE_INTRA_ORIGIN = 'http://127.0.0.1:3003';
    process.env.ARKHE_SOLANA_SWAP_GATEWAY_URL = `http://127.0.0.1:${port}`;
    process.env.ARKHE_SOLANA_SWAP_TOKEN = 'synthetic-swap-token';

    execFileSync(
      process.execPath,
      [fileURLToPath(new URL('../scripts/setup.mjs', import.meta.url))],
      { env: process.env, stdio: 'pipe' },
    );

    const credentials = JSON.parse(readFileSync(join(dataDir, 'credentials.json'), 'utf8'));
    const account = credentials.find(c => c.email === 'owner@arkhe.local') ?? credentials[0];
    const { login } = await import('../lib/auth.mjs');
    const { token } = await login(account.email, account.password);
    const { POST } = await import('../app/api/solana-swap/route.ts');

    const payload = JSON.stringify({ action: 'receipts', limit: 1, offset: 0 });

    // 1. Sem cabeçalho Origin -> HTTP 403, nenhuma chamada upstream
    const noOriginResp = await POST(
      new Request('http://127.0.0.1:3003/api/solana-swap', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: `arkhe_session=${token}`,
        },
        body: payload,
      }),
    );
    assert.equal(noOriginResp.status, 403);
    assert.equal(upstreamRequests, 0);

    // 2. Origin não permitido -> HTTP 403, nenhuma chamada upstream
    const badOriginResp = await POST(
      new Request('http://127.0.0.1:3003/api/solana-swap', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://evil.example',
          Cookie: `arkhe_session=${token}`,
        },
        body: payload,
      }),
    );
    assert.equal(badOriginResp.status, 403);
    assert.equal(upstreamRequests, 0);

    // 3. Origin permitido sem cookie arkhe_session -> HTTP 401, nenhuma chamada upstream
    const noCookieResp = await POST(
      new Request('http://127.0.0.1:3003/api/solana-swap', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'http://127.0.0.1:3003',
        },
        body: payload,
      }),
    );
    assert.equal(noCookieResp.status, 401);
    assert.deepEqual(await noCookieResp.json(), { error: 'Entre com sua conta para continuar.' });
    assert.equal(upstreamRequests, 0);

    // 4. Origin permitido com cookie arkhe_session inválido -> HTTP 401, nenhuma chamada upstream
    const badCookieResp = await POST(
      new Request('http://127.0.0.1:3003/api/solana-swap', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'http://127.0.0.1:3003',
          Cookie: `arkhe_session=${'0'.repeat(64)}`,
        },
        body: payload,
      }),
    );
    assert.equal(badCookieResp.status, 401);
    assert.equal(upstreamRequests, 0);

    // 5. Origin permitido (com barra final) e sessão válida -> HTTP 200 e repasse autenticado
    const okResp = await POST(
      new Request('http://127.0.0.1:3003/api/solana-swap', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'http://127.0.0.1:3003/',
          Cookie: `arkhe_session=${token}`,
        },
        body: payload,
      }),
    );
    assert.equal(okResp.status, 200);
    assert.deepEqual(await okResp.json(), { ok: true, items: [] });
    assert.equal(upstreamRequests, 1);
    assert.equal(lastAuthHeader, 'Bearer synthetic-swap-token');
    assert.equal(lastUrl, '/v1/solana/swap/receipts?limit=1&offset=0');
  } finally {
    await new Promise(resolveClose => server.close(resolveClose));
    for (const [key, value] of Object.entries(prevEnv)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    rmSync(dataDir, { recursive: true, force: true });
  }
});

function loadReadGatewayResponse(compSource) {
  const start = compSource.indexOf('export type GatewayResponseResult');
  const end = compSource.indexOf('\nexport function SolanaSwapVerifier');
  assert.ok(start !== -1 && end !== -1 && end > start, 'solana-swap-verifier.tsx must export readGatewayResponse before SolanaSwapVerifier');
  const tsSlice = compSource.slice(start, end);
  const jsSlice = stripTypeScriptTypes(tsSlice).replace(/\bexport\s+/g, '');
  return new Function(`${jsSlice}\nreturn readGatewayResponse;`)();
}

test('test_solana_swap_verifier_handles_non_json_error_and_stale_tab_race', async () => {
  const compPath = resolve(ROOT, 'components/solana-swap-verifier.tsx');
  const comp = readFileSync(compPath, 'utf8');
  const readGatewayResponse = loadReadGatewayResponse(comp);

  // 1. Parsing seguro de corpo HTML 502 (sem lançar SyntaxError e sanitizando tags)
  const html502 = new Response('<html><body><h1>502 Bad Gateway</h1><p>nginx/1.25</p></body></html>', {
    status: 502,
    headers: { 'Content-Type': 'text/html' },
  });
  const parsedHtml = await readGatewayResponse(html502);
  assert.equal(parsedHtml.nonJson, true);
  assert.equal(parsedHtml.data.status, 502);
  assert.equal(parsedHtml.data.nonJson, true);
  assert.match(parsedHtml.data.error, /^HTTP 502:/);
  assert.ok(parsedHtml.data.error.includes('502 Bad Gateway'), '502 fallback must include sanitized snippet');
  assert.equal(parsedHtml.data.error.includes('<html'), false, '502 fallback must strip HTML tags');
  assert.equal(parsedHtml.data.error.includes('<h1>'), false, '502 fallback must strip HTML tags');

  // 2. Parsing seguro de corpo texto puro 504 e corpo vazio 502
  const text504 = new Response('Gateway Timeout upstream', {
    status: 504,
    headers: { 'Content-Type': 'text/plain' },
  });
  const parsedText = await readGatewayResponse(text504);
  assert.equal(parsedText.nonJson, true);
  assert.match(parsedText.data.error, /^HTTP 504:/);
  assert.ok(parsedText.data.error.includes('Gateway Timeout upstream'));

  const empty502 = new Response('', { status: 502 });
  const parsedEmpty = await readGatewayResponse(empty502);
  assert.equal(parsedEmpty.nonJson, true);
  assert.match(parsedEmpty.data.error, /^HTTP 502:/);

  // 3. Preserva parsing JSON válido (200 e erro JSON 403)
  const okJson = new Response(JSON.stringify({ ok: true, count: 3 }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
  assert.deepEqual(await readGatewayResponse(okJson), { data: { ok: true, count: 3 }, nonJson: false });

  const errJson = new Response(JSON.stringify({ error: 'Origem inválida.' }), {
    status: 403,
    headers: { 'Content-Type': 'application/json' },
  });
  assert.deepEqual(await readGatewayResponse(errJson), { data: { error: 'Origem inválida.' }, nonJson: false });

  // 4. callGateway usa readGatewayResponse(resp) em vez de await resp.json()
  assert.equal(comp.includes('await resp.json()'), false, 'callGateway must not call await resp.json() directly');
  assert.ok(comp.includes('await readGatewayResponse(resp)'), 'callGateway must parse gateway responses via readGatewayResponse(resp)');

  // 5. AbortController + contador de geração (requestSeqRef) contra corrida ao trocar aba ou desmontar
  assert.ok(comp.includes('abortControllerRef'), 'SolanaSwapVerifier must keep an AbortController ref');
  assert.ok(comp.includes('requestSeqRef'), 'SolanaSwapVerifier must track request generation via requestSeqRef');
  assert.ok(comp.includes('new AbortController()'), 'callGateway must create an AbortController per request');
  assert.ok(comp.includes('signal: controller.signal'), 'fetch must receive controller.signal');
  assert.match(comp, /abortControllerRef\.current\??\.abort\(\)/, 'in-flight requests must be aborted on tab switch / new request / unmount');
  assert.match(comp, /useEffect\(\(\) =>[\s\S]*?abort\(\)/, 'unmount cleanup must abort in-flight requests');
  assert.match(comp, /seq !== requestSeqRef\.current/, 'stale responses from previous tab/request must be ignored');
  assert.ok(comp.includes("'AbortError'"), 'aborted fetch errors must be ignored cleanly');

  // 6. Semântica acessível WAI-ARIA via @radix-ui/react-tabs (Tabs.Root / Tabs.List / Tabs.Trigger / Tabs.Content)
  assert.ok(comp.includes('@radix-ui/react-tabs'), 'SolanaSwapVerifier must import @radix-ui/react-tabs');
  assert.ok(comp.includes('<Tabs.Root'), 'tab container must render <Tabs.Root>');
  assert.ok(comp.includes('<Tabs.List'), 'tab list must render <Tabs.List>');
  assert.equal((comp.match(/<Tabs\.Trigger\b/g) || []).length, 3, 'all 3 tabs must render <Tabs.Trigger>');
  assert.equal((comp.match(/<Tabs\.Content\b/g) || []).length, 3, 'all 3 tab panels must render <Tabs.Content>');
  assert.equal(comp.includes('role="tablist"'), false, 'manual role="tablist" must be removed in favor of Tabs.List');
  assert.equal(comp.includes('role="tab"'), false, 'manual role="tab" must be removed in favor of Tabs.Trigger');
});

function loadSolanaSwapQueryHelpers(compSource) {
  const start = compSource.indexOf('export type SolanaSwapQuery');
  const end = compSource.indexOf('\nexport function SolanaSwapVerifier');
  assert.ok(
    start !== -1 && end !== -1 && end > start,
    'solana-swap-verifier.tsx must export SolanaSwapQuery helpers before SolanaSwapVerifier',
  );
  const tsSlice = compSource.slice(start, end);
  const jsSlice = stripTypeScriptTypes(tsSlice).replace(/\bexport\s+/g, '');
  return new Function(
    `${jsSlice}\nreturn { parseSolanaSwapQuery, buildSolanaSwapQuery, buildSolanaSwapExportFilename };`,
  )();
}

test('contrato SolanaSwapQuery: parseSolanaSwapQuery, buildSolanaSwapQuery e buildSolanaSwapExportFilename', () => {
  const compPath = resolve(ROOT, 'components/solana-swap-verifier.tsx');
  const comp = readFileSync(compPath, 'utf8');
  const { parseSolanaSwapQuery, buildSolanaSwapQuery, buildSolanaSwapExportFilename } =
    loadSolanaSwapQueryHelpers(comp);

  // 1. Defaults e fallback seguro para entradas nulas/vazias/inválidas
  assert.deepEqual(parseSolanaSwapQuery(null), { tab: 'evaluate', receiptId: '' });
  assert.deepEqual(parseSolanaSwapQuery(undefined), { tab: 'evaluate', receiptId: '' });
  assert.deepEqual(parseSolanaSwapQuery(''), { tab: 'evaluate', receiptId: '' });
  assert.deepEqual(parseSolanaSwapQuery('?tab=invalida'), { tab: 'evaluate', receiptId: '' });

  // 2. Abas canônicas, aliases (receipt/payload) e deep-link apenas com receiptId
  assert.deepEqual(parseSolanaSwapQuery(new URLSearchParams('tab=reconcile')), {
    tab: 'reconcile',
    receiptId: '',
  });
  assert.deepEqual(parseSolanaSwapQuery('?tab=gateway&receiptId=%20rcpt-42%20'), {
    tab: 'gateway',
    receiptId: 'rcpt-42',
  });
  assert.deepEqual(parseSolanaSwapQuery('receiptId=rcpt-99'), {
    tab: 'gateway',
    receiptId: 'rcpt-99',
  });
  assert.deepEqual(parseSolanaSwapQuery({ tab: 'receipt', receiptId: 'rcpt-alias' }), {
    tab: 'gateway',
    receiptId: 'rcpt-alias',
  });
  assert.deepEqual(parseSolanaSwapQuery({ tab: 'payload', receiptId: '' }), {
    tab: 'evaluate',
    receiptId: '',
  });

  // 3. Serialização limpa e round-trip sem perdas
  assert.equal(buildSolanaSwapQuery({ tab: 'evaluate', receiptId: '' }), '');
  assert.equal(buildSolanaSwapQuery({ tab: 'evaluate', receiptId: '   ' }), '');
  assert.equal(buildSolanaSwapQuery({ tab: 'reconcile', receiptId: '' }), 'tab=reconcile');
  assert.equal(
    buildSolanaSwapQuery({ tab: 'gateway', receiptId: ' rcpt-42 ' }),
    'tab=gateway&receiptId=rcpt-42',
  );

  for (const state of [
    { tab: 'evaluate', receiptId: '' },
    { tab: 'reconcile', receiptId: '' },
    { tab: 'gateway', receiptId: '' },
    { tab: 'gateway', receiptId: 'rcpt-123' },
    { tab: 'evaluate', receiptId: 'rcpt-123' },
    { tab: 'reconcile', receiptId: 'rcpt-123' },
  ]) {
    assert.deepEqual(parseSolanaSwapQuery(buildSolanaSwapQuery(state)), state);
  }

  // 4. Nome de arquivo .json sanitizado (sem path traversal ou caracteres inseguros)
  assert.equal(buildSolanaSwapExportFilename(), 'solana-swap-resultado.json');
  assert.equal(buildSolanaSwapExportFilename('   '), 'solana-swap-resultado.json');
  assert.equal(buildSolanaSwapExportFilename('rcpt-abc_01'), 'solana-swap-recibo-rcpt-abc_01.json');
  assert.equal(
    buildSolanaSwapExportFilename('../../etc/passwd?x=1'),
    'solana-swap-recibo-etc-passwd-x-1.json',
  );
  assert.equal(buildSolanaSwapExportFilename('///...///'), 'solana-swap-resultado.json');
});

test('SolanaSwapVerifier sincroniza URL, trata teclado no tablist e oferece CopyButton + exportar JSON', () => {
  const compPath = resolve(ROOT, 'components/solana-swap-verifier.tsx');
  const pagePath = resolve(ROOT, 'app/verificar/solana-swap/page.tsx');
  const comp = readFileSync(compPath, 'utf8');
  const page = readFileSync(pagePath, 'utf8');

  // 1. Deep-linking por URL com useSearchParams + router.replace(..., { scroll: false }) e Suspense na página
  assert.ok(comp.includes('useSearchParams'), 'SolanaSwapVerifier must read URL query via useSearchParams');
  assert.ok(comp.includes('useRouter'), 'SolanaSwapVerifier must sync URL query via useRouter');
  assert.match(
    comp,
    /router\.replace\([\s\S]*?\{\s*scroll:\s*false\s*\}/,
    'SolanaSwapVerifier must update URL via router.replace(..., { scroll: false })',
  );
  assert.ok(comp.includes('parseSolanaSwapQuery(searchParams)'), 'SolanaSwapVerifier must parse searchParams with parseSolanaSwapQuery');
  assert.ok(comp.includes('buildSolanaSwapQuery('), 'SolanaSwapVerifier must serialize query state with buildSolanaSwapQuery');
  assert.ok(page.includes('<Suspense'), 'page.tsx must wrap SolanaSwapVerifier in <Suspense> for useSearchParams');

  // 2. Semântica WAI-ARIA e navegação por teclado delegadas a @radix-ui/react-tabs (WCAG 2.2 SC 1.3.1 / 4.1.2)
  assert.ok(comp.includes("from '@radix-ui/react-tabs'"), 'SolanaSwapVerifier must import @radix-ui/react-tabs');
  assert.match(
    comp,
    /<Tabs\.Root\s+value=\{tab\}\s+onValueChange=\{/,
    'Tabs.Root must be controlled via value={tab} and onValueChange',
  );
  assert.match(
    comp,
    /<Tabs\.List[^>]*aria-label="Modos do verificador Solana Swap"/,
    'Tabs.List must declare accessible aria-label',
  );
  for (const tabValue of ['evaluate', 'reconcile', 'gateway']) {
    assert.match(
      comp,
      new RegExp(`<Tabs\\.Trigger[\\s\\S]*?value="${tabValue}"`),
      `Tabs.Trigger must be rendered for value="${tabValue}"`,
    );
    assert.match(
      comp,
      new RegExp(`<Tabs\\.Content\\s+value="${tabValue}"`),
      `Tabs.Content (role="tabpanel") must be rendered for value="${tabValue}"`,
    );
  }
  assert.equal(comp.includes('role="tablist"'), false, 'orphaned manual role="tablist" must not remain');
  assert.equal(comp.includes('role="tab"'), false, 'orphaned manual role="tab" must not remain');
  assert.equal(comp.includes('handleTabKeyDown'), false, 'manual handleTabKeyDown must be removed in favor of Radix Tabs');
  assert.equal(comp.includes('tabRefs'), false, 'manual tabRefs must be removed in favor of Radix Tabs');

  // 3. Ações de copiar (CopyButton) e exportar .json (triggerBlobDownload compartilhado)
  assert.ok(comp.includes("from './copy-button'"), 'SolanaSwapVerifier must reuse CopyButton from ./copy-button');
  assert.ok(comp.includes('<CopyButton'), 'verified result must render CopyButton');
  assert.ok(comp.includes('Baixar JSON'), 'verified result must render Baixar JSON button');
  assert.ok(
    comp.includes("from '@arkhe/offline-web-policy/blob-download'"),
    'JSON export must import shared triggerBlobDownload from @arkhe/offline-web-policy/blob-download',
  );
  assert.ok(comp.includes('triggerBlobDownload('), 'JSON export must delegate to shared triggerBlobDownload');
  assert.equal(comp.includes('URL.createObjectURL('), false, 'JSON export must not duplicate inline URL.createObjectURL');
  assert.equal(comp.includes('URL.revokeObjectURL('), false, 'JSON export must not revoke object URL inline');
  assert.ok(
    comp.includes('buildSolanaSwapExportFilename(receiptId)'),
    'JSON export must derive filename via buildSolanaSwapExportFilename(receiptId)',
  );
});

