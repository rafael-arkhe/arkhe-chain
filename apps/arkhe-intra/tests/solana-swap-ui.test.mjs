import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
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

test('UI pt-BR: rótulos do verificador de swap e LiveStatus do shell não expõem termos em inglês', () => {
  const comp = readFileSync(resolve(ROOT, 'components/solana-swap-verifier.tsx'), 'utf8');
  assert.ok(comp.includes('Navegador · arkhe-verify-wasm (compile_solana_swap_message_v0)'));
  assert.ok(comp.includes('Navegador · arkhe-verify-wasm (evaluate_solana_swap_message_v0)'));
  assert.ok(comp.includes('Navegador · arkhe-verify-wasm (reconcile_solana_swap_confirmation'));
  assert.ok(comp.includes('Saúde e Contadores'));
  assert.ok(comp.includes('ID do Recibo'));
  assert.equal(comp.includes('Browser · arkhe-verify-wasm'), false);
  assert.equal(comp.includes('Health &amp; Contadores'), false);
  assert.equal(comp.includes('Receipt ID'), false);

  const shell = readFileSync(resolve(ROOT, 'components/shell.tsx'), 'utf8');
  assert.ok(shell.includes("dashboard.data.auditIntegrity ? 'Aprovado' : 'Reprovado'"));
  assert.ok(shell.includes("dashboard.data ? (dashboard.data.auditIntegrity ? 'PASS' : 'FAIL') : 'INCONCLUSIVE'"));
  assert.ok(shell.includes('ESPAÇO DE TRABALHO FIDUCIÁRIO'));
  assert.ok(shell.includes('Espaço de trabalho digital · Evidência antes da autoridade'));
  assert.equal(shell.includes('WORKPLACE FIDUCIÁRIO'), false);
  assert.equal(shell.includes('Digital workplace'), false);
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
    const { token } = login(account.email, account.password);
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
