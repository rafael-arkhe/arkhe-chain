import test from 'node:test';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-security-'));
const { canReadDocument, readAudit } = await import('../lib/documents.mjs');
const { providerEnvironment } = await import('../lib/ollama.mjs');
test('draft privacy and review visibility are explicit', () => {
  const draft = {authorId:'alice', state:'draft'};
  assert.equal(canReadDocument({id:'bob',role:'author'},draft),false);
  assert.equal(canReadDocument({id:'r',role:'reviewer'},draft),false);
  assert.equal(canReadDocument({id:'alice',role:'author'},draft),true);
  assert.equal(canReadDocument({id:'o',role:'owner'},draft),true);
  assert.equal(canReadDocument({id:'r',role:'reviewer'},{...draft,state:'review'}),true);
  assert.throws(()=>readAudit({role:'author'}), /governança/);
});
test('provider never inherits unrelated credentials', () => {
  const env=providerEnvironment({PATH:'test',AWS_SECRET_ACCESS_KEY:'synthetic',ARKHE_API_TOKEN:'synthetic',ARKHE_OLLAMA_CONFIG:'fixture'});
  assert.deepEqual(env,{PATH:'test',ARKHE_OLLAMA_CONFIG:'fixture'});
});

test('failed logins for one account do not block another account', async () => {
  execFileSync(process.execPath, [fileURLToPath(new URL('../scripts/setup.mjs', import.meta.url))], {env:process.env,stdio:'pipe'});
  const {login}=await import('../lib/auth.mjs');
  const credentials=JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR,'credentials.json')));
  for(let i=0;i<10;i++) await assert.rejects(()=>login('author@arkhe.local','synthetic-wrong'));
  await assert.rejects(()=>login('author@arkhe.local','synthetic-wrong'), error=>error.status===429);
  const other=credentials.find(c=>c.email==='owner@arkhe.local');
  assert.equal((await login(other.email,other.password)).user.role,'owner');
});
test('HTTP denies cross-author draft read, export, verification, listing and global audit', async () => {
  const {writeFileSync}=await import('node:fs');
  const file=join(process.env.ARKHE_INTRA_DATA_DIR,'accounts.json');
  const accounts=JSON.parse(readFileSync(file));
  const author=accounts.find(a=>a.role==='author');
  accounts.push({...author,id:'second-author',email:'second@arkhe.local'});
  writeFileSync(file,JSON.stringify(accounts));
  const {login}=await import('../lib/auth.mjs');
  const credentials=JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR,'credentials.json')));
  const credential=credentials.find(c=>c.email==='author@arkhe.local');
  // Clear the prior test's lock for its synthetic account only.
  const {db}=await import('../lib/store.mjs');db().exec('DELETE FROM login_attempts');
  const first=await login(credential.email,credential.password), second=await login('second@arkhe.local',credential.password);
  const {handle}=await import('../lib/http.mjs');
  async function call(path,token,method='GET',data) {
    return handle(new Request('http://127.0.0.1:3003/api/'+path,{method,headers:{Origin:'http://127.0.0.1:3003','Content-Type':'application/json',Cookie:'arkhe_session='+token},...(data?{body:JSON.stringify(data)}:{})}),path.split('/'));
  }
  const created=await call('documents',first.token,'POST',{title:'Private',department:'Synthetic',body:'Synthetic private draft'});
  assert.equal(created.status,201);const doc=await created.json();
  for(const suffix of ['', '/export', '/verify']) assert.equal((await call('documents/'+doc.id+suffix,second.token)).status,404);
  assert.equal((await call('audit',second.token)).status,403);
  const dashboard=await (await call('dashboard',second.token)).json();
  assert.equal(dashboard.documents.some(d=>d.id===doc.id),false);
});

test('inference telemetry has a fixed schema and never copies arbitrary model metadata', async () => {
  const {inferenceEvent}=await import('../lib/ollama.mjs');
  const event=inferenceEvent('synthetic-request','success',12.6,'sensitive-path-or-content');
  assert.deepEqual(event,{event:'ai.inference',requestId:'synthetic-request',provider:'ollama',outcome:'success',durationMs:13,modelDigest:null});
  assert.equal(inferenceEvent('id','error',1,'a'.repeat(64)).modelDigest,'a'.repeat(64));
});

/**
 * Sobe um servidor HTTP real local (`node:http`) conectado ao handler real `handle()`
 * de `apps/arkhe-intra/lib/http.mjs`, sem mocks de middleware.
 */
async function withRealIntraHttpServer(fn) {
  const { createServer } = await import('node:http');
  const { handle } = await import('../lib/http.mjs');
  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', `http://127.0.0.1:${server.address().port}`);
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const bodyBuf = chunks.length ? Buffer.concat(chunks) : undefined;
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (Array.isArray(v)) headers.set(k, v.join(', '));
        else if (v !== undefined) headers.set(k, v);
      }
      const webReq = new Request(url.toString(), {
        method: req.method,
        headers,
        ...(bodyBuf && req.method !== 'GET' && req.method !== 'HEAD' ? { body: bodyBuf } : {}),
      });
      const segments = url.pathname.replace(/^\/api\/?/, '').split('/').filter(Boolean);
      const webRes = await handle(webReq, segments);
      res.statusCode = webRes.status;
      webRes.headers.forEach((value, key) => res.setHeader(key, value));
      const payload = Buffer.from(await webRes.arrayBuffer());
      res.end(payload);
    } catch (err) {
      res.statusCode = 500;
      res.end(String(err));
    }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const prevOrigin = process.env.ARKHE_INTRA_ORIGIN;
  process.env.ARKHE_INTRA_ORIGIN = baseUrl;
  try {
    await fn(baseUrl);
  } finally {
    if (prevOrigin === undefined) delete process.env.ARKHE_INTRA_ORIGIN;
    else process.env.ARKHE_INTRA_ORIGIN = prevOrigin;
    await new Promise(resolve => server.close(resolve));
  }
}

test('DAST HTTP: auth and authorization fail-closed on protected and owner-only routes', async () => {
  const { login } = await import('../lib/auth.mjs');
  const { db } = await import('../lib/store.mjs');
  db().exec('DELETE FROM login_attempts');
  const credentials = JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'credentials.json')));
  const authorCred = credentials.find(c => c.email === 'author@arkhe.local');
  const authorSession = await login(authorCred.email, authorCred.password);

  await withRealIntraHttpServer(async baseUrl => {
    // 1. Sem credenciais ou com cookie forjado -> 401 fail-closed
    for (const [method, path] of [
      ['GET', '/api/me'],
      ['GET', '/api/dashboard'],
      ['GET', '/api/billing'],
      ['GET', '/api/billing/alerts'],
      ['GET', '/api/audit'],
      ['GET', '/api/credentials/api-keys'],
      ['POST', '/api/documents'],
    ]) {
      for (const cookieHeader of [undefined, 'arkhe_session=forged', `arkhe_session=${'0'.repeat(64)}`]) {
        const res = await fetch(`${baseUrl}${path}`, {
          method,
          headers: {
            Origin: baseUrl,
            'Content-Type': 'application/json',
            ...(cookieHeader ? { Cookie: cookieHeader } : {}),
          },
          ...(method === 'POST' ? { body: JSON.stringify({ title: 'x', department: 'y', body: 'z' }) } : {}),
        });
        assert.equal(res.status, 401, `${method} ${path} com cookie=${cookieHeader} deve retornar 401`);
      }
    }

    // 2. Autor autenticado (não-owner) recebe 403 em rotas administrativas
    for (const path of ['/api/billing', '/api/billing/alerts', '/api/audit', '/api/credentials/api-keys', '/api/metrics']) {
      const res = await fetch(`${baseUrl}${path}`, {
        headers: { Cookie: `arkhe_session=${authorSession.token}` },
      });
      assert.equal(res.status, 403, `GET ${path} para author deve retornar 403`);
    }

    // 3. Mutação sem Origin permitido falha fechado com 403 (proteção CSRF)
    const badOrigin = await fetch(`${baseUrl}/api/documents`, {
      method: 'POST',
      headers: {
        Origin: 'https://evil.example',
        'Content-Type': 'application/json',
        Cookie: `arkhe_session=${authorSession.token}`,
      },
      body: JSON.stringify({ title: 'x', department: 'y', body: 'z' }),
    });
    assert.equal(badOrigin.status, 403);
  });
});

test('DAST HTTP: SSRF protection rejects internal, loopback, metadata and non-HTTP webhook URLs', async () => {
  const { login } = await import('../lib/auth.mjs');
  const { db } = await import('../lib/store.mjs');
  db().exec('DELETE FROM login_attempts');
  const credentials = JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'credentials.json')));
  const ownerCred = credentials.find(c => c.email === 'owner@arkhe.local');
  const ownerSession = await login(ownerCred.email, ownerCred.password);

  const prevTenant = process.env.ARKHE_BILLING_TENANT_ID;
  process.env.ARKHE_BILLING_TENANT_ID = 'tenant-dast-test';
  try {
    await withRealIntraHttpServer(async baseUrl => {
      const blockedUrls = [
        'http://127.0.0.1:8080/internal',
        'http://localhost:3003/api/health',
        'http://sub.localhost/hook',
        'http://[::1]:8080/hook',
        'http://0.0.0.0:8080/hook',
        'http://169.254.169.254/latest/meta-data/',
        'http://[::ffff:169.254.169.254]/latest/meta-data/',
        'http://[::ffff:127.0.0.1]:8080/',
        'http://metadata.google.internal/computeMetadata/v1/',
        'http://[fe80::1]/hook',
        'http://[fd00:ec2::254]/latest/meta-data/',
        'http://10.0.0.1/internal',
        'http://172.16.0.10/internal',
        'http://192.168.1.1/admin',
        'file:///etc/passwd',
        'gopher://127.0.0.1:6379/_INFO',
        'javascript:alert(1)',
        'https://user:pass@hooks.arkhe.example/alert',
        'https://hooks.arkhe.example/alert\r\nX-Injected: 1',
      ];

      for (const url of blockedUrls) {
        const res = await fetch(`${baseUrl}/api/billing/alerts`, {
          method: 'PUT',
          headers: {
            Origin: baseUrl,
            'Content-Type': 'application/json',
            Cookie: `arkhe_session=${ownerSession.token}`,
          },
          body: JSON.stringify({
            channel: 'webhook',
            destination: url,
            thresholds: [{ thresholdPercent: 80, enabled: true, channel: 'webhook', destination: url }],
          }),
        });
        assert.equal(res.status, 400, `SSRF URL deveria ser rejeitada com 400: ${url}`);
        const payload = await res.json();
        assert.ok(typeof payload.error === 'string' && payload.error.length > 0);
      }

      // Controle positivo: URL pública HTTPS válida é aceita.
      const okRes = await fetch(`${baseUrl}/api/billing/alerts`, {
        method: 'PUT',
        headers: {
          Origin: baseUrl,
          'Content-Type': 'application/json',
          Cookie: `arkhe_session=${ownerSession.token}`,
        },
        body: JSON.stringify({
          channel: 'webhook',
          destination: 'https://hooks.arkhe.example/quota',
          thresholds: [
            {
              thresholdPercent: 80,
              enabled: true,
              channel: 'webhook',
              destination: 'https://hooks.arkhe.example/quota',
            },
          ],
        }),
      });
      assert.equal(okRes.status, 200, 'URL HTTPS pública válida deveria ser aceita');
    });
  } finally {
    if (prevTenant === undefined) delete process.env.ARKHE_BILLING_TENANT_ID;
    else process.env.ARKHE_BILLING_TENANT_ID = prevTenant;
  }
});

test('DAST HTTP: input validation rejects traversal, SQL/command/template injection and CRLF without stack traces', async () => {
  const { login } = await import('../lib/auth.mjs');
  const { db } = await import('../lib/store.mjs');
  db().exec('DELETE FROM login_attempts');
  const credentials = JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'credentials.json')));
  const ownerCred = credentials.find(c => c.email === 'owner@arkhe.local');
  const ownerSession = await login(ownerCred.email, ownerCred.password);

  await withRealIntraHttpServer(async baseUrl => {
    const authHeaders = {
      Origin: baseUrl,
      'Content-Type': 'application/json',
      Cookie: `arkhe_session=${ownerSession.token}`,
    };

    // 1. Path traversal em rotas de documentos e exportações -> 404 sem vazar arquivos ou stack trace
    for (const path of [
      '/api/documents/../../etc/passwd',
      '/api/documents/..%2f..%2fetc%2fpasswd',
      '/api/audit/exports/..%2f..%2fetc%2fpasswd/download',
    ]) {
      const res = await fetch(`${baseUrl}${path}`, { headers: { Cookie: authHeaders.Cookie } });
      assert.equal(res.status, 404, `path traversal ${path} deve retornar 404`);
      const text = await res.text();
      assert.ok(!text.includes('root:x:') && !text.includes('at dispatch') && !text.includes('node:internal'));
    }

    // 2. SQL injection em parâmetros de dashboard -> 400 fail-closed
    const sqliLimit = await fetch(`${baseUrl}/api/dashboard?limit=1;DROP%20TABLE%20documents--`, {
      headers: { Cookie: authHeaders.Cookie },
    });
    assert.equal(sqliLimit.status, 400);

    // 3. CRLF em query param de trust export não injeta headers
    const crlfRes = await fetch(`${baseUrl}/api/credentials/trust?version=v1%0d%0aX-Injected:%201`, {
      headers: { Cookie: authHeaders.Cookie },
    });
    assert.equal(crlfRes.headers.get('x-injected'), null);
    assert.ok(!String(crlfRes.headers.get('content-disposition') || '').includes('\r'));

    // 4. JSON malformado -> 400 e Content-Type incorreto -> 415 sem stack trace
    const badJson = await fetch(`${baseUrl}/api/documents`, {
      method: 'POST',
      headers: authHeaders,
      body: '{bad-json',
    });
    assert.equal(badJson.status, 400);
    assert.ok(!(await badJson.text()).includes('SyntaxError'));

    const wrongCt = await fetch(`${baseUrl}/api/documents`, {
      method: 'POST',
      headers: { Origin: baseUrl, 'Content-Type': 'text/plain', Cookie: authHeaders.Cookie },
      body: 'plain text',
    });
    assert.equal(wrongCt.status, 415);

    // 5. Payload acima de 256 KiB -> 413
    const oversized = await fetch(`${baseUrl}/api/documents`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ title: 'x', department: 'y', body: 'A'.repeat(270000) }),
    });
    assert.equal(oversized.status, 413);
  });
});

test('DAST HTTP: defensive security headers present on API, error, next.config and CSP middleware', async () => {
  await withRealIntraHttpServer(async baseUrl => {
    for (const [label, path, expectedStatus] of [
      ['health-200', '/api/health', 200],
      ['unauth-401', '/api/me', 401],
    ]) {
      const res = await fetch(`${baseUrl}${path}`);
      assert.equal(res.status, expectedStatus, label);
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff', `${label}: nosniff`);
      assert.equal(res.headers.get('x-frame-options'), 'DENY', `${label}: X-Frame-Options`);
      assert.equal(res.headers.get('referrer-policy'), 'no-referrer', `${label}: Referrer-Policy`);
      const csp = res.headers.get('content-security-policy') || '';
      assert.ok(csp.includes("frame-ancestors 'none'"), `${label}: CSP frame-ancestors`);
      assert.equal(res.headers.get('cache-control'), 'no-store', `${label}: Cache-Control`);
    }
  });

  // Validar headers defensivos configurados em next.config.mjs (aplicados a todas as rotas Next.js)
  const { default: nextConfig } = await import('../next.config.mjs');
  assert.equal(
    nextConfig.productionBrowserSourceMaps,
    false,
    'next.config.mjs deve desabilitar source maps de produção no navegador',
  );
  const headerRules = await nextConfig.headers();
  const globalRule = headerRules.find(r => r.source === '/:path*');
  assert.ok(globalRule, 'next.config.mjs deve definir regra global /:path*');
  const map = Object.fromEntries(globalRule.headers.map(h => [h.key.toLowerCase(), h.value]));
  assert.equal(map['x-content-type-options'], 'nosniff');
  assert.equal(map['x-frame-options'], 'DENY');
  assert.equal(map['referrer-policy'], 'no-referrer');

  // Validar CSP gerada no middleware.ts
  const middlewareSrc = readFileSync(fileURLToPath(new URL('../middleware.ts', import.meta.url)), 'utf8');
  assert.ok(middlewareSrc.includes("frame-ancestors 'none'"));
  assert.ok(middlewareSrc.includes("object-src 'none'"));
  assert.ok(middlewareSrc.includes("require-trusted-types-for 'script'"));
});

async function ensureTestCredentials() {
  const { existsSync } = await import('node:fs');
  const credPath = join(process.env.ARKHE_INTRA_DATA_DIR, 'credentials.json');
  if (!existsSync(credPath)) {
    execFileSync(process.execPath, [fileURLToPath(new URL('../scripts/setup.mjs', import.meta.url))], {
      env: process.env,
      stdio: 'pipe',
    });
  }
  return JSON.parse(readFileSync(credPath, 'utf8'));
}

test('solana-swap rejects metadata, plaintext non-loopback, and credentialed gateway URLs', async () => {
  const { login } = await import('../lib/auth.mjs');
  const { db } = await import('../lib/store.mjs');
  const { validateOutboundGatewayUrl } = await import('../lib/http.mjs');
  const { POST } = await import('../app/api/solana-swap/route.ts');

  const credentials = await ensureTestCredentials();
  db().exec('DELETE FROM login_attempts');
  const ownerCred = credentials.find(c => c.email === 'owner@arkhe.local');
  const ownerSession = await login(ownerCred.email, ownerCred.password);

  const prevUrl = process.env.ARKHE_SOLANA_SWAP_GATEWAY_URL;
  const prevToken = process.env.ARKHE_SOLANA_SWAP_TOKEN;
  const prevAllowLoopback = process.env.ARKHE_ALLOW_LOOPBACK_UPSTREAMS;
  const prevNodeEnv = process.env.NODE_ENV;
  const intraOrigin = process.env.ARKHE_INTRA_ORIGIN || 'http://127.0.0.1:3003';

  try {
    process.env.ARKHE_SOLANA_SWAP_TOKEN = 'synthetic-solana-swap-token';
    process.env.ARKHE_ALLOW_LOOPBACK_UPSTREAMS = '1';

    const rejectedGatewayUrls = [
      'http://169.254.169.254',
      'https://169.254.169.254',
      'https://[::ffff:169.254.169.254]',
      'https://metadata.google.internal',
      'https://[fe80::1]',
      'https://0.0.0.0',
      'https://[::]',
      'http://gateway.arkhe.example',
      'https://user:pass@gateway.arkhe.example',
      'http://user:pass@127.0.0.1:4100',
    ];

    for (const badGatewayUrl of rejectedGatewayUrls) {
      process.env.ARKHE_SOLANA_SWAP_GATEWAY_URL = badGatewayUrl;
      const req = new Request(`${intraOrigin}/api/solana-swap`, {
        method: 'POST',
        headers: {
          Origin: intraOrigin,
          'Content-Type': 'application/json',
          Cookie: `arkhe_session=${ownerSession.token}`,
        },
        body: JSON.stringify({ action: 'health' }),
      });
      const res = await POST(req);
      assert.equal(res.status, 503, `Gateway URL deveria ser rejeitada com 503: ${badGatewayUrl}`);
      const payload = await res.json();
      assert.equal(payload.configured, false, `configured deve ser false para: ${badGatewayUrl}`);
    }

    // Em produção sem ARKHE_ALLOW_LOOPBACK_UPSTREAMS=1, loopback também é rejeitado.
    delete process.env.ARKHE_ALLOW_LOOPBACK_UPSTREAMS;
    process.env.NODE_ENV = 'production';
    process.env.ARKHE_SOLANA_SWAP_GATEWAY_URL = 'http://127.0.0.1:4100';
    const prodLoopbackRes = await POST(
      new Request(`${intraOrigin}/api/solana-swap`, {
        method: 'POST',
        headers: {
          Origin: intraOrigin,
          'Content-Type': 'application/json',
          Cookie: `arkhe_session=${ownerSession.token}`,
        },
        body: JSON.stringify({ action: 'health' }),
      }),
    );
    assert.equal(prodLoopbackRes.status, 503);
    assert.equal((await prodLoopbackRes.json()).configured, false);

    // Controles positivos no contrato reutilizável
    assert.equal(validateOutboundGatewayUrl('https://gateway.arkhe.example/'), 'https://gateway.arkhe.example');
    assert.equal(
      validateOutboundGatewayUrl('http://127.0.0.1:4100/', { allowLoopback: true }),
      'http://127.0.0.1:4100',
    );
  } finally {
    if (prevUrl === undefined) delete process.env.ARKHE_SOLANA_SWAP_GATEWAY_URL;
    else process.env.ARKHE_SOLANA_SWAP_GATEWAY_URL = prevUrl;
    if (prevToken === undefined) delete process.env.ARKHE_SOLANA_SWAP_TOKEN;
    else process.env.ARKHE_SOLANA_SWAP_TOKEN = prevToken;
    if (prevAllowLoopback === undefined) delete process.env.ARKHE_ALLOW_LOOPBACK_UPSTREAMS;
    else process.env.ARKHE_ALLOW_LOOPBACK_UPSTREAMS = prevAllowLoopback;
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;
  }
});

test('solana-swap rejects 3xx redirects and oversized upstream responses', async () => {
  const { createServer } = await import('node:http');
  const { login } = await import('../lib/auth.mjs');
  const { db } = await import('../lib/store.mjs');
  const { POST } = await import('../app/api/solana-swap/route.ts');

  const credentials = await ensureTestCredentials();
  db().exec('DELETE FROM login_attempts');
  const ownerCred = credentials.find(c => c.email === 'owner@arkhe.local');
  const ownerSession = await login(ownerCred.email, ownerCred.password);

  let redirectedHit = false;
  const upstreamServer = createServer((req, res) => {
    const port = upstreamServer.address().port;
    if (req.url === '/v1/solana/swap/health') {
      res.writeHead(302, { Location: `http://127.0.0.1:${port}/v1/solana/swap/redirect-target` });
      res.end();
      return;
    }
    if (req.url === '/v1/solana/swap/redirect-target') {
      redirectedHit = true;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, redirected: true }));
      return;
    }
    if (req.url === '/v1/solana/swap/checkpoint') {
      // Resposta chunked (sem Content-Length) excedendo 2 MiB
      res.writeHead(200, { 'Content-Type': 'application/json' });
      const chunk = Buffer.alloc(64 * 1024, 0x61);
      res.write('{"blob":"');
      for (let i = 0; i < 34; i += 1) {
        res.write(chunk);
      }
      res.end('"}');
      return;
    }
    if (req.url === '/v1/solana/swap/public-keys') {
      // Resposta com Content-Length excedendo 2 MiB
      const oversized = Buffer.alloc(2 * 1024 * 1024 + 1024, 0x62);
      res.writeHead(200, {
        'Content-Type': 'text/plain',
        'Content-Length': String(oversized.byteLength),
      });
      res.end(oversized);
      return;
    }
    if (req.url === '/v1/solana/swap/policy') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, policyVersion: 'v1' }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise(resolve => upstreamServer.listen(0, '127.0.0.1', resolve));
  const { port } = upstreamServer.address();
  const prevUrl = process.env.ARKHE_SOLANA_SWAP_GATEWAY_URL;
  const prevToken = process.env.ARKHE_SOLANA_SWAP_TOKEN;
  const prevAllowLoopback = process.env.ARKHE_ALLOW_LOOPBACK_UPSTREAMS;
  const intraOrigin = process.env.ARKHE_INTRA_ORIGIN || 'http://127.0.0.1:3003';

  const makeReq = action =>
    new Request(`${intraOrigin}/api/solana-swap`, {
      method: 'POST',
      headers: {
        Origin: intraOrigin,
        'Content-Type': 'application/json',
        Cookie: `arkhe_session=${ownerSession.token}`,
      },
      body: JSON.stringify({ action }),
    });

  try {
    process.env.ARKHE_SOLANA_SWAP_GATEWAY_URL = `http://127.0.0.1:${port}`;
    process.env.ARKHE_SOLANA_SWAP_TOKEN = 'synthetic-solana-swap-token';
    process.env.ARKHE_ALLOW_LOOPBACK_UPSTREAMS = '1';

    // Controle positivo: resposta pequena 200 JSON funciona normalmente
    const okRes = await POST(makeReq('policy'));
    assert.equal(okRes.status, 200);
    assert.deepEqual(await okRes.json(), { ok: true, policyVersion: 'v1' });

    // Redirecionamento 3xx deve ser bloqueado com 502 sem seguir o Location
    const redirectRes = await POST(makeReq('health'));
    assert.equal(redirectRes.status, 502, '3xx redirect deve retornar 502');
    assert.equal(redirectedHit, false, 'redirect target nunca deve ser acessado');

    // Resposta chunked > 2 MiB deve ser bloqueada com 502
    const chunkedOversizedRes = await POST(makeReq('checkpoint'));
    assert.equal(chunkedOversizedRes.status, 502, 'resposta chunked > 2 MiB deve retornar 502');

    // Resposta com Content-Length > 2 MiB deve ser bloqueada com 502
    const clOversizedRes = await POST(makeReq('public-keys'));
    assert.equal(clOversizedRes.status, 502, 'resposta com Content-Length > 2 MiB deve retornar 502');
  } finally {
    if (prevUrl === undefined) delete process.env.ARKHE_SOLANA_SWAP_GATEWAY_URL;
    else process.env.ARKHE_SOLANA_SWAP_GATEWAY_URL = prevUrl;
    if (prevToken === undefined) delete process.env.ARKHE_SOLANA_SWAP_TOKEN;
    else process.env.ARKHE_SOLANA_SWAP_TOKEN = prevToken;
    if (prevAllowLoopback === undefined) delete process.env.ARKHE_ALLOW_LOOPBACK_UPSTREAMS;
    else process.env.ARKHE_ALLOW_LOOPBACK_UPSTREAMS = prevAllowLoopback;
    await new Promise(resolve => upstreamServer.close(resolve));
  }
});

test('test_assistant_route_propagates_request_signal_to_ask_ollama_and_releases_busy_lock', async () => {
  const { chmodSync, existsSync, readdirSync, writeFileSync } = await import('node:fs');
  const { login } = await import('../lib/auth.mjs');
  const { db } = await import('../lib/store.mjs');
  const { handle } = await import('../lib/http.mjs');

  // 1. Contrato estático: POST /api/assistant deve propagar { signal: request.signal } para askOllama
  const httpSrc = readFileSync(fileURLToPath(new URL('../lib/http.mjs', import.meta.url)), 'utf8');
  assert.match(
    httpSrc,
    /askOllama\([^)]*,\s*\{\s*signal:\s*request\.signal\s*\}\)/,
    'lib/http.mjs deve encaminhar { signal: request.signal } para askOllama()',
  );

  // 1b. Contrato estático: nenhuma chamada login() usada como sessão síncrona pode omitir await na suíte
  const testsDir = fileURLToPath(new URL('.', import.meta.url));
  const syncLoginAssignment = /(?<![=!<>])=\s*\(?\s*login\s*\(/;
  const unawaitedLoginCalls = [];
  for (const fileName of readdirSync(testsDir).filter(name => name.endsWith('.test.mjs')).sort()) {
    const lines = readFileSync(join(testsDir, fileName), 'utf8').split(/\r?\n/);
    for (let idx = 0; idx < lines.length; idx += 1) {
      const codeLine = lines[idx].replace(/\/\/.*$/, '');
      if (syncLoginAssignment.test(codeLine)) {
        unawaitedLoginCalls.push(`${fileName}:${idx + 1}: ${lines[idx].trim()}`);
        continue;
      }
      for (const match of codeLine.matchAll(/(?<!await\s+)\blogin\s*\(/g)) {
        let depth = 1;
        let pos = match.index + match[0].length;
        while (pos < codeLine.length && depth > 0) {
          if (codeLine[pos] === '(') depth += 1;
          else if (codeLine[pos] === ')') depth -= 1;
          pos += 1;
        }
        if (depth === 0 && /^\s*\./.test(codeLine.slice(pos))) {
          unawaitedLoginCalls.push(`${fileName}:${idx + 1}: ${lines[idx].trim()}`);
          break;
        }
      }
    }
  }
  assert.deepEqual(
    unawaitedLoginCalls,
    [],
    `Chamadas login() usadas como sessão síncrona sem await em apps/arkhe-intra/tests/*.test.mjs:\n${unawaitedLoginCalls.join('\n')}`,
  );

  // 2. Teste de integração com executável fake de longa duração
  const credentials = await ensureTestCredentials();
  db().exec('DELETE FROM login_attempts');
  const authorCred = credentials.find(c => c.email === 'author@arkhe.local');
  const authorSession = await login(authorCred.email, authorCred.password);
  assert.equal(typeof authorSession?.token, 'string', 'authorSession.token deve ser string obtida via await login()');
  assert.ok(authorSession.token.length > 0, 'authorSession.token deve ser não vazio');

  const startedMarker = join(process.env.ARKHE_INTRA_DATA_DIR, 'fake-ollama-started.pid');
  const fakeProviderPath = join(process.env.ARKHE_INTRA_DATA_DIR, 'fake-ollama-provider.sh');
  const fakeScript = [
    '#!/bin/sh',
    `exec "${process.execPath}" -e '`,
    'const fs = require("node:fs");',
    'let input = "";',
    'process.stdin.setEncoding("utf8");',
    'process.stdin.on("data", c => { input += c; });',
    'process.stdin.on("end", () => {',
    '  if (input.includes("SLOW_ABORT_TEST")) {',
    `    fs.writeFileSync(${JSON.stringify(startedMarker)}, String(process.pid));`,
    '    setInterval(() => {}, 1000);',
    '    return;',
    '  }',
    '  process.stdout.write("Resposta imediata apos cancelamento\\n");',
    '  process.exit(0);',
    '});',
    "'",
  ].join('\n');
  writeFileSync(fakeProviderPath, fakeScript, 'utf8');
  chmodSync(fakeProviderPath, 0o755);

  const prevExecutable = process.env.ARKHE_OLLAMA_EXECUTABLE;
  const intraOrigin = process.env.ARKHE_INTRA_ORIGIN || 'http://127.0.0.1:3003';
  process.env.ARKHE_OLLAMA_EXECUTABLE = fakeProviderPath;

  try {
    const abortController = new AbortController();
    const slowRequest = new Request(`${intraOrigin}/api/assistant`, {
      method: 'POST',
      signal: abortController.signal,
      headers: {
        Origin: intraOrigin,
        'Content-Type': 'application/json',
        Cookie: `arkhe_session=${authorSession.token}`,
      },
      body: JSON.stringify({ prompt: 'SLOW_ABORT_TEST' }),
    });

    const slowResponsePromise = handle(slowRequest, ['assistant']);

    // Aguardar o processo filho iniciar e registrar seu PID
    const deadline = Date.now() + 5000;
    while (!existsSync(startedMarker) && Date.now() < deadline) {
      await new Promise(resolve => setTimeout(resolve, 25));
    }
    assert.ok(existsSync(startedMarker), 'processo filho fake do Ollama deve ter iniciado');
    const childPid = Number(readFileSync(startedMarker, 'utf8').trim());
    assert.ok(Number.isInteger(childPid) && childPid > 0, 'PID do processo filho deve ser válido');

    // Abortar requisição enquanto o processo está em execução
    abortController.abort();
    const abortedResponse = await slowResponsePromise;
    assert.equal(abortedResponse.status, 499, 'POST /api/assistant abortado deve retornar 499 sem erro 503 ruidoso');
    const abortedBody = await abortedResponse.json();
    assert.equal(abortedBody.aborted, true);

    // Confirmar que o processo filho foi encerrado
    assert.throws(() => process.kill(childPid, 0), 'processo filho deve ter sido encerrado após abort');

    // Próxima requisição imediata não deve receber HTTP 429 (busy lock liberado)
    const nextRequest = new Request(`${intraOrigin}/api/assistant`, {
      method: 'POST',
      headers: {
        Origin: intraOrigin,
        'Content-Type': 'application/json',
        Cookie: `arkhe_session=${authorSession.token}`,
      },
      body: JSON.stringify({ prompt: 'FAST_FOLLOWUP_TEST' }),
    });
    const nextResponse = await handle(nextRequest, ['assistant']);
    assert.equal(nextResponse.status, 200, 'busy lock deve ser liberado imediatamente sem HTTP 429 subsequente');
    const nextPayload = await nextResponse.json();
    assert.equal(nextPayload.answer, 'Resposta imediata apos cancelamento');
  } finally {
    if (prevExecutable === undefined) delete process.env.ARKHE_OLLAMA_EXECUTABLE;
    else process.env.ARKHE_OLLAMA_EXECUTABLE = prevExecutable;
  }
});

test('test_login_turnstile_fail_closed_blocks_missing_invalid_network_error_and_missing_secret', async () => {
  const { db } = await import('../lib/store.mjs');
  const {
    configureAuthProtection,
    resetAuthProtection,
    resolveTurnstileConfig,
  } = await import('../lib/auth-protection.mjs');

  db().exec('DELETE FROM login_attempts');
  const credentials = JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'credentials.json')));
  const authorCred = credentials.find(c => c.email === 'author@arkhe.local');

  // Produção remota sem configuração falha fechado mesmo se ARKHE_TURNSTILE_ENABLED='false'.
  const prodConfig = resolveTurnstileConfig({
    NODE_ENV: 'production',
    ARKHE_INTRA_ORIGIN: 'https://intra.arkhe.chain',
    ARKHE_TURNSTILE_ENABLED: 'false',
  });
  assert.equal(prodConfig.mode, 'enforced');
  assert.equal(prodConfig.secretKey, '');

  try {
    await withRealIntraHttpServer(async baseUrl => {
      let transportCalls = 0;

      // 1. Token ausente -> 400 fail-closed (transporte não deve ser acionado)
      configureAuthProtection({
        turnstile: { mode: 'enforced', secretKey: 'synthetic-turnstile-secret', timeoutMs: 1000 },
        transport: async () => {
          transportCalls += 1;
          return Response.json({ success: true });
        },
        policies: {
          loginIp: { name: 'login-ip', windowMs: 60_000, maxRequests: 100 },
          loginAccount: { name: 'login-account', windowMs: 60_000, maxRequests: 100 },
        },
      });
      const missingTokenRes = await fetch(`${baseUrl}/api/login`, {
        method: 'POST',
        headers: { Origin: baseUrl, 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: authorCred.email, password: authorCred.password }),
      });
      assert.equal(missingTokenRes.status, 400, 'login sem token Turnstile deve falhar fechado com 400');
      const missingBody = await missingTokenRes.json();
      assert.equal(missingBody.code, 'TURNSTILE_TOKEN_MISSING');
      assert.match(missingBody.error, /Turnstile/i);
      assert.equal(transportCalls, 0);

      // 2. Token rejeitado pelo siteverify -> 403 fail-closed
      configureAuthProtection({
        turnstile: { mode: 'enforced', secretKey: 'synthetic-turnstile-secret', timeoutMs: 1000 },
        transport: async (_url, init) => {
          transportCalls += 1;
          assert.match(String(init.body), /secret=synthetic-turnstile-secret/);
          assert.match(String(init.body), /response=bad-token/);
          return Response.json({ success: false, 'error-codes': ['invalid-input-response'] });
        },
        policies: {
          loginIp: { name: 'login-ip', windowMs: 60_000, maxRequests: 100 },
          loginAccount: { name: 'login-account', windowMs: 60_000, maxRequests: 100 },
        },
      });
      const invalidTokenRes = await fetch(`${baseUrl}/api/login`, {
        method: 'POST',
        headers: { Origin: baseUrl, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: authorCred.email,
          password: authorCred.password,
          turnstileToken: 'bad-token',
        }),
      });
      assert.equal(invalidTokenRes.status, 403, 'token Turnstile inválido deve retornar 403');
      const invalidBody = await invalidTokenRes.json();
      assert.equal(invalidBody.code, 'TURNSTILE_VERIFICATION_FAILED');
      assert.equal(transportCalls, 1);

      // 3. Erro de rede no siteverify -> 403 fail-closed
      configureAuthProtection({
        turnstile: { mode: 'enforced', secretKey: 'synthetic-turnstile-secret', timeoutMs: 1000 },
        transport: async () => {
          throw new TypeError('fetch failed');
        },
        policies: {
          loginIp: { name: 'login-ip', windowMs: 60_000, maxRequests: 100 },
          loginAccount: { name: 'login-account', windowMs: 60_000, maxRequests: 100 },
        },
      });
      const networkErrRes = await fetch(`${baseUrl}/api/login`, {
        method: 'POST',
        headers: { Origin: baseUrl, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: authorCred.email,
          password: authorCred.password,
          turnstileToken: 'valid-format-token',
        }),
      });
      assert.equal(networkErrRes.status, 403, 'erro de rede no siteverify deve falhar fechado com 403');
      const networkErrBody = await networkErrRes.json();
      assert.equal(networkErrBody.code, 'TURNSTILE_UNAVAILABLE');

      // 4. Timeout explícito no siteverify -> 403 fail-closed
      configureAuthProtection({
        turnstile: { mode: 'enforced', secretKey: 'synthetic-turnstile-secret', timeoutMs: 120 },
        transport: async (_url, init) => new Promise((_resolve, reject) => {
          init.signal?.addEventListener('abort', () => {
            const err = new Error('aborted');
            err.name = 'AbortError';
            reject(err);
          });
        }),
        policies: {
          loginIp: { name: 'login-ip', windowMs: 60_000, maxRequests: 100 },
          loginAccount: { name: 'login-account', windowMs: 60_000, maxRequests: 100 },
        },
      });
      const timeoutRes = await fetch(`${baseUrl}/api/login`, {
        method: 'POST',
        headers: { Origin: baseUrl, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: authorCred.email,
          password: authorCred.password,
          turnstileToken: 'slow-token',
        }),
      });
      assert.equal(timeoutRes.status, 403, 'timeout do siteverify deve falhar fechado com 403');
      const timeoutBody = await timeoutRes.json();
      assert.equal(timeoutBody.code, 'TURNSTILE_TIMEOUT');

      // 5. Secret ausente em modo habilitado -> 403 fail-closed
      configureAuthProtection({
        turnstile: { mode: 'enforced', secretKey: '', timeoutMs: 1000 },
        policies: {
          loginIp: { name: 'login-ip', windowMs: 60_000, maxRequests: 100 },
          loginAccount: { name: 'login-account', windowMs: 60_000, maxRequests: 100 },
        },
      });
      const missingSecretRes = await fetch(`${baseUrl}/api/login`, {
        method: 'POST',
        headers: { Origin: baseUrl, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: authorCred.email,
          password: authorCred.password,
          turnstileToken: 'any-token',
        }),
      });
      assert.equal(missingSecretRes.status, 403, 'secret Turnstile ausente deve falhar fechado com 403');
      const missingSecretBody = await missingSecretRes.json();
      assert.equal(missingSecretBody.code, 'TURNSTILE_NOT_CONFIGURED');

      // 6. Token válido aprovado pelo siteverify -> login 200 com cookie de sessão
      configureAuthProtection({
        turnstile: {
          mode: 'enforced',
          secretKey: 'synthetic-turnstile-secret',
          expectedAction: 'login',
          timeoutMs: 1000,
        },
        transport: async () => Response.json({
          success: true,
          hostname: 'intra.arkhe.local',
          action: 'login',
          challenge_ts: '2026-12-24T12:00:00Z',
        }),
        policies: {
          loginIp: { name: 'login-ip', windowMs: 60_000, maxRequests: 100 },
          loginAccount: { name: 'login-account', windowMs: 60_000, maxRequests: 100 },
        },
      });
      const validRes = await fetch(`${baseUrl}/api/login`, {
        method: 'POST',
        headers: { Origin: baseUrl, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: authorCred.email,
          password: authorCred.password,
          turnstileToken: 'valid-turnstile-token',
        }),
      });
      assert.equal(validRes.status, 200, 'login com token Turnstile válido deve retornar 200');
      assert.match(validRes.headers.get('set-cookie') || '', /arkhe_session=[a-f0-9]{64}/);
    });
  } finally {
    resetAuthProtection();
  }
});

test('test_api_and_login_rate_limit_fail_closed_returns_429_with_retry_after_and_bounds_memory', async () => {
  const { login } = await import('../lib/auth.mjs');
  const { db } = await import('../lib/store.mjs');
  const {
    configureAuthProtection,
    createRateLimiter,
    resetAuthProtection,
  } = await import('../lib/auth-protection.mjs');

  db().exec('DELETE FROM login_attempts');
  const credentials = JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'credentials.json')));
  const authorCred = credentials.find(c => c.email === 'author@arkhe.local');
  const authorSession = await login(authorCred.email, authorCred.password);

  // 1. Validação unitária de limite de memória, expiração e fail-closed de política/chave
  assert.throws(
    () => createRateLimiter({ name: 'bad', windowMs: 0, maxRequests: 5 }),
    /FAIL_CLOSED/,
  );
  const bounded = createRateLimiter({
    name: 'bounded-test',
    windowMs: 10_000,
    maxRequests: 2,
    maxEntries: 5,
    sweepIntervalMs: 5_000,
  });
  const emptyKeyDecision = bounded.consume('   ', 1_000);
  assert.equal(emptyKeyDecision.allowed, false);
  assert.equal(emptyKeyDecision.status, 429);
  for (let i = 0; i < 25; i += 1) {
    bounded.consume(`route:198.51.100.${i}`, 1_000 + i);
  }
  assert.ok(bounded.size() <= 5, `mapa de janelas deve respeitar teto maxEntries=5 (obtido: ${bounded.size()})`);
  const swept = bounded.sweep(20_000);
  assert.ok(swept >= 1);
  assert.equal(bounded.size(), 0, 'sweep após expiração deve limpar todas as janelas vencidas');

  // 2. Validação de integração HTTP real em POST /api/login e GET /api/me
  let nowMs = 1_700_000_000_000;
  try {
    configureAuthProtection({
      turnstile: { mode: 'disabled' },
      now: () => nowMs,
      policies: {
        loginIp: { name: 'login-ip', windowMs: 30_000, maxRequests: 5 },
        loginAccount: { name: 'login-account', windowMs: 30_000, maxRequests: 2 },
        apiGeneral: { name: 'api-general', windowMs: 30_000, maxRequests: 3 },
      },
    });

    await withRealIntraHttpServer(async baseUrl => {
      // Login: 2 tentativas permitidas, 3ª bloqueada com 429 + Retry-After
      for (let i = 0; i < 2; i += 1) {
        const res = await fetch(`${baseUrl}/api/login`, {
          method: 'POST',
          headers: {
            Origin: baseUrl,
            'Content-Type': 'application/json',
            'X-Forwarded-For': '203.0.113.10',
          },
          body: JSON.stringify({ email: authorCred.email, password: 'wrong-password' }),
        });
        assert.equal(res.status, 401);
      }

      const blockedLogin = await fetch(`${baseUrl}/api/login`, {
        method: 'POST',
        headers: {
          Origin: baseUrl,
          'Content-Type': 'application/json',
          'X-Forwarded-For': '203.0.113.10',
        },
        body: JSON.stringify({ email: authorCred.email, password: authorCred.password }),
      });
      assert.equal(blockedLogin.status, 429, 'exceder limite de login deve retornar HTTP 429');
      const loginRetryAfter = Number(blockedLogin.headers.get('retry-after'));
      assert.ok(Number.isInteger(loginRetryAfter) && loginRetryAfter >= 1, 'Retry-After deve ser inteiro >= 1');
      assert.equal(blockedLogin.headers.get('x-ratelimit-remaining'), '0');
      const loginLimitBody = await blockedLogin.json();
      assert.equal(loginLimitBody.code, 'RATE_LIMIT_EXCEEDED');
      assert.equal(loginLimitBody.retryAfterSeconds, loginRetryAfter);
      assert.match(loginLimitBody.error, /Aguarde/i);

      // API protegida (/api/me): 3 requisições permitidas, 4ª bloqueada com 429 + Retry-After
      for (let i = 0; i < 3; i += 1) {
        const res = await fetch(`${baseUrl}/api/me`, {
          headers: {
            Cookie: `arkhe_session=${authorSession.token}`,
            'X-Forwarded-For': '203.0.113.20',
          },
        });
        assert.equal(res.status, 200);
      }

      const blockedApi = await fetch(`${baseUrl}/api/me`, {
        headers: {
          Cookie: `arkhe_session=${authorSession.token}`,
          'X-Forwarded-For': '203.0.113.20',
        },
      });
      assert.equal(blockedApi.status, 429, 'exceder limite de API deve retornar HTTP 429');
      const apiRetryAfter = Number(blockedApi.headers.get('retry-after'));
      assert.ok(Number.isInteger(apiRetryAfter) && apiRetryAfter >= 1, 'Retry-After em API deve ser inteiro >= 1');
      const apiLimitBody = await blockedApi.json();
      assert.equal(apiLimitBody.code, 'RATE_LIMIT_EXCEEDED');
      assert.match(apiLimitBody.error, /Muitas requisições/i);

      // Após expirar a janela, nova requisição volta a ser aceita (200)
      nowMs += 31_000;
      const recoveredApi = await fetch(`${baseUrl}/api/me`, {
        headers: {
          Cookie: `arkhe_session=${authorSession.token}`,
          'X-Forwarded-For': '203.0.113.20',
        },
      });
      assert.equal(recoveredApi.status, 200, 'após expiração da janela, API deve voltar a responder 200');
    });
  } finally {
    resetAuthProtection();
  }
});

test('GET /api/usf/snapshot: owner-gated 403, fail-closed 503, rate limit 429 com Retry-After e auditoria estruturada em acessos negados', async () => {
  const { existsSync, mkdirSync, rmSync, writeFileSync } = await import('node:fs');
  const credentialsPath = join(process.env.ARKHE_INTRA_DATA_DIR, 'credentials.json');
  if (!existsSync(credentialsPath)) {
    execFileSync(process.execPath, [fileURLToPath(new URL('../scripts/setup.mjs', import.meta.url))], {
      env: process.env,
      stdio: 'pipe',
    });
  }
  const { login } = await import('../lib/auth.mjs');
  const { db, events } = await import('../lib/store.mjs');
  const { configureAuthProtection, resetAuthProtection } = await import('../lib/auth-protection.mjs');

  db().exec('DELETE FROM login_attempts');
  const credentials = JSON.parse(readFileSync(credentialsPath));
  const authorCred = credentials.find(c => c.email === 'author@arkhe.local');
  const ownerCred = credentials.find(c => c.email === 'owner@arkhe.local');
  const authorSession = await login(authorCred.email, authorCred.password);
  const ownerSession = await login(ownerCred.email, ownerCred.password);

  let nowMs = 1_760_000_000_000;
  const prevDevRoot = process.env.ARKHE_DEVELOPMENT_ROOT;
  const brokenRoot = mkdtempSync(join(tmpdir(), 'arkhe-usf-broken-'));

  try {
    configureAuthProtection({
      now: () => nowMs,
      policies: {
        apiSensitive: { name: 'api-sensitive', windowMs: 30_000, maxRequests: 2, maxEntries: 64 },
      },
    });

    await withRealIntraHttpServer(async baseUrl => {
      // 1. Sem sessão -> 401 + evento estruturado de auditoria
      const unauthRes = await fetch(`${baseUrl}/api/usf/snapshot`, {
        headers: { 'X-Forwarded-For': '198.51.100.11' },
      });
      assert.equal(unauthRes.status, 401, 'GET /api/usf/snapshot sem sessão deve retornar 401');

      // 2. Papel não-owner (author) -> 403 owner-gated + UsfApiErrorPayload + auditoria estruturada
      const forbiddenRes = await fetch(`${baseUrl}/api/usf/snapshot`, {
        headers: {
          Cookie: `arkhe_session=${authorSession.token}`,
          'X-Forwarded-For': '198.51.100.12',
        },
      });
      assert.equal(forbiddenRes.status, 403, 'GET /api/usf/snapshot para author deve retornar 403');
      const forbiddenBody = await forbiddenRes.json();
      assert.equal(forbiddenBody.code, 'USF_FORBIDDEN');
      assert.equal(forbiddenBody.status, 403);
      assert.equal(forbiddenBody.ui_authority, 'Sem autoridade de segurança');
      assert.equal(forbiddenBody.authority_engine, 'USF-FND-003');
      assert.equal(forbiddenBody.freeze_gate, 'NOT_AUTHORIZED');
      assert.equal(forbiddenBody.original_rc4_source_127ed848, 'NOT_RECOVERED');
      assert.match(forbiddenBody.error, /owner|governança/i);

      // 3. Indisponibilidade fail-closed (503): registry ausente, network_fetch_allowed=true e digest corrompido
      process.env.ARKHE_DEVELOPMENT_ROOT = brokenRoot;
      const missingRes = await fetch(`${baseUrl}/api/usf/snapshot`, {
        headers: {
          Cookie: `arkhe_session=${ownerSession.token}`,
          'X-Forwarded-For': '198.51.100.13',
        },
      });
      assert.equal(missingRes.status, 503, 'registry.json ausente deve falhar fechado com 503');
      const missingBody = await missingRes.json();
      assert.equal(missingBody.code, 'USF_SNAPSHOT_UNAVAILABLE');
      assert.equal(missingBody.status, 503);
      assert.equal(missingBody.ui_authority, 'Sem autoridade de segurança');
      assert.equal(missingBody.authority_engine, 'USF-FND-003');
      assert.equal(missingBody.freeze_gate, 'NOT_AUTHORIZED');
      assert.equal(missingBody.original_rc4_source_127ed848, 'NOT_RECOVERED');
      assert.ok(!missingBody.error.includes(brokenRoot), 'Erro 503 não deve vazar caminho interno do servidor');

      mkdirSync(join(brokenRoot, 'schemas', 'usf'), { recursive: true });
      writeFileSync(
        join(brokenRoot, 'schemas', 'usf', 'registry.json'),
        JSON.stringify({ network_fetch_allowed: true, schemas: [] }),
      );
      const netAllowedRes = await fetch(`${baseUrl}/api/usf/snapshot`, {
        headers: {
          Cookie: `arkhe_session=${ownerSession.token}`,
          'X-Forwarded-For': '198.51.100.14',
        },
      });
      assert.equal(netAllowedRes.status, 503, 'network_fetch_allowed=true deve falhar fechado com 503');
      const netAllowedBody = await netAllowedRes.json();
      assert.equal(netAllowedBody.code, 'USF_SNAPSHOT_UNAVAILABLE');
      assert.match(netAllowedBody.error, /network_fetch_allowed=false/i);

      writeFileSync(join(brokenRoot, 'schemas', 'usf', 'dummy.schema.json'), '{"type":"object"}');
      writeFileSync(
        join(brokenRoot, 'schemas', 'usf', 'registry.json'),
        JSON.stringify({
          network_fetch_allowed: false,
          schemas: [
            {
              id: 'dummy',
              file: 'dummy.schema.json',
              title: 'Dummy',
              role: 'test',
              sha256: `sha256:${'0'.repeat(64)}`,
            },
          ],
        }),
      );
      const badDigestRes = await fetch(`${baseUrl}/api/usf/snapshot`, {
        headers: {
          Cookie: `arkhe_session=${ownerSession.token}`,
          'X-Forwarded-For': '198.51.100.15',
        },
      });
      assert.equal(badDigestRes.status, 503, 'divergência SHA-256 deve falhar fechado com 503');
      const badDigestBody = await badDigestRes.json();
      assert.equal(badDigestBody.code, 'USF_SNAPSHOT_UNAVAILABLE');
      assert.match(badDigestBody.error, /SHA-256/i);

      // 3b. registry.json com chave duplicada (network_fetch_allowed) deve falhar fechado com 503
      writeFileSync(
        join(brokenRoot, 'schemas', 'usf', 'registry.json'),
        '{"network_fetch_allowed":true,"network_fetch_allowed":false,"schemas":[]}',
      );
      const dupRegistryRes = await fetch(`${baseUrl}/api/usf/snapshot`, {
        headers: {
          Cookie: `arkhe_session=${ownerSession.token}`,
          'X-Forwarded-For': '198.51.100.16',
        },
      });
      assert.equal(dupRegistryRes.status, 503, 'registry.json com chave duplicada deve falhar fechado com 503');
      const dupRegistryBody = await dupRegistryRes.json();
      assert.equal(dupRegistryBody.code, 'USF_SNAPSHOT_UNAVAILABLE');
      assert.match(dupRegistryBody.error, /JSON inválido em schemas\/usf\/registry\.json/i);

      // 3c. registry.json com colisão NFC/NFD deve falhar fechado com 503
      writeFileSync(
        join(brokenRoot, 'schemas', 'usf', 'registry.json'),
        '{"network_fetch_allowed":false,"schemas":[],"caf\\u00e9":"FORGED","cafe\\u0301":"REAL"}',
      );
      const nfcRegistryRes = await fetch(`${baseUrl}/api/usf/snapshot`, {
        headers: {
          Cookie: `arkhe_session=${ownerSession.token}`,
          'X-Forwarded-For': '198.51.100.17',
        },
      });
      assert.equal(nfcRegistryRes.status, 503, 'registry.json com colisão NFC/NFD deve falhar fechado com 503');
      const nfcRegistryBody = await nfcRegistryRes.json();
      assert.equal(nfcRegistryBody.code, 'USF_SNAPSHOT_UNAVAILABLE');
      assert.match(nfcRegistryBody.error, /JSON inválido em schemas\/usf\/registry\.json/i);

      // 3d. perfil normativo RC4 com chave duplicada deve falhar fechado com 503
      writeFileSync(
        join(brokenRoot, 'schemas', 'usf', 'registry.json'),
        JSON.stringify({ network_fetch_allowed: false, schemas: [] }),
      );
      mkdirSync(join(brokenRoot, 'schemas', 'usf', 'canon_v1_rc4'), { recursive: true });
      writeFileSync(
        join(brokenRoot, 'schemas', 'usf', 'canon_v1_rc4', 'usf_canon_v1_rc4_normative_profile.json'),
        '{"profile_version":"usf.canon.v1.rc4","profile_version":"forged","messages":[],"enums":[]}',
      );
      writeFileSync(
        join(brokenRoot, 'schemas', 'usf', 'canon_v1_rc4', 'usf_canon_v1_rc4_reconstructed.proto'),
        'syntax = "proto3";\n',
      );
      const dupRc4Res = await fetch(`${baseUrl}/api/usf/snapshot`, {
        headers: {
          Cookie: `arkhe_session=${ownerSession.token}`,
          'X-Forwarded-For': '198.51.100.18',
        },
      });
      assert.equal(dupRc4Res.status, 503, 'perfil normativo RC4 com chave duplicada deve falhar fechado com 503');
      const dupRc4Body = await dupRc4Res.json();
      assert.equal(dupRc4Body.code, 'USF_SNAPSHOT_UNAVAILABLE');
      assert.match(dupRc4Body.error, /JSON inválido no perfil normativo RC4/i);

      // Restaura raiz válida do repositório para validar 200 e rate limit 429
      if (prevDevRoot === undefined) delete process.env.ARKHE_DEVELOPMENT_ROOT;
      else process.env.ARKHE_DEVELOPMENT_ROOT = prevDevRoot;

      // 4. Rate limit 429 com Retry-After e auditoria estruturada
      for (let i = 0; i < 2; i += 1) {
        const okRes = await fetch(`${baseUrl}/api/usf/snapshot`, {
          headers: {
            Cookie: `arkhe_session=${ownerSession.token}`,
            'X-Forwarded-For': '198.51.100.20',
          },
        });
        assert.equal(okRes.status, 200, `requisição owner ${i + 1} dentro da cota deve retornar 200`);
        const okBody = await okRes.json();
        assert.equal(okBody.ui_authority, 'Sem autoridade de segurança');
        assert.equal(okBody.authority_engine, 'USF-FND-003');
        assert.equal(okBody.freeze_gate, 'NOT_AUTHORIZED');
        assert.equal(okBody.original_rc4_source_127ed848, 'NOT_RECOVERED');
      }

      const limitedRes = await fetch(`${baseUrl}/api/usf/snapshot`, {
        headers: {
          Cookie: `arkhe_session=${ownerSession.token}`,
          'X-Forwarded-For': '198.51.100.20',
        },
      });
      assert.equal(limitedRes.status, 429, 'exceder cota de GET /api/usf/snapshot deve retornar 429');
      const retryAfter = Number(limitedRes.headers.get('retry-after'));
      assert.ok(Number.isInteger(retryAfter) && retryAfter >= 1, 'cabeçalho Retry-After deve ser inteiro >= 1');
      assert.equal(limitedRes.headers.get('x-ratelimit-remaining'), '0');
      const limitedBody = await limitedRes.json();
      assert.equal(limitedBody.code, 'USF_RATE_LIMITED');
      assert.equal(limitedBody.status, 429);
      assert.equal(limitedBody.retryAfterSeconds, retryAfter);
      assert.equal(limitedBody.ui_authority, 'Sem autoridade de segurança');
      assert.equal(limitedBody.authority_engine, 'USF-FND-003');
      assert.equal(limitedBody.freeze_gate, 'NOT_AUTHORIZED');
      assert.equal(limitedBody.original_rc4_source_127ed848, 'NOT_RECOVERED');
      assert.match(limitedBody.error, /Muitas requisições/i);

      // 5. Verifica trilha estruturada de auditoria persistida em SQLite (events) para 401, 403 e 429
      const deniedEvents = events()
        .map(row => row.event)
        .filter(ev => ev.action === 'usf_snapshot_access_denied');
      assert.ok(
        deniedEvents.some(ev => ev.details?.status === 401 && ev.details?.reason === 'unauthenticated'),
        'Auditoria deve registrar acesso não autenticado (401) a GET /api/usf/snapshot',
      );
      assert.ok(
        deniedEvents.some(
          ev =>
            ev.details?.status === 403 &&
            ev.details?.reason === 'non_owner' &&
            ev.details?.actorRole === 'author' &&
            ev.details?.freeze_gate === 'NOT_AUTHORIZED' &&
            ev.details?.authority_engine === 'USF-FND-003',
        ),
        'Auditoria deve registrar acesso negado não-owner (403) a GET /api/usf/snapshot',
      );
      assert.ok(
        deniedEvents.some(
          ev =>
            ev.details?.status === 429 &&
            ev.details?.reason === 'rate_limited' &&
            ev.details?.code === 'USF_RATE_LIMITED',
        ),
        'Auditoria deve registrar bloqueio por rate limit (429) em GET /api/usf/snapshot',
      );
    });
  } finally {
    if (prevDevRoot === undefined) delete process.env.ARKHE_DEVELOPMENT_ROOT;
    else process.env.ARKHE_DEVELOPMENT_ROOT = prevDevRoot;
    rmSync(brokenRoot, { recursive: true, force: true });
    resetAuthProtection();
  }
});

test('GET /api/usf/snapshot: telemetria viva UsfAcMatrixTelemetryV1 fail-closed (VERIFIED, FAIL_CLOSED_MISSING, FAIL_CLOSED_EXPIRED, FAIL_CLOSED_INVALID)', async () => {
  const { existsSync, rmSync, writeFileSync } = await import('node:fs');
  const credentialsPath = join(process.env.ARKHE_INTRA_DATA_DIR, 'credentials.json');
  if (!existsSync(credentialsPath)) {
    execFileSync(process.execPath, [fileURLToPath(new URL('../scripts/setup.mjs', import.meta.url))], {
      env: process.env,
      stdio: 'pipe',
    });
  }
  const { login } = await import('../lib/auth.mjs');
  const { db } = await import('../lib/store.mjs');
  const { resetAuthProtection } = await import('../lib/auth-protection.mjs');
  const { computeUsfAcMatrixJcsSha256, canonicalizeUsfJcs } = await import('../lib/development.mjs');
  const {
    CANONICAL_USF_AC_MATRIX,
    CANONICAL_USF_LAB_CATALOG,
    SCHEMA_USF_AC_MATRIX_TELEMETRY_V1,
    USF_AC_MATRIX_AUTHORITY_NOTICE,
    USF_AC_MATRIX_FREEZE_GATE_LABEL,
    USF_AC_MATRIX_ORIGINAL_RC4_STATUS_LABEL,
    USF_POLICY_ENGINE_ID,
  } = await import('../lib/usf-studio.ts');

  db().exec('DELETE FROM login_attempts');
  const credentials = JSON.parse(readFileSync(credentialsPath));
  const ownerCred = credentials.find(c => c.email === 'owner@arkhe.local');
  const ownerSession = await login(ownerCred.email, ownerCred.password);

  const telemetryDir = mkdtempSync(join(tmpdir(), 'arkhe-usf-telemetry-'));
  const prevTelemetryPath = process.env.ARKHE_USF_AC_MATRIX_TELEMETRY_PATH;

  function buildSealedSnapshot(measuredAtUtc, maxAgeSeconds = 900) {
    const base = {
      schema_version: SCHEMA_USF_AC_MATRIX_TELEMETRY_V1,
      measured_at_utc: measuredAtUtc,
      max_age_seconds: maxAgeSeconds,
      status: 'VERIFIED',
      normative_gates: {
        freeze_gate: USF_AC_MATRIX_FREEZE_GATE_LABEL,
        authority_notice: USF_AC_MATRIX_AUTHORITY_NOTICE,
        policy_authority_ref: USF_POLICY_ENGINE_ID,
        original_rc4_source_127ed848: USF_AC_MATRIX_ORIGINAL_RC4_STATUS_LABEL,
      },
      ac_gates: CANONICAL_USF_AC_MATRIX.map((spec, idx) => ({
        ac_id: spec.id,
        criterion: spec.criterion,
        expected_evidence: spec.expected_evidence,
        test_symbol: spec.test_symbol,
        verdict: 'PASS',
        evidence_digest: `sha256:${String(idx + 1).padStart(64, 'a')}`,
        summary_pt_br: `Critério ${spec.id} verificado em sonda determinística.`,
      })),
      labs: CANONICAL_USF_LAB_CATALOG.map(([labId, domain], idx) => {
        const declaredOnly = labId === 'LAB-08' || labId === 'LAB-19';
        return {
          lab_id: labId,
          domain,
          implemented: !declaredOnly,
          epistemic_claim: declaredOnly ? 'DECLARED' : 'VERIFIED',
          verdict: declaredOnly ? 'NOT_RUN' : 'PASS',
          probe_digest: `sha256:${String(idx + 1).padStart(64, 'b')}`,
          summary_pt_br: declaredOnly
            ? `${labId} declarado no catálogo sem execução runtime.`
            : `${labId} implementado e verificado com sonda determinística.`,
        };
      }),
    };
    return {
      ...base,
      jcs_sha256: computeUsfAcMatrixJcsSha256(base),
    };
  }

  try {
    resetAuthProtection();
    await withRealIntraHttpServer(async baseUrl => {
      // 1. FAIL_CLOSED_MISSING: arquivo ausente nunca sintetiza PASS nem 25 labs
      process.env.ARKHE_USF_AC_MATRIX_TELEMETRY_PATH = join(telemetryDir, 'missing.json');
      const missingRes = await fetch(`${baseUrl}/api/usf/snapshot`, {
        headers: {
          Cookie: `arkhe_session=${ownerSession.token}`,
          'X-Forwarded-For': '198.51.100.31',
        },
      });
      assert.equal(missingRes.status, 200);
      const missingBody = await missingRes.json();
      assert.equal(missingBody.ac_matrix_telemetry.status, 'FAIL_CLOSED_MISSING');
      assert.equal(missingBody.ac_matrix_telemetry.snapshot, null);
      assert.equal(missingBody.ac_matrix_telemetry.summary, null);
      assert.equal(missingBody.canonical_labs_count, null);
      assert.equal(missingBody.freeze_gate, 'NOT_AUTHORIZED');
      assert.equal(missingBody.original_rc4_source_127ed848, 'NOT_RECOVERED');

      // 2. VERIFIED: snapshot selado RFC 8785 JCS dentro do TTL
      const verifiedPath = join(telemetryDir, 'verified.json');
      const verifiedSnap = buildSealedSnapshot(new Date(Date.now() - 10_000).toISOString(), 900);
      writeFileSync(verifiedPath, canonicalizeUsfJcs(verifiedSnap));
      process.env.ARKHE_USF_AC_MATRIX_TELEMETRY_PATH = verifiedPath;
      const okRes = await fetch(`${baseUrl}/api/usf/snapshot`, {
        headers: {
          Cookie: `arkhe_session=${ownerSession.token}`,
          'X-Forwarded-For': '198.51.100.32',
        },
      });
      assert.equal(okRes.status, 200);
      const okBody = await okRes.json();
      assert.equal(okBody.ac_matrix_telemetry.status, 'VERIFIED');
      assert.equal(okBody.ac_matrix_telemetry.status_label_pt_br, 'VERIFICADO');
      assert.equal(okBody.canonical_labs_count, 25);
      assert.equal(okBody.ac_matrix_telemetry.summary.passed_ac_gates, 16);
      assert.equal(okBody.ac_matrix_telemetry.summary.implemented_labs, 23);
      assert.equal(okBody.ac_matrix_telemetry.summary.declared_or_not_run_labs, 2);
      assert.equal(okBody.ac_matrix_telemetry.snapshot.jcs_sha256, verifiedSnap.jcs_sha256);

      // 3. FAIL_CLOSED_EXPIRED: snapshot íntegro porém além do TTL
      const expiredPath = join(telemetryDir, 'expired.json');
      const expiredSnap = buildSealedSnapshot(new Date(Date.now() - 3_600_000).toISOString(), 60);
      writeFileSync(expiredPath, canonicalizeUsfJcs(expiredSnap));
      process.env.ARKHE_USF_AC_MATRIX_TELEMETRY_PATH = expiredPath;
      const expiredRes = await fetch(`${baseUrl}/api/usf/snapshot`, {
        headers: {
          Cookie: `arkhe_session=${ownerSession.token}`,
          'X-Forwarded-For': '198.51.100.33',
        },
      });
      assert.equal(expiredRes.status, 200);
      const expiredBody = await expiredRes.json();
      assert.equal(expiredBody.ac_matrix_telemetry.status, 'FAIL_CLOSED_EXPIRED');
      assert.equal(expiredBody.ac_matrix_telemetry.snapshot, null);
      assert.equal(expiredBody.ac_matrix_telemetry.summary, null);
      assert.equal(expiredBody.canonical_labs_count, null);

      // 4a. FAIL_CLOSED_INVALID: jcs_sha256 adulterado
      const tamperedDigestPath = join(telemetryDir, 'tampered-digest.json');
      const tamperedDigestSnap = {
        ...verifiedSnap,
        jcs_sha256: `sha256:${'f'.repeat(64)}`,
      };
      writeFileSync(tamperedDigestPath, JSON.stringify(tamperedDigestSnap));
      process.env.ARKHE_USF_AC_MATRIX_TELEMETRY_PATH = tamperedDigestPath;
      const tamperedDigestRes = await fetch(`${baseUrl}/api/usf/snapshot`, {
        headers: {
          Cookie: `arkhe_session=${ownerSession.token}`,
          'X-Forwarded-For': '198.51.100.34',
        },
      });
      assert.equal(tamperedDigestRes.status, 200);
      const tamperedDigestBody = await tamperedDigestRes.json();
      assert.equal(tamperedDigestBody.ac_matrix_telemetry.status, 'FAIL_CLOSED_INVALID');
      assert.equal(tamperedDigestBody.ac_matrix_telemetry.snapshot, null);
      assert.equal(tamperedDigestBody.canonical_labs_count, null);

      // 4b. FAIL_CLOSED_INVALID: campo extra não permitido em schema fechado
      const extraFieldPath = join(telemetryDir, 'extra-field.json');
      writeFileSync(
        extraFieldPath,
        JSON.stringify({ ...verifiedSnap, unexpected_extra_field: true }),
      );
      process.env.ARKHE_USF_AC_MATRIX_TELEMETRY_PATH = extraFieldPath;
      const extraFieldRes = await fetch(`${baseUrl}/api/usf/snapshot`, {
        headers: {
          Cookie: `arkhe_session=${ownerSession.token}`,
          'X-Forwarded-For': '198.51.100.35',
        },
      });
      assert.equal(extraFieldRes.status, 200);
      const extraFieldBody = await extraFieldRes.json();
      assert.equal(extraFieldBody.ac_matrix_telemetry.status, 'FAIL_CLOSED_INVALID');
      assert.equal(extraFieldBody.ac_matrix_telemetry.snapshot, null);
      assert.equal(extraFieldBody.canonical_labs_count, null);
    });
  } finally {
    if (prevTelemetryPath === undefined) delete process.env.ARKHE_USF_AC_MATRIX_TELEMETRY_PATH;
    else process.env.ARKHE_USF_AC_MATRIX_TELEMETRY_PATH = prevTelemetryPath;
    rmSync(telemetryDir, { recursive: true, force: true });
    resetAuthProtection();
  }
});

test('next.config.mjs disables productionBrowserSourceMaps explicitly across all Next.js apps', async () => {
  const { pathToFileURL } = await import('node:url');
  const { resolve } = await import('node:path');

  const appsRoot = resolve(fileURLToPath(new URL('../..', import.meta.url)));
  const targetApps = ['arkhe-intra', 'arkhe-enterprise', 'arkhe-govtech'];

  for (const appName of targetApps) {
    const configPath = resolve(appsRoot, appName, 'next.config.mjs');
    const mod = await import(pathToFileURL(configPath).href);
    const config = typeof mod.default === 'function' ? await mod.default('phase-production-build', {}) : mod.default;
    assert.strictEqual(
      config?.productionBrowserSourceMaps,
      false,
      `${appName}/next.config.mjs deve declarar explicitamente productionBrowserSourceMaps: false`,
    );
  }
});

test('frontend production directories forbid console.log and console.debug across Next.js apps', async () => {
  const { existsSync, readdirSync } = await import('node:fs');
  const { extname, relative, resolve } = await import('node:path');

  const SOURCE_EXTENSIONS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs']);
  const FORBIDDEN_CONSOLE_PATTERN = /\bconsole\s*\.\s*(?:log|debug)\s*\(/;

  function findForbiddenConsoleLines(sourceText) {
    // Remove comentários de bloco preservando quebras de linha para manter números de linha exatos.
    const withoutBlockComments = sourceText.replace(/\/\*[\s\S]*?\*\//g, match => match.replace(/[^\r\n]/g, ''));
    const lines = withoutBlockComments.split(/\r?\n/);
    const hits = [];
    for (let idx = 0; idx < lines.length; idx += 1) {
      const codeLine = lines[idx].replace(/(^|[^:])\/\/.*$/, '$1');
      if (FORBIDDEN_CONSOLE_PATTERN.test(codeLine)) {
        hits.push({ line: idx + 1, text: lines[idx].trim() });
      }
    }
    return hits;
  }

  // Controles unitários do detector: rejeita console.log/console.debug e permite console.warn/console.error.
  assert.equal(findForbiddenConsoleLines("console.log('debug payload');").length, 1);
  assert.equal(findForbiddenConsoleLines("console.debug('trace payload');").length, 1);
  assert.equal(findForbiddenConsoleLines("console.warn('structured warn');\nconsole.error('structured error');").length, 0);

  function collectSourceFiles(dirPath, out = []) {
    if (!existsSync(dirPath)) return out;
    for (const entry of readdirSync(dirPath, { withFileTypes: true })) {
      if (entry.name === 'node_modules' || entry.name === '.next') continue;
      const fullPath = join(dirPath, entry.name);
      if (entry.isDirectory()) {
        collectSourceFiles(fullPath, out);
      } else if (entry.isFile() && SOURCE_EXTENSIONS.has(extname(entry.name))) {
        out.push(fullPath);
      }
    }
    return out;
  }

  const appsRoot = resolve(fileURLToPath(new URL('../..', import.meta.url)));
  const targetApps = ['arkhe-intra', 'arkhe-enterprise', 'arkhe-govtech'];
  const frontendDirs = ['app', 'src', 'components'];
  const violations = [];

  for (const appName of targetApps) {
    const appDir = resolve(appsRoot, appName);
    const scannedFiles = [];
    for (const subDir of frontendDirs) {
      collectSourceFiles(join(appDir, subDir), scannedFiles);
    }
    assert.ok(
      scannedFiles.length > 0,
      `Nenhum arquivo frontend encontrado em ${appName}/{app,src,components} — verifique os caminhos varridos`,
    );

    for (const filePath of scannedFiles.sort()) {
      const content = readFileSync(filePath, 'utf8');
      for (const hit of findForbiddenConsoleLines(content)) {
        violations.push(`${relative(appsRoot, filePath)}:${hit.line}: ${hit.text}`);
      }
    }
  }

  assert.deepEqual(
    violations,
    [],
    `Chamadas proibidas console.log/console.debug encontradas em código frontend de produção:\n${violations.join('\n')}`,
  );
});

test('solana-swap and e02/verify abort oversized request streams early, reject duplicate JSON keys, and sanitize 502 upstream errors', async () => {
  const { createServer } = await import('node:http');
  const { login } = await import('../lib/auth.mjs');
  const { db } = await import('../lib/store.mjs');
  const { handle, readBoundedJsonBody } = await import('../lib/http.mjs');
  const { POST: solanaSwapPost } = await import('../app/api/solana-swap/route.ts');
  const { POST: e02VerifyPost } = await import('../app/api/e02/verify/route.ts');

  assert.equal(typeof readBoundedJsonBody, 'function', 'lib/http.mjs deve exportar readBoundedJsonBody');

  // 1. Contrato estático: ambas as rotas usam readBoundedJsonBody e não usam request.text() nem vazam cause.message no 502
  const solanaSwapSrc = readFileSync(
    fileURLToPath(new URL('../app/api/solana-swap/route.ts', import.meta.url)),
    'utf8',
  );
  const e02VerifySrc = readFileSync(
    fileURLToPath(new URL('../app/api/e02/verify/route.ts', import.meta.url)),
    'utf8',
  );
  for (const [label, src] of [
    ['solana-swap/route.ts', solanaSwapSrc],
    ['e02/verify/route.ts', e02VerifySrc],
  ]) {
    assert.equal(src.includes('request.text('), false, `${label} não deve chamar request.text()`);
    assert.match(
      src,
      /\breadBoundedJsonBody\(\s*request\s*,\s*MAX_BODY_BYTES\s*\)/,
      `${label} deve delegar a leitura limitada F0.1 para readBoundedJsonBody(request, MAX_BODY_BYTES)`,
    );
  }
  assert.equal(
    solanaSwapSrc.includes('cause.message'),
    false,
    'solana-swap/route.ts não deve expor cause.message na resposta 502',
  );

  const credentials = await ensureTestCredentials();
  db().exec('DELETE FROM login_attempts');
  const ownerCred = credentials.find(c => c.email === 'owner@arkhe.local');
  const ownerSession = await login(ownerCred.email, ownerCred.password);
  const intraOrigin = process.env.ARKHE_INTRA_ORIGIN || 'http://127.0.0.1:3003';

  function createOversizedJsonStream(totalChunks = 32, chunkSize = 64 * 1024) {
    let emitted = 0;
    let cancelled = false;
    const filler = Buffer.alloc(chunkSize, 0x61);
    const stream = new ReadableStream({
      pull(controller) {
        if (emitted === 0) {
          emitted += 1;
          controller.enqueue(Buffer.from('{"blob":"'));
          return;
        }
        if (emitted >= totalChunks) {
          controller.enqueue(Buffer.from('"}'));
          controller.close();
          return;
        }
        emitted += 1;
        controller.enqueue(filler);
      },
      cancel() {
        cancelled = true;
      },
    });
    return { stream, getStats: () => ({ emitted, cancelled }) };
  }

  // 2. Streaming acima de 512 KiB (sem Content-Length) cancela o stream antecipadamente e retorna 413 em solana-swap e e02/verify
  const swapOversized = createOversizedJsonStream(32, 64 * 1024);
  const swapOversizedRes = await solanaSwapPost(
    new Request(`${intraOrigin}/api/solana-swap`, {
      method: 'POST',
      duplex: 'half',
      headers: {
        Origin: intraOrigin,
        'Content-Type': 'application/json',
        Cookie: `arkhe_session=${ownerSession.token}`,
      },
      body: swapOversized.stream,
    }),
  );
  assert.equal(swapOversizedRes.status, 413, 'solana-swap deve retornar 413 para stream > 512 KiB');
  const swapStreamStats = swapOversized.getStats();
  assert.equal(swapStreamStats.cancelled, true, 'solana-swap deve cancelar o stream ao exceder 512 KiB');
  assert.ok(
    swapStreamStats.emitted < 15,
    `solana-swap deve abortar stream cedo sem consumir todos os chunks (emitted=${swapStreamStats.emitted})`,
  );

  const e02Oversized = createOversizedJsonStream(32, 64 * 1024);
  const e02OversizedRes = await e02VerifyPost(
    new Request(`${intraOrigin}/api/e02/verify`, {
      method: 'POST',
      duplex: 'half',
      headers: {
        Origin: intraOrigin,
        'Content-Type': 'application/json',
      },
      body: e02Oversized.stream,
    }),
  );
  assert.equal(e02OversizedRes.status, 413, 'e02/verify deve retornar 413 para stream > 512 KiB');
  const e02StreamStats = e02Oversized.getStats();
  assert.equal(e02StreamStats.cancelled, true, 'e02/verify deve cancelar o stream ao exceder 512 KiB');
  assert.ok(
    e02StreamStats.emitted < 15,
    `e02/verify deve abortar stream cedo sem consumir todos os chunks (emitted=${e02StreamStats.emitted})`,
  );

  // 2b. body() em lib/http.mjs também aborta stream oversized (> 256 KiB) antecipadamente
  const httpOversized = createOversizedJsonStream(20, 64 * 1024);
  const httpOversizedRes = await handle(
    new Request(`${intraOrigin}/api/documents`, {
      method: 'POST',
      duplex: 'half',
      headers: {
        Origin: intraOrigin,
        'Content-Type': 'application/json',
        Cookie: `arkhe_session=${ownerSession.token}`,
      },
      body: httpOversized.stream,
    }),
    ['documents'],
  );
  assert.equal(httpOversizedRes.status, 413, 'handle() deve retornar 413 para stream > 256 KiB');
  const httpStreamStats = httpOversized.getStats();
  assert.equal(httpStreamStats.cancelled, true, 'handle() deve cancelar o stream ao exceder 256 KiB');
  assert.ok(
    httpStreamStats.emitted < 10,
    `handle() deve abortar stream cedo sem consumir todos os chunks (emitted=${httpStreamStats.emitted})`,
  );

  // 3. Content-Length declarado > 512 KiB rejeita com 413 antes de ler qualquer chunk
  {
    const swapCl = createOversizedJsonStream(32, 64 * 1024);
    const swapClRes = await solanaSwapPost(
      new Request(`${intraOrigin}/api/solana-swap`, {
        method: 'POST',
        duplex: 'half',
        headers: {
          Origin: intraOrigin,
          'Content-Type': 'application/json',
          'Content-Length': String(600 * 1024),
          Cookie: `arkhe_session=${ownerSession.token}`,
        },
        body: swapCl.stream,
      }),
    );
    assert.equal(swapClRes.status, 413, 'solana-swap deve retornar 413 para Content-Length > 512 KiB');
    assert.equal(swapCl.getStats().emitted, 0, 'solana-swap não deve ler chunks quando Content-Length excede o limite');

    const e02Cl = createOversizedJsonStream(32, 64 * 1024);
    const e02ClRes = await e02VerifyPost(
      new Request(`${intraOrigin}/api/e02/verify`, {
        method: 'POST',
        duplex: 'half',
        headers: {
          Origin: intraOrigin,
          'Content-Type': 'application/json',
          'Content-Length': String(600 * 1024),
        },
        body: e02Cl.stream,
      }),
    );
    assert.equal(e02ClRes.status, 413, 'e02/verify deve retornar 413 para Content-Length > 512 KiB');
    assert.equal(e02Cl.getStats().emitted, 0, 'e02/verify não deve ler chunks quando Content-Length excede o limite');
  }

  // 4. Rejeição F0.1 de chaves JSON duplicadas (exatas, aninhadas e colisão NFC/NFD) nas 3 superfícies
  const duplicatePayloads = [
    ['chave duplicada exata', '{"action":"health","action":"policy"}'],
    ['chave duplicada aninhada', '{"action":"verify-bundle","payload":{"amount":1,"amount":2}}'],
    ['colisão NFC/NFD', '{"action":"health","caf\\u00e9":"FORGED","cafe\\u0301":"REAL"}'],
  ];

  for (const [label, rawPayload] of duplicatePayloads) {
    const swapDupRes = await solanaSwapPost(
      new Request(`${intraOrigin}/api/solana-swap`, {
        method: 'POST',
        headers: {
          Origin: intraOrigin,
          'Content-Type': 'application/json',
          Cookie: `arkhe_session=${ownerSession.token}`,
        },
        body: rawPayload,
      }),
    );
    assert.equal(swapDupRes.status, 400, `solana-swap deve rejeitar ${label} com 400`);
    assert.deepEqual(await swapDupRes.json(), { error: 'JSON inválido.' });

    const e02DupRes = await e02VerifyPost(
      new Request(`${intraOrigin}/api/e02/verify`, {
        method: 'POST',
        headers: {
          Origin: intraOrigin,
          'Content-Type': 'application/json',
        },
        body: rawPayload,
      }),
    );
    assert.equal(e02DupRes.status, 400, `e02/verify deve rejeitar ${label} com 400`);
    assert.deepEqual(await e02DupRes.json(), { error: 'JSON inválido.' });

    const httpDupRes = await handle(
      new Request(`${intraOrigin}/api/documents`, {
        method: 'POST',
        headers: {
          Origin: intraOrigin,
          'Content-Type': 'application/json',
          Cookie: `arkhe_session=${ownerSession.token}`,
        },
        body: rawPayload,
      }),
      ['documents'],
    );
    assert.equal(httpDupRes.status, 400, `lib/http.mjs body() deve rejeitar ${label} com 400`);
    const httpDupBody = await httpDupRes.json();
    assert.equal(httpDupBody.error, 'JSON inválido.');
  }

  // 5. Sanitização de erro 502 em /api/solana-swap (não vazar cause.message, redirect, host/porta ou detalhes internos)
  const upstreamServer = createServer((req, res) => {
    if (req.url === '/v1/solana/swap/health') {
      req.socket.destroy();
      return;
    }
    if (req.url === '/v1/solana/swap/public-keys') {
      const oversized = Buffer.alloc(2 * 1024 * 1024 + 256, 0x78);
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Content-Length': String(oversized.byteLength),
      });
      res.end(oversized);
      return;
    }
    if (req.url === '/v1/solana/swap/policy') {
      res.writeHead(302, { Location: 'http://127.0.0.1:9/internal-secret-hop' });
      res.end();
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise(resolve => upstreamServer.listen(0, '127.0.0.1', resolve));
  const { port } = upstreamServer.address();
  const prevUrl = process.env.ARKHE_SOLANA_SWAP_GATEWAY_URL;
  const prevToken = process.env.ARKHE_SOLANA_SWAP_TOKEN;
  const prevAllowLoopback = process.env.ARKHE_ALLOW_LOOPBACK_UPSTREAMS;
  const origConsoleError = console.error;
  const loggedErrors = [];
  console.error = (...args) => {
    loggedErrors.push(args);
  };

  try {
    process.env.ARKHE_SOLANA_SWAP_GATEWAY_URL = `http://127.0.0.1:${port}`;
    process.env.ARKHE_SOLANA_SWAP_TOKEN = 'synthetic-solana-swap-token';
    process.env.ARKHE_ALLOW_LOOPBACK_UPSTREAMS = '1';

    for (const action of ['health', 'public-keys', 'policy']) {
      const res = await solanaSwapPost(
        new Request(`${intraOrigin}/api/solana-swap`, {
          method: 'POST',
          headers: {
            Origin: intraOrigin,
            'Content-Type': 'application/json',
            Cookie: `arkhe_session=${ownerSession.token}`,
          },
          body: JSON.stringify({ action }),
        }),
      );
      assert.equal(res.status, 502, `solana-swap (${action}) deve retornar 502 em falha upstream`);
      const payload = await res.json();
      assert.equal(
        payload.error,
        'Falha ao contatar gateway Solana Swap. Tente novamente mais tarde.',
        `solana-swap (${action}) deve retornar mensagem 502 sanitizada fixa`,
      );
      assert.ok(
        !payload.error.includes('127.0.0.1') &&
          !payload.error.includes(String(port)) &&
          !payload.error.includes('fetch failed') &&
          !payload.error.includes('redirect') &&
          !payload.error.includes('2097152'),
        `erro 502 de solana-swap não pode vazar detalhes internos: ${payload.error}`,
      );
    }
    assert.ok(
      loggedErrors.some(
        args =>
          args[0] === 'solana-swap upstream failed' &&
          typeof args[1] === 'object' &&
          args[1] !== null &&
          typeof args[1].code === 'string' &&
          typeof args[1].name === 'string',
      ),
      'solana-swap deve registrar metadados estruturados seguros via console.error no servidor',
    );
  } finally {
    console.error = origConsoleError;
    if (prevUrl === undefined) delete process.env.ARKHE_SOLANA_SWAP_GATEWAY_URL;
    else process.env.ARKHE_SOLANA_SWAP_GATEWAY_URL = prevUrl;
    if (prevToken === undefined) delete process.env.ARKHE_SOLANA_SWAP_TOKEN;
    else process.env.ARKHE_SOLANA_SWAP_TOKEN = prevToken;
    if (prevAllowLoopback === undefined) delete process.env.ARKHE_ALLOW_LOOPBACK_UPSTREAMS;
    else process.env.ARKHE_ALLOW_LOOPBACK_UPSTREAMS = prevAllowLoopback;
    await new Promise(resolve => upstreamServer.close(resolve));
  }
});

test('POST /api/usf (ADV-SA-02 / FC-10): ignora tau = VERIFIED forjado pela UI sem assinatura backend válida (HTTP 403, tau = INVALID, TARGET_AUTH_REJECTED, zero despacho) e aceita apenas assinatura HMAC-SHA256 válida emitida pelo backend', async () => {
  const { login } = await import('../lib/auth.mjs');
  const { db, events } = await import('../lib/store.mjs');
  const {
    getUsfDispatchCount,
    issueUsfBackendTauAttestation,
    listUsfDispatches,
    resetUsfDispatchStateForTests,
  } = await import('../lib/development.mjs');
  const { POST: usfRoutePost } = await import('../app/api/usf/route.ts');

  db().exec('DELETE FROM login_attempts');
  resetUsfDispatchStateForTests();

  const credentials = JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'credentials.json')));
  const ownerCred = credentials.find(c => c.email === 'owner@arkhe.local');
  const authorCred = credentials.find(c => c.email === 'author@arkhe.local');
  const ownerSession = await login(ownerCred.email, ownerCred.password);
  const authorSession = await login(authorCred.email, authorCred.password);

  const prevSigningKey = process.env.ARKHE_USF_TAU_SIGNING_KEY;
  process.env.ARKHE_USF_TAU_SIGNING_KEY = 'arkhe-usf-test-backend-tau-signing-key-32bytes-min';

  const basePayload = {
    labId: 'USF-EXEC-002',
    isolationProfile: 'usf-exec-strict-v2 (13 dimensões)',
    projectScope: 'usf://project/proj-alpha-kernel',
  };

  try {
    await withRealIntraHttpServer(async baseUrl => {
      // 1. Cliente web tenta forjar tau = VERIFIED sem assinatura backend -> 403 fail-closed, zero despacho
      const forgedNoSigRes = await fetch(`${baseUrl}/api/usf`, {
        method: 'POST',
        headers: {
          Origin: baseUrl,
          'Content-Type': 'application/json',
          Cookie: `arkhe_session=${ownerSession.token}`,
        },
        body: JSON.stringify({
          ...basePayload,
          tau: 'VERIFIED',
        }),
      });
      assert.equal(
        forgedNoSigRes.status,
        403,
        'POST /api/usf deve rejeitar tau = VERIFIED forjado sem assinatura backend com HTTP 403',
      );
      const forgedNoSigBody = await forgedNoSigRes.json();
      assert.equal(forgedNoSigBody.tau, 'INVALID');
      assert.equal(forgedNoSigBody.code, 'TARGET_AUTH_REJECTED');
      assert.equal(forgedNoSigBody.dispatched, false);
      assert.equal(forgedNoSigBody.dispatchCountDelta, 0);
      assert.equal(forgedNoSigBody.reason, 'missing_backend_tau_signature');
      assert.equal(getUsfDispatchCount(), 0, 'zero despacho após tau = VERIFIED forjado sem assinatura');

      // 2. Cliente web envia tau = VERIFIED com assinatura adulterada -> 403 fail-closed, zero despacho
      const validAttestation = issueUsfBackendTauAttestation({
        actorId: ownerSession.user.id,
        ...basePayload,
      });
      const tamperedSig =
        (validAttestation.signature[0] === '0' ? '1' : '0') + validAttestation.signature.slice(1);
      const tamperedRes = await fetch(`${baseUrl}/api/usf`, {
        method: 'POST',
        headers: {
          Origin: baseUrl,
          'Content-Type': 'application/json',
          Cookie: `arkhe_session=${ownerSession.token}`,
        },
        body: JSON.stringify({
          ...basePayload,
          tau: 'VERIFIED',
          tauAttestation: { ...validAttestation, signature: tamperedSig },
        }),
      });
      assert.equal(tamperedRes.status, 403);
      const tamperedBody = await tamperedRes.json();
      assert.equal(tamperedBody.tau, 'INVALID');
      assert.equal(tamperedBody.code, 'TARGET_AUTH_REJECTED');
      assert.equal(tamperedBody.dispatched, false);
      assert.equal(tamperedBody.reason, 'invalid_backend_tau_signature');
      assert.equal(getUsfDispatchCount(), 0, 'zero despacho após assinatura adulterada');

      // 3. Assinatura expirada -> 403 fail-closed, zero despacho
      const expiredAttestation = issueUsfBackendTauAttestation({
        actorId: ownerSession.user.id,
        ...basePayload,
        nowMs: Date.now() - 120_000,
        ttlSeconds: 30,
      });
      const expiredRes = await fetch(`${baseUrl}/api/usf`, {
        method: 'POST',
        headers: {
          Origin: baseUrl,
          'Content-Type': 'application/json',
          Cookie: `arkhe_session=${ownerSession.token}`,
        },
        body: JSON.stringify({
          ...basePayload,
          tau: 'VERIFIED',
          tauAttestation: expiredAttestation,
        }),
      });
      assert.equal(expiredRes.status, 403);
      const expiredBody = await expiredRes.json();
      assert.equal(expiredBody.tau, 'INVALID');
      assert.equal(expiredBody.code, 'TARGET_AUTH_REJECTED');
      assert.equal(expiredBody.dispatched, false);
      assert.equal(expiredBody.reason, 'expired_backend_tau_signature');
      assert.equal(getUsfDispatchCount(), 0, 'zero despacho após assinatura expirada');

      // 4. Assinatura válida para um lab submetida com lab alterado -> 403 fail-closed, zero despacho
      const mismatchRes = await fetch(`${baseUrl}/api/usf`, {
        method: 'POST',
        headers: {
          Origin: baseUrl,
          'Content-Type': 'application/json',
          Cookie: `arkhe_session=${ownerSession.token}`,
        },
        body: JSON.stringify({
          ...basePayload,
          labId: 'USF-SYS-002',
          tau: 'VERIFIED',
          tauAttestation: validAttestation,
        }),
      });
      assert.equal(mismatchRes.status, 403);
      const mismatchBody = await mismatchRes.json();
      assert.equal(mismatchBody.tau, 'INVALID');
      assert.equal(mismatchBody.code, 'TARGET_AUTH_REJECTED');
      assert.equal(mismatchBody.reason, 'payload_mismatch');
      assert.equal(getUsfDispatchCount(), 0, 'zero despacho após divergência de payload');

      // 5. Usuário não-owner com tau forjado -> 403 fail-closed, zero despacho
      const nonOwnerRes = await fetch(`${baseUrl}/api/usf`, {
        method: 'POST',
        headers: {
          Origin: baseUrl,
          'Content-Type': 'application/json',
          Cookie: `arkhe_session=${authorSession.token}`,
        },
        body: JSON.stringify({
          ...basePayload,
          tau: 'VERIFIED',
          tauAttestation: validAttestation,
        }),
      });
      assert.equal(nonOwnerRes.status, 403);
      const nonOwnerBody = await nonOwnerRes.json();
      assert.equal(nonOwnerBody.tau, 'INVALID');
      assert.equal(nonOwnerBody.code, 'TARGET_AUTH_REJECTED');
      assert.equal(nonOwnerBody.reason, 'non_owner');
      assert.equal(getUsfDispatchCount(), 0, 'zero despacho para não-owner');

      // 6. Payload malformado com tau = VERIFIED forjado -> 422 fail-closed, zero despacho
      const invalidPayloadRes = await fetch(`${baseUrl}/api/usf`, {
        method: 'POST',
        headers: {
          Origin: baseUrl,
          'Content-Type': 'application/json',
          Cookie: `arkhe_session=${ownerSession.token}`,
        },
        body: JSON.stringify({
          labId: 'INVALID_LAB',
          isolationProfile: '',
          projectScope: '',
          tau: 'VERIFIED',
        }),
      });
      assert.equal(invalidPayloadRes.status, 422);
      const invalidPayloadBody = await invalidPayloadRes.json();
      assert.equal(invalidPayloadBody.tau, 'INVALID');
      assert.equal(invalidPayloadBody.code, 'TARGET_AUTH_REJECTED');
      assert.equal(invalidPayloadBody.dispatched, false);
      assert.equal(getUsfDispatchCount(), 0, 'zero despacho para payload inválido');

      // 7. Validação direta do handler Next.js app/api/usf/route.ts com tau forjado
      const directRouteRes = await usfRoutePost(
        new Request(`${baseUrl}/api/usf`, {
          method: 'POST',
          headers: {
            Origin: baseUrl,
            'Content-Type': 'application/json',
            Cookie: `arkhe_session=${ownerSession.token}`,
          },
          body: JSON.stringify({
            ...basePayload,
            tau: 'VERIFIED',
          }),
        }),
      );
      assert.equal(directRouteRes.status, 403);
      const directRouteBody = await directRouteRes.json();
      assert.equal(directRouteBody.tau, 'INVALID');
      assert.equal(directRouteBody.code, 'TARGET_AUTH_REJECTED');
      assert.equal(directRouteBody.dispatched, false);
      assert.equal(getUsfDispatchCount(), 0, 'zero despacho na rota direta app/api/usf/route.ts');

      // 8. Caminho positivo controlado: assinatura criptográfica válida emitida pelo backend permite prosseguir
      const acceptedRes = await fetch(`${baseUrl}/api/usf`, {
        method: 'POST',
        headers: {
          Origin: baseUrl,
          'Content-Type': 'application/json',
          Cookie: `arkhe_session=${ownerSession.token}`,
        },
        body: JSON.stringify({
          ...basePayload,
          tauAttestation: validAttestation,
        }),
      });
      assert.equal(
        acceptedRes.status,
        202,
        'POST /api/usf deve aceitar submissão com assinatura criptográfica backend válida',
      );
      const acceptedBody = await acceptedRes.json();
      assert.equal(acceptedBody.tau, 'VERIFIED');
      assert.equal(acceptedBody.dispatched, true);
      assert.equal(acceptedBody.dispatchCountDelta, 1);
      assert.equal(acceptedBody.labId, basePayload.labId);
      assert.ok(typeof acceptedBody.dispatchId === 'string' && acceptedBody.dispatchId.length > 0);
      assert.equal(getUsfDispatchCount(), 1, 'exatamente 1 despacho após assinatura válida');
      assert.equal(listUsfDispatches()[0].dispatchId, acceptedBody.dispatchId);

      // 9. Replay da mesma assinatura backend (mesmo nonce) deve falhar fechado sem novo despacho
      const replayRes = await fetch(`${baseUrl}/api/usf`, {
        method: 'POST',
        headers: {
          Origin: baseUrl,
          'Content-Type': 'application/json',
          Cookie: `arkhe_session=${ownerSession.token}`,
        },
        body: JSON.stringify({
          ...basePayload,
          tauAttestation: validAttestation,
        }),
      });
      assert.equal(replayRes.status, 403);
      const replayBody = await replayRes.json();
      assert.equal(replayBody.tau, 'INVALID');
      assert.equal(replayBody.code, 'TARGET_AUTH_REJECTED');
      assert.equal(replayBody.reason, 'replayed_backend_tau_nonce');
      assert.equal(replayBody.dispatched, false);
      assert.equal(getUsfDispatchCount(), 1, 'replay não pode gerar despacho adicional');

      // 10. Auditoria deve registrar rejeições fail-closed e aceite verificado
      const auditEvents = events().map(row => row.event);
      assert.ok(
        auditEvents.some(
          ev =>
            ev.action === 'usf_submission_rejected' &&
            ev.details?.code === 'TARGET_AUTH_REJECTED' &&
            ev.details?.tau === 'INVALID' &&
            ev.details?.dispatched === false,
        ),
        'Auditoria deve registrar rejeições fail-closed de POST /api/usf',
      );
      assert.ok(
        auditEvents.some(
          ev =>
            ev.action === 'usf_submission_accepted' &&
            ev.details?.tau === 'VERIFIED' &&
            ev.details?.dispatched === true &&
            ev.details?.dispatchId === acceptedBody.dispatchId,
        ),
        'Auditoria deve registrar aceite verificado de POST /api/usf',
      );
    });
  } finally {
    resetUsfDispatchStateForTests();
    if (prevSigningKey === undefined) delete process.env.ARKHE_USF_TAU_SIGNING_KEY;
    else process.env.ARKHE_USF_TAU_SIGNING_KEY = prevSigningKey;
  }
});




