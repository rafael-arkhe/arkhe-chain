import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';

const require = createRequire(import.meta.url);
const APP_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

async function loadMiddlewareModule() {
  const middlewarePath = path.join(APP_ROOT, 'middleware.ts');
  const source = fs.readFileSync(middlewarePath, 'utf8');
  const ts = require(require.resolve('typescript', { paths: [APP_ROOT, path.resolve(APP_ROOT, '..', '..')] }));
  const nextServerUrl = pathToFileURL(
    require.resolve('next/server.js', { paths: [APP_ROOT, path.resolve(APP_ROOT, '..', '..')] }),
  ).href;
  const loopbackOriginUrl = pathToFileURL(path.join(APP_ROOT, 'lib', 'loopback-origin.mjs')).href;
  const transpiled = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.ESNext,
      target: ts.ScriptTarget.ES2022,
    },
    fileName: 'middleware.ts',
  }).outputText
    .replace(/from\s+['"]next\/server['"]/g, `from '${nextServerUrl}'`)
    .replace(/from\s+['"]\.\/lib\/loopback-origin\.mjs['"]/g, `from '${loopbackOriginUrl}'`);
  const dataUrl = `data:text/javascript;base64,${Buffer.from(transpiled, 'utf8').toString('base64')}`;
  return { mod: await import(dataUrl), nextServerUrl };
}

test('SA-I13: middleware distingue origens *.localhost por workspace, mantém connect-src estrito e emite COOP/CORP + frame-src none', async () => {
  const { mod, nextServerUrl } = await loadMiddlewareModule();
  const { NextRequest } = await import(nextServerUrl);

  const studioRes = mod.middleware(new NextRequest('http://studio.localhost:3003/usf'));
  const auditRes = mod.middleware(new NextRequest('http://audit.localhost:3003/usf'));
  const govRes = mod.middleware(new NextRequest('http://gov-l10.localhost:3003/usf'));

  assert.equal(studioRes.status, 200);
  assert.equal(auditRes.status, 200);
  assert.equal(govRes.status, 200);

  const studioScope = studioRes.headers.get('x-arkhe-workspace-origin-isolation');
  const auditScope = auditRes.headers.get('x-arkhe-workspace-origin-isolation');
  const govScope = govRes.headers.get('x-arkhe-workspace-origin-isolation');

  assert.equal(studioScope, 'strict; workspace-origin=studio.localhost; storage-shared=blocked; sa-i13=enforced');
  assert.equal(auditScope, 'strict; workspace-origin=audit.localhost; storage-shared=blocked; sa-i13=enforced');
  assert.equal(govScope, 'strict; workspace-origin=gov-l10.localhost; storage-shared=blocked; sa-i13=enforced');
  assert.notEqual(studioScope, auditScope);

  assert.equal(studioRes.headers.get('cross-origin-opener-policy'), 'same-origin');
  assert.equal(studioRes.headers.get('cross-origin-resource-policy'), 'same-origin');

  const csp = studioRes.headers.get('content-security-policy') || '';
  assert.match(csp, /connect-src 'self'(?:;|$)/, `connect-src deve ficar restrito a 'self' sem wildcard *.localhost: ${csp}`);
  assert.equal(csp.includes('*.localhost'), false, 'CSP não deve liberar wildcard *.localhost em connect-src');
  assert.match(csp, /frame-src 'none'/, `frame-src deve bloquear iframes same-origin: ${csp}`);
  assert.match(csp, /frame-ancestors 'none'/);

  const turnstileCsp = mod.buildCsp('0123456789abcdef0123456789abcdef', false, true);
  assert.match(turnstileCsp, /frame-src https:\/\/challenges\.cloudflare\.com(?:;|$)/);
  assert.equal(
    /frame-src[^;]*'self'/.test(turnstileCsp),
    false,
    `frame-src com Turnstile não deve incluir 'self': ${turnstileCsp}`,
  );
  assert.match(mod.SA_I13_OS_CLI_RESOLVER_CAVEAT_PT_BR, /systemd-resolved|\/etc\/hosts/);
});

test('SA-I13 / OpenHands#16492: middleware rejeita rotas de proxy same-origin não autorizadas com 403 fail-closed', async () => {
  const { mod, nextServerUrl } = await loadMiddlewareModule();
  const { NextRequest } = await import(nextServerUrl);

  const blockedPaths = [
    '/vscode',
    '/vscode/static/workbench.js',
    '/code-server',
    '/code-server/proxy/8080',
    '/ide-proxy/session',
    '/jupyter',
    '/jupyter/lab',
    '/rstudio',
    '/rstudio/session',
    '/ide',
    '/ide/workspace',
    '/third-party',
    '/third-party/ext',
    '/proxy/backend',
    '/_proxy/ext',
    '/%76scode',
    '/%76scode/static/workbench.js',
    '/%6aupyter/lab',
    '//vscode',
    '///jupyter/tree',
    '/vscode//session',
  ];

  assert.equal(mod.FORBIDDEN_SAME_ORIGIN_PROXY_PREFIXES.length, 9);

  for (const pathname of blockedPaths) {
    assert.equal(
      mod.isForbiddenSameOriginProxyPath(pathname),
      true,
      `isForbiddenSameOriginProxyPath(${pathname}) deve retornar true`,
    );
    const res = mod.middleware(new NextRequest(`http://studio.localhost:3003${pathname}`));
    assert.equal(res.status, 403, `caminho de proxy same-origin ${pathname} deve retornar 403`);
    const body = await res.json();
    assert.equal(body.error, 'FORBIDDEN_SAME_ORIGIN_PROXY');
    assert.equal(body.invariant, 'SA-I13');
    assert.equal(res.headers.get('cross-origin-opener-policy'), 'same-origin');
    assert.equal(res.headers.get('cross-origin-resource-policy'), 'same-origin');
    assert.match(res.headers.get('cache-control') || '', /\bno-store\b/i);
    assert.match(res.headers.get('content-security-policy') || '', /frame-src 'none'/);
  }

  assert.equal(mod.isForbiddenSameOriginProxyPath('/%2Fvscode'), true);
  assert.equal(mod.isForbiddenSameOriginProxyPath('/%E0%A4%A'), true);
  assert.equal(mod.isForbiddenSameOriginProxyPath('/%zz'), true);
  assert.equal(mod.isForbiddenSameOriginProxyPath('/usf'), false);
  assert.equal(mod.isForbiddenSameOriginProxyPath('/ideology'), false);
  assert.equal(mod.isForbiddenSameOriginProxyPath('/proxy-safe'), false);
  assert.equal(mod.isForbiddenSameOriginProxyPath(''), false);
  assert.equal(mod.isForbiddenSameOriginProxyPath(undefined), false);
});

test('bloqueia /jupyter, /rstudio, /ide, /third-party, /%76scode e //code-server com 403 fail-closed', async () => {
  const { mod, nextServerUrl } = await loadMiddlewareModule();
  const { NextRequest } = await import(nextServerUrl);

  assert.equal(mod.FORBIDDEN_SAME_ORIGIN_PROXY_PREFIXES.length, 9);

  const bypassPaths = [
    '/jupyter',
    '/jupyter/lab',
    '/rstudio',
    '/rstudio/session',
    '/ide',
    '/ide/workspace',
    '/third-party',
    '/third-party/ext',
    '/%76scode',
    '/%76scode/static/workbench.js',
    '//code-server',
    '//code-server/proxy/8080',
  ];

  for (const pathname of bypassPaths) {
    assert.equal(
      mod.isForbiddenSameOriginProxyPath(pathname),
      true,
      `isForbiddenSameOriginProxyPath deve bloquear ${pathname}`,
    );
    const res = mod.middleware(new NextRequest(`http://studio.localhost:3003${pathname}`));
    assert.equal(res.status, 403, `caminho ${pathname} deve retornar 403 fail-closed`);
    const body = await res.json();
    assert.equal(body.error, 'FORBIDDEN_SAME_ORIGIN_PROXY');
    assert.equal(body.invariant, 'SA-I13');
  }

  assert.equal(
    mod.isForbiddenSameOriginProxyPath('/%E0%A4%A'),
    true,
    'URI malformada deve falhar em modo fail-closed',
  );
  assert.equal(mod.isForbiddenSameOriginProxyPath('/usf'), false);
});

test('SA-I13: isLocalhostHostname e isWorkspaceSubdomainHost validam RFC 6761 e rejeitam hosts malformados', async () => {
  const { mod } = await loadMiddlewareModule();

  assert.equal(mod.isLocalhostHostname('127.0.0.1'), true);
  assert.equal(mod.isLocalhostHostname('localhost'), true);
  assert.equal(mod.isLocalhostHostname('studio.localhost'), true);
  assert.equal(mod.isLocalhostHostname('node1.p2p.localhost'), true);
  assert.equal(mod.isLocalhostHostname('.localhost'), false);
  assert.equal(mod.isLocalhostHostname('a..localhost'), false);
  assert.equal(mod.isLocalhostHostname('studio.localhost.evil.com'), false);

  assert.equal(mod.isWorkspaceSubdomainHost('studio.localhost'), true);
  assert.equal(mod.isWorkspaceSubdomainHost('localhost'), false);
  assert.equal(mod.isWorkspaceSubdomainHost('127.0.0.1'), false);
});
