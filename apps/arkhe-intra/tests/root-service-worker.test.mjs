import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import manifest from '../app/manifest.ts';
import { resolveShellConnectivityTauState } from '../lib/usf-studio.ts';
import {
  ROOT_SW_POLICY_NAME,
  ROOT_SW_SCOPE,
  ROOT_SW_URL,
  createRootServiceWorkerUrl,
  registerRootServiceWorker,
  resetRootServiceWorkerStateForTests,
} from '../lib/service-worker.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_ROOT = path.resolve(__dirname, '..');

test('app/manifest.ts expõe manifesto PWA em pt-BR apontando para raiz e /icons/icon.svg', () => {
  const data = manifest();
  assert.equal(data.lang, 'pt-BR');
  assert.equal(data.start_url, '/');
  assert.equal(data.scope, '/');
  assert.equal(data.display, 'standalone');
  assert.equal(data.short_name, 'Arkhe-Intra');
  assert.ok(Array.isArray(data.icons) && data.icons.length >= 1);
  assert.ok(data.icons.some((icon) => icon.src === '/icons/icon.svg'));
});

test('resolveShellConnectivityTauState aplica disciplina tau fail-closed (ONLINE vs HOLD)', () => {
  const onlineNoSw = resolveShellConnectivityTauState({ online: true, serviceWorkerReady: false });
  assert.equal(onlineNoSw.mode, 'online');
  assert.equal(onlineNoSw.tau, 'ONLINE');
  assert.equal(onlineNoSw.offline, false);
  assert.equal(onlineNoSw.apiNetworkOnly, true);
  assert.equal(onlineNoSw.tone, 'success');

  const onlineWithSw = resolveShellConnectivityTauState({ online: true, serviceWorkerReady: true });
  assert.equal(onlineWithSw.tau, 'ONLINE');
  assert.match(onlineWithSw.detailPtBr, /cache local/i);
  assert.match(onlineWithSw.detailPtBr, /network-only/i);

  const offline = resolveShellConnectivityTauState({ online: false, serviceWorkerReady: true });
  assert.equal(offline.mode, 'offline');
  assert.equal(offline.tau, 'HOLD');
  assert.equal(offline.offline, true);
  assert.equal(offline.apiNetworkOnly, true);
  assert.equal(offline.tone, 'warn');
  assert.match(offline.labelPtBr, /Modo offline/);
  assert.match(offline.labelPtBr, /HOLD/);
  assert.match(offline.detailPtBr, /\/api\/\*/);

  const unknown = resolveShellConnectivityTauState({ online: null });
  assert.equal(unknown.mode, 'unknown');
  assert.equal(unknown.tau, 'HOLD');
  assert.equal(unknown.offline, false);
  assert.equal(unknown.apiNetworkOnly, true);
});

test('lib/service-worker.ts registra /sw.js via política singleton app-html (TrustedScriptURL) com allowlist estrita', async () => {
  resetRootServiceWorkerStateForTests();
  const prevWindow = globalThis.window;
  const prevNavigator = globalThis.navigator;

  try {
    let policyCreations = 0;
    let capturedRules = null;
    const registerCalls = [];

    const mockWindow = {
      trustedTypes: {
        createPolicy(name, rules) {
          policyCreations += 1;
          assert.equal(name, ROOT_SW_POLICY_NAME);
          capturedRules = rules;
          return {
            createScriptURL(input) {
              const checked = rules.createScriptURL(input);
              return { __trustedScriptUrl: true, toString: () => checked };
            },
          };
        },
      },
    };
    const mockNavigator = {
      serviceWorker: {
        async register(scriptUrl, options) {
          registerCalls.push({ scriptUrl, options });
          return { scope: options?.scope ?? '/' };
        },
      },
    };

    Object.defineProperty(globalThis, 'window', { value: mockWindow, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'navigator', { value: mockNavigator, configurable: true, writable: true });

    const trustedUrl = createRootServiceWorkerUrl();
    assert.equal(trustedUrl.__trustedScriptUrl, true);
    assert.equal(String(trustedUrl), ROOT_SW_URL);
    assert.equal(policyCreations, 1);

    // Allowlist estrita: qualquer URL diferente de /sw.js deve lançar TypeError
    assert.throws(() => capturedRules.createScriptURL('/evil.js'), TypeError);
    assert.throws(() => capturedRules.createScriptURL('https://evil.example/sw.js'), TypeError);
    assert.throws(() => capturedRules.createScriptURL('/offline/sw.js'), TypeError);

    const reg1 = await registerRootServiceWorker();
    const reg2 = await registerRootServiceWorker();
    assert.equal(reg1, reg2, 'registerRootServiceWorker deve reutilizar promessa singleton');
    assert.equal(policyCreations, 1, 'política app-html não pode ser duplicada');
    assert.equal(registerCalls.length, 1);
    assert.equal(registerCalls[0].scriptUrl.__trustedScriptUrl, true);
    assert.equal(String(registerCalls[0].scriptUrl), ROOT_SW_URL);
    assert.deepEqual(registerCalls[0].options, {
      scope: ROOT_SW_SCOPE,
      updateViaCache: 'none',
    });
  } finally {
    resetRootServiceWorkerStateForTests();
    if (prevWindow === undefined) delete globalThis.window;
    else Object.defineProperty(globalThis, 'window', { value: prevWindow, configurable: true, writable: true });
    if (prevNavigator === undefined) delete globalThis.navigator;
    else Object.defineProperty(globalThis, 'navigator', { value: prevNavigator, configurable: true, writable: true });
  }
});

test('public/sw.js: cacheia apenas GET /_next/static/*, aplica network-only estrito em /api/* e responde shell offline sem cachear HTML autenticado', async () => {
  const swSrc = fs.readFileSync(path.join(APP_ROOT, 'public', 'sw.js'), 'utf8');
  const listeners = new Map();
  const cacheStores = new Map();
  cacheStores.set('arkhe-intra-static-v0', new Map([['old', 'stale']]));
  cacheStores.set('arkhe-intra-offline-v2', new Map([['/offline/index.html', 'keep']]));

  let skipWaitingCalled = false;
  let claimCalled = false;
  const fetchCalls = [];
  let failNetwork = false;

  const cachesApi = {
    async open(name) {
      if (!cacheStores.has(name)) cacheStores.set(name, new Map());
      const store = cacheStores.get(name);
      return {
        async match(req) {
          const key = typeof req === 'string' ? req : req.url;
          return store.get(key);
        },
        async put(req, res) {
          const key = typeof req === 'string' ? req : req.url;
          store.set(key, res);
        },
      };
    },
    async keys() {
      return [...cacheStores.keys()];
    },
    async delete(name) {
      return cacheStores.delete(name);
    },
  };

  const sandbox = {
    URL,
    Response,
    caches: cachesApi,
    fetch: async (req, init) => {
      fetchCalls.push({ url: req.url, init });
      if (failNetwork) {
        throw new TypeError('Failed to fetch');
      }
      return {
        ok: true,
        status: 200,
        type: 'basic',
        body: `network:${req.url}`,
        clone() {
          return { ...this };
        },
      };
    },
    self: null,
  };
  sandbox.self = {
    location: { origin: 'http://127.0.0.1:3003' },
    addEventListener(type, fn) {
      listeners.set(type, fn);
    },
    async skipWaiting() {
      skipWaitingCalled = true;
    },
    clients: {
      async claim() {
        claimCalled = true;
      },
    },
  };

  vm.runInNewContext(swSrc, sandbox, { filename: 'public/sw.js' });

  // 1) install -> skipWaiting
  let installPromise;
  listeners.get('install')({ waitUntil(p) { installPromise = p; } });
  await installPromise;
  assert.equal(skipWaitingCalled, true);

  // 2) activate -> limpa apenas arkhe-intra-static-* antigos e preserva arkhe-intra-offline-v2
  let activatePromise;
  listeners.get('activate')({ waitUntil(p) { activatePromise = p; } });
  await activatePromise;
  assert.equal(claimCalled, true);
  assert.equal(cacheStores.has('arkhe-intra-static-v0'), false);
  assert.equal(cacheStores.has('arkhe-intra-offline-v2'), true);

  // 3) GET /_next/static/* -> cache-first após primeiro fetch
  const staticReq = { url: 'http://127.0.0.1:3003/_next/static/chunks/app.js', method: 'GET', mode: 'cors' };
  let staticResPromise;
  listeners.get('fetch')({ request: staticReq, respondWith(p) { staticResPromise = p; } });
  const firstStatic = await staticResPromise;
  assert.equal(firstStatic.body, 'network:http://127.0.0.1:3003/_next/static/chunks/app.js');
  assert.equal(cacheStores.get('arkhe-intra-static-v1')?.has(staticReq.url), true);

  // Mesmo offline, o asset estático em cache responde sem ir à rede
  failNetwork = true;
  let cachedStaticPromise;
  listeners.get('fetch')({ request: staticReq, respondWith(p) { cachedStaticPromise = p; } });
  const secondStatic = await cachedStaticPromise;
  assert.equal(secondStatic.body, firstStatic.body);

  // 4) /api/* -> network-only estrito (no-store, nunca cacheado, 503 OFFLINE_NETWORK_ONLY quando offline)
  const apiReq = { url: 'http://127.0.0.1:3003/api/me', method: 'GET', mode: 'cors' };
  let apiOfflinePromise;
  listeners.get('fetch')({ request: apiReq, respondWith(p) { apiOfflinePromise = p; } });
  const apiOfflineRes = await apiOfflinePromise;
  assert.equal(apiOfflineRes.status, 503);
  assert.equal(apiOfflineRes.headers.get('Cache-Control'), 'no-store');
  assert.equal(apiOfflineRes.headers.get('X-Arkhe-Offline-Mode'), 'network-only');
  const apiOfflinePayload = await apiOfflineRes.json();
  assert.equal(apiOfflinePayload.code, 'OFFLINE_NETWORK_ONLY');
  assert.equal(apiOfflinePayload.offline, true);
  assert.equal(cacheStores.get('arkhe-intra-static-v1')?.has(apiReq.url), false);
  assert.equal(fetchCalls.at(-1)?.url, apiReq.url);
  assert.equal(fetchCalls.at(-1)?.init?.cache, 'no-store');

  // 5) Navegação offline -> retorna shell HTML offline explícito sem scripts inline e sem cachear HTML
  const navReq = { url: 'http://127.0.0.1:3003/documentos', method: 'GET', mode: 'navigate' };
  let navOfflinePromise;
  listeners.get('fetch')({ request: navReq, respondWith(p) { navOfflinePromise = p; } });
  const navOfflineRes = await navOfflinePromise;
  assert.equal(navOfflineRes.status, 503);
  assert.equal(navOfflineRes.headers.get('Cache-Control'), 'no-store');
  assert.equal(navOfflineRes.headers.get('X-Arkhe-Offline-Mode'), 'shell-offline');
  const navHtml = await navOfflineRes.text();
  assert.match(navHtml, /<html lang="pt-BR">/);
  assert.match(navHtml, /Modo offline · τ: HOLD/);
  assert.doesNotMatch(navHtml, /<script\b/i);
  assert.doesNotMatch(navHtml, /\bon[a-z]+\s*=/i);
  assert.equal(cacheStores.get('arkhe-intra-static-v1')?.has(navReq.url), false);

  // 6) Mensagem ARKHE_CLEAR_STATIC_CACHE invalida o cache estático preservando /offline
  let clearPromise;
  listeners.get('message')({
    data: { type: 'ARKHE_CLEAR_STATIC_CACHE' },
    waitUntil(p) { clearPromise = p; },
  });
  await clearPromise;
  assert.equal(cacheStores.has('arkhe-intra-static-v1'), false);
  assert.equal(cacheStores.has('arkhe-intra-offline-v2'), true);
});
