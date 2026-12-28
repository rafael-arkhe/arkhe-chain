const STATIC_CACHE_VERSION = 'v1';
const STATIC_CACHE_PREFIX = 'arkhe-intra-static-';
const STATIC_CACHE = `${STATIC_CACHE_PREFIX}${STATIC_CACHE_VERSION}`;
const NEXT_STATIC_PREFIX = '/_next/static/';
const API_PREFIX = '/api/';

const OFFLINE_API_BODY = JSON.stringify({
  error: 'Modo offline ativo: rotas /api/* operam estritamente em modo network-only.',
  code: 'OFFLINE_NETWORK_ONLY',
  offline: true,
});

const OFFLINE_SHELL_HTML = `<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Modo offline · Arkhe-Intra</title>
  <style>
    :root { color-scheme: light; }
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #f8fafc; color: #0f172a; display: grid; place-items: center; min-height: 100vh; padding: 24px; }
    main { max-width: 560px; width: 100%; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 12px; padding: 24px; box-sizing: border-box; }
    .badge { display: inline-block; padding: 4px 12px; border-radius: 999px; background: #fef3c7; color: #92400e; border: 1px solid #f59e0b; font-size: 13px; font-weight: 600; margin-bottom: 12px; }
    h1 { margin: 0 0 12px; font-size: 22px; line-height: 1.3; }
    p { margin: 0 0 16px; line-height: 1.5; color: #334155; }
    .actions { display: flex; flex-wrap: wrap; gap: 12px; }
    a { display: inline-flex; align-items: center; justify-content: center; padding: 8px 16px; border-radius: 8px; text-decoration: none; font-weight: 600; }
    .primary { background: #1e40af; color: #ffffff; }
    .secondary { background: #f1f5f9; color: #0f172a; border: 1px solid #cbd5e1; }
  </style>
</head>
<body>
  <main role="status" aria-live="polite" data-offline-shell="true">
    <span class="badge">Modo offline · τ: HOLD</span>
    <h1>Sem conexão de rede no momento</h1>
    <p>O shell estático do Arkhe-Intra permanece acessível, mas rotas autenticadas e chamadas <code>/api/*</code> operam estritamente em modo <strong>network-only</strong> e não são armazenadas em cache.</p>
    <div class="actions">
      <a class="primary" href="">Tentar reconectar</a>
      <a class="secondary" href="/offline/index.html">Abrir verificador offline</a>
    </div>
  </main>
</body>
</html>`;

self.addEventListener('install', (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((key) => key.startsWith(STATIC_CACHE_PREFIX) && key !== STATIC_CACHE)
            .map((key) => caches.delete(key)),
        ),
      )
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'ARKHE_CLEAR_STATIC_CACHE') {
    event.waitUntil(
      caches
        .keys()
        .then((keys) =>
          Promise.all(
            keys
              .filter((key) => key.startsWith(STATIC_CACHE_PREFIX))
              .map((key) => caches.delete(key)),
          ),
        ),
    );
  }
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin) {
    return;
  }

  // Política network-only estrita para /api/* (nunca lê nem grava em Cache Storage)
  if (url.pathname.startsWith(API_PREFIX)) {
    event.respondWith(
      fetch(event.request, { cache: 'no-store' }).catch(
        () =>
          new Response(OFFLINE_API_BODY, {
            status: 503,
            statusText: 'Service Unavailable',
            headers: {
              'Content-Type': 'application/json; charset=utf-8',
              'Cache-Control': 'no-store',
              'X-Arkhe-Offline-Mode': 'network-only',
            },
          }),
      ),
    );
    return;
  }

  // Cache estritamente restrito a assets estáticos imutáveis (GET /_next/static/*)
  if (event.request.method === 'GET' && url.pathname.startsWith(NEXT_STATIC_PREFIX)) {
    event.respondWith(
      caches.open(STATIC_CACHE).then(async (cache) => {
        const cached = await cache.match(event.request);
        if (cached) {
          return cached;
        }
        const response = await fetch(event.request);
        if (response && response.ok && response.type === 'basic') {
          await cache.put(event.request, response.clone());
        }
        return response;
      }),
    );
    return;
  }

  // Navegações nunca armazenam HTML autenticado em cache; em modo offline exibe shell explícito
  if (event.request.mode === 'navigate') {
    event.respondWith(
      fetch(event.request).catch(
        () =>
          new Response(OFFLINE_SHELL_HTML, {
            status: 503,
            statusText: 'Service Unavailable',
            headers: {
              'Content-Type': 'text/html; charset=utf-8',
              'Cache-Control': 'no-store',
              'X-Arkhe-Offline-Mode': 'shell-offline',
            },
          }),
      ),
    );
  }
});
