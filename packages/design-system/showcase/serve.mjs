import http from 'node:http';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const PKG_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const PORT = Number(process.env.ARKHE_DESIGN_SYSTEM_PORT || 3099);

const tokensCss = readFileSync(join(PKG_DIR, 'styles', 'tokens.css'), 'utf8');
const cockpitCss = readFileSync(join(PKG_DIR, 'styles', 'cockpit.css'), 'utf8');

const html = `<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>@arkhe/design-system · Catálogo de desenvolvimento</title>
  <style>
    ${tokensCss}
    ${cockpitCss}
    body { margin: 0; padding: 32px; background: var(--arkhe-bg); color: var(--arkhe-on-surface); font-family: var(--arkhe-font-sans); }
    .showcase-wrap { max-width: 1100px; margin: 0 auto; display: flex; flex-direction: column; gap: 24px; }
    .swatch-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 12px; }
    .swatch { background: var(--arkhe-surface-lowest); border: 1px solid var(--arkhe-outline-variant); border-radius: 8px; padding: 12px; }
    .swatch-chip { height: 36px; border-radius: 6px; margin-bottom: 8px; border: 1px solid var(--arkhe-border); }
    .cockpit-preview { padding: 24px; }
  </style>
</head>
<body>
  <main class="showcase-wrap">
    <header>
      <p style="font-size:11px;font-weight:600;letter-spacing:.04em;color:var(--arkhe-primary);margin:0 0 6px;">@ARKHE/DESIGN-SYSTEM · CATÁLOGO DE DESENVOLVIMENTO</p>
      <h1 style="margin:0 0 8px;">Tokens em modo claro e primitivas do cockpit</h1>
      <p style="margin:0;color:var(--arkhe-on-surface-variant);">Ambiente local exclusivo para desenvolvimento. Nunca publicado nas rotas de produção.</p>
    </header>
    <section class="swatch-grid">
      <div class="swatch"><div class="swatch-chip" style="background:var(--arkhe-bg)"></div><strong>Surface</strong><br><small>#f7f9fc</small></div>
      <div class="swatch"><div class="swatch-chip" style="background:var(--arkhe-surface-lowest)"></div><strong>Card</strong><br><small>#ffffff</small></div>
      <div class="swatch"><div class="swatch-chip" style="background:var(--arkhe-primary)"></div><strong>Primary</strong><br><small>#004ac6</small></div>
      <div class="swatch"><div class="swatch-chip" style="background:var(--arkhe-primary-container)"></div><strong>Primary Container</strong><br><small>#2563eb</small></div>
      <div class="swatch"><div class="swatch-chip" style="background:var(--arkhe-tertiary)"></div><strong>Tertiary / Pass</strong><br><small>#006242</small></div>
      <div class="swatch"><div class="swatch-chip" style="background:var(--arkhe-error)"></div><strong>Error / Fail</strong><br><small>#ba1a1a</small></div>
    </section>
    <section class="cockpit cockpit-preview">
      <p role="note">Exemplos ilustrativos com dados fictícios. Nada nesta página reflete o estado do sistema.</p>
      <p>Componentes React completos disponíveis em <code>showcase/cockpit-catalogue.tsx</code> e <code>@arkhe/design-system/cockpit</code>.</p>
    </section>
  </main>
</body>
</html>`;

const server = http.createServer((_req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html);
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`Catálogo @arkhe/design-system disponível em http://127.0.0.1:${PORT}`);
});
