import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { auditSeoOnPage, checkHtmlApp, checkNextApp } from '../scripts/check-seo-onpage.mjs';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const EXACT_SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;

const NEXT_APPS = [
  {
    name: 'arkhe-intra',
    dir: path.join(ROOT_DIR, 'apps', 'arkhe-intra'),
    subRoutes: [
      'app/documentos/page.tsx',
      'app/juridico/page.tsx',
      'app/login/page.tsx',
      'app/usf/layout.tsx',
      'app/verificar/page.tsx',
    ],
    requireAwaitHeaders: true,
  },
  {
    name: 'arkhe-govtech',
    dir: path.join(ROOT_DIR, 'apps', 'arkhe-govtech'),
    subRoutes: ['app/page.tsx'],
    requireAwaitHeaders: false,
  },
  {
    name: 'arkhe-enterprise',
    dir: path.join(ROOT_DIR, 'apps', 'arkhe-enterprise'),
    subRoutes: [
      'app/page.tsx',
      'app/onboarding/page.tsx',
      'app/perfis/layout.tsx',
      'app/recibos/page.tsx',
    ],
    requireAwaitHeaders: false,
  },
];

function assertHtmlSeoTags(html, label) {
  assert.match(
    html,
    /<link\b[^>]*\brel=["']canonical["'][^>]*\bhref=["'][^"']+["'][^>]*>/i,
    `${label}: tag <link rel="canonical"> ausente`,
  );
  assert.match(
    html,
    /<meta\b[^>]*\bproperty=["']og:title["'][^>]*\bcontent=["'][^"']+["'][^>]*>/i,
    `${label}: meta property="og:title" ausente`,
  );
  assert.match(
    html,
    /<meta\b[^>]*\bproperty=["']og:description["'][^>]*\bcontent=["'][^"']+["'][^>]*>/i,
    `${label}: meta property="og:description" ausente`,
  );
  assert.match(
    html,
    /<meta\b[^>]*\bproperty=["']og:type["'][^>]*\bcontent=["'][^"']+["'][^>]*>/i,
    `${label}: meta property="og:type" ausente`,
  );
  assert.match(
    html,
    /<meta\b[^>]*\bname=["']twitter:card["'][^>]*\bcontent=["'][^"']+["'][^>]*>/i,
    `${label}: meta name="twitter:card" ausente`,
  );
}

test('contrato .lighthouserc.json declara budgets estritos de CWV e SEO', () => {
  const lhciPath = path.join(ROOT_DIR, '.lighthouserc.json');
  assert.ok(existsSync(lhciPath), '.lighthouserc.json ausente na raiz');

  const config = JSON.parse(readFileSync(lhciPath, 'utf8'));
  const assertions = config?.ci?.assert?.assertions;
  assert.ok(assertions && typeof assertions === 'object', 'ci.assert.assertions ausente');

  const [lcpLevel, lcpOpts] = assertions['largest-contentful-paint'] ?? [];
  assert.equal(lcpLevel, 'error', 'largest-contentful-paint deve ser erro');
  assert.ok(lcpOpts?.maxNumericValue <= 2500, 'LCP deve ser <= 2500ms');

  const [clsLevel, clsOpts] = assertions['cumulative-layout-shift'] ?? [];
  assert.equal(clsLevel, 'error', 'cumulative-layout-shift deve ser erro');
  assert.ok(clsOpts?.maxNumericValue <= 0.1, 'CLS deve ser <= 0.1');

  const [fidLevel, fidOpts] = assertions['max-potential-fid'] ?? [];
  assert.equal(fidLevel, 'error', 'max-potential-fid deve ser erro');
  assert.ok(fidOpts?.maxNumericValue <= 200, 'max-potential-fid/INP deve ser <= 200ms');

  const [seoLevel, seoOpts] = assertions['categories:seo'] ?? [];
  assert.equal(seoLevel, 'error', 'categories:seo deve ser erro');
  assert.ok(seoOpts?.minScore >= 0.9, 'categories:seo deve ser >= 0.9');
});

function extractActiveYamlJobBlock(workflowYaml, jobName) {
  const escaped = jobName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const startMatch = workflowYaml.match(new RegExp(`^  ${escaped}:\\s*$`, 'm'));
  if (!startMatch || startMatch.index === undefined) return null;
  const afterStart = workflowYaml.slice(startMatch.index + startMatch[0].length);
  const nextJobMatch = afterStart.match(/\r?\n  [A-Za-z0-9_-]+:\s*(?:\r?\n|$)/);
  const rawBlock = nextJobMatch && nextJobMatch.index !== undefined
    ? afterStart.slice(0, nextJobMatch.index)
    : afterStart;
  return rawBlock
    .split(/\r?\n/)
    .filter((line) => !/^\s*#/.test(line))
    .join('\n');
}

test('contrato .lighthouserc.json cobre site e apps Next.js e esta acoplado ao package.json/Makefile/ci.yml', () => {
  const lhciPath = path.join(ROOT_DIR, '.lighthouserc.json');
  assert.ok(existsSync(lhciPath), '.lighthouserc.json ausente na raiz');

  const config = JSON.parse(readFileSync(lhciPath, 'utf8'));
  const urls = config?.ci?.collect?.url;
  assert.ok(Array.isArray(urls), 'ci.collect.url deve ser um array de URLs');
  assert.equal(
    config?.ci?.collect?.startServerCommand,
    undefined,
    '.lighthouserc.json não deve depender de startServerCommand único; a coleta hermética por alvo é orquestrada por scripts/run_lhci.mjs',
  );

  const requiredTargets = [
    { name: 'site', label: 'site/', url: 'http://127.0.0.1:4173/arkhe-chain/' },
    { name: 'arkhe-intra', label: 'arkhe-intra', url: 'http://127.0.0.1:3003/' },
    { name: 'arkhe-enterprise', label: 'arkhe-enterprise', url: 'http://127.0.0.1:3004/' },
    { name: 'arkhe-govtech', label: 'arkhe-govtech', url: 'http://127.0.0.1:3012/' },
    { name: 'melodic-lab', label: 'melodic-lab', url: 'http://127.0.0.1:3001/' },
    { name: 'preflight', label: 'preflight', url: 'http://127.0.0.1:3000/' },
  ];

  for (const target of requiredTargets) {
    assert.ok(
      urls.includes(target.url),
      `.lighthouserc.json deve cobrir ${target.label} (${target.url}) em ci.collect.url`,
    );
  }

  const pkgPath = path.join(ROOT_DIR, 'package.json');
  assert.ok(existsSync(pkgPath), 'package.json ausente na raiz');
  const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
  const scripts = pkg?.scripts ?? {};
  const devDeps = pkg?.devDependencies ?? {};

  const lhciVersion = devDeps['@lhci/cli'];
  assert.equal(
    typeof lhciVersion,
    'string',
    'package.json deve declarar "@lhci/cli" em devDependencies',
  );
  assert.match(
    lhciVersion.trim(),
    EXACT_SEMVER_RE,
    `package.json devDependencies["@lhci/cli"] deve estar pinado em versão exata (atual: ${lhciVersion})`,
  );

  assert.equal(
    scripts['test:seo'],
    'node --test tests/seo-metadata.test.mjs',
    'package.json deve declarar scripts["test:seo"] = "node --test tests/seo-metadata.test.mjs"',
  );

  assert.equal(
    typeof scripts['check:lhci'],
    'string',
    'package.json deve declarar script check:lhci',
  );
  assert.match(
    scripts['check:lhci'],
    /scripts\/run_lhci\.mjs/,
    'package.json scripts["check:lhci"] deve invocar runner hermético scripts/run_lhci.mjs',
  );
  assert.match(
    scripts['check:lhci'],
    /\.lighthouserc\.json/,
    'package.json scripts["check:lhci"] deve referenciar .lighthouserc.json',
  );

  const runnerPath = path.join(ROOT_DIR, 'scripts', 'run_lhci.mjs');
  assert.ok(existsSync(runnerPath), 'scripts/run_lhci.mjs ausente na raiz');

  const listTargets = spawnSync(process.execPath, [runnerPath, '--list-targets'], {
    cwd: ROOT_DIR,
    encoding: 'utf8',
  });
  assert.equal(
    listTargets.status,
    0,
    `scripts/run_lhci.mjs --list-targets falhou: ${listTargets.stderr || listTargets.stdout}`,
  );
  const declaredTargets = listTargets.stdout
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  for (const target of requiredTargets) {
    assert.ok(
      declaredTargets.includes(target.name),
      `scripts/run_lhci.mjs deve suportar --target=${target.name} (alvos retornados: ${declaredTargets.join(', ')})`,
    );
  }

  const invalidTarget = spawnSync(process.execPath, [runnerPath, '--target=alvo-inexistente'], {
    cwd: ROOT_DIR,
    encoding: 'utf8',
  });
  assert.notEqual(
    invalidTarget.status,
    0,
    'scripts/run_lhci.mjs deve falhar fechado quando --target é desconhecido',
  );
  const makefilePath = path.join(ROOT_DIR, 'Makefile');
  assert.ok(existsSync(makefilePath), 'Makefile ausente na raiz');
  const makefile = readFileSync(makefilePath, 'utf8');
  const validateBlockMatch = makefile.match(/^validate:[^\r\n]*\r?\n((?:\t[^\r\n]*(?:\r?\n|$))*)/m);
  assert.ok(validateBlockMatch, 'Makefile deve declarar alvo validate');
  assert.match(
    validateBlockMatch[1],
    /\btest:seo\b/,
    'Makefile alvo validate deve acoplar test:seo',
  );

  const ciWorkflowPath = path.join(ROOT_DIR, '.github', 'workflows', 'ci.yml');
  assert.ok(existsSync(ciWorkflowPath), '.github/workflows/ci.yml ausente');
  const ciWorkflow = readFileSync(ciWorkflowPath, 'utf8');
  const surfacesBody = extractActiveYamlJobBlock(ciWorkflow, 'surfaces-and-wasm');
  assert.ok(surfacesBody, 'Job `surfaces-and-wasm` não encontrado em .github/workflows/ci.yml');

  const buildAppsMatch = surfacesBody.match(/^[ \t]*-[ \t]+run:[ \t]+[^\r\n]*\bpnpm build:apps\b/m);
  const seoStepMatch = surfacesBody.match(/^[ \t]*-[ \t]+run:[ \t]+[^\r\n]*\bpnpm test:seo\b/m);
  const lhciStepMatch = surfacesBody.match(/^[ \t]*-[ \t]+run:[ \t]+[^\r\n]*\bpnpm check:lhci\b/m);

  assert.ok(
    buildAppsMatch,
    'Job `surfaces-and-wasm` em .github/workflows/ci.yml deve invocar `pnpm build:apps`',
  );
  assert.ok(
    seoStepMatch,
    'Job `surfaces-and-wasm` em .github/workflows/ci.yml deve invocar `pnpm test:seo`',
  );
  assert.ok(
    lhciStepMatch,
    'Job `surfaces-and-wasm` em .github/workflows/ci.yml deve invocar `pnpm check:lhci`',
  );
  assert.ok(
    lhciStepMatch.index > buildAppsMatch.index,
    'Passo `pnpm check:lhci` em .github/workflows/ci.yml deve rodar após `pnpm build:apps`',
  );

  const aggregatorBody = extractActiveYamlJobBlock(ciWorkflow, 'ci-evidence-gate');
  assert.ok(
    aggregatorBody,
    'Job agregador `ci-evidence-gate` não encontrado em .github/workflows/ci.yml',
  );
  assert.match(
    aggregatorBody,
    /^[ \t]*-[ \t]+surfaces-and-wasm\b/m,
    'Job agregador `ci-evidence-gate` em .github/workflows/ci.yml deve listar `surfaces-and-wasm` em `needs`',
  );
});

test('site/ declara robots.txt, sitemap.xml, canonical, OpenGraph e Twitter Cards', () => {
  const siteDir = path.join(ROOT_DIR, 'site');
  const robotsPath = path.join(siteDir, 'public', 'robots.txt');
  const sitemapPath = path.join(siteDir, 'public', 'sitemap.xml');
  const indexPath = path.join(siteDir, 'index.html');

  assert.ok(existsSync(robotsPath), 'site/public/robots.txt ausente');
  assert.ok(existsSync(sitemapPath), 'site/public/sitemap.xml ausente');

  const robots = readFileSync(robotsPath, 'utf8');
  assert.match(robots, /User-agent:/i, 'site/public/robots.txt deve declarar User-agent');
  assert.match(robots, /Sitemap:/i, 'site/public/robots.txt deve declarar Sitemap');

  const sitemap = readFileSync(sitemapPath, 'utf8');
  assert.match(sitemap, /<urlset\b/i, 'site/public/sitemap.xml deve declarar <urlset>');
  assert.match(sitemap, /<loc>https?:\/\/[^<]+<\/loc>/i, 'site/public/sitemap.xml deve declarar <loc>');

  const indexHtml = readFileSync(indexPath, 'utf8');
  assertHtmlSeoTags(indexHtml, 'site/index.html');

  const distIndexPath = path.join(siteDir, 'dist', 'index.html');
  if (existsSync(distIndexPath)) {
    assertHtmlSeoTags(readFileSync(distIndexPath, 'utf8'), 'site/dist/index.html');
    assert.ok(existsSync(path.join(siteDir, 'dist', 'robots.txt')), 'site/dist/robots.txt ausente');
    assert.ok(existsSync(path.join(siteDir, 'dist', 'sitemap.xml')), 'site/dist/sitemap.xml ausente');
  }
});

test('apps/melodic-lab declara robots.txt, sitemap.xml, canonical, OpenGraph e Twitter Cards', () => {
  const melodicDir = path.join(ROOT_DIR, 'apps', 'melodic-lab');
  const robotsPath = path.join(melodicDir, 'public', 'robots.txt');
  const sitemapPath = path.join(melodicDir, 'public', 'sitemap.xml');
  const indexPath = path.join(melodicDir, 'src', 'index.html');

  assert.ok(existsSync(robotsPath), 'apps/melodic-lab/public/robots.txt ausente');
  assert.ok(existsSync(sitemapPath), 'apps/melodic-lab/public/sitemap.xml ausente');

  const robots = readFileSync(robotsPath, 'utf8');
  assert.match(robots, /User-agent:/i, 'apps/melodic-lab/public/robots.txt deve declarar User-agent');
  assert.match(robots, /^\s*Sitemap:\s*https?:\/\/\S+/im, 'apps/melodic-lab/public/robots.txt deve declarar Sitemap');

  const sitemap = readFileSync(sitemapPath, 'utf8');
  assert.match(sitemap, /<urlset\b/i, 'apps/melodic-lab/public/sitemap.xml deve declarar <urlset>');
  assert.match(sitemap, /<loc>https?:\/\/[^<]+<\/loc>/i, 'apps/melodic-lab/public/sitemap.xml deve declarar <loc>');

  const indexHtml = readFileSync(indexPath, 'utf8');
  assertHtmlSeoTags(indexHtml, 'apps/melodic-lab/src/index.html');

  const distBrowserDir = path.join(melodicDir, 'dist', 'app', 'browser');
  const distIndexPath = path.join(distBrowserDir, 'index.html');
  if (existsSync(distIndexPath)) {
    assertHtmlSeoTags(readFileSync(distIndexPath, 'utf8'), 'apps/melodic-lab/dist/app/browser/index.html');
    assert.ok(existsSync(path.join(distBrowserDir, 'robots.txt')), 'apps/melodic-lab/dist/app/browser/robots.txt ausente');
    assert.ok(existsSync(path.join(distBrowserDir, 'sitemap.xml')), 'apps/melodic-lab/dist/app/browser/sitemap.xml ausente');
  }
});

test('apps/preflight declara robots.txt, sitemap.xml, canonical, OpenGraph e Twitter Cards', () => {
  const preflightDir = path.join(ROOT_DIR, 'apps', 'preflight');
  const robotsPath = path.join(preflightDir, 'public', 'robots.txt');
  const sitemapPath = path.join(preflightDir, 'public', 'sitemap.xml');
  const indexPath = path.join(preflightDir, 'src', 'index.html');

  assert.ok(existsSync(robotsPath), 'apps/preflight/public/robots.txt ausente');
  assert.ok(existsSync(sitemapPath), 'apps/preflight/public/sitemap.xml ausente');

  const robots = readFileSync(robotsPath, 'utf8');
  assert.match(robots, /User-agent:/i, 'apps/preflight/public/robots.txt deve declarar User-agent');
  assert.match(robots, /^\s*Sitemap:\s*https?:\/\/\S+/im, 'apps/preflight/public/robots.txt deve declarar Sitemap');

  const sitemap = readFileSync(sitemapPath, 'utf8');
  assert.match(sitemap, /<urlset\b/i, 'apps/preflight/public/sitemap.xml deve declarar <urlset>');
  assert.match(sitemap, /<loc>https?:\/\/[^<]+<\/loc>/i, 'apps/preflight/public/sitemap.xml deve declarar <loc>');

  const indexHtml = readFileSync(indexPath, 'utf8');
  assertHtmlSeoTags(indexHtml, 'apps/preflight/src/index.html');

  const distBrowserDir = path.join(preflightDir, 'dist', 'app', 'browser');
  const distIndexPath = path.join(distBrowserDir, 'index.html');
  if (existsSync(distIndexPath)) {
    assertHtmlSeoTags(readFileSync(distIndexPath, 'utf8'), 'apps/preflight/dist/app/browser/index.html');
    assert.ok(existsSync(path.join(distBrowserDir, 'robots.txt')), 'apps/preflight/dist/app/browser/robots.txt ausente');
    assert.ok(existsSync(path.join(distBrowserDir, 'sitemap.xml')), 'apps/preflight/dist/app/browser/sitemap.xml ausente');
  }
});

for (const app of NEXT_APPS) {
  test(`${app.name}: declara robots.ts, sitemap.ts, metadataBase/OG/canonical e metadata por rota`, () => {
    const robotsPath = path.join(app.dir, 'app', 'robots.ts');
    const sitemapPath = path.join(app.dir, 'app', 'sitemap.ts');
    const layoutPath = path.join(app.dir, 'app', 'layout.tsx');

    assert.ok(existsSync(robotsPath), `${app.name}: app/robots.ts ausente`);
    assert.ok(existsSync(sitemapPath), `${app.name}: app/sitemap.ts ausente`);

    const robotsSrc = readFileSync(robotsPath, 'utf8');
    assert.match(robotsSrc, /export default function robots/, `${app.name}: app/robots.ts deve exportar default function robots`);
    assert.match(robotsSrc, /sitemap\s*:/, `${app.name}: app/robots.ts deve declarar sitemap`);

    const sitemapSrc = readFileSync(sitemapPath, 'utf8');
    assert.match(sitemapSrc, /export default function sitemap/, `${app.name}: app/sitemap.ts deve exportar default function sitemap`);

    const layoutSrc = readFileSync(layoutPath, 'utf8');
    assert.match(layoutSrc, /\bmetadataBase\s*:/, `${app.name}: app/layout.tsx deve declarar metadataBase`);
    assert.match(layoutSrc, /\bcanonical\s*:/, `${app.name}: app/layout.tsx deve declarar alternates.canonical`);
    assert.match(layoutSrc, /\bopenGraph\s*:/, `${app.name}: app/layout.tsx deve declarar openGraph`);
    assert.match(layoutSrc, /\btwitter\s*:/, `${app.name}: app/layout.tsx deve declarar twitter`);

    if (app.requireAwaitHeaders) {
      assert.match(
        layoutSrc,
        /\bawait\s+headers\s*\(\s*\)/,
        `${app.name}: app/layout.tsx deve preservar await headers() para CSP nonce`,
      );
    }

    for (const relRoute of app.subRoutes) {
      const routePath = path.join(app.dir, relRoute);
      assert.ok(existsSync(routePath), `${app.name}: rota ${relRoute} ausente`);
      const routeSrc = readFileSync(routePath, 'utf8');
      assert.match(
        routeSrc,
        /export\s+const\s+metadata\b/,
        `${app.name}: ${relRoute} deve exportar metadata`,
      );
    }
  });
}

test('scripts/check-seo-onpage.mjs aprova todos os 6 apps web do repositório (CLI e API)', () => {
  const result = auditSeoOnPage(ROOT_DIR);
  assert.equal(result.appsChecked, 6, 'Deve auditar exatamente 6 apps web');
  assert.deepEqual(
    result.violations,
    [],
    `Violações de SEO on-page detectadas: ${JSON.stringify(result.violations, null, 2)}`,
  );
  assert.equal(result.ok, true);

  const cli = spawnSync(process.execPath, [path.join(ROOT_DIR, 'scripts', 'check-seo-onpage.mjs')], {
    cwd: ROOT_DIR,
    encoding: 'utf8',
  });
  assert.equal(
    cli.status,
    0,
    `scripts/check-seo-onpage.mjs falhou via CLI: ${cli.stderr || cli.stdout}`,
  );
});

test('scripts/check-seo-onpage.mjs falha fechado em título > 60 chars, JSON-LD ausente e rota de sitemap sem metadata', () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'seo-onpage-neg-'));
  try {
    // 1) App HTML com título > 60 chars e sem JSON-LD
    const htmlDir = path.join(tmpDir, 'html-app');
    mkdirSync(path.join(htmlDir, 'public'), { recursive: true });
    writeFileSync(
      path.join(htmlDir, 'index.html'),
      `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${'A'.repeat(75)}</title><meta name="description" content="Descrição válida com tamanho suficiente para SEO on-page."><link rel="canonical" href="https://example.arkhe.chain/"><meta property="og:title" content="T"><meta property="og:description" content="D"><meta property="og:type" content="website"><meta name="twitter:card" content="summary"></head><body></body></html>`,
      'utf8',
    );
    writeFileSync(
      path.join(htmlDir, 'public', 'robots.txt'),
      'User-agent: *\nSitemap: https://example.arkhe.chain/sitemap.xml\n',
      'utf8',
    );
    writeFileSync(
      path.join(htmlDir, 'public', 'sitemap.xml'),
      '<urlset><url><loc>https://example.arkhe.chain/</loc></url></urlset>\n',
      'utf8',
    );
    const htmlRes = checkHtmlApp({
      name: 'synthetic-html',
      indexHtmlPath: path.join(htmlDir, 'index.html'),
      robotsPath: path.join(htmlDir, 'public', 'robots.txt'),
      sitemapPath: path.join(htmlDir, 'public', 'sitemap.xml'),
      rootDir: tmpDir,
    });
    assert.equal(htmlRes.ok, false);
    assert.ok(htmlRes.violations.some((v) => v.code === 'SEO_TITLE_TOO_LONG'));
    assert.ok(htmlRes.violations.some((v) => v.code === 'SEO_MISSING_JSONLD'));

    // 2) App Next.js com rota no sitemap sem metadata e sem StaticJsonLd
    const nextDir = path.join(tmpDir, 'next-app');
    mkdirSync(path.join(nextDir, 'app', 'sem-meta'), { recursive: true });
    writeFileSync(
      path.join(nextDir, 'app', 'layout.tsx'),
      `export const metadata = { metadataBase: new URL('https://x.arkhe.chain'), title: { default: 'App', template: '%s | App' }, description: 'Descrição válida com mais de trinta caracteres para SEO.', alternates: { canonical: '/' }, openGraph: {}, twitter: {} };\nexport default function L({ children }) { return <html lang="pt-BR"><body>{children}</body></html>; }\n`,
      'utf8',
    );
    writeFileSync(path.join(nextDir, 'app', 'robots.ts'), 'export default function robots() { return {}; }\n', 'utf8');
    writeFileSync(
      path.join(nextDir, 'app', 'sitemap.ts'),
      'export default function sitemap() { return [{ url: `${BASE_URL}/sem-meta` }]; }\n',
      'utf8',
    );
    writeFileSync(
      path.join(nextDir, 'app', 'sem-meta', 'page.tsx'),
      "'use client';\nexport default function P() { return <main />; }\n",
      'utf8',
    );
    const nextRes = checkNextApp({ name: 'synthetic-next', appDir: nextDir, rootDir: tmpDir });
    assert.equal(nextRes.ok, false);
    assert.ok(nextRes.violations.some((v) => v.code === 'SEO_MISSING_STATIC_JSONLD'));
    assert.ok(nextRes.violations.some((v) => v.code === 'SEO_SITEMAP_ROUTE_MISSING_METADATA'));
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
