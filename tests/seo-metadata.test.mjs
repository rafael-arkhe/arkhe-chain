import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const NEXT_APPS = [
  {
    name: 'arkhe-intra',
    dir: path.join(ROOT_DIR, 'apps', 'arkhe-intra'),
    subRoutes: [
      'app/documentos/page.tsx',
      'app/juridico/page.tsx',
      'app/login/page.tsx',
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

test('package.json e Makefile (validate) acoplam node --test tests/seo-metadata.test.mjs', () => {
  const pkgPath = path.join(ROOT_DIR, 'package.json');
  const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
  const scripts = pkg?.scripts ?? {};

  assert.equal(
    scripts['test:seo'],
    'node --test tests/seo-metadata.test.mjs',
    'package.json deve declarar scripts["test:seo"] = "node --test tests/seo-metadata.test.mjs"',
  );

  const makefilePath = path.join(ROOT_DIR, 'Makefile');
  const makefile = readFileSync(makefilePath, 'utf8');
  const validateMatch = makefile.match(/^validate:[^\r\n]*\r?\n((?:\t[^\r\n]*(?:\r?\n|$))*)/m);
  assert.ok(validateMatch, 'Makefile deve declarar alvo validate');
  assert.match(
    validateMatch[1],
    /\bnode --test tests\/seo-metadata\.test\.mjs\b/,
    'Makefile alvo validate deve executar node --test tests/seo-metadata.test.mjs',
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
