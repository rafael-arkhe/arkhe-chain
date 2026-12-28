import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { test } from 'node:test';
import { verifyOfflinePolicy } from '@arkhe/offline-web-policy';

const siteRoot = resolve(import.meta.dirname, '..');
const indexHtml = readFileSync(resolve(siteRoot, 'index.html'), 'utf-8');
const indexCss = readFileSync(resolve(siteRoot, 'src', 'index.css'), 'utf-8');
const viteConfig = readFileSync(resolve(siteRoot, 'vite.config.ts'), 'utf-8');
const sitemapXml = readFileSync(resolve(siteRoot, 'public', 'sitemap.xml'), 'utf-8');
const robotsTxt = readFileSync(resolve(siteRoot, 'public', 'robots.txt'), 'utf-8');
const packageJson = JSON.parse(readFileSync(resolve(siteRoot, 'package.json'), 'utf-8')) as {
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
};

function parseCsp(header: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const part of header.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const [name, ...values] = trimmed.split(/\s+/);
    directives.set(name.toLowerCase(), values);
  }
  return directives;
}

function extractMetaCsp(html: string): string | null {
  const metaTags = html.match(/<meta\b[^>]*>/gi) ?? [];
  for (const tag of metaTags) {
    if (/http-equiv\s*=\s*["']Content-Security-Policy["']/i.test(tag)) {
      const contentMatch = tag.match(/\bcontent\s*=\s*(?:"([^"]+)"|'([^']+)')/i);
      const value = contentMatch?.[1] ?? contentMatch?.[2];
      if (value) {
        return value;
      }
    }
  }
  return null;
}

test('site/index.html and site/src/index.css block external font CDNs and bundle local fonts', () => {
  assert.doesNotMatch(indexHtml, /fonts\.googleapis\.com/i);
  assert.doesNotMatch(indexHtml, /fonts\.gstatic\.com/i);
  const nonCanonicalLinkTags = (indexHtml.match(/<link\b[^>]*>/gi) ?? []).filter(
    (tag) => !/\brel\s*=\s*["']canonical["']/i.test(tag),
  );
  for (const tag of nonCanonicalLinkTags) {
    assert.doesNotMatch(tag, /\bhref\s*=\s*["']https?:\/\//i);
  }

  assert.doesNotMatch(indexCss, /fonts\.googleapis\.com/i);
  assert.doesNotMatch(indexCss, /fonts\.gstatic\.com/i);

  const tailwindImportIndex = indexCss.search(/@import\s+['"]tailwindcss['"];/);
  assert.ok(tailwindImportIndex > 0, 'Expected local font imports before @import "tailwindcss"');

  for (const pkg of [
    '@fontsource-variable/instrument-sans',
    '@fontsource-variable/syne',
    '@fontsource/ibm-plex-mono',
  ]) {
    assert.ok(packageJson.dependencies?.[pkg], `Expected ${pkg} in site/package.json dependencies`);
    const importIndex = indexCss.indexOf(pkg);
    assert.ok(importIndex >= 0, `Expected ${pkg} to be imported in site/src/index.css`);
    assert.ok(
      importIndex < tailwindImportIndex,
      `Expected ${pkg} to be imported before @import 'tailwindcss'`,
    );
  }

  assert.equal(packageJson.dependencies?.['@vercel/analytics'], undefined);
  assert.equal(packageJson.devDependencies?.['@vercel/analytics'], undefined);
});

test('site/index.html declares a strict offline Content-Security-Policy meta tag', () => {
  const csp = extractMetaCsp(indexHtml);
  assert.ok(csp, 'Expected <meta http-equiv="Content-Security-Policy"> in site/index.html');
  assert.doesNotMatch(csp, /fonts\.googleapis\.com|fonts\.gstatic\.com|vercel/i);

  const directives = parseCsp(csp);
  assert.deepEqual(directives.get('default-src'), ["'self'"]);
  assert.deepEqual(directives.get('script-src'), ["'self'"]);
  assert.deepEqual(directives.get('script-src-attr'), ["'none'"]);
  assert.deepEqual(directives.get('font-src'), ["'self'"]);
  assert.deepEqual(directives.get('style-src'), ["'self'", "'unsafe-inline'"]);
  assert.deepEqual(directives.get('img-src'), ["'self'", 'data:']);
  assert.deepEqual(directives.get('connect-src'), ["'self'"]);
  assert.deepEqual(directives.get('base-uri'), ["'none'"]);
  assert.deepEqual(directives.get('object-src'), ["'none'"]);
});

test('site/ canonical, og:url, sitemap.xml and robots.txt align with Vite base and declare descriptive title', () => {
  const baseMatch = viteConfig.match(/\bbase\s*:\s*['"]([^'"]+)['"]/);
  assert.ok(baseMatch, 'Expected base property in site/vite.config.ts');
  const configuredBase = baseMatch[1];

  const canonicalMatch = indexHtml.match(
    /<link\b[^>]*rel=["']canonical["'][^>]*href=["']([^"']+)["'][^>]*>/i,
  );
  assert.ok(canonicalMatch, 'Expected <link rel="canonical"> in site/index.html');
  const canonicalUrl = new URL(canonicalMatch[1]);
  assert.equal(
    canonicalUrl.pathname,
    configuredBase,
    `canonical pathname (${canonicalUrl.pathname}) must match Vite base (${configuredBase})`,
  );

  const ogUrlMatch = indexHtml.match(
    /<meta\b[^>]*property=["']og:url["'][^>]*content=["']([^"']+)["'][^>]*>/i,
  );
  assert.ok(ogUrlMatch, 'Expected <meta property="og:url"> in site/index.html');
  assert.equal(ogUrlMatch[1], canonicalMatch[1], 'og:url must match canonical URL');

  const locMatch = sitemapXml.match(/<loc>([^<]+)<\/loc>/i);
  assert.ok(locMatch, 'Expected <loc> entry in site/public/sitemap.xml');
  const sitemapLocUrl = new URL(locMatch[1].trim());
  assert.equal(
    sitemapLocUrl.href,
    canonicalUrl.href,
    `sitemap.xml <loc> (${sitemapLocUrl.href}) must match canonical (${canonicalUrl.href})`,
  );
  assert.equal(
    sitemapLocUrl.pathname,
    configuredBase,
    `sitemap.xml pathname (${sitemapLocUrl.pathname}) must match Vite base (${configuredBase})`,
  );

  const robotsSitemapMatch = robotsTxt.match(/^Sitemap:\s*(\S+)$/im);
  assert.ok(robotsSitemapMatch, 'Expected Sitemap directive in site/public/robots.txt');
  const robotsSitemapUrl = new URL(robotsSitemapMatch[1]);
  assert.equal(
    robotsSitemapUrl.pathname,
    `${configuredBase}sitemap.xml`,
    `robots.txt Sitemap pathname (${robotsSitemapUrl.pathname}) must match ${configuredBase}sitemap.xml`,
  );

  const titleMatch = indexHtml.match(/<title>([^<]+)<\/title>/i);
  assert.ok(titleMatch, 'Expected <title> in site/index.html');
  assert.ok(
    titleMatch[1].trim().length > 'arkhe-chain'.length && titleMatch[1].includes('arkhe-chain'),
    'Expected descriptive <title> in site/index.html',
  );

  // Verification tokens must never be hardcoded in site/index.html
  assert.doesNotMatch(indexHtml, /google-site-verification/i);
  assert.doesNotMatch(indexHtml, /msvalidate\.01/i);
});

test('site/ build pre-renders semantic SSR HTML into dist/index.html and passes offline policy', () => {
  const npmCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  execFileSync(npmCmd, ['run', 'build'], {
    cwd: siteRoot,
    stdio: 'pipe',
    env: {
      ...process.env,
      VITE_GOOGLE_SITE_VERIFICATION: 'gsc-test-token-smoke',
      VITE_BING_SITE_VERIFICATION: 'bing-test-token-smoke',
    },
  });

  const distIndexPath = resolve(siteRoot, 'dist', 'index.html');
  assert.equal(existsSync(distIndexPath), true, 'Expected site/dist/index.html after build');

  const distHtml = readFileSync(distIndexPath, 'utf-8');
  assert.doesNotMatch(
    distHtml,
    /<div\s+id=["']root["']\s*><\/div>/i,
    'site/dist/index.html must not contain an empty <div id="root"></div> placeholder',
  );
  assert.match(
    distHtml,
    /<h1\b[^>]*>[\s\S]+?<\/h1>/i,
    'dist/index.html must contain pre-rendered <h1>',
  );
  assert.match(
    distHtml,
    /id=["']gates-heading["']/i,
    'dist/index.html must contain pre-rendered gates section (#gates-heading)',
  );
  assert.match(
    distHtml,
    /<a\b[^>]*href=["']https:\/\/github\.com\/rafael-arkhe\/arkhe-chain["']/i,
    'dist/index.html must contain pre-rendered semantic links',
  );
  assert.match(
    distHtml,
    /<meta\s+name=["']google-site-verification["']\s+content=["']gsc-test-token-smoke["']/i,
    'dist/index.html must emit google-site-verification meta tag when configured via env',
  );
  assert.match(
    distHtml,
    /<meta\s+name=["']msvalidate\.01["']\s+content=["']bing-test-token-smoke["']/i,
    'dist/index.html must emit msvalidate.01 meta tag when configured via env',
  );

  const policyReport = verifyOfflinePolicy({
    rootDir: siteRoot,
    cspSource: 'index.html',
  });
  assert.equal(
    policyReport.ok,
    true,
    `Offline policy check failed: ${JSON.stringify(policyReport.violations)}`,
  );
  assert.equal(policyReport.violations.length, 0);
});
