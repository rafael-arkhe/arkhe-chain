import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { test } from 'node:test';

const siteRoot = resolve(import.meta.dirname, '..');
const indexHtml = readFileSync(resolve(siteRoot, 'index.html'), 'utf-8');
const indexCss = readFileSync(resolve(siteRoot, 'src', 'index.css'), 'utf-8');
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
