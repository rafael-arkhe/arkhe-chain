import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { test } from 'node:test';

const siteRoot = resolve(import.meta.dirname, '..');
const indexHtml = readFileSync(resolve(siteRoot, 'index.html'), 'utf-8');
const indexCss = readFileSync(resolve(siteRoot, 'src', 'index.css'), 'utf-8');
const heroVisualTsx = readFileSync(resolve(siteRoot, 'src', 'components', 'HeroVisual.tsx'), 'utf-8');
const packageJson = readFileSync(resolve(siteRoot, 'package.json'), 'utf-8');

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

test('index.html, src/index.css, and components block external font CDNs and remote links/imports', () => {
  assert.doesNotMatch(indexHtml, /fonts\.googleapis\.com/i);
  assert.doesNotMatch(indexHtml, /fonts\.gstatic\.com/i);
  assert.doesNotMatch(indexHtml, /<link\b[^>]*\bhref\s*=\s*["']https?:\/\//i);

  assert.doesNotMatch(indexCss, /fonts\.googleapis\.com/i);
  assert.doesNotMatch(indexCss, /fonts\.gstatic\.com/i);
  assert.doesNotMatch(indexCss, /@import\s+(?:url\()?["']?https?:\/\//i);

  assert.doesNotMatch(indexCss, /\b(?:Syne|Instrument Sans|IBM Plex Mono|Geist)\b/);
  assert.doesNotMatch(heroVisualTsx, /\bIBM Plex Mono\b/);
  assert.doesNotMatch(packageJson, /@vercel\/analytics/i);
});

test('index.html declares strict offline Content-Security-Policy meta tag', () => {
  const metaMatch = indexHtml.match(
    /<meta\b[^>]*http-equiv=["']Content-Security-Policy["'][^>]*content="([^"]+)"[^>]*>/i
  );
  assert.ok(metaMatch, 'Expected <meta http-equiv="Content-Security-Policy"> in index.html');

  const csp = metaMatch[1];
  assert.doesNotMatch(csp, /fonts\.googleapis\.com|fonts\.gstatic\.com/i);

  const directives = parseCsp(csp);
  assert.deepEqual(directives.get('default-src'), ["'self'"]);
  assert.deepEqual(directives.get('font-src'), ["'none'"]);
  assert.deepEqual(directives.get('style-src'), ["'self'", "'unsafe-inline'"]);
  assert.deepEqual(directives.get('connect-src'), ["'self'"]);
});
