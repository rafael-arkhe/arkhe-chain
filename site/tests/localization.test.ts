import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { test } from 'node:test';

const siteRoot = resolve(import.meta.dirname, '..');
const repoRoot = resolve(siteRoot, '..');
const appSource = readFileSync(resolve(siteRoot, 'src', 'App.tsx'), 'utf-8');
const heroVisualSource = readFileSync(
  resolve(siteRoot, 'src', 'components', 'HeroVisual.tsx'),
  'utf-8',
);
const siteCatalog = JSON.parse(
  readFileSync(resolve(repoRoot, 'packages', 'i18n-pt-br', 'catalogs', 'site.pt-br.json'), 'utf-8'),
) as Record<string, string>;

test('site/src/App.tsx does not call i18n.t() at module scope', () => {
  const siteContentStart = appSource.indexOf('function SiteContent(');
  assert.ok(siteContentStart > 0, 'Expected function SiteContent in site/src/App.tsx');

  const moduleScopeCode = appSource.slice(0, siteContentStart);
  assert.doesNotMatch(
    moduleScopeCode,
    /\bi18n\.t\s*\(/,
    'Module scope must not evaluate i18n.t(...); resolve translations inside SiteContent via useTranslations()',
  );
  assert.match(
    appSource.slice(siteContentStart),
    /const\s*\{\s*t\s*\}\s*=\s*i18n\.useTranslations\(\)/,
    'SiteContent must obtain t from i18n.useTranslations()',
  );
});

test('site/src/App.tsx renders localized gate status badges instead of raw GateStatus strings', () => {
  assert.doesNotMatch(
    appSource,
    /<Badge\b[^>]*>\s*\{row\.status\}\s*<\/Badge>/,
    'Badge must render localized status label, not raw English {row.status}',
  );
  assert.match(
    appSource,
    /GATE_STATUS_LABEL_KEYS\s*:\s*Record<GateStatus,\s*SiteCatalogKey>/,
    'GATE_STATUS_LABEL_KEYS must exhaustively map every GateStatus to a SiteCatalogKey',
  );

  for (const status of ['verified', 'logged', 'partial', 'pending', 'open', 'scaffold']) {
    const key = `gates.status.${status}`;
    assert.ok(
      typeof siteCatalog[key] === 'string' && siteCatalog[key].trim().length > 0,
      `Expected non-empty Portuguese label for ${key} in site.pt-br.json`,
    );
  }
});

test('site/src/components/HeroVisual.tsx contains no hardcoded English or Rust labels', () => {
  assert.match(heroVisualSource, /export interface HeroVisualProps/);
  assert.doesNotMatch(
    heroVisualSource,
    /ArkheNode::ingest/,
    'HeroVisual must not hardcode Rust symbol ArkheNode::ingest',
  );
  assert.doesNotMatch(
    heroVisualSource,
    /AKG:VERDICT:v1/,
    'HeroVisual must not hardcode domain tag AKG:VERDICT:v1',
  );
  assert.doesNotMatch(
    heroVisualSource,
    />\s*tip\s*</,
    'HeroVisual must not hardcode English SVG label "tip"',
  );
  assert.doesNotMatch(
    heroVisualSource,
    />\s*ingest\s*</,
    'HeroVisual must not hardcode English SVG label "ingest"',
  );

  for (const key of ['hero.visual.tip', 'hero.visual.ingest', 'hero.visual.pipeline']) {
    assert.ok(
      typeof siteCatalog[key] === 'string' && siteCatalog[key].trim().length > 0,
      `Expected non-empty Portuguese label for ${key} in site.pt-br.json`,
    );
  }
});
