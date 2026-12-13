import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

test('Arkhe Enterprise uses a single @arkhe/design-system light-mode topbar with no nested .ent-header or /cockpit', () => {
  const layout = readFileSync(join(root, 'app/layout.tsx'), 'utf8');
  assert.ok(layout.includes('@arkhe/design-system/styles/tokens.css'));
  assert.ok(layout.includes('@arkhe/design-system/styles/base.css'));
  assert.ok(layout.includes('@arkhe/design-system/styles/enterprise.css'));
  assert.ok(layout.includes('lang="pt-BR"'));

  const ctx = readFileSync(join(root, 'components/enterprise-context.tsx'), 'utf8');
  assert.ok(ctx.includes('ArkheTopbar'), 'Enterprise shell must use shared ArkheTopbar');
  assert.equal(ctx.includes('className="ent-header"'), false, 'Nested .ent-header must be removed');
  assert.equal(existsSync(join(root, 'app/cockpit')), false, 'Production app must not ship /cockpit');
});

test('Arkhe Enterprise ships App Router error, not-found, and loading boundaries wired to @arkhe/design-system', () => {
  const errorFile = readFileSync(join(root, 'app/error.tsx'), 'utf8');
  const notFoundFile = readFileSync(join(root, 'app/not-found.tsx'), 'utf8');
  const loadingFile = readFileSync(join(root, 'app/loading.tsx'), 'utf8');

  assert.match(errorFile, /'use client'/);
  assert.match(errorFile, /ArkheErrorView/);
  assert.match(errorFile, /onRetry=\{reset\}/);
  assert.match(notFoundFile, /ArkheNotFoundView/);
  assert.match(notFoundFile, /homeHref="\/"/);
  assert.match(loadingFile, /ArkheLoadingSkeleton/);
});
