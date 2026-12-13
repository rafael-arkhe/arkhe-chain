import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

test('Arkhe Enterprise defines tailored error, not-found, and loading recovery boundaries', () => {
  for (const file of ['app/error.tsx', 'app/not-found.tsx', 'app/loading.tsx']) {
    assert.ok(existsSync(join(root, file)), `Missing ${file}`);
  }

  const errorSrc = readFileSync(join(root, 'app/error.tsx'), 'utf8');
  const notFoundSrc = readFileSync(join(root, 'app/not-found.tsx'), 'utf8');
  const loadingSrc = readFileSync(join(root, 'app/loading.tsx'), 'utf8');

  assert.match(errorSrc, /^'use client';/);
  assert.match(errorSrc, /onClick=\{reset\}/);
  assert.doesNotMatch(errorSrc, /error\.(message|stack|digest)/);

  for (const [label, src] of [
    ['error.tsx', errorSrc],
    ['not-found.tsx', notFoundSrc],
  ]) {
    assert.ok(src.includes("href: '/'") || src.includes('href="/"'), `${label} must link to /`);
    assert.ok(src.includes('/perfis'), `${label} must link to /perfis`);
    assert.ok(src.includes('/onboarding'), `${label} must link to /onboarding`);
    assert.equal(
      src.includes('ARKHE_PIX_RECEIPTS'),
      false,
      `${label} must not expose internal env var names`,
    );
  }

  assert.match(loadingSrc, /role="status"/);
  assert.match(loadingSrc, /aria-live="polite"/);
  assert.match(loadingSrc, /aria-busy="true"/);
  assert.match(loadingSrc, /className="spinner"/);
});
