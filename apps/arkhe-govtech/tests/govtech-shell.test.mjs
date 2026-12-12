import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

test('standalone GovTech shell uses shared design system topbar and preserves offline verifier', () => {
  const layout = readFileSync(resolve(root, 'app/layout.tsx'), 'utf8');
  const shell = readFileSync(resolve(root, 'components/govtech-shell.tsx'), 'utf8');
  const nextConfig = readFileSync(resolve(root, 'next.config.mjs'), 'utf8');

  assert.match(layout, /<html lang="pt-BR">/);
  assert.match(layout, /@arkhe\/design-system\/styles\/tokens\.css/);
  assert.match(layout, /@arkhe\/design-system\/styles\/base\.css/);
  assert.match(layout, /@arkhe\/design-system\/styles\/govtech\.css/);
  assert.match(shell, /ArkheTopbar/);
  assert.match(shell, /currentSurface="govtech"/);
  assert.doesNotMatch(shell, /gov-account-bar/);
  assert.doesNotMatch(shell, /\/cockpit/);
  assert.ok(existsSync(resolve(root, 'public/govtech/offline.html')), 'offline verifier HTML must exist');
  assert.ok(existsSync(resolve(root, 'public/govtech/verify.mjs')), 'offline verifier script must exist');
  assert.match(nextConfig, /connect-src 'none'/);
});
