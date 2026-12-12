import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

function collectTsx(dir) {
  const files = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) files.push(...collectTsx(full));
    else if (full.endsWith('.tsx')) files.push(full);
  }
  return files;
}

test('UI surfaces: shared design system, isolated surfaces, redirects, and offline CSP', () => {
  const tsxFiles = [...collectTsx(join(root, 'app')), ...collectTsx(join(root, 'components'))];
  for (const file of tsxFiles) {
    const text = readFileSync(file, 'utf8');
    assert.equal(
      /className="[^"]*(?:^|\s)card(?:\s|")/.test(text),
      false,
      `orphan .card class found in ${file}; Intra uses .panel`,
    );
  }

  const devPage = readFileSync(join(root, 'app/desenvolvimento/page.tsx'), 'utf8');
  assert.match(devPage, /governancePem/);
  assert.match(devPage, /reviewerPem/);
  assert.equal(/\bconst \[pem,/.test(devPage), false, 'PEM state must be isolated per role');

  const layout = readFileSync(join(root, 'app/layout.tsx'), 'utf8');
  assert.match(layout, /@arkhe\/design-system\/styles\/tokens\.css/);
  assert.match(layout, /@arkhe\/design-system\/styles\/base\.css/);
  assert.doesNotMatch(layout, /cockpit\.css/);

  const shell = readFileSync(join(root, 'components/shell.tsx'), 'utf8');
  for (const route of ['/desenvolvimento', '/bancada', '/avaliacoes']) {
    assert.ok(shell.includes(`'${route}'`), `Shell navigation missing ${route}`);
  }
  assert.match(shell, /AppLauncher/);
  assert.match(shell, /Escape/);
  assert.equal(shell.includes("'/cockpit'"), false, 'Cockpit showcase must not be in Core nav');
  assert.equal(shell.includes("'/enterprise'"), false, 'Enterprise moved to standalone app');
  assert.equal(shell.includes("'/govtech'"), false, 'GovTech moved to standalone app');
  assert.equal(shell.includes('gov-account-bar'), false, 'Legacy GovTech bypass must be removed');

  assert.equal(existsSync(join(root, 'app/cockpit')), false, '/cockpit route must be removed from Core');
  assert.equal(existsSync(join(root, 'app/enterprise')), false, '/enterprise route must be removed from Core');
  assert.equal(existsSync(join(root, 'app/govtech')), false, '/govtech route must be removed from Core');

  const nextConfig = readFileSync(join(root, 'next.config.mjs'), 'utf8');
  assert.match(nextConfig, /source:\s*'\/enterprise'/);
  assert.match(nextConfig, /source:\s*'\/govtech'/);

  const benchResult = readFileSync(join(root, 'components/bench-result.tsx'), 'utf8');
  assert.equal(benchResult.includes("'pass'"), false, 'Bancada must not define a pass tone');

  const offlineGov = readFileSync(join(root, 'public/govtech/offline.html'), 'utf8');
  assert.ok(offlineGov.includes("connect-src 'none'"));
  assert.ok(offlineGov.includes('focus-visible'));
});
