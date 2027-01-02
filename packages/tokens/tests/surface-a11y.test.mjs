import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveVendoredUiTarball } from '../../../scripts/verify_arkhe_ui_tarball.mjs';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const repoRoot = dirname(dirname(root));
const uiTarball = resolveVendoredUiTarball(repoRoot);

function readFromTarball(memberPath) {
  return execFileSync('tar', ['-xOzf', uiTarball, memberPath], { encoding: 'utf8' });
}

test('vendored @arkhe/ui tokens and stylesheets replace #f0f5ff with --arkhe-accent-tint, adopt dual-ring focus, and enforce --arkhe-outline borders', () => {
  const uiTokens = readFromTarball('package/dist/tokens.css');
  assert.match(uiTokens, /@import\s+["']@arkhe\/tokens\/tokens\.css["'];/);

  const canonicalTokens = readFileSync(join(root, 'dist', 'tokens.css'), 'utf8');
  assert.match(canonicalTokens, /--palette-tint-blue-dark:\s*#162442;/);
  assert.match(canonicalTokens, /--palette-tint-blue-light:\s*#eff4ff;/);
  assert.match(canonicalTokens, /--accent-tint-bg:\s*var\(--palette-tint-blue-dark\);/);
  assert.match(canonicalTokens, /--accent-tint-bg:\s*var\(--palette-tint-blue-light\);/);
  assert.match(canonicalTokens, /--arkhe-accent-tint:\s*var\(--accent-tint-bg\);/);

  const baseCss = readFromTarball('package/dist/styles/base.css');
  const enterpriseCss = readFromTarball('package/dist/styles/enterprise.css');
  const govtechCss = readFromTarball('package/dist/styles/govtech.css');

  for (const [name, css] of [
    ['base.css', baseCss],
    ['enterprise.css', enterpriseCss],
    ['govtech.css', govtechCss],
  ]) {
    assert.equal(css.includes('#f0f5ff'), false, `${name} must not hardcode #f0f5ff`);
    assert.ok(css.includes('var(--arkhe-accent-tint)'), `${name} must use var(--arkhe-accent-tint)`);
    assert.equal(
      /outline:\s*3px solid #7c3aed/.test(css),
      false,
      `${name} must not use single-color #7c3aed focus outlines`,
    );
  }

  assert.match(
    baseCss,
    /summary:focus-visible\s*\{[^}]*outline:\s*3px solid var\(--arkhe-focus-ring\);[^}]*box-shadow:\s*0 0 0 2px var\(--arkhe-focus-halo\);/,
  );
  assert.match(
    baseCss,
    /\.global-search:focus-within,\s*\.filter:focus-within\s*\{[^}]*outline:\s*3px solid var\(--arkhe-focus-ring\);[^}]*box-shadow:\s*0 0 0 2px var\(--arkhe-focus-halo\);/,
  );
  assert.match(baseCss, /\.button\.secondary\s*\{[^}]*border-color:\s*var\(--arkhe-outline\);/);

  assert.match(enterpriseCss, /\.ent-button\.secondary\s*\{[^}]*border-color:\s*var\(--arkhe-outline\);/);

  assert.match(govtechCss, /\.gov-secondary\s*\{[^}]*border:\s*1px solid var\(--arkhe-outline\);/);
  assert.match(govtechCss, /\.gov-icon\s*\{[^}]*border:\s*1px solid var\(--arkhe-outline\);/);
  assert.match(govtechCss, /\.gov-copy-btn\s*\{[^}]*border:\s*1px solid var\(--arkhe-outline\);/);
  assert.match(
    govtechCss,
    /\.gov-filters\s*>\s*label:focus-within\s*\{[^}]*outline:\s*3px solid var\(--arkhe-focus-ring\);[^}]*box-shadow:\s*0 0 0 2px var\(--arkhe-focus-halo\);/,
  );

  const billingCss = readFileSync(join(repoRoot, 'apps/arkhe-intra/app/billing.css'), 'utf8');
  assert.equal(billingCss.includes('#7c3aed'), false, 'billing.css must not hardcode #7c3aed');
  assert.ok(billingCss.includes('box-shadow: 0 0 0 2px var(--arkhe-focus-halo);'));
});

test('vendored @arkhe/ui components expose valid AppLauncher group ARIA, persistent hidden TabPanel, and sr-only LayerStack lock label', () => {
  const entries = execFileSync('tar', ['-tzf', uiTarball], { encoding: 'utf8' })
    .split(/\r?\n/)
    .map((e) => e.trim())
    .filter(Boolean);
  const shellChunk = entries.find((e) => /^package\/dist\/shell-[^/]+\.js$/.test(e));
  const primitivesChunk = entries.find((e) => /^package\/dist\/primitives-[^/]+\.js$/.test(e));
  assert.ok(shellChunk, 'vendored @arkhe/ui must include shell bundle');
  assert.ok(primitivesChunk, 'vendored @arkhe/ui must include primitives bundle');

  const shellJs = readFromTarball(shellChunk);
  assert.match(shellJs, /role:\s*"presentation"/, 'AppLauncher heading must use role="presentation"');
  assert.match(shellJs, /role:\s*"group",\s*"aria-labelledby":/, 'AppLauncher items must be wrapped in role="group" with aria-labelledby');

  const primitivesJs = readFromTarball(primitivesChunk);
  assert.match(primitivesJs, /keepMounted:\s*\w+\s*=\s*!0/, 'TabPanel must default keepMounted to true so aria-controls always resolves');

  const cockpitJs = readFromTarball('package/dist/cockpit.js');
  assert.equal(
    cockpitJs.includes('"aria-label": "Camada com autoridade"'),
    false,
    'LayerStack Lock SVG must not rely on aria-label on SVG',
  );
  assert.match(cockpitJs, /"aria-hidden":\s*"true"/, 'LayerStack Lock SVG must be marked aria-hidden="true"');
  assert.match(
    cockpitJs,
    /className:\s*"sr-only",\s*children:\s*(?:"Camada com autoridade"|[a-zA-Z_$][\w$]*)/,
    'LayerStack must expose sr-only text for authority lock',
  );
});
