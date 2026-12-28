import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import test from 'node:test';

const pkgRoot = resolve(import.meta.dirname, '..');
const distDir = resolve(pkgRoot, 'dist');

test('dist APF package manifest exports JS entrypoints and a11y.css for GitHub Packages', () => {
  const distPkgPath = resolve(distDir, 'package.json');
  assert.ok(existsSync(distPkgPath), 'dist/package.json must exist after ng-packagr build');

  const distPkg = JSON.parse(readFileSync(distPkgPath, 'utf8'));
  assert.equal(distPkg.name, '@arkhe/preflight-a11y');
  assert.equal(distPkg.publishConfig?.registry, 'https://npm.pkg.github.com');
  assert.equal(distPkg.exports?.['./a11y.css'], './a11y.css');
  assert.ok(distPkg.exports?.['.'], 'root export must be defined');
  assert.ok(distPkg.peerDependencies?.['@angular/core'], '@angular/core peerDependency required');
  assert.ok(distPkg.peerDependencies?.['@angular/cdk'], '@angular/cdk peerDependency required');
});

test('dist/a11y.css includes focus-visible, sr-only, focus-within, placeholder, border, button, and chip contrast rules', () => {
  const cssPath = resolve(distDir, 'a11y.css');
  assert.ok(existsSync(cssPath), 'dist/a11y.css must exist');

  const css = readFileSync(cssPath, 'utf8');
  assert.match(css, /:focus-visible/);
  assert.match(css, /--arkhe-a11y-focus-halo/);
  assert.match(css, /box-shadow:\s*0 0 0 2px var\(--arkhe-a11y-focus-halo/);
  assert.match(css, /\.arkhe-focus-ring:focus-visible/);
  assert.match(css, /\.arkhe-file-upload:focus-within/);
  assert.match(css, /\.arkhe-file-upload-dropzone/);
  assert.match(css, /\.arkhe-form-control/);
  assert.match(css, /--arkhe-input-border/);
  assert.match(css, /\.arkhe-btn-primary/);
  assert.match(css, /\.arkhe-btn-success/);
  assert.match(css, /\.arkhe-chip-active-brand/);
  assert.match(css, /\.arkhe-chip-active-pass/);
  assert.match(css, /\.arkhe-chip-active-warn/);
  assert.match(css, /\.arkhe-chip-active-fail/);
  assert.match(css, /\.sr-only/);
  assert.match(css, /\.placeholder-slate-400::placeholder/);
  assert.match(css, /#94a3b8/);
  assert.match(css, /#22d3ee/);
  assert.match(css, /@media\s*\(\s*prefers-reduced-motion\s*:\s*reduce\s*\)/);
  assert.match(css, /animation-duration:\s*0ms\s*!important/);
  assert.match(css, /transition-duration:\s*0ms\s*!important/);
});

test('built FESM bundle exports all accessibility components, services, and directives', () => {
  const bundlePath = resolve(distDir, 'fesm2022', 'arkhe-preflight-a11y.mjs');
  assert.ok(existsSync(bundlePath), 'FESM2022 bundle must exist');

  const bundle = readFileSync(bundlePath, 'utf8');
  assert.match(bundle, /ArkheFileUploadComponent/);
  assert.match(bundle, /ArkheModalDialogComponent/);
  assert.match(bundle, /ArkheFormFieldComponent/);
  assert.match(bundle, /ArkheIconButtonComponent/);
  assert.match(bundle, /ArkheToggleButtonDirective/);
  assert.match(bundle, /ArkheCurrentPageDirective/);
  assert.match(bundle, /ArkheStatusRegionComponent/);
  assert.match(bundle, /ArkheLiveAnnouncerService/);
  assert.match(bundle, /ArkheScrollRegionDirective/);
  assert.match(bundle, /matchesArkheFileAccept/);
  assert.match(bundle, /LiveAnnouncer/);
  assert.match(bundle, /arkheScrollRegion/);
  assert.match(bundle, /aria-pressed/);
  assert.match(bundle, /aria-current/);
  assert.match(bundle, /aria-invalid/);
  assert.match(bundle, /aria-describedby/);
  assert.match(bundle, /cdkTrapFocus/);
  assert.match(bundle, /aria-modal/);
  assert.match(bundle, /role="dialog"/);
});
