import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

const distPkgPath = resolve(import.meta.dirname, '..', 'dist', 'package.json');
const distPkg = JSON.parse(readFileSync(distPkgPath, 'utf8'));

distPkg.exports = {
  ...(distPkg.exports ?? {}),
  './a11y.css': './a11y.css',
  './package.json': './package.json',
};

distPkg.types = 'types/arkhe-preflight-a11y.d.ts';
distPkg.publishConfig = {
  registry: 'https://npm.pkg.github.com',
};

// Remove monorepo-only scripts and devDependencies from published dist/package.json
delete distPkg.scripts;
delete distPkg.devDependencies;

writeFileSync(distPkgPath, `${JSON.stringify(distPkg, null, 2)}\n`, 'utf8');
console.log('[preflight-a11y] Patched dist/package.json exports and publishConfig');
