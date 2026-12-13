import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const appDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const packagesDir = resolve(appDir, '..', '..', 'packages');

const requiredPackages = [
  {
    dir: join(packagesDir, 'i18n-pt-br'),
    distEntry: join(packagesDir, 'i18n-pt-br', 'dist', 'index.js'),
  },
  {
    dir: join(packagesDir, 'ui-tokens'),
    distEntry: join(packagesDir, 'ui-tokens', 'dist', 'tokens.css'),
  },
];

for (const pkg of requiredPackages) {
  if (!existsSync(pkg.distEntry)) {
    execFileSync(process.execPath, [join(pkg.dir, 'scripts', 'build.mjs')], {
      cwd: pkg.dir,
      stdio: 'inherit',
    });
  }
}
