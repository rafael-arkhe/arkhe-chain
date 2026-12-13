import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const appDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const i18nDir = resolve(appDir, '..', '..', 'packages', 'i18n-pt-br');
const i18nDistEntry = join(i18nDir, 'dist', 'index.js');

if (!existsSync(i18nDistEntry)) {
  execFileSync(process.execPath, [join(i18nDir, 'scripts', 'build.mjs')], {
    cwd: i18nDir,
    stdio: 'inherit',
  });
}
