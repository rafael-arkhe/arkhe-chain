import { execFileSync } from 'node:child_process';
import { existsSync, rmSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const PKG_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const DIST_DIR = join(PKG_DIR, 'dist');

function findTsc() {
  const candidates = [
    join(PKG_DIR, 'node_modules', '.bin', 'tsc'),
    join(PKG_DIR, '..', '..', 'node_modules', '.bin', 'tsc'),
    join(PKG_DIR, '..', '..', 'apps', 'arkhe-intra', 'node_modules', '.bin', 'tsc'),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  throw new Error('TypeScript compiler (tsc) não encontrado. Execute `pnpm install` primeiro.');
}

rmSync(DIST_DIR, { recursive: true, force: true });
execFileSync(findTsc(), ['-p', join(PKG_DIR, 'tsconfig.json')], {
  cwd: PKG_DIR,
  stdio: 'inherit',
});
console.log('@arkhe/design-system build concluído.');
