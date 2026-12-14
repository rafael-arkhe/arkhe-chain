import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const appDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = resolve(appDir, '..', '..');
const packagesDir = join(repoRoot, 'packages');

function runPnpm(args, cwd) {
  const npmExecPath = process.env.npm_execpath;
  if (npmExecPath && /\.(c|m)?js$/i.test(npmExecPath)) {
    execFileSync(process.execPath, [npmExecPath, ...args], {
      cwd,
      stdio: 'inherit',
    });
    return;
  }

  const pnpmBin = process.platform === 'win32' ? 'pnpm.cmd' : 'pnpm';
  execFileSync(pnpmBin, args, {
    cwd,
    stdio: 'inherit',
  });
}

const requiredPackages = [
  {
    name: '@arkhe/i18n-pt-br',
    dir: join(packagesDir, 'i18n-pt-br'),
    distEntries: [join(packagesDir, 'i18n-pt-br', 'dist', 'index.js')],
    build(dir) {
      execFileSync(process.execPath, [join(dir, 'scripts', 'build.mjs')], {
        cwd: dir,
        stdio: 'inherit',
      });
    },
  },
  {
    name: '@arkhe/tokens',
    dir: join(packagesDir, 'tokens'),
    distEntries: [join(packagesDir, 'tokens', 'dist', 'tokens.css')],
    build(dir) {
      execFileSync(process.execPath, [join(dir, 'scripts', 'build.mjs')], {
        cwd: dir,
        stdio: 'inherit',
      });
    },
  },
  {
    name: '@arkhe/preflight-a11y',
    dir: join(packagesDir, 'preflight-a11y'),
    distEntries: [
      join(packagesDir, 'preflight-a11y', 'dist', 'a11y.css'),
      join(packagesDir, 'preflight-a11y', 'dist', 'fesm2022', 'arkhe-preflight-a11y.mjs'),
      join(packagesDir, 'preflight-a11y', 'dist', 'types', 'arkhe-preflight-a11y.d.ts'),
    ],
    build() {
      runPnpm(['--dir', 'packages/preflight-a11y', 'run', 'build'], repoRoot);
    },
  },
];

for (const pkg of requiredPackages) {
  const isMissing = pkg.distEntries.some((entry) => !existsSync(entry));
  if (isMissing) {
    pkg.build(pkg.dir);
  }
}
