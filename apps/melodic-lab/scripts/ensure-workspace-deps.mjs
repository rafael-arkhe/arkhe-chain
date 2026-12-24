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
    name: '@arkhe/offline-web-policy',
    dir: join(packagesDir, 'offline-web-policy'),
    distEntries: [
      join(packagesDir, 'offline-web-policy', 'dist', 'index.js'),
      join(packagesDir, 'offline-web-policy', 'dist', 'csp.js'),
      join(packagesDir, 'offline-web-policy', 'dist', 'trusted-types.js'),
    ],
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
    build(dir) {
      const ngPackagrBin = join(
        dir,
        'node_modules',
        '.bin',
        process.platform === 'win32' ? 'ng-packagr.cmd' : 'ng-packagr',
      );
      if (!existsSync(ngPackagrBin)) {
        console.warn(
          '[ensure-workspace-deps] ng-packagr ausente em packages/preflight-a11y (instalação filtrada sem "..."). Instalando dependências de @arkhe/preflight-a11y...',
        );
        try {
          runPnpm(['install', '--frozen-lockfile', '--filter', '@arkhe/preflight-a11y'], repoRoot);
        } catch (error) {
          throw new Error(
            'Não foi possível instalar ng-packagr para @arkhe/preflight-a11y. Execute `pnpm install --frozen-lockfile --filter @arkhe/melodic-lab...` na raiz do repositório.',
            { cause: error },
          );
        }
      }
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
