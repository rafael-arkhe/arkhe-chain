import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const pkgRoot = dirname(dirname(fileURLToPath(import.meta.url)));
const pkg = JSON.parse(readFileSync(join(pkgRoot, 'package.json'), 'utf8'));
const tarballName = `arkhe-tokens-${pkg.version}.tgz`;

// Garante que dist/ está atualizado antes de empacotar.
execFileSync(process.execPath, [join(pkgRoot, 'scripts', 'build.mjs')], {
  cwd: pkgRoot,
  stdio: 'inherit',
});

const outDir = resolve(pkgRoot, 'dist-vendor');
mkdirSync(outDir, { recursive: true });

execFileSync('npm', ['pack', '--pack-destination', outDir], {
  cwd: pkgRoot,
  stdio: 'inherit',
});

const tarballPath = join(outDir, tarballName);
const digest = createHash('sha256').update(readFileSync(tarballPath)).digest('hex');
const shaPath = `${tarballPath}.sha256`;
writeFileSync(shaPath, `${digest}  ${tarballName}\n`, 'utf8');

const extraTargets = process.argv.slice(2);
for (const targetDir of extraTargets) {
  const absTarget = resolve(targetDir);
  mkdirSync(absTarget, { recursive: true });
  copyFileSync(tarballPath, join(absTarget, tarballName));
  copyFileSync(shaPath, join(absTarget, `${tarballName}.sha256`));
  console.log(`Espelhado ${tarballName} (sha256:${digest.slice(0, 12)}...) em ${absTarget}`);
}

if (extraTargets.length > 0) {
  rmSync(outDir, { recursive: true, force: true });
} else {
  console.log(`Tarball gerado em ${tarballPath} (sha256:${digest})`);
}
