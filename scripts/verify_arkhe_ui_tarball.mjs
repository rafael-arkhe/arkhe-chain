#!/usr/bin/env node
/**
 * Validador determinístico (fail-closed) do tarball versionado `@arkhe/ui`
 * em `vendor/` e de sua paridade com os 5 consumidores e `pnpm-lock.yaml`.
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const MANIFEST_RELATIVE_PATH = 'vendor/arkhe-ui.manifest.json';

export const CONSUMER_PACKAGE_JSON_PATHS = [
  'apps/arkhe-enterprise/package.json',
  'apps/arkhe-govtech/package.json',
  'apps/arkhe-intra/package.json',
  'apps/melodic-lab/package.json',
  'apps/preflight/package.json',
];

export const REQUIRED_UI_ELEMENT_SYMBOLS = [
  'deriveArkheAgiOperationalProfile',
  'p2p-connected',
  'recovery-mode',
  'ARKHE_AGI_OPERATIONAL_PROFILES',
  'showModal',
];

export const REQUIRED_UI_ELEMENT_DTS_SYMBOLS = [
  'deriveArkheAgiOperationalProfile',
  'p2p-connected',
  'recovery-mode',
  'ARKHE_AGI_OPERATIONAL_PROFILES',
];

function parseCoreSemver(version) {
  const match = /^(\d+)\.(\d+)\.(\d+)(?:\+[0-9a-f]{7,40})?$/.exec(version);
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    core: `${match[1]}.${match[2]}.${match[3]}`,
  };
}

function isVersionAtLeast(parsed, minMajor, minMinor, minPatch) {
  if (parsed.major !== minMajor) return parsed.major > minMajor;
  if (parsed.minor !== minMinor) return parsed.minor > minMinor;
  return parsed.patch >= minPatch;
}

/**
 * Lê e valida minimamente `vendor/arkhe-ui.manifest.json` para resolver o caminho
 * absoluto do tarball ativo `@arkhe/ui` sem hardcode de versão nos testes.
 *
 * @param {string} repoRoot
 * @returns {string}
 */
export function resolveVendoredUiTarball(repoRoot) {
  const manifestPath = join(repoRoot, MANIFEST_RELATIVE_PATH);
  if (!existsSync(manifestPath)) {
    throw new Error(
      `Manifesto obrigatório ausente: ${MANIFEST_RELATIVE_PATH}. Execute a sincronização automatizada de @arkhe/ui.`,
    );
  }
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
  if (typeof manifest?.tarball !== 'string' || !/^arkhe-ui-\d+\.\d+\.\d+\.tgz$/.test(manifest.tarball)) {
    throw new Error(
      `Campo "tarball" inválido em ${MANIFEST_RELATIVE_PATH}: ${String(manifest?.tarball)}`,
    );
  }
  const tarballPath = join(repoRoot, 'vendor', manifest.tarball);
  if (!existsSync(tarballPath)) {
    throw new Error(`Tarball declarado no manifesto não encontrado: vendor/${manifest.tarball}`);
  }
  return tarballPath;
}

/**
 * Executa a verificação completa de versão, integridade SHA-256, símbolos
 * exportados e paridade nos 5 `package.json` + `pnpm-lock.yaml`.
 *
 * @param {string} repoRoot
 * @returns {{ manifest: Record<string, unknown>, tarballPath: string, sha256: string, pkgVersion: string }}
 */
export function verifyArkheUiTarball(repoRoot) {
  const manifestPath = join(repoRoot, MANIFEST_RELATIVE_PATH);
  if (!existsSync(manifestPath)) {
    throw new Error(`Manifesto obrigatório ausente: ${MANIFEST_RELATIVE_PATH}`);
  }

  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
  if (manifest.package !== '@arkhe/ui') {
    throw new Error(`Manifesto deve declarar package="@arkhe/ui", recebido: ${String(manifest.package)}`);
  }
  if (manifest.sourceRepo !== 'rafael-arkhe/arkhe') {
    throw new Error(
      `Manifesto deve declarar sourceRepo="rafael-arkhe/arkhe", recebido: ${String(manifest.sourceRepo)}`,
    );
  }
  if (typeof manifest.sourceCommit !== 'string' || !/^[0-9a-f]{40}$/.test(manifest.sourceCommit)) {
    throw new Error(
      `Manifesto deve fixar sourceCommit SHA-1 de 40 caracteres hex, recebido: ${String(manifest.sourceCommit)}`,
    );
  }

  const parsedVersion = typeof manifest.version === 'string' ? parseCoreSemver(manifest.version) : null;
  if (!parsedVersion || !isVersionAtLeast(parsedVersion, 0, 1, 1)) {
    throw new Error(
      `Versão de @arkhe/ui deve ser >= 0.1.1 (formato semver ou 0.1.1+<sha>), recebido: ${String(manifest.version)}`,
    );
  }

  if (typeof manifest.tarball !== 'string' || manifest.tarball !== `arkhe-ui-${parsedVersion.core}.tgz`) {
    throw new Error(
      `Nome do tarball divergente da versão: esperado arkhe-ui-${parsedVersion.core}.tgz, recebido ${String(manifest.tarball)}`,
    );
  }

  if (typeof manifest.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(manifest.sha256)) {
    throw new Error(`SHA-256 inválido no manifesto: ${String(manifest.sha256)}`);
  }

  const vendorDir = join(repoRoot, 'vendor');
  const uiTarballs = readdirSync(vendorDir).filter((name) => /^arkhe-ui-.*\.tgz$/.test(name));
  if (uiTarballs.length !== 1 || uiTarballs[0] !== manifest.tarball) {
    throw new Error(
      `vendor/ deve conter exatamente um tarball [${manifest.tarball}] (sem legado arkhe-ui-0.1.0.tgz), encontrado: [${uiTarballs.join(', ')}]`,
    );
  }

  const tarballPath = join(vendorDir, manifest.tarball);
  const actualSha256 = createHash('sha256').update(readFileSync(tarballPath)).digest('hex');
  if (actualSha256 !== manifest.sha256) {
    throw new Error(
      `Divergência SHA-256 em vendor/${manifest.tarball}: esperado ${manifest.sha256}, calculado ${actualSha256}`,
    );
  }

  const pkgJsonRaw = execFileSync('tar', ['-xOzf', tarballPath, 'package/package.json'], {
    encoding: 'utf8',
  });
  const pkgJson = JSON.parse(pkgJsonRaw);
  if (pkgJson.name !== '@arkhe/ui') {
    throw new Error(`package/package.json no tarball deve ter name="@arkhe/ui", recebido: ${String(pkgJson.name)}`);
  }
  if (pkgJson.version !== parsedVersion.core) {
    throw new Error(
      `Versão em package/package.json do tarball (${String(pkgJson.version)}) diverge do manifesto (${parsedVersion.core})`,
    );
  }

  const elementsJs = execFileSync('tar', ['-xOzf', tarballPath, 'package/dist/elements.js'], {
    encoding: 'utf8',
  });
  const elementsDts = execFileSync('tar', ['-xOzf', tarballPath, 'package/dist/types/elements/index.d.ts'], {
    encoding: 'utf8',
  });

  const requiredSymbols = Array.isArray(manifest.requiredElementSymbols)
    ? Array.from(new Set([...REQUIRED_UI_ELEMENT_SYMBOLS, ...manifest.requiredElementSymbols]))
    : REQUIRED_UI_ELEMENT_SYMBOLS;

  for (const symbol of requiredSymbols) {
    if (!elementsJs.includes(symbol)) {
      throw new Error(
        `Símbolo obrigatório "${symbol}" ausente em package/dist/elements.js de vendor/${manifest.tarball}`,
      );
    }
  }

  for (const dtsSymbol of REQUIRED_UI_ELEMENT_DTS_SYMBOLS) {
    if (!elementsDts.includes(dtsSymbol)) {
      throw new Error(
        `Declaração TypeScript obrigatória "${dtsSymbol}" ausente em package/dist/types/elements/index.d.ts de vendor/${manifest.tarball}`,
      );
    }
  }

  const expectedSpecifier = `file:../../vendor/${manifest.tarball}`;
  for (const relPath of CONSUMER_PACKAGE_JSON_PATHS) {
    const absPath = join(repoRoot, relPath);
    const consumerPkg = JSON.parse(readFileSync(absPath, 'utf8'));
    const actualSpec = consumerPkg.dependencies?.['@arkhe/ui'];
    if (actualSpec !== expectedSpecifier) {
      throw new Error(
        `${relPath} declara "@arkhe/ui": "${String(actualSpec)}", esperado "${expectedSpecifier}"`,
      );
    }
  }

  const lockfilePath = join(repoRoot, 'pnpm-lock.yaml');
  const lockfile = readFileSync(lockfilePath, 'utf8');
  if (lockfile.includes('vendor/arkhe-ui-0.1.0.tgz')) {
    throw new Error('pnpm-lock.yaml ainda contém referência legada a vendor/arkhe-ui-0.1.0.tgz');
  }
  if (!lockfile.includes(`file:vendor/${manifest.tarball}`)) {
    throw new Error(`pnpm-lock.yaml não referencia file:vendor/${manifest.tarball}`);
  }

  return {
    manifest,
    tarballPath,
    sha256: actualSha256,
    pkgVersion: pkgJson.version,
  };
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const repoRoot = resolve(fileURLToPath(new URL('..', import.meta.url)));
  const result = verifyArkheUiTarball(repoRoot);
  console.log(
    `OK: @arkhe/ui ${result.manifest.version} (vendor/${result.manifest.tarball}, sha256=${result.sha256.slice(0, 16)}..., source=${String(result.manifest.sourceCommit).slice(0, 12)}) validado em 5 consumidores e pnpm-lock.yaml.`,
  );
}
