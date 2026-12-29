#!/usr/bin/env node
/**
 * Gate de orçamento de bundle/ativos sem dependências externas para os ativos
 * estáticos (`public/`) do `apps/chladni-dashboard`.
 *
 * Verifica:
 *   1. Cada ativo servido pelo dashboard permanece abaixo dos limites bruto e
 *      gzip-9 definidos por ativo.
 *   2. A soma dos ativos de aplicação (excluindo vendor `three.min.js`)
 *      permanece abaixo dos limites bruto e gzip-9.
 *   3. A soma total de todos os ativos servidos permanece abaixo dos limites
 *      bruto e gzip-9.
 *   4. Falha fechada caso `public/` ou qualquer ativo esperado esteja ausente,
 *      vazio ou fora do diretório raiz permitido.
 */
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(SCRIPT_DIR, '..');

export const DEFAULT_BUDGET = Object.freeze({
  maxTotalRawBytes: 950_000,
  maxTotalGzipBytes: 240_000,
  maxAppRawBytes: 300_000,
  maxAppGzipBytes: 80_000,
  perAsset: Object.freeze({
    'index.html': Object.freeze({ maxRawBytes: 35_000, maxGzipBytes: 10_000 }),
    'dashboard.js': Object.freeze({ maxRawBytes: 140_000, maxGzipBytes: 35_000 }),
    'dashboard.css': Object.freeze({ maxRawBytes: 50_000, maxGzipBytes: 12_000 }),
    'protocol.js': Object.freeze({ maxRawBytes: 50_000, maxGzipBytes: 12_000 }),
    'a11y.js': Object.freeze({ maxRawBytes: 25_000, maxGzipBytes: 8_000 }),
    'blob-download.mjs': Object.freeze({ maxRawBytes: 8_000, maxGzipBytes: 3_000 }),
    'event-filter.mjs': Object.freeze({ maxRawBytes: 10_000, maxGzipBytes: 4_000 }),
    'three.min.js': Object.freeze({ maxRawBytes: 660_000, maxGzipBytes: 170_000, vendor: true }),
    'i18n/pt-BR.json': Object.freeze({ maxRawBytes: 35_000, maxGzipBytes: 10_000 }),
  }),
});

/**
 * Valida o orçamento de ativos estáticos em `public/`.
 * @param {string} publicDir
 * @param {{
 *   maxTotalRawBytes?: number,
 *   maxTotalGzipBytes?: number,
 *   maxAppRawBytes?: number,
 *   maxAppGzipBytes?: number,
 *   perAsset?: Record<string, { maxRawBytes: number, maxGzipBytes: number, vendor?: boolean }>,
 * }} [options]
 */
export function validateBundleBudget(publicDir, options = {}) {
  const maxTotalRawBytes = options.maxTotalRawBytes ?? DEFAULT_BUDGET.maxTotalRawBytes;
  const maxTotalGzipBytes = options.maxTotalGzipBytes ?? DEFAULT_BUDGET.maxTotalGzipBytes;
  const maxAppRawBytes = options.maxAppRawBytes ?? DEFAULT_BUDGET.maxAppRawBytes;
  const maxAppGzipBytes = options.maxAppGzipBytes ?? DEFAULT_BUDGET.maxAppGzipBytes;
  const perAsset = options.perAsset ?? DEFAULT_BUDGET.perAsset;

  const resolvedPublicDir = path.resolve(publicDir);
  /** @type {string[]} */
  const errors = [];
  /** @type {Array<{ relPath: string, rawBytes: number, gzipBytes: number, vendor: boolean }>} */
  const assets = [];

  if (!existsSync(resolvedPublicDir)) {
    errors.push(`Diretório de ativos estáticos ausente: ${resolvedPublicDir}`);
    return {
      ok: false,
      publicDir: resolvedPublicDir,
      assets,
      appRawBytes: 0,
      appGzipBytes: 0,
      totalRawBytes: 0,
      totalGzipBytes: 0,
      largestAsset: null,
      errors,
    };
  }

  let appRawBytes = 0;
  let appGzipBytes = 0;
  let totalRawBytes = 0;
  let totalGzipBytes = 0;
  /** @type {{ relPath: string, rawBytes: number, gzipBytes: number, vendor: boolean } | null} */
  let largestAsset = null;

  for (const [relPath, limits] of Object.entries(perAsset)) {
    const normalized = relPath.replace(/^\/+/, '');
    const absPath = path.resolve(resolvedPublicDir, normalized);
    const relativeToPublic = path.relative(resolvedPublicDir, absPath);
    if (relativeToPublic.startsWith('..') || path.isAbsolute(relativeToPublic)) {
      errors.push(`Caminho de ativo inválido fora de public/: ${relPath}`);
      continue;
    }
    if (!existsSync(absPath)) {
      errors.push(`Ativo estático obrigatório ausente: ${normalized}`);
      continue;
    }
    const buf = readFileSync(absPath);
    const rawBytes = buf.length;
    if (rawBytes === 0) {
      errors.push(`Ativo estático vazio: ${normalized}`);
      continue;
    }
    const gzipBytes = gzipSync(buf, { level: 9 }).length;
    const vendor = Boolean(limits.vendor);
    const info = { relPath: normalized, rawBytes, gzipBytes, vendor };
    assets.push(info);

    totalRawBytes += rawBytes;
    totalGzipBytes += gzipBytes;
    if (!vendor) {
      appRawBytes += rawBytes;
      appGzipBytes += gzipBytes;
    }
    if (!largestAsset || rawBytes > largestAsset.rawBytes) {
      largestAsset = info;
    }

    if (rawBytes > limits.maxRawBytes) {
      errors.push(
        `Ativo ${normalized} excede o limite bruto: ${rawBytes} B > ${limits.maxRawBytes} B`,
      );
    }
    if (gzipBytes > limits.maxGzipBytes) {
      errors.push(
        `Ativo ${normalized} excede o limite gzip-9: ${gzipBytes} B > ${limits.maxGzipBytes} B`,
      );
    }
  }

  if (appRawBytes > maxAppRawBytes) {
    errors.push(
      `Ativos de aplicação excedem o limite bruto total: ${appRawBytes} B > ${maxAppRawBytes} B`,
    );
  }
  if (appGzipBytes > maxAppGzipBytes) {
    errors.push(
      `Ativos de aplicação excedem o limite gzip-9 total: ${appGzipBytes} B > ${maxAppGzipBytes} B`,
    );
  }
  if (totalRawBytes > maxTotalRawBytes) {
    errors.push(
      `Pacote estático total excede o limite bruto: ${totalRawBytes} B > ${maxTotalRawBytes} B`,
    );
  }
  if (totalGzipBytes > maxTotalGzipBytes) {
    errors.push(
      `Pacote estático total excede o limite gzip-9: ${totalGzipBytes} B > ${maxTotalGzipBytes} B`,
    );
  }

  return {
    ok: errors.length === 0,
    publicDir: resolvedPublicDir,
    assets,
    appRawBytes,
    appGzipBytes,
    totalRawBytes,
    totalGzipBytes,
    largestAsset,
    errors,
  };
}

function main() {
  const args = process.argv.slice(2);
  const targets =
    args.length > 0
      ? args.map((arg) => path.resolve(process.cwd(), arg))
      : [path.join(ROOT_DIR, 'public')];

  let failed = false;
  for (const target of targets) {
    const label = path.relative(ROOT_DIR, target) || target;
    const result = validateBundleBudget(target);
    if (!result.ok) {
      failed = true;
      console.error(`[check:bundle-budget] FALHA em ${label}:`);
      for (const err of result.errors) {
        console.error(`  - ${err}`);
      }
    } else {
      const largest = result.largestAsset
        ? `${result.largestAsset.relPath} (${result.largestAsset.rawBytes} B raw / ${result.largestAsset.gzipBytes} B gzip-9)`
        : 'n/a';
      console.log(
        `[check:bundle-budget] OK ${label}: app=${result.appRawBytes} B raw / ${result.appGzipBytes} B gzip-9, total=${result.totalRawBytes} B raw / ${result.totalGzipBytes} B gzip-9, assets=${result.assets.length}, largest=${largest}`,
      );
    }
  }

  if (failed) {
    process.exit(1);
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main();
}
