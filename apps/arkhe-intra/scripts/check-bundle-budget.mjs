#!/usr/bin/env node
/**
 * Gate de orçamento de bundle sem dependências externas para o build Next.js
 * (`.next/`) do `apps/arkhe-intra`.
 *
 * Verifica:
 *   1. Os chunks JS compartilhados (`rootMainFiles` em `build-manifest.json`)
 *      permanecem abaixo dos limites de tamanho bruto e gzip-9.
 *   2. Cada rota registrada em `app-build-manifest.json` permanece abaixo dos
 *      limites de First Load JS (bruto e gzip-9).
 *   3. Nenhum chunk JS inicial individual excede o teto por chunk.
 *   4. Falha fechada caso `.next/`, manifestos ou qualquer chunk referenciado
 *      estejam ausentes ou inválidos.
 */
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(SCRIPT_DIR, '..');

export const DEFAULT_BUDGET = Object.freeze({
  maxSharedRawBytes: 450_000,
  maxSharedGzipBytes: 140_000,
  maxRouteRawBytes: 800_000,
  maxRouteGzipBytes: 250_000,
  maxChunkRawBytes: 250_000,
  maxChunkGzipBytes: 80_000,
});

/**
 * Lê e interpreta um arquivo JSON de manifesto do Next.js.
 * @param {string} filePath
 * @returns {{ ok: true, data: any } | { ok: false, error: string }}
 */
function readManifestJson(filePath) {
  if (!existsSync(filePath)) {
    return { ok: false, error: `Manifesto ausente: ${filePath}` };
  }
  try {
    return { ok: true, data: JSON.parse(readFileSync(filePath, 'utf8')) };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { ok: false, error: `Manifesto JSON inválido (${filePath}): ${message}` };
  }
}

/**
 * Valida o orçamento de bundle dos chunks JS iniciais gerados em `.next/`.
 * @param {string} nextDir
 * @param {{
 *   maxSharedRawBytes?: number,
 *   maxSharedGzipBytes?: number,
 *   maxRouteRawBytes?: number,
 *   maxRouteGzipBytes?: number,
 *   maxChunkRawBytes?: number,
 *   maxChunkGzipBytes?: number,
 * }} [options]
 */
export function validateBundleBudget(nextDir, options = {}) {
  const maxSharedRawBytes = options.maxSharedRawBytes ?? DEFAULT_BUDGET.maxSharedRawBytes;
  const maxSharedGzipBytes = options.maxSharedGzipBytes ?? DEFAULT_BUDGET.maxSharedGzipBytes;
  const maxRouteRawBytes = options.maxRouteRawBytes ?? DEFAULT_BUDGET.maxRouteRawBytes;
  const maxRouteGzipBytes = options.maxRouteGzipBytes ?? DEFAULT_BUDGET.maxRouteGzipBytes;
  const maxChunkRawBytes = options.maxChunkRawBytes ?? DEFAULT_BUDGET.maxChunkRawBytes;
  const maxChunkGzipBytes = options.maxChunkGzipBytes ?? DEFAULT_BUDGET.maxChunkGzipBytes;

  const resolvedNextDir = path.resolve(nextDir);
  /** @type {string[]} */
  const errors = [];

  const emptyResult = () => ({
    ok: false,
    nextDir: resolvedNextDir,
    sharedFiles: [],
    sharedRawBytes: 0,
    sharedGzipBytes: 0,
    routeCount: 0,
    worstRoute: null,
    largestChunk: null,
    errors,
  });

  if (!existsSync(resolvedNextDir)) {
    errors.push(`Diretório de build Next.js ausente: ${resolvedNextDir}`);
    return emptyResult();
  }

  const buildManifest = readManifestJson(path.join(resolvedNextDir, 'build-manifest.json'));
  if (!buildManifest.ok) {
    errors.push(buildManifest.error);
    return emptyResult();
  }

  const appBuildManifest = readManifestJson(path.join(resolvedNextDir, 'app-build-manifest.json'));
  if (!appBuildManifest.ok) {
    errors.push(appBuildManifest.error);
    return emptyResult();
  }

  /** @type {Map<string, { relPath: string, rawBytes: number, gzipBytes: number } | null>} */
  const chunkCache = new Map();
  /** @type {Set<string>} */
  const reportedChunks = new Set();
  /** @type {{ relPath: string, rawBytes: number, gzipBytes: number } | null} */
  let largestChunk = null;

  /**
   * Mede um chunk JS relativo a `.next/` com cache e proteção de caminho.
   * @param {string} relPath
   */
  function measureChunk(relPath) {
    if (chunkCache.has(relPath)) return chunkCache.get(relPath);
    const normalized = relPath.replace(/^\/+/, '');
    const absPath = path.resolve(resolvedNextDir, normalized);
    const relativeToNext = path.relative(resolvedNextDir, absPath);
    if (relativeToNext.startsWith('..') || path.isAbsolute(relativeToNext)) {
      errors.push(`Caminho de chunk inválido fora de .next/: ${relPath}`);
      chunkCache.set(relPath, null);
      return null;
    }
    if (!existsSync(absPath)) {
      errors.push(`Chunk JS referenciado ausente: ${normalized}`);
      chunkCache.set(relPath, null);
      return null;
    }
    const buf = readFileSync(absPath);
    const rawBytes = buf.length;
    const gzipBytes = gzipSync(buf, { level: 9 }).length;
    const info = { relPath: normalized, rawBytes, gzipBytes };
    chunkCache.set(relPath, info);

    if (!largestChunk || rawBytes > largestChunk.rawBytes) {
      largestChunk = info;
    }
    if (!reportedChunks.has(normalized)) {
      reportedChunks.add(normalized);
      if (rawBytes > maxChunkRawBytes) {
        errors.push(
          `Chunk JS ${normalized} excede o limite bruto por chunk: ${rawBytes} B > ${maxChunkRawBytes} B`,
        );
      }
      if (gzipBytes > maxChunkGzipBytes) {
        errors.push(
          `Chunk JS ${normalized} excede o limite gzip-9 por chunk: ${gzipBytes} B > ${maxChunkGzipBytes} B`,
        );
      }
    }
    return info;
  }

  const rawRootMain = Array.isArray(buildManifest.data?.rootMainFiles)
    ? buildManifest.data.rootMainFiles
    : [];
  const sharedFiles = [...new Set(rawRootMain.filter((f) => typeof f === 'string' && f.endsWith('.js')))];

  let sharedRawBytes = 0;
  let sharedGzipBytes = 0;
  if (sharedFiles.length === 0) {
    errors.push('build-manifest.json não declara chunks JS compartilhados em rootMainFiles.');
  } else {
    for (const relPath of sharedFiles) {
      const info = measureChunk(relPath);
      if (info) {
        sharedRawBytes += info.rawBytes;
        sharedGzipBytes += info.gzipBytes;
      }
    }
    if (sharedRawBytes > maxSharedRawBytes) {
      errors.push(
        `Chunks JS compartilhados (rootMainFiles) excedem o limite bruto: ${sharedRawBytes} B > ${maxSharedRawBytes} B`,
      );
    }
    if (sharedGzipBytes > maxSharedGzipBytes) {
      errors.push(
        `Chunks JS compartilhados (rootMainFiles) excedem o limite gzip-9: ${sharedGzipBytes} B > ${maxSharedGzipBytes} B`,
      );
    }
  }

  const pages = appBuildManifest.data?.pages;
  const routeEntries =
    pages && typeof pages === 'object' && !Array.isArray(pages) ? Object.entries(pages) : [];

  /** @type {{ route: string, rawBytes: number, gzipBytes: number } | null} */
  let worstRoute = null;

  if (routeEntries.length === 0) {
    errors.push('app-build-manifest.json não declara rotas em pages.');
  } else {
    for (const [route, files] of routeEntries) {
      const jsFiles = Array.isArray(files)
        ? [...new Set(files.filter((f) => typeof f === 'string' && f.endsWith('.js')))]
        : [];
      let routeRawBytes = 0;
      let routeGzipBytes = 0;
      for (const relPath of jsFiles) {
        const info = measureChunk(relPath);
        if (info) {
          routeRawBytes += info.rawBytes;
          routeGzipBytes += info.gzipBytes;
        }
      }
      if (
        !worstRoute ||
        routeGzipBytes > worstRoute.gzipBytes ||
        (routeGzipBytes === worstRoute.gzipBytes && routeRawBytes > worstRoute.rawBytes)
      ) {
        worstRoute = { route, rawBytes: routeRawBytes, gzipBytes: routeGzipBytes };
      }
      if (routeRawBytes > maxRouteRawBytes) {
        errors.push(
          `Rota ${route} excede o limite bruto de First Load JS: ${routeRawBytes} B > ${maxRouteRawBytes} B`,
        );
      }
      if (routeGzipBytes > maxRouteGzipBytes) {
        errors.push(
          `Rota ${route} excede o limite gzip-9 de First Load JS: ${routeGzipBytes} B > ${maxRouteGzipBytes} B`,
        );
      }
    }
  }

  return {
    ok: errors.length === 0,
    nextDir: resolvedNextDir,
    sharedFiles,
    sharedRawBytes,
    sharedGzipBytes,
    routeCount: routeEntries.length,
    worstRoute,
    largestChunk,
    errors,
  };
}

function main() {
  const args = process.argv.slice(2);
  const targets =
    args.length > 0
      ? args.map((arg) => path.resolve(process.cwd(), arg))
      : [path.join(ROOT_DIR, '.next')];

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
      const worst = result.worstRoute
        ? `${result.worstRoute.route} (${result.worstRoute.rawBytes} B raw / ${result.worstRoute.gzipBytes} B gzip-9)`
        : 'n/a';
      const largest = result.largestChunk
        ? `${result.largestChunk.relPath} (${result.largestChunk.rawBytes} B raw / ${result.largestChunk.gzipBytes} B gzip-9)`
        : 'n/a';
      console.log(
        `[check:bundle-budget] OK ${label}: shared=${result.sharedRawBytes} B raw / ${result.sharedGzipBytes} B gzip-9, routes=${result.routeCount}, worstRoute=${worst}, largestChunk=${largest}`,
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
