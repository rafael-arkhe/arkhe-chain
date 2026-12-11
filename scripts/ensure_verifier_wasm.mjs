#!/usr/bin/env node
/**
 * Ensure the Arkhe BLAKE3/Ed25519 WASM verifier artifacts exist for both
 * Node tests (verification/crates/arkhe-verify-wasm/pkg/arkhe_verify_wasm.js)
 * and the browser offline verifier (apps/arkhe-intra/public/verifier/).
 *
 * Behavior:
 *  - If all required artifacts are already present (and --force is not set), exits 0 immediately.
 *  - If ARKHE_WASM_CACHE_DIR is set and contains prebuilt artifacts, restores them.
 *  - Otherwise invokes scripts/build_verifier.py (wasm-pack) to compile them.
 */
import { existsSync, cpSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const NODE_PKG_DIR = resolve(ROOT, 'verification/crates/arkhe-verify-wasm/pkg');
const WEB_VERIFIER_DIR = resolve(ROOT, 'apps/arkhe-intra/public/verifier');

const REQUIRED_FILES = [
  resolve(NODE_PKG_DIR, 'arkhe_verify_wasm.js'),
  resolve(NODE_PKG_DIR, 'arkhe_verify_wasm_bg.wasm'),
  resolve(WEB_VERIFIER_DIR, 'arkhe_verify_wasm.js'),
  resolve(WEB_VERIFIER_DIR, 'arkhe_verify_wasm_bg.wasm'),
];

const EXE_SUFFIX = process.platform === 'win32' ? '.exe' : '';
const REPRESENTATION_BINARIES = [
  resolve(ROOT, `target/debug/arkhe-representation-anchor${EXE_SUFFIX}`),
  resolve(ROOT, `target/release/arkhe-representation-anchor${EXE_SUFFIX}`),
];

function ensureRepresentationEngine() {
  if (process.env.ARKHE_SKIP_NATIVE_ANCHOR === '1') return;
  if (REPRESENTATION_BINARIES.some((p) => existsSync(p))) return;
  const cargoProbe = spawnSync('cargo', ['--version'], { stdio: 'ignore' });
  if (cargoProbe.status !== 0) return;
  console.log('[ensure:wasm] Building arkhe-representation-anchor binary for enterprise tests...');
  const build = spawnSync(
    'cargo',
    ['build', '--locked', '-p', 'arkhe-wormgraph', '--bin', 'arkhe-representation-anchor'],
    { cwd: ROOT, stdio: 'inherit' },
  );
  if (build.status !== 0) {
    process.exit(build.status ?? 1);
  }
}

const force = process.argv.includes('--force');

function allArtifactsPresent() {
  return REQUIRED_FILES.every((filePath) => existsSync(filePath));
}

function tryRestoreFromCache() {
  const cacheDir = process.env.ARKHE_WASM_CACHE_DIR;
  if (!cacheDir) return false;
  const cachedPkg = resolve(cacheDir, 'pkg');
  const cachedWeb = resolve(cacheDir, 'verifier');
  if (
    !existsSync(resolve(cachedPkg, 'arkhe_verify_wasm.js')) ||
    !existsSync(resolve(cachedWeb, 'arkhe_verify_wasm.js'))
  ) {
    return false;
  }
  mkdirSync(NODE_PKG_DIR, { recursive: true });
  mkdirSync(WEB_VERIFIER_DIR, { recursive: true });
  cpSync(cachedPkg, NODE_PKG_DIR, { recursive: true, force: true });
  cpSync(cachedWeb, WEB_VERIFIER_DIR, { recursive: true, force: true });
  return allArtifactsPresent();
}

function findPython() {
  const candidates = process.platform === 'win32' ? ['python', 'py', 'python3'] : ['python3', 'python'];
  for (const bin of candidates) {
    const probe = spawnSync(bin, ['--version'], { stdio: 'ignore' });
    if (probe.status === 0) return bin;
  }
  return null;
}

if (!force && allArtifactsPresent()) {
  ensureRepresentationEngine();
  process.exit(0);
}

if (!force && tryRestoreFromCache()) {
  console.log('[ensure:wasm] Restored arkhe_verify_wasm artifacts from ARKHE_WASM_CACHE_DIR.');
  ensureRepresentationEngine();
  process.exit(0);
}

const python = findPython();
if (!python) {
  console.error('[ensure:wasm] Missing arkhe_verify_wasm.js and could not locate python/python3 to run scripts/build_verifier.py.');
  process.exit(1);
}

console.log('[ensure:wasm] Building verification/crates/arkhe-verify-wasm via scripts/build_verifier.py...');
const result = spawnSync(python, [resolve(ROOT, 'scripts/build_verifier.py')], {
  cwd: ROOT,
  stdio: 'inherit',
});

if (result.error) {
  console.error(`[ensure:wasm] Failed to execute ${python}: ${result.error.message}`);
  process.exit(1);
}
if (result.status !== 0) {
  process.exit(result.status ?? 1);
}
if (!allArtifactsPresent()) {
  console.error('[ensure:wasm] Build completed but required arkhe_verify_wasm artifacts are still missing.');
  process.exit(1);
}
ensureRepresentationEngine();
console.log('[ensure:wasm] Verified arkhe_verify_wasm artifacts are ready.');
