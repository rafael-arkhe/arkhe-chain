import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { root } from '../lib/paths.mjs';

export function requiredArtifacts(workspaceRoot, includeWeb = false) {
  const files = [
    resolve(workspaceRoot, 'verification/crates/arkhe-verify-wasm/pkg/arkhe_verify_wasm.js'),
  ];
  if (includeWeb) {
    files.push(resolve(workspaceRoot, 'apps/arkhe-intra/public/verifier/arkhe_verify_wasm.js'));
  }
  return files;
}

export function findPython(platform = process.platform, runner = spawnSync) {
  const candidates = platform === 'win32' ? ['python', 'py'] : ['python3', 'python'];
  for (const candidate of candidates) {
    const probe = runner(candidate, ['--version'], { stdio: 'ignore' });
    if (!probe.error && probe.status === 0) return candidate;
  }
  return null;
}

export function ensureWasm({
  workspaceRoot = root,
  includeWeb = false,
  platform = process.platform,
  runner = spawnSync,
  exists = existsSync,
  logger = console,
} = {}) {
  const artifacts = requiredArtifacts(workspaceRoot, includeWeb);
  const missing = artifacts.filter(file => !exists(file));
  if (missing.length === 0) return { built: false, artifacts };

  const python = findPython(platform, runner);
  if (!python) {
    throw new Error(
      `Missing WASM verifier artifacts (${missing.join(', ')}) and Python was not found to run scripts/build_verifier.py. Run "pnpm verify:wasm" first.`,
    );
  }

  logger.log('[ensure-wasm] Building missing arkhe-verify-wasm artifacts via scripts/build_verifier.py...');
  const buildScript = resolve(workspaceRoot, 'scripts/build_verifier.py');
  const result = runner(python, [buildScript], { cwd: workspaceRoot, stdio: 'inherit' });
  if (result.error) {
    throw new Error(`Failed to execute ${python} ${buildScript}: ${result.error.message}`);
  }
  if (result.status !== 0) {
    throw new Error(
      `scripts/build_verifier.py exited with status ${result.status}. Ensure rustup target wasm32-unknown-unknown and wasm-pack are installed, then retry "pnpm verify:wasm".`,
    );
  }

  const stillMissing = artifacts.filter(file => !exists(file));
  if (stillMissing.length > 0) {
    throw new Error(`WASM verifier build succeeded but expected files are still missing: ${stillMissing.join(', ')}`);
  }
  return { built: true, artifacts };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    ensureWasm({ includeWeb: process.argv.includes('--web') });
  } catch (error) {
    console.error(`[ensure-wasm] ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  }
}
