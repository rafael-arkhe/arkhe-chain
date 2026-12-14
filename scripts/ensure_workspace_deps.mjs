#!/usr/bin/env node
/**
 * Garante que todas as dependências workspace:* de um pacote sejam compiladas
 * em ordem topológica via `pnpm --filter <packageName>^... build`.
 *
 * Modos de uso:
 *  1. Pré-build de aplicativo (padrão):
 *     node ../../scripts/ensure_workspace_deps.mjs [@arkhe/melodic-lab]
 *     Se `ARKHE_SKIP_WORKSPACE_PREBUILD=1` estiver definido, encerra com código 0
 *     sem recompilar dependências (evitando recursão e builds duplicados).
 *
 *  2. Execução com guarda de ambiente (`--exec`):
 *     node scripts/ensure_workspace_deps.mjs --exec <cmd> [...args]
 *     Executa o comando filho com `ARKHE_SKIP_WORKSPACE_PREBUILD=1` definido,
 *     de forma portável entre Linux, macOS e Windows.
 */
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const SKIP_ENV_VAR = 'ARKHE_SKIP_WORKSPACE_PREBUILD';
const args = process.argv.slice(2);

function runCommand(command, commandArgs, options = {}) {
  const result = spawnSync(command, commandArgs, {
    cwd: ROOT,
    stdio: 'inherit',
    shell: process.platform === 'win32',
    ...options,
  });

  if (result.error) {
    console.error(`[ensure-workspace-deps] Falha ao executar ${command}: ${result.error.message}`);
    process.exit(1);
  }

  if (result.status !== 0) {
    process.exit(result.status ?? 1);
  }
}

if (args[0] === '--exec') {
  const [command, ...commandArgs] = args.slice(1);
  if (!command) {
    console.error('[ensure-workspace-deps] Uso: ensure_workspace_deps.mjs --exec <cmd> [...args]');
    process.exit(1);
  }

  runCommand(command, commandArgs, {
    env: {
      ...process.env,
      [SKIP_ENV_VAR]: '1',
    },
  });
  process.exit(0);
}

if (process.env[SKIP_ENV_VAR] === '1') {
  process.exit(0);
}

let packageName = args[0];
if (!packageName) {
  try {
    const manifest = JSON.parse(readFileSync(resolve(process.cwd(), 'package.json'), 'utf8'));
    packageName = manifest.name;
  } catch (error) {
    console.error(`[ensure-workspace-deps] Não foi possível determinar o nome do pacote: ${error.message}`);
    process.exit(1);
  }
}

if (!packageName) {
  console.error('[ensure-workspace-deps] Nome do pacote ausente.');
  process.exit(1);
}

runCommand('pnpm', ['--filter', `${packageName}^...`, 'build'], {
  env: {
    ...process.env,
    [SKIP_ENV_VAR]: '1',
  },
});
