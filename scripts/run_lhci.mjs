#!/usr/bin/env node
/**
 * Runner hermético de Lighthouse CI (`check:lhci`) para o monorepo arkhe-chain.
 *
 * Para cada alvo selecionado (`site`, `arkhe-intra`, `arkhe-enterprise`,
 * `arkhe-govtech`, `melodic-lab`), o script:
 *   1. Verifica os artefatos de build locais do alvo.
 *   2. Sobe o servidor local em 127.0.0.1 e aguarda resposta HTTP pronta.
 *   3. Executa `@lhci/cli` local (`node_modules/.bin/lhci autorun`) aplicando
 *      estritamente os budgets de `.lighthouserc.json`.
 *   4. Encerra o grupo de processos do servidor ao finalizar (inclusive em erro).
 */
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DEFAULT_CONFIG_PATH = path.join(ROOT_DIR, '.lighthouserc.json');
const READY_TIMEOUT_MS = Number(process.env.LHCI_READY_TIMEOUT_MS || 60_000);
const POLL_INTERVAL_MS = 300;

export const TARGETS = Object.freeze({
  site: {
    name: 'site',
    url: 'http://127.0.0.1:4173/arkhe-chain/',
    command: 'npm',
    args: ['--prefix', 'site', 'run', 'preview', '--', '--host', '127.0.0.1', '--port', '4173', '--strictPort'],
    prerequisitePath: path.join(ROOT_DIR, 'site', 'dist', 'index.html'),
    buildHint: 'npm --prefix site run build',
  },
  'arkhe-intra': {
    name: 'arkhe-intra',
    url: 'http://127.0.0.1:3003/',
    command: 'pnpm',
    args: ['--filter', '@arkhe/intra', 'start'],
    prerequisitePath: path.join(ROOT_DIR, 'apps', 'arkhe-intra', '.next', 'BUILD_ID'),
    buildHint: 'pnpm build:intra',
  },
  'arkhe-enterprise': {
    name: 'arkhe-enterprise',
    url: 'http://127.0.0.1:3004/',
    command: 'pnpm',
    args: ['--filter', '@arkhe/enterprise', 'start'],
    prerequisitePath: path.join(ROOT_DIR, 'apps', 'arkhe-enterprise', '.next', 'BUILD_ID'),
    buildHint: 'pnpm build:enterprise',
  },
  'arkhe-govtech': {
    name: 'arkhe-govtech',
    url: 'http://127.0.0.1:3012/',
    command: 'pnpm',
    args: ['--filter', '@arkhe/govtech', 'start'],
    prerequisitePath: path.join(ROOT_DIR, 'apps', 'arkhe-govtech', '.next', 'BUILD_ID'),
    buildHint: 'pnpm build:govtech',
  },
  'melodic-lab': {
    name: 'melodic-lab',
    url: 'http://127.0.0.1:3001/',
    command: 'pnpm',
    args: ['--filter', '@arkhe/melodic-lab', 'run', 'serve:ssr:app'],
    prerequisitePath: path.join(ROOT_DIR, 'apps', 'melodic-lab', 'dist', 'app', 'server', 'server.mjs'),
    buildHint: 'pnpm --filter @arkhe/melodic-lab build',
  },
});

const TARGET_NAMES = Object.keys(TARGETS);

/**
 * Faz o parse de argumentos CLI (`--target=...`, `--config=...`, `--list-targets`).
 * @param {string[]} argv
 */
export function parseArgs(argv) {
  /** @type {string[]} */
  const requestedTargets = [];
  let configPath = DEFAULT_CONFIG_PATH;
  let listTargets = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--') continue;
    if (arg === '--list-targets') {
      listTargets = true;
      continue;
    }
    if (arg.startsWith('--target=')) {
      const value = arg.slice('--target='.length);
      for (const item of value.split(',')) {
        const trimmed = item.trim();
        if (trimmed) requestedTargets.push(trimmed);
      }
      continue;
    }
    if (arg === '--target') {
      const next = argv[i + 1];
      if (!next) {
        throw new Error('Flag --target exige um valor (ex.: --target=site).');
      }
      i += 1;
      for (const item of next.split(',')) {
        const trimmed = item.trim();
        if (trimmed) requestedTargets.push(trimmed);
      }
      continue;
    }
    if (arg.startsWith('--config=')) {
      configPath = path.resolve(ROOT_DIR, arg.slice('--config='.length));
      continue;
    }
    if (arg === '--config') {
      const next = argv[i + 1];
      if (!next) {
        throw new Error('Flag --config exige um caminho de arquivo.');
      }
      i += 1;
      configPath = path.resolve(ROOT_DIR, next);
      continue;
    }
    throw new Error(`Argumento não suportado: ${arg}. Use --target=<alvo>, --config=<arquivo> ou --list-targets.`);
  }

  const resolvedTargets = requestedTargets.length > 0 ? requestedTargets : TARGET_NAMES;
  for (const name of resolvedTargets) {
    if (!Object.hasOwn(TARGETS, name)) {
      throw new Error(
        `Alvo LHCI desconhecido: "${name}". Alvos suportados: ${TARGET_NAMES.join(', ')}.`,
      );
    }
  }

  return { targets: resolvedTargets, configPath, listTargets };
}

function resolveChromePath() {
  if (process.env.CHROME_PATH && existsSync(process.env.CHROME_PATH)) {
    return process.env.CHROME_PATH;
  }
  const candidates = ['/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser'];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  return undefined;
}

function resolveLhciBin() {
  const binName = process.platform === 'win32' ? 'lhci.cmd' : 'lhci';
  const localBin = path.join(ROOT_DIR, 'node_modules', '.bin', binName);
  if (!existsSync(localBin)) {
    throw new Error(
      `Binário local @lhci/cli ausente em ${localBin}. Execute "pnpm install" na raiz do repositório.`,
    );
  }
  return localBin;
}

/**
 * Encerra um processo-filho (e seu grupo no Unix) de forma determinística.
 * @param {import('node:child_process').ChildProcess} child
 */
async function stopChildProcess(child) {
  if (!child || child.exitCode !== null || child.killed) return;
  const pid = child.pid;
  if (!pid) return;

  const sendSignal = (signal) => {
    try {
      if (process.platform !== 'win32') {
        process.kill(-pid, signal);
      } else {
        child.kill(signal);
      }
    } catch {
      // Processo já encerrado.
    }
  };

  sendSignal('SIGTERM');
  const deadline = Date.now() + 3000;
  while (Date.now() < deadline && child.exitCode === null) {
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  if (child.exitCode === null) {
    sendSignal('SIGKILL');
  }
}

/**
 * Aguarda até que a URL responda com status HTTP 2xx/3xx ou até o servidor cair.
 * @param {string} url
 * @param {import('node:child_process').ChildProcess} child
 * @param {() => string} getLogs
 */
async function waitForServer(url, child, getLogs) {
  const deadline = Date.now() + READY_TIMEOUT_MS;
  let lastError = 'sem resposta';

  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(
        `Servidor encerrou prematuramente (código ${child.exitCode}) antes de responder em ${url}.\n${getLogs()}`,
      );
    }

    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 2000);
      const response = await fetch(url, { redirect: 'manual', signal: controller.signal });
      clearTimeout(timeout);
      if (response.status >= 200 && response.status < 400) {
        return;
      }
      lastError = `HTTP ${response.status}`;
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }

    await new Promise((resolve) => setTimeout(resolve, POLL_INTERVAL_MS));
  }

  throw new Error(
    `Tempo esgotado (${READY_TIMEOUT_MS}ms) aguardando ${url} (último erro: ${lastError}).\n${getLogs()}`,
  );
}

/**
 * Executa coleta e asserção hermética do LHCI para um único alvo.
 * @param {typeof TARGETS[keyof typeof TARGETS]} target
 * @param {Record<string, any>} baseConfig
 * @param {string} lhciBin
 * @param {string | undefined} chromePath
 */
async function runTarget(target, baseConfig, lhciBin, chromePath) {
  if (!existsSync(target.prerequisitePath)) {
    throw new Error(
      `Artefato de build ausente para "${target.name}" (${path.relative(ROOT_DIR, target.prerequisitePath)}). Execute: ${target.buildHint}`,
    );
  }

  console.log(`[check:lhci] Iniciando servidor hermético para "${target.name}" (${target.url})...`);
  const logs = [];
  const appendLog = (chunk) => {
    const text = chunk.toString('utf8');
    logs.push(text);
    if (logs.length > 40) logs.shift();
  };

  const child = spawn(target.command, target.args, {
    cwd: ROOT_DIR,
    detached: process.platform !== 'win32',
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, CI: 'true' },
  });
  child.stdout?.on('data', appendLog);
  child.stderr?.on('data', appendLog);

  const cleanupOnSignal = () => {
    void stopChildProcess(child);
    process.exit(130);
  };
  process.once('SIGINT', cleanupOnSignal);
  process.once('SIGTERM', cleanupOnSignal);

  const tmpDir = mkdtempSync(path.join(os.tmpdir(), `arkhe-lhci-${target.name}-`));
  try {
    await waitForServer(target.url, child, () => logs.join(''));
    console.log(`[check:lhci] Servidor pronto em ${target.url}. Executando lhci autorun...`);

    const baseCollect = { ...(baseConfig?.ci?.collect ?? {}) };
    delete baseCollect.startServerCommand;
    delete baseCollect.startServerReadyPattern;

    const baseOutputDir = baseConfig?.ci?.upload?.outputDir || '/tmp/lhci-arkhe-chain';
    const targetOutputDir = path.join(baseOutputDir, target.name);
    mkdirSync(targetOutputDir, { recursive: true });

    const targetConfig = {
      ci: {
        ...baseConfig.ci,
        collect: {
          ...baseCollect,
          url: [target.url],
        },
        upload: {
          ...(baseConfig?.ci?.upload ?? { target: 'filesystem' }),
          outputDir: targetOutputDir,
        },
      },
    };

    const tempConfigPath = path.join(tmpDir, 'lighthouserc.json');
    writeFileSync(tempConfigPath, `${JSON.stringify(targetConfig, null, 2)}\n`, 'utf8');

    const env = { ...process.env };
    if (chromePath) {
      env.CHROME_PATH = chromePath;
    }

    const result = spawnSync(lhciBin, ['autorun', `--config=${tempConfigPath}`], {
      cwd: tmpDir,
      stdio: 'inherit',
      env,
    });

    if (result.status !== 0) {
      throw new Error(
        `lhci autorun falhou para "${target.name}" com código ${result.status ?? 'desconhecido'}.`,
      );
    }

    console.log(`[check:lhci] OK "${target.name}" (${target.url}) -> ${targetOutputDir}`);
  } finally {
    process.off('SIGINT', cleanupOnSignal);
    process.off('SIGTERM', cleanupOnSignal);
    await stopChildProcess(child);
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function main() {
  const { targets, configPath, listTargets } = parseArgs(process.argv.slice(2));

  if (listTargets) {
    for (const name of TARGET_NAMES) {
      console.log(name);
    }
    return;
  }

  if (!existsSync(configPath)) {
    throw new Error(`Arquivo de configuração LHCI não encontrado: ${configPath}`);
  }

  const baseConfig = JSON.parse(readFileSync(configPath, 'utf8'));
  const lhciBin = resolveLhciBin();
  const chromePath = resolveChromePath();

  for (const targetName of targets) {
    await runTarget(TARGETS[targetName], baseConfig, lhciBin, chromePath);
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main().catch((err) => {
    console.error(`[check:lhci] ERRO: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
