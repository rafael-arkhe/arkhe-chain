#!/usr/bin/env node
/**
 * Runner hermético de Lighthouse CI (`check:lhci`) para o workspace `arkhe-chain`.
 *
 * Para cada alvo selecionado (`site`, `arkhe-intra`, `arkhe-enterprise`,
 * `arkhe-govtech`, `melodic-lab`, `preflight`), o script:
 *   1. Garante que o artefato de produção exista (compilando sob demanda quando ausente).
 *   2. Sobe o servidor local correspondente em processo isolado (127.0.0.1) e aguarda prontidão HTTP.
 *   3. Executa `@lhci/cli` local (`node_modules/.bin/lhci autorun`) aplicando
 *      estritamente os budgets de `.lighthouserc.json`.
 *   4. Encerra o grupo de processos do servidor em `finally` (inclusive em erro/sinal).
 *
 * Uso:
 *   node scripts/run_lhci.mjs --config=.lighthouserc.json
 *   node scripts/run_lhci.mjs --config=.lighthouserc.json --target=site
 *   node scripts/run_lhci.mjs --target=site --target=melodic-lab
 *   node scripts/run_lhci.mjs --list-targets
 */
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(SCRIPT_DIR, '..');
const DEFAULT_CONFIG_PATH = path.join(ROOT_DIR, '.lighthouserc.json');
const READY_TIMEOUT_MS = Number(process.env.LHCI_READY_TIMEOUT_MS || 60_000);
const POLL_INTERVAL_MS = 300;

export const TARGETS = Object.freeze({
  site: Object.freeze({
    name: 'site',
    url: 'http://127.0.0.1:4173/arkhe-chain/',
    buildMarker: path.join(ROOT_DIR, 'site', 'dist', 'index.html'),
    buildCmd: ['npm', ['--prefix', 'site', 'run', 'build']],
    serverCmd: [
      'npm',
      ['--prefix', 'site', 'run', 'preview', '--', '--host', '127.0.0.1', '--port', '4173', '--strictPort'],
    ],
    cwd: ROOT_DIR,
    env: {},
  }),
  'arkhe-intra': Object.freeze({
    name: 'arkhe-intra',
    url: 'http://127.0.0.1:3003/',
    buildMarker: path.join(ROOT_DIR, 'apps', 'arkhe-intra', '.next', 'BUILD_ID'),
    buildCmd: ['pnpm', ['--filter', '@arkhe/intra...', 'build']],
    serverCmd: ['pnpm', ['--filter', '@arkhe/intra', 'start']],
    cwd: ROOT_DIR,
    env: {},
  }),
  'arkhe-enterprise': Object.freeze({
    name: 'arkhe-enterprise',
    url: 'http://127.0.0.1:3004/',
    buildMarker: path.join(ROOT_DIR, 'apps', 'arkhe-enterprise', '.next', 'BUILD_ID'),
    buildCmd: ['pnpm', ['--filter', '@arkhe/enterprise...', 'build']],
    serverCmd: ['pnpm', ['--filter', '@arkhe/enterprise', 'start']],
    cwd: ROOT_DIR,
    env: {},
  }),
  'arkhe-govtech': Object.freeze({
    name: 'arkhe-govtech',
    url: 'http://127.0.0.1:3012/',
    buildMarker: path.join(ROOT_DIR, 'apps', 'arkhe-govtech', '.next', 'BUILD_ID'),
    buildCmd: ['pnpm', ['--filter', '@arkhe/govtech...', 'build']],
    serverCmd: ['pnpm', ['--filter', '@arkhe/govtech', 'start']],
    cwd: ROOT_DIR,
    env: {},
  }),
  'melodic-lab': Object.freeze({
    name: 'melodic-lab',
    url: 'http://127.0.0.1:3001/',
    buildMarker: path.join(ROOT_DIR, 'apps', 'melodic-lab', 'dist', 'app', 'server', 'server.mjs'),
    buildCmd: ['pnpm', ['--filter', '@arkhe/melodic-lab...', 'build']],
    serverCmd: ['node', ['dist/app/server/server.mjs']],
    cwd: path.join(ROOT_DIR, 'apps', 'melodic-lab'),
    env: { PORT: '3001' },
  }),
  preflight: Object.freeze({
    name: 'preflight',
    url: 'http://127.0.0.1:3000/',
    buildMarker: path.join(ROOT_DIR, 'apps', 'preflight', 'dist', 'app', 'server', 'server.mjs'),
    buildCmd: ['pnpm', ['--filter', '@arkhe/preflight-ui...', 'build']],
    serverCmd: ['node', ['dist/app/server/server.mjs']],
    cwd: path.join(ROOT_DIR, 'apps', 'preflight'),
    env: { PORT: '3000' },
  }),
});

const TARGET_NAMES = Object.keys(TARGETS);

/**
 * Faz o parse de argumentos CLI (`--target=...`, `--config=...`, `--list-targets`).
 * @param {string[]} argv
 */
export function parseArgs(argv) {
  let configPath = DEFAULT_CONFIG_PATH;
  /** @type {string[]} */
  const requestedTargets = [];
  let listTargets = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--') continue;

    if (arg === '--list-targets') {
      listTargets = true;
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
    if (arg.startsWith('--target=')) {
      const raw = arg.slice('--target='.length);
      for (const part of raw.split(',')) {
        const trimmed = part.trim();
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
      for (const part of next.split(',')) {
        const trimmed = part.trim();
        if (trimmed) requestedTargets.push(trimmed);
      }
      continue;
    }
    throw new Error(
      `Argumento não suportado em run_lhci.mjs: ${arg}. Use --target=<alvo>, --config=<arquivo> ou --list-targets.`,
    );
  }

  const targetNames = requestedTargets.length > 0 ? requestedTargets : TARGET_NAMES;
  const uniqueTargets = [...new Set(targetNames)];
  for (const name of uniqueTargets) {
    if (!Object.hasOwn(TARGETS, name)) {
      throw new Error(
        `Alvo LHCI inválido "${name}". Alvos suportados: ${TARGET_NAMES.join(', ')}.`,
      );
    }
  }

  return { configPath, targets: uniqueTargets, targetNames: uniqueTargets, listTargets };
}

function resolveChromePath() {
  const candidates = [
    process.env.CHROME_PATH,
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean);

  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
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

async function waitForHttpReady(url, child, timeoutMs = READY_TIMEOUT_MS) {
  const deadline = Date.now() + timeoutMs;
  let exitedCode = null;
  let exitedSignal = null;
  let lastError = 'sem resposta';

  child.once('exit', (code, signal) => {
    exitedCode = code;
    exitedSignal = signal;
  });

  while (Date.now() < deadline) {
    if (exitedCode !== null || exitedSignal !== null || child.exitCode !== null) {
      throw new Error(
        `Servidor para ${url} encerrou prematuramente (code=${exitedCode ?? child.exitCode}, signal=${exitedSignal})`,
      );
    }
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 2000);
      const response = await fetch(url, { redirect: 'follow', signal: controller.signal });
      clearTimeout(timeout);
      if (response.status < 500) {
        return;
      }
      lastError = `HTTP ${response.status}`;
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
    await new Promise((resolve) => setTimeout(resolve, POLL_INTERVAL_MS));
  }

  throw new Error(
    `Timeout aguardando prontidão HTTP de ${url} (${timeoutMs}ms; último erro: ${lastError})`,
  );
}

async function stopProcessGroup(child) {
  if (!child || child.exitCode !== null || child.killed) return;
  const pid = child.pid;
  if (!pid) return;

  try {
    if (process.platform === 'win32') {
      child.kill('SIGTERM');
    } else {
      process.kill(-pid, 'SIGTERM');
    }
  } catch {
    return;
  }

  const closed = await new Promise((resolve) => {
    const timer = setTimeout(() => resolve(false), 3000);
    child.once('exit', () => {
      clearTimeout(timer);
      resolve(true);
    });
  });

  if (!closed) {
    try {
      if (process.platform === 'win32') {
        child.kill('SIGKILL');
      } else {
        process.kill(-pid, 'SIGKILL');
      }
    } catch {
      // Processo já encerrado
    }
  }
}

function ensureBuilt(target) {
  if (existsSync(target.buildMarker)) return;
  console.log(
    `[check:lhci] Artefato ausente (${path.relative(ROOT_DIR, target.buildMarker)}); compilando ${target.name}...`,
  );
  const [cmd, args] = target.buildCmd;
  const res = spawnSync(cmd, args, {
    cwd: ROOT_DIR,
    stdio: 'inherit',
    env: process.env,
  });
  if (res.status !== 0) {
    throw new Error(`Falha ao compilar alvo ${target.name} (exit=${res.status ?? 'signal'})`);
  }
  if (!existsSync(target.buildMarker)) {
    throw new Error(
      `Build de ${target.name} concluiu sem gerar ${path.relative(ROOT_DIR, target.buildMarker)}`,
    );
  }
}

async function runTarget(target, baseConfig, lhciBin, chromePath) {
  ensureBuilt(target);

  const tmpDir = mkdtempSync(path.join(os.tmpdir(), `arkhe-lhci-${target.name}-`));
  const tmpConfigPath = path.join(tmpDir, 'lighthouserc.json');
  const baseOutputDir = baseConfig?.ci?.upload?.outputDir ?? '/tmp/lhci-arkhe-chain';
  const targetOutputDir = path.join(baseOutputDir, target.name);
  mkdirSync(targetOutputDir, { recursive: true });

  const baseCollect = { ...(baseConfig?.ci?.collect ?? {}) };
  delete baseCollect.startServerCommand;
  delete baseCollect.startServerReadyPattern;

  const perTargetConfig = {
    ci: {
      ...baseConfig.ci,
      collect: {
        ...baseCollect,
        url: [target.url],
        numberOfRuns: baseCollect.numberOfRuns ?? 1,
        ...(chromePath ? { chromePath } : {}),
        settings: {
          ...(baseCollect.settings ?? {}),
        },
      },
      assert: baseConfig?.ci?.assert ?? {},
      upload: {
        ...(baseConfig?.ci?.upload ?? { target: 'filesystem' }),
        outputDir: targetOutputDir,
      },
    },
  };
  writeFileSync(tmpConfigPath, `${JSON.stringify(perTargetConfig, null, 2)}\n`, 'utf8');

  const [serverBin, serverArgs] = target.serverCmd;
  console.log(`[check:lhci] Iniciando servidor hermético para ${target.name} (${target.url})...`);
  const serverProc = spawn(serverBin, serverArgs, {
    cwd: target.cwd,
    env: { ...process.env, CI: 'true', ...target.env },
    detached: process.platform !== 'win32',
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let serverLogs = '';
  const appendLog = (chunk) => {
    serverLogs = (serverLogs + chunk.toString('utf8')).slice(-4000);
  };
  serverProc.stdout?.on('data', appendLog);
  serverProc.stderr?.on('data', appendLog);

  const cleanupOnSignal = () => {
    void stopProcessGroup(serverProc);
    process.exit(130);
  };
  process.once('SIGINT', cleanupOnSignal);
  process.once('SIGTERM', cleanupOnSignal);

  try {
    await waitForHttpReady(target.url, serverProc);
    console.log(`[check:lhci] Servidor ${target.name} pronto; executando lhci autorun...`);

    const lhciRes = spawnSync(lhciBin, ['autorun', `--config=${tmpConfigPath}`], {
      cwd: tmpDir,
      stdio: 'inherit',
      env: {
        ...process.env,
        ...(chromePath ? { CHROME_PATH: chromePath } : {}),
      },
    });

    if (lhciRes.status !== 0) {
      throw new Error(`lhci autorun falhou para ${target.name} (exit=${lhciRes.status ?? 'signal'})`);
    }
    console.log(`[check:lhci] OK ${target.name} (relatório em ${targetOutputDir})`);
  } catch (err) {
    if (serverLogs.trim()) {
      console.error(`[check:lhci] Últimos logs do servidor ${target.name}:\n${serverLogs}`);
    }
    throw err;
  } finally {
    process.off('SIGINT', cleanupOnSignal);
    process.off('SIGTERM', cleanupOnSignal);
    await stopProcessGroup(serverProc);
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function main() {
  const { configPath, targetNames, listTargets } = parseArgs(process.argv.slice(2));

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

  const configuredUrls = baseConfig?.ci?.collect?.url ?? [];
  for (const name of targetNames) {
    const target = TARGETS[name];
    if (!configuredUrls.includes(target.url)) {
      throw new Error(
        `URL ${target.url} do alvo ${name} não está declarada em ${path.relative(ROOT_DIR, configPath)}`,
      );
    }
  }

  for (const name of targetNames) {
    await runTarget(TARGETS[name], baseConfig, lhciBin, chromePath);
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main().catch((err) => {
    console.error(`[check:lhci] FALHA: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
