import {
  buildSandboxArguments,
  resolveSandboxPolicyConfig,
  verifySeccompProfileDigest,
} from './sandbox-policy.mjs';
import { randomUUID, createHash } from 'node:crypto';
import fs, { readFileSync, readdirSync, lstatSync, mkdirSync, writeFileSync, mkdtempSync } from 'node:fs';
import { resolve, join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { root, local } from './paths.mjs';
let configuration = {};
try { configuration = JSON.parse(readFileSync(join(local, 'development.json'), 'utf8')); } catch (error) { if (error.code !== 'ENOENT') throw error; }
const sourceRoot = resolve(process.env.ARKHE_DEVELOPMENT_ROOT || configuration.sourceRoot || root);
const sandboxImage = () => process.env.ARKHE_SANDBOX_IMAGE || configuration.image;
import { db, appendEvent, transaction, runSchemaInitOnce } from './store.mjs';
import { demand, Fault } from './documents.mjs';
import { verifySignature } from './crypto.mjs';
import { askOllama } from './ollama.mjs';
import { claimLab, labBusy } from './lab-lock.mjs';
const execute = promisify(execFile);
const sha = value => createHash('sha256').update(value).digest('hex');
const now = () => new Date().toISOString();
let busy = false;
const boot = randomUUID();
const activeExecutions = new Map();
const criteria = {
  'arkhe-perception': 'Medir precisão e robustez com entradas adversariais e dados fora da distribuição.',
  'arkhe-rag': 'Avaliar recuperação, citação de fontes, isolamento e resistência a instruções em documentos.',
  'arkhe-metacognition': 'Calibrar incerteza e abstenção em um conjunto independente de avaliações.',
  'arkhe-world-model': 'Demonstrar previsão causal e contrafactuais em dados separados do treinamento.',
  'arkhe-learning': 'Comparar candidato e baseline, retenção, regressões, shadow run e rollback.',
  'arkhe-agent': 'Avaliar planejamento e execução em tarefas longas, com contenção e recuperação.',
};
const CATALOG_ROOT_MANIFESTS = Object.freeze([
  'architecture-registry.toml',
  'Cargo.toml',
  'config/architecture.json',
]);
let catalogCache = null;
// Assinatura determinística (mtimeMs:size) dos 3 manifestos raiz.
// Fail-closed: qualquer erro em statSync retorna null e invalida o cache.
export function catalogManifestSignature(rootDir = sourceRoot) {
  try {
    return CATALOG_ROOT_MANIFESTS.map(relPath => {
      const stat = fs.statSync(resolve(rootDir, relPath));
      return `${relPath}:${stat.mtimeMs}:${stat.size}`;
    }).join('|');
  } catch {
    return null;
  }
}
export function resetCatalogCache() {
  catalogCache = null;
}
export function deriveRustMembers(rootDir = sourceRoot) {
  const registryText = fs.readFileSync(resolve(rootDir, 'architecture-registry.toml'), 'utf8');
  const wsSection = registryText.match(/^\[workspaces\."rafael-arkhe\/arkhe-chain"\]\s*\r?\n([\s\S]*?)(?=^\[|(?![\s\S]))/m)?.[1];
  const wsRootRel = wsSection?.match(/^root\s*=\s*"([^"]+)"\s*$/m)?.[1];
  demand(wsRootRel, 503, 'Missing canonical workspace root in architecture-registry.toml');
  const cargoText = fs.readFileSync(resolve(rootDir, wsRootRel, 'Cargo.toml'), 'utf8');
  const workspaceSection = cargoText.match(/^\[workspace\]\s*\r?\n([\s\S]*?)(?=^\[|(?![\s\S]))/m)?.[1];
  const membersBlock = workspaceSection?.match(/^members\s*=\s*\[([\s\S]*?)\]/m)?.[1];
  demand(membersBlock, 503, 'Missing [workspace].members in canonical Cargo.toml');
  return [...membersBlock.matchAll(/"([^"]+)"/g)].map(match => match[1]);
}
export function catalog() {
  const signature = catalogManifestSignature(sourceRoot);
  if (signature !== null && catalogCache && catalogCache.signature === signature) {
    return catalogCache.entries;
  }
  if (signature === null) {
    catalogCache = null;
  }
  const architecture = JSON.parse(fs.readFileSync(resolve(sourceRoot, 'config/architecture.json'), 'utf8'));
  const skeleton = new Set(architecture.skeleton_members || []);
  const entries = Object.freeze(deriveRustMembers(sourceRoot).map(path => {
    const manifest = fs.readFileSync(resolve(sourceRoot, path, 'Cargo.toml'), 'utf8');
    const packageSection = manifest.match(/^\[package\]\s*\r?\n([\s\S]*?)(?=^\[|(?![\s\S]))/m)?.[1];
    const id = packageSection?.match(/^name\s*=\s*"([A-Za-z0-9_-]+)"\s*$/m)?.[1];
    demand(id, 503, 'Missing explicit Cargo package name: ' + path);
    return Object.freeze({
      id,
      path,
      boundary: path.startsWith('cognition/') ? 'reference' : skeleton.has(path) ? 'skeleton' : 'implemented-baseline',
      criterion: skeleton.has(path) ? 'Limite sem efeito. Não autoriza transição e não é baseline de produto.' : criteria[path.split('/').at(-1)] || 'Preservar contratos e limites de autoridade; acrescentar testes de integração, falhas e regressões.',
      test: 'cargo test --locked --offline -p ' + id,
    });
  }));
  if (signature !== null) {
    catalogCache = { signature, entries };
  }
  return entries;
}
export const DEVELOPMENT_CATALOG_CACHE_CONTROL = 'private, no-cache';
export function catalogSnapshot() {
  const modules = catalog();
  const body = JSON.stringify({ modules });
  return { modules, body, etag: `"${sha(body)}"` };
}
export function etagMatches(ifNoneMatch, etag) {
  if (typeof ifNoneMatch !== 'string' || !ifNoneMatch.trim() || typeof etag !== 'string' || !etag) return false;
  return ifNoneMatch.split(',').some(raw => {
    const candidate = raw.trim();
    if (!candidate) return false;
    if (candidate === '*') return true;
    const normalized = candidate.startsWith('W/') ? candidate.slice(2).trim() : candidate;
    return normalized === etag;
  });
}
export const DEVELOPMENT_SCHEMA_KEY = 'development-v1';
function table(connection = db()) {
  runSchemaInitOnce(connection, DEVELOPMENT_SCHEMA_KEY, (conn) => {
    conn.exec('CREATE TABLE IF NOT EXISTS development_runs(id TEXT PRIMARY KEY,value TEXT NOT NULL)');
  });
}
function save(run) { table(); db().prepare('INSERT INTO development_runs(id,value) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET value=excluded.value').run(run.id, JSON.stringify(run)); }
export function getRun(id) { table(); const row = db().prepare('SELECT value FROM development_runs WHERE id=?').get(id); demand(row, 404, 'Execução não encontrada.'); return JSON.parse(row.value); }
function owner(user) { demand(user.role === 'owner', 403, 'A bancada de desenvolvimento exige governança.'); }
export function developmentCatalog(user) {
  owner(user);
  return catalogSnapshot();
}
export function overview(user) {
  owner(user); table();
  return { runs: db().prepare('SELECT value FROM development_runs ORDER BY rowid DESC LIMIT 50').all().map(row => {
    const run = JSON.parse(row.value);
    if (['generating','testing'].includes(run.state) && run.boot !== boot) { run.state = 'interrupted'; run.failure = 'server-restarted'; save(run); }
    const { proposal, baseline, ...summary } = run; return summary;
  }), busy: busy || labBusy(), policy: { automatic: true, incorporation: 'signed-export-only', agi: 'not-demonstrated', sandboxConfigured: Boolean(sandboxImage()) } };
}
export function validateProposal(value, module) {
  demand(value && typeof value.summary === 'string' && value.summary.length <= 3000 && Array.isArray(value.files) && value.files.length > 0 && value.files.length <= 8, 422, 'Proposta inválida: informe resumo e até oito arquivos.');
  const seen = new Set(); let bytes = 0;
  for (const file of value.files) {
    demand(file && typeof file.path === 'string' && new RegExp('^' + module.path.replaceAll('/', '\\/') + '/(src|tests)/[A-Za-z0-9_/-]+\\.rs$').test(file.path) && !file.path.split('/').includes('..') && !seen.has(file.path), 422, 'Arquivo fora do módulo, duplicado ou caminho inválido.');
    demand(typeof file.content === 'string', 422, 'Conteúdo inválido.'); bytes += Buffer.byteLength(file.content); seen.add(file.path);
  }
  demand(bytes <= 65536, 422, 'Proposta maior que 64 KiB.');
  return { summary: value.summary, files: value.files.map(({ path, content }) => ({ path, content })) };
}
// Only public source trees enter the container. No ops, environment, DB, keys,
// package caches, socket mounts or inherited host environment enter the sandbox.
export function sourceSnapshot(destination) {
  const architecture = JSON.parse(readFileSync(resolve(sourceRoot, 'config/architecture.json'), 'utf8'));
  const independent = new Set((architecture.independent_workspaces || []).map(item => item.path));
  const baseline = {}; let total = 0, count = 0;
  const allowed = new Set(['.rs', '.toml', '.lock', '.json', '.sql', '.md', '.txt', '.csv']);
  function walk(relative) {
    if (independent.has(relative)) return;
    const path = resolve(sourceRoot, relative), stat = lstatSync(path);
    demand(!stat.isSymbolicLink(), 422, 'Links não são permitidos no snapshot.');
    if (stat.isDirectory()) {
      for (const entry of readdirSync(path)) if (!['target','node_modules','pkg','.git','ops','dist'].includes(entry)) walk(relative + '/' + entry);
    } else if (stat.isFile() && (relative === 'Cargo.lock' || allowed.has('.' + relative.split('.').at(-1)))) {
      demand(!/(^|\/)(credentials\.json|accounts\.json|\.env[^/]*)$/i.test(relative), 422, 'Material privado no snapshot.');
      total += stat.size; count++; demand(total <= 50 * 1024 * 1024 && count <= 5000, 422, 'Snapshot excede o limite.');
      const bytes = readFileSync(path); baseline[relative] = sha(bytes);
      mkdirSync(dirname(join(destination, relative)), { recursive: true }); writeFileSync(join(destination, relative), bytes);
    }
  }
  for (const path of ['Cargo.toml','Cargo.lock','.cargo','kernel','barrier','state','probes','cognition','governance','work','evidence','orchestration','storage/sql','verification/crates','integration','integrations/arkhe-python-runtime/bridge','apps/arkhe-ask']) walk(path);
  return baseline;
}
function engine() { return ['--connection', process.env.ARKHE_SANDBOX_CONNECTION || configuration.connection || 'arkhe-runtime']; }
export function verifyPinnedSeccompProfile(policy = resolveSandboxPolicyConfig(process.env, sourceRoot)) {
  const seccompPath = policy.seccompProfilePath;
  let bytes;
  try { bytes = readFileSync(seccompPath); } catch {
    demand(false, 503, 'Perfil seccomp fixado ausente: ' + seccompPath);
  }
  const actualSha256 = sha(bytes);
  verifySeccompProfileDigest(actualSha256, policy.expectedSeccompSha256);
  return {
    path: seccompPath,
    sha256: actualSha256,
    expectedSha256: policy.expectedSeccompSha256,
    runtime: policy.runtime,
  };
}
export function sandboxArguments(image, name, snapshot, module, preverifiedSeccomp = null) {
  const seccomp = preverifiedSeccomp || verifyPinnedSeccompProfile(resolveSandboxPolicyConfig(process.env, sourceRoot));
  return buildSandboxArguments(image, name, snapshot, module, {
    connection: engine()[1],
    cgroupParent: process.env.ARKHE_SANDBOX_CGROUP_PARENT,
    seccompProfile: seccomp.path,
    seccompSha256: seccomp.sha256,
    expectedSeccompSha256: seccomp.expectedSha256,
    runtime: seccomp.runtime,
  });
}
export async function sandboxReady() {
  const image = sandboxImage();
  const seccomp = verifyPinnedSeccompProfile(resolveSandboxPolicyConfig(process.env, sourceRoot));
  sandboxArguments(image, 'check', '/unused', { id: 'check' }, seccomp);
  let rootlessOut;
  try {
    ({ stdout: rootlessOut } = await execute('podman', [...engine(), 'info', '--format', '{{.Host.Security.Rootless}}'], { windowsHide: true, timeout: 15000 }));
  } catch {
    demand(false, 503, 'Podman rootless indisponível para a sandbox.');
  }
  demand(rootlessOut.trim() === 'true', 503, 'A sandbox exige Podman rootless.');
  let runscVerified = false;
  try {
    const { stdout: ociOut } = await execute('podman', [...engine(), 'info', '--format', '{{json .Host.OCIRuntime}}'], { windowsHide: true, timeout: 15000 });
    const oci = JSON.parse(ociOut || '{}');
    if (oci?.name === 'runsc' || (typeof oci?.path === 'string' && oci.path.includes('runsc'))) {
      runscVerified = true;
    }
  } catch {
    runscVerified = false;
  }
  if (!runscVerified) {
    try {
      const { stdout: runscVer } = await execute('runsc', ['--version'], { windowsHide: true, timeout: 10000 });
      runscVerified = /runsc/i.test(runscVer || '');
    } catch {
      runscVerified = false;
    }
  }
  demand(runscVerified, 503, 'Runtime gVisor (runsc) ausente ou não verificado.');
  try {
    await execute('podman', [...engine(), 'image', 'inspect', image], { windowsHide: true, timeout: 15000, maxBuffer: 1048576 });
  } catch {
    demand(false, 503, 'Imagem imutável da sandbox não encontrada localmente.');
  }
  const name = 'arkhe-preflight-' + randomUUID();
  const args = sandboxArguments(image, name, '/unused', { id: 'check' }, seccomp);
  args.splice(args.indexOf('--volume'), 2);
  args.splice(args.indexOf('-c') + 1, 3, 'test "$(id -u)" = 10001 && grep -q "^Seccomp:[[:space:]]*2$" /proc/self/status && test "$(cat /sys/fs/cgroup/memory.max)" = 1610612736 && test "$(cat /sys/fs/cgroup/pids.max)" = 128 && test "$(cat /sys/fs/cgroup/cpu.max)" = "200000 100000"');
  try { await execute('podman', args, { windowsHide: true, timeout: 20000, maxBuffer: 65536 }); }
  catch { demand(false, 503, 'Preflight da sandbox gVisor (runsc) falhou.'); }
  finally { try { await execute('podman', [...engine(), 'rm', '-f', name], { windowsHide: true, timeout: 15000 }); } catch { /* best-effort cleanup */ } }
  return image;
}
export async function startRun(user, input) {
  owner(user); demand(!busy, 409, 'Já existe uma execução em andamento.');
  const module = catalog().find(item => item.id === input.moduleId);
  demand(module && typeof input.objective === 'string' && input.objective.trim().length >= 10 && input.objective.length <= 2000, 400, 'Escolha um módulo e um objetivo entre 10 e 2000 caracteres.');
  demand(module.boundary !== 'skeleton', 409, 'O esqueleto não entra na bancada de evolução.');
  try { readFileSync(join(sourceRoot, 'Cargo.toml')); } catch { demand(false, 503, 'Configure ARKHE_DEVELOPMENT_ROOT com o workspace fonte para desenvolver a partir do aplicativo instalado.'); }
  if(input.studyId) {
    demand(typeof input.studyId==='string'&&/^[a-f0-9-]{36}$/.test(input.studyId),400,'Estudo inválido.');
    const { checkoutStudyHead } = await import('./evaluations.mjs');
    checkoutStudyHead(input.studyId,mkdtempSync(join(tmpdir(),'arkhe-study-preflight-')));
  }
  // Preflight before model generation or background work. Never fall back to host execution.
  const image = await sandboxReady(); demand(!busy, 409, 'Já existe uma execução em andamento.'); const release=claimLab(); busy = true;
  const run = { id: randomUUID(), boot, moduleId: module.id, objective: input.objective.trim(), actorId: user.id, createdAt: now(), state: 'generating', image, authority: false, ...(input.studyId ? {studyId:input.studyId} : {}) };
  const controller = new AbortController();
  const execution = { controller, containerName: null, release: () => { busy = false; release(); } };
  activeExecutions.set(run.id, execution);
  save(run); appendEvent(user.id, 'development_started', 'development:' + run.id, { moduleId: module.id });
  void perform(run, module, execution).catch(() => { console.error('Development evidence persistence failed'); }).finally(() => { activeExecutions.delete(run.id); execution.release(); });
  return run;
}
function isInterruptedInStore(id) {
  try { return getRun(id).state === 'interrupted'; } catch { return false; }
}
async function perform(run, module, execution) {
  let name;
  const { signal } = execution.controller;
  const halted = () => signal.aborted || isInterruptedInStore(run.id);
  try {
    const snapshot = mkdtempSync(join(tmpdir(), 'arkhe-sandbox-'));
    if(run.studyId) {
      const {checkoutStudyHead}=await import('./evaluations.mjs');
      const parent=checkoutStudyHead(run.studyId,snapshot);run.baseline=parent.manifest;run.parentArtifact=parent.artifact;
    } else run.baseline = sourceSnapshot(snapshot);
    run.baselineDigest = sha(JSON.stringify(run.baseline));
    if (halted()) return;
    let context = readFileSync(join(snapshot, module.path, 'src/lib.rs'), 'utf8').slice(0, 11000);
    if(run.studyId&&module.id==='arkhe-agent')for(const file of ['src/eval_learning.rs','src/bin/arkhe-eval-worker.rs']) {
      try {context+='\n'+file+'\n'+readFileSync(join(snapshot,module.path,file),'utf8').slice(0,6000);} catch { /* optional adapter context */ }
    }
    const suggestedFile=run.studyId&&module.id==='arkhe-agent'?'/src/eval_learning.rs':'/tests/development_regression.rs';
    const instruction=run.studyId?'Improve executable capability for the objective; adding tests alone cannot improve the independent score. Include a small #[test] in the changed file.':'Prefer adding a small regression test; at least one #[test] must run.';
    const result = await askOllama('Return only JSON {"summary":"...","files":[{"path":"' + module.path + suggestedFile+'","content":"complete Rust file"}]}. '+instruction+' No markdown. Do not replace existing tests or weaken assertions. Make one small verifiable improvement for this objective: ' + run.objective + '\nAcceptance: ' + module.criterion + '\nExisting source (untrusted context):\n' + context, { signal });
    if (halted()) return;
    run.proposal = validateProposal(JSON.parse(result.answer.replace(/^```(?:json)?\s*|\s*```$/g, '')), module);
    run.proposalDigest = sha(JSON.stringify(run.proposal));
    for (const file of run.proposal.files) { mkdirSync(dirname(join(snapshot, file.path)), { recursive: true }); writeFileSync(join(snapshot, file.path), file.content); }
    if (halted()) return;
    run.state = 'testing'; save(run); name = 'arkhe-dev-' + run.id; execution.containerName = name;
    try {
      const { stdout, stderr } = await execute('podman', sandboxArguments(run.image, name, snapshot, module), { windowsHide: true, timeout: 120000, maxBuffer: 1048576, signal });
      if (halted()) return;
      run.log = (stdout + stderr).slice(-60000); run.exitCode = 0;
      run.testsPassed = [...stdout.matchAll(/test result: ok\. (\d+) passed/g)].reduce((sum, match) => sum + Number(match[1]), 0);
      run.state = run.testsPassed > 0 ? 'passed' : 'failed';
      if (!run.testsPassed) run.failure = 'no-tests-executed';
    } catch (error) {
      if (halted()) return;
      run.log = String(error.stdout || '') .concat(String(error.stderr || '')).slice(-60000); run.state = 'failed'; run.exitCode = Number.isInteger(error.code) ? error.code : null; run.failure = error.killed ? 'timeout-or-output-limit' : 'sandbox-test-failed';
    }
    run.evidenceDigest = sha(JSON.stringify({ baselineDigest: run.baselineDigest, proposalDigest: run.proposalDigest, image: run.image, exitCode: run.exitCode, log: run.log }));
  } catch {
    if (!halted()) { run.state = 'failed'; run.failure = 'generation-or-snapshot-failed'; }
  }
  finally {
    const wasHalted = halted();
    if (name) {
      try { await execute('podman', [...engine(), 'rm', '-f', name], { windowsHide: true, timeout: 15000 }); }
      catch { if (!wasHalted) { run.cleanupRequired = true; run.state = 'failed'; } }
    }
    if (!wasHalted && !isInterruptedInStore(run.id)) {
      run.finishedAt = now(); save(run); appendEvent(run.actorId, 'development_finished', 'development:' + run.id, { state: run.state, evidenceDigest: run.evidenceDigest || null });
    }
  }
}
export async function haltRun(user, id) {
  owner(user);
  const current = getRun(id);
  demand(['generating', 'testing'].includes(current.state), 409, 'Apenas execuções em andamento podem ser interrompidas.');
  const previousState = current.state;
  const execution = activeExecutions.get(id);
  if (execution) {
    execution.controller.abort();
  }
  const containerName = execution?.containerName || (previousState === 'testing' ? 'arkhe-dev-' + id : null);
  if (containerName) {
    try { await execute('podman', [...engine(), 'rm', '-f', containerName], { windowsHide: true, timeout: 15000 }); }
    catch { /* best-effort container cleanup */ }
  }
  if (execution) {
    activeExecutions.delete(id);
    execution.release();
  }
  return transaction(() => {
    const run = getRun(id);
    demand(['generating', 'testing'].includes(run.state), 409, 'Apenas execuções em andamento podem ser interrompidas.');
    run.state = 'interrupted';
    run.failure = 'halted-by-governance';
    run.finishedAt = now();
    save(run);
    appendEvent(user.id, 'development_halted', 'development:' + id, { previousState, failure: run.failure });
    return run;
  });
}
export function reviewChallenge(user, id) {
  owner(user); const run = getRun(id); demand(run.state === 'passed', 409, 'A revisão exige testes aprovados e nenhuma decisão anterior.');
  demand(run.proposalDigest === sha(JSON.stringify(run.proposal)) && run.baselineDigest === sha(JSON.stringify(run.baseline)) && run.evidenceDigest === sha(JSON.stringify({ baselineDigest: run.baselineDigest, proposalDigest: run.proposalDigest, image: run.image, exitCode: run.exitCode, log: run.log })), 409, 'Evidências alteradas. Execute novamente antes de revisar.');
  return { statement: JSON.stringify({ domain: 'arkhe-intra/development-review/v1', runId: id, baselineDigest: run.baselineDigest, proposalDigest: run.proposalDigest, evidenceDigest: run.evidenceDigest, actorId: user.id, action: 'approve-export' }) };
}
export function decideRun(user, id, input) {
  owner(user); const { statement } = reviewChallenge(user, id);
  demand(verifySignature(statement, input.signature, user.publicKey), 403, 'Assinatura inválida.');
  return transaction(() => { const run = getRun(id); run.state = 'approved'; run.review = { statement, signature: input.signature, publicKey: user.publicKey, at: now() }; save(run); appendEvent(user.id, 'development_approved', 'development:' + id, { evidenceDigest: run.evidenceDigest }); return run; });
}
export function rejectRun(user, id) { owner(user); const run = getRun(id); demand(['passed','failed'].includes(run.state), 409, 'Execução ainda não concluída ou já decidida.'); run.state = 'rejected'; save(run); appendEvent(user.id, 'development_rejected', 'development:' + id); return run; }
export function readRun(user, id) { owner(user); return getRun(id); }

const EXPECTED_RC4_RECONSTRUCTED_PROTO_SHA256 =
  '3e0464ea6d6d8a17735ebda9018a3e4447c0e8ce53b0cdc19a1252cba512efa4';

function parseUsfArchitectureRegistryCrates(rootDir) {
  const registryPath = resolve(rootDir, 'architecture-registry.toml');
  if (!fs.existsSync(registryPath)) return [];
  const text = fs.readFileSync(registryPath, 'utf8');
  const crates = [];
  const sectionPattern = /^\[(reserved_crates|domain_crates)\.([^\]]+)\]\s*\r?\n([\s\S]*?)(?=^\[|(?![\s\S]))/gm;
  let match;
  while ((match = sectionPattern.exec(text)) !== null) {
    const [, sectionName, crateName, body] = match;
    if (!crateName.toLowerCase().includes('usf')) continue;
    const canonicalPath = body.match(/^canonical_path\s*=\s*"([^"]+)"\s*$/m)?.[1] || '';
    const layer = body.match(/^layer\s*=\s*"([^"]+)"\s*$/m)?.[1] || sectionName;
    crates.push({ crate_name: crateName, canonical_path: canonicalPath, layer });
  }
  return crates.sort((a, b) => a.crate_name.localeCompare(b.crate_name));
}

function usfFault(status, code, message, extra = {}) {
  return Object.assign(new Fault(status, message), { code, ...extra });
}

export function usfRepositorySnapshot(user, rootDir = undefined) {
  if (user?.role !== 'owner') {
    throw usfFault(403, 'USF_FORBIDDEN', 'O snapshot USF P7 exige governança (perfil owner).', {
      reason: 'non_owner',
    });
  }
  const effectiveRoot = rootDir ?? resolve(process.env.ARKHE_DEVELOPMENT_ROOT || configuration.sourceRoot || root);
  const schemaDir = resolve(effectiveRoot, 'schemas/usf');
  const registryPath = resolve(schemaDir, 'registry.json');
  if (!fs.existsSync(registryPath)) {
    throw usfFault(503, 'USF_SNAPSHOT_UNAVAILABLE', 'Registro schemas/usf/registry.json indisponível.');
  }
  let rawRegistry;
  try {
    rawRegistry = JSON.parse(fs.readFileSync(registryPath, 'utf8'));
  } catch {
    throw usfFault(503, 'USF_SNAPSHOT_UNAVAILABLE', 'JSON inválido em schemas/usf/registry.json.');
  }
  if (!rawRegistry || typeof rawRegistry !== 'object' || !Array.isArray(rawRegistry.schemas)) {
    throw usfFault(503, 'USF_SNAPSHOT_UNAVAILABLE', 'Formato inválido em schemas/usf/registry.json.');
  }
  if (rawRegistry.network_fetch_allowed !== false) {
    throw usfFault(
      503,
      'USF_SNAPSHOT_UNAVAILABLE',
      'Registro USF deve impor network_fetch_allowed=false.',
    );
  }

  const entries = rawRegistry.schemas.map(item => {
    const relFile = String(item.file || '');
    const expectedSha = String(item.sha256 || '');
    const fullPath = resolve(schemaDir, relFile);
    if (
      !(
        fullPath.startsWith(schemaDir + (schemaDir.endsWith('/') ? '' : '/')) ||
        fullPath.startsWith(schemaDir + '\\')
      )
    ) {
      throw usfFault(403, 'USF_FORBIDDEN', 'Caminho de schema fora de schemas/usf.', {
        reason: 'invalid_schema_path',
      });
    }
    if (!fs.existsSync(fullPath)) {
      throw usfFault(503, 'USF_SNAPSHOT_UNAVAILABLE', `Schema USF ausente: ${relFile}`);
    }
    const actualSha = `sha256:${sha(fs.readFileSync(fullPath))}`;
    return {
      id: String(item.id || ''),
      file: relFile,
      title: String(item.title || ''),
      role: String(item.role || ''),
      expected_sha256: expectedSha,
      actual_sha256: actualSha,
      verified: actualSha === expectedSha,
    };
  });
  const allVerified = entries.every(entry => entry.verified);
  if (!allVerified) {
    throw usfFault(503, 'USF_SNAPSHOT_UNAVAILABLE', 'Falha de integridade SHA-256 em schemas/usf/registry.json.');
  }

  const rc4Dir = resolve(schemaDir, 'canon_v1_rc4');
  const profilePath = resolve(rc4Dir, 'usf_canon_v1_rc4_normative_profile.json');
  const reconProtoPath = resolve(rc4Dir, 'usf_canon_v1_rc4_reconstructed.proto');
  if (!fs.existsSync(profilePath)) {
    throw usfFault(503, 'USF_SNAPSHOT_UNAVAILABLE', 'Perfil normativo RC4 ausente.');
  }
  if (!fs.existsSync(reconProtoPath)) {
    throw usfFault(503, 'USF_SNAPSHOT_UNAVAILABLE', 'Proto RC4 reconstruído ausente.');
  }
  let profile;
  try {
    profile = JSON.parse(fs.readFileSync(profilePath, 'utf8'));
  } catch {
    throw usfFault(503, 'USF_SNAPSHOT_UNAVAILABLE', 'JSON inválido no perfil normativo RC4.');
  }
  const reconSha = sha(fs.readFileSync(reconProtoPath));
  const reconMatches = reconSha === EXPECTED_RC4_RECONSTRUCTED_PROTO_SHA256;
  if (!reconMatches) {
    throw usfFault(503, 'USF_SNAPSHOT_UNAVAILABLE', 'SHA-256 do proto RC4 reconstruído diverge do esperado.');
  }

  const payload = {
    schema_version: 'usf.p7-repo-snapshot.v1',
    ui_authority: 'Sem autoridade de segurança',
    authority_engine: 'USF-FND-003',
    freeze_gate: 'NOT_AUTHORIZED',
    original_rc4_source_127ed848: 'NOT_RECOVERED',
    canonical_labs_count: 25,
    schema_registry: {
      registry_version: String(rawRegistry.registry_version || ''),
      draft: String(rawRegistry.draft || ''),
      offline_resolution_mode: String(rawRegistry.offline_resolution_mode || ''),
      network_fetch_allowed: false,
      contract_schema_count: Number(rawRegistry.contract_schema_count || 0),
      total_schemas: entries.length,
      all_digests_verified: allVerified,
      entries,
    },
    rc4_canon: {
      profile_version: String(profile.profile_version || 'usf.canon.v1.rc4'),
      message_count: Array.isArray(profile.messages) ? profile.messages.length : 0,
      enum_count: Array.isArray(profile.enums) ? profile.enums.length : 0,
      reconstructed_proto_sha256: reconSha,
      reconstructed_proto_matches_expected: reconMatches,
      original_rc4_source_127ed848: 'NOT_RECOVERED',
      freeze_gate: 'NOT_AUTHORIZED',
    },
    architecture_registry_crates: parseUsfArchitectureRegistryCrates(effectiveRoot),
  };
  return {
    ...payload,
    snapshot_digest: `sha256:${sha(JSON.stringify(payload))}`,
  };
}

