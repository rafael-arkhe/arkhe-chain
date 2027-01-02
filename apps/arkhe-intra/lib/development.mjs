import {
  buildSandboxArguments,
  resolveSandboxPolicyConfig,
  verifySeccompProfileDigest,
} from './sandbox-policy.mjs';
import { randomUUID, createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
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
import {
  isPlaceholderSha256Digest,
  isValidCanonicalSha256Digest,
} from './sha256-digest-guard.mjs';
export {
  isPlaceholderSha256Digest,
  isValidCanonicalSha256Digest as isNonPlaceholderSha256Digest,
};
import { evaluateUsfAgiTelemetryJson, parseStrictUsfAgiJson } from './usf-agi-contract.ts';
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

const USF_AC_MATRIX_SCHEMA_VERSION = 'usf.telemetry.ac-matrix.v1';
const USF_AC_MATRIX_FREEZE_GATE_LABEL = 'Freeze Gate: NOT_AUTHORIZED';
const USF_AC_MATRIX_AUTHORITY_NOTICE =
  'Sem autoridade de segurança · Decisões atribuídas a USF-FND-003';
const USF_AC_MATRIX_POLICY_AUTHORITY_REF = 'USF-FND-003';
const USF_AC_MATRIX_ORIGINAL_RC4_LABEL = 'ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED';
const USF_AC_MATRIX_MAX_AGE_LIMIT_SECONDS = 86_400;
const USF_UTC_TIMESTAMP_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z$/;

const USF_FRESHNESS_LABELS_PT_BR = Object.freeze({
  VERIFIED: 'VERIFICADO',
  FAIL_CLOSED_MISSING: 'INDISPONIVEL_FAIL_CLOSED (evidência ausente)',
  FAIL_CLOSED_EXPIRED: 'INDISPONIVEL_FAIL_CLOSED (evidência expirada)',
  FAIL_CLOSED_INVALID: 'INDISPONIVEL_FAIL_CLOSED (evidência inválida ou corrompida)',
});

const USF_VALID_FRESHNESS_STATUSES = new Set(Object.keys(USF_FRESHNESS_LABELS_PT_BR));
const USF_VALID_EVIDENCE_VERDICTS = new Set([
  'PASS',
  'FAIL',
  'INCONCLUSIVE',
  'NOT_RUN',
  'BLOCKED',
  'INVALID',
]);
const USF_VALID_EPISTEMIC_CLAIMS = new Set(['DECLARED', 'IMPLEMENTED', 'VERIFIED']);

const USF_TELEMETRY_TOP_KEYS = new Set([
  'schema_version',
  'measured_at_utc',
  'max_age_seconds',
  'status',
  'normative_gates',
  'ac_gates',
  'labs',
  'jcs_sha256',
]);
const USF_NORMATIVE_GATES_KEYS = new Set([
  'freeze_gate',
  'authority_notice',
  'policy_authority_ref',
  'original_rc4_source_127ed848',
]);
const USF_AC_GATE_ENTRY_KEYS = new Set([
  'ac_id',
  'criterion',
  'expected_evidence',
  'test_symbol',
  'verdict',
  'evidence_digest',
  'summary_pt_br',
]);
const USF_LAB_ENTRY_KEYS = new Set([
  'lab_id',
  'domain',
  'implemented',
  'epistemic_claim',
  'verdict',
  'probe_digest',
  'summary_pt_br',
]);

const CANONICAL_USF_AC_MATRIX = Object.freeze([
  {
    id: 'AC-01',
    criterion: '25 laboratórios possuem identidade canônica',
    expected_evidence: 'Catálogo validado',
    test_symbol: 'ac_01_twenty_five_labs_have_canonical_identity_and_closed_catalog',
  },
  {
    id: 'AC-02',
    criterion: 'Todo laboratório tem perfil de execução',
    expected_evidence: 'Execution Contract',
    test_symbol: 'ac_02_every_lab_has_authenticated_execution_contract_profile',
  },
  {
    id: 'AC-03',
    criterion: 'Dependências estão classificadas',
    expected_evidence: 'Grafo sem ciclos obrigatórios',
    test_symbol: 'ac_03_dependencies_classified_and_build_cycles_rejected_fail_closed',
  },
  {
    id: 'AC-04',
    criterion: 'UCC e PC possuem versionamento',
    expected_evidence: 'Testes de schema',
    test_symbol: 'ac_04_ucc_and_pc_enforce_versioned_closed_schemas_and_semver',
  },
  {
    id: 'AC-05',
    criterion: 'Estados de lifecycle são explícitos',
    expected_evidence: 'Testes de transição',
    test_symbol: 'ac_05_lifecycle_states_enforce_explicit_transitions_and_anti_regression',
  },
  {
    id: 'AC-06',
    criterion: 'A UI não é autoridade de segurança',
    expected_evidence: 'Testes de autorização no backend',
    test_symbol: 'ac_06_ui_is_not_security_authority_backend_policy_engine_enforces',
  },
  {
    id: 'AC-07',
    criterion: 'Execução passa pelo broker',
    expected_evidence: 'Testes de bypass',
    test_symbol: 'ac_07_execution_passes_exclusively_through_broker_bypass_blocked',
  },
  {
    id: 'AC-08',
    criterion: 'Artefatos são endereçados por conteúdo',
    expected_evidence: 'Testes de digest',
    test_symbol: 'ac_08_artifacts_are_content_addressed_and_tamper_evident',
  },
  {
    id: 'AC-09',
    criterion: 'Evidências vinculam artefato e ambiente',
    expected_evidence: 'Testes de obsolescência',
    test_symbol: 'ac_09_evidences_bind_artifact_and_environment_and_reject_stale_digests',
  },
  {
    id: 'AC-10',
    criterion: 'Falhas são contidas',
    expected_evidence: 'Testes de isolamento',
    test_symbol: 'ac_10_faults_are_contained_across_fs_timeout_and_vm_budgets',
  },
  {
    id: 'AC-11',
    criterion: 'API distingue falha e negação',
    expected_evidence: 'Testes de erro',
    test_symbol: 'ac_11_api_distinguishes_policy_denial_from_operational_failure',
  },
  {
    id: 'AC-12',
    criterion: 'UI oferece navegação coerente',
    expected_evidence: 'Testes de interação',
    test_symbol: 'ac_12_ui_control_plane_navigation_and_settings_flow_are_coherent',
  },
  {
    id: 'AC-13',
    criterion: 'Operações importantes geram eventos',
    expected_evidence: 'Testes de auditabilidade',
    test_symbol: 'ac_13_critical_operations_emit_monotonic_idempotent_worm_audit_events',
  },
  {
    id: 'AC-14',
    criterion: 'Revogação é propagada',
    expected_evidence: 'Testes de credenciais e evidências',
    test_symbol: 'ac_14_revocation_propagates_across_cascade_lc_and_active_mounts',
  },
  {
    id: 'AC-15',
    criterion: 'MVP tem fluxo ponta a ponta',
    expected_evidence: 'Relatório de integração',
    test_symbol: 'ac_15_mvp_end_to_end_pipeline_lab06_to_lab03_to_lab12_verified',
  },
  {
    id: 'AC-16',
    criterion: 'Reprodução independente é possível',
    expected_evidence: 'Relatório de terceiro',
    test_symbol:
      'ac_16_independent_reproduction_produces_identical_digests_without_auto_generalization',
  },
]);

const CANONICAL_USF_LAB_CATALOG = Object.freeze([
  ['LAB-01', 'Operating System'],
  ['LAB-02', 'Database'],
  ['LAB-03', 'Virtual Machine'],
  ['LAB-04', 'Web Server'],
  ['LAB-05', 'Game Engine'],
  ['LAB-06', 'Compiler'],
  ['LAB-07', 'Programming Language'],
  ['LAB-08', 'Browser'],
  ['LAB-09', 'Blockchain'],
  ['LAB-10', 'Encryption Algorithm'],
  ['LAB-11', 'CPU Emulator'],
  ['LAB-12', 'File System'],
  ['LAB-13', 'Container Runtime'],
  ['LAB-14', 'Package Manager'],
  ['LAB-15', 'Shell'],
  ['LAB-16', 'Window Manager'],
  ['LAB-17', 'GUI Toolkit'],
  ['LAB-18', 'Text Editor'],
  ['LAB-19', 'IDE'],
  ['LAB-20', 'Version Control System'],
  ['LAB-21', 'Network Protocol'],
  ['LAB-22', 'OS Kernel in Assembly'],
  ['LAB-23', 'Scheduler'],
  ['LAB-24', 'Memory Allocator'],
  ['LAB-25', 'Hypervisor'],
]);

function canonicalUsfNormativeGates() {
  return {
    freeze_gate: USF_AC_MATRIX_FREEZE_GATE_LABEL,
    authority_notice: USF_AC_MATRIX_AUTHORITY_NOTICE,
    policy_authority_ref: USF_AC_MATRIX_POLICY_AUTHORITY_REF,
    original_rc4_source_127ed848: USF_AC_MATRIX_ORIGINAL_RC4_LABEL,
  };
}

function failClosedTelemetryEvaluation(status, evaluatedAtUtc, ageSeconds, maxAgeSeconds, reasonPtBr, source) {
  return {
    status,
    status_label_pt_br: USF_FRESHNESS_LABELS_PT_BR[status],
    evaluated_at_utc: evaluatedAtUtc,
    age_seconds: ageSeconds,
    max_age_seconds: maxAgeSeconds,
    reason_pt_br: reasonPtBr,
    source,
    normative_gates: canonicalUsfNormativeGates(),
    summary: null,
    snapshot: null,
  };
}

function parseStrictUtcTimestampNanos(raw) {
  if (typeof raw !== 'string') return null;
  const match = USF_UTC_TIMESTAMP_RE.exec(raw);
  if (!match) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const fracRaw = match[7] || '';
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
    return null;
  }
  const utcMs = Date.UTC(year, month - 1, day, hour, minute, second, 0);
  const check = new Date(utcMs);
  if (
    Number.isNaN(utcMs) ||
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month - 1 ||
    check.getUTCDate() !== day ||
    check.getUTCHours() !== hour ||
    check.getUTCMinutes() !== minute ||
    check.getUTCSeconds() !== second
  ) {
    return null;
  }
  const nanos = BigInt(fracRaw.padEnd(9, '0'));
  return BigInt(Math.trunc(utcMs / 1000)) * 1_000_000_000n + nanos;
}

/**
 * Serialização determinística conforme RFC 8785 (JCS) + UTF-8 NFC.
 */
export function canonicalizeUsfJcs(value) {
  if (value === null) return 'null';
  const kind = typeof value;
  if (kind === 'boolean') return value ? 'true' : 'false';
  if (kind === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error('Número não finito proibido em RFC 8785 JCS.');
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (kind === 'string') return JSON.stringify(value.normalize('NFC'));
  if (Array.isArray(value)) {
    return `[${value.map(item => canonicalizeUsfJcs(item)).join(',')}]`;
  }
  if (kind === 'object') {
    const keys = Object.keys(value)
      .map(key => key.normalize('NFC'))
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const pairs = keys.map(key => {
      if (value[key] === undefined) {
        throw new Error(`Campo undefined proibido em RFC 8785 JCS: '${key}'`);
      }
      return `${JSON.stringify(key)}:${canonicalizeUsfJcs(value[key])}`;
    });
    return `{${pairs.join(',')}}`;
  }
  throw new Error(`Tipo não suportado em RFC 8785 JCS: ${kind}`);
}

/**
 * Calcula `jcs_sha256` (`sha256:<64 hex lowercase>`) sobre o contrato `UsfAcMatrixTelemetryV1`
 * sem o campo `jcs_sha256`, conforme RFC 8785 (JCS).
 */
export function computeUsfAcMatrixJcsSha256(snapshot) {
  const digestView = {
    schema_version: snapshot.schema_version,
    measured_at_utc: snapshot.measured_at_utc,
    max_age_seconds: snapshot.max_age_seconds,
    status: snapshot.status,
    normative_gates: snapshot.normative_gates,
    ac_gates: snapshot.ac_gates,
    labs: snapshot.labs,
  };
  const canonical = canonicalizeUsfJcs(digestView);
  return `sha256:${sha(Buffer.from(canonical, 'utf8'))}`;
}

function hasExactClosedKeys(obj, allowedKeys, contextLabel) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    return `${contextLabel} deve ser um objeto JSON.`;
  }
  const keys = Object.keys(obj);
  for (const key of keys) {
    if (!allowedKeys.has(key)) {
      return `${contextLabel} contém campo extra não permitido ('${key}').`;
    }
  }
  for (const requiredKey of allowedKeys) {
    if (!Object.prototype.hasOwnProperty.call(obj, requiredKey)) {
      return `${contextLabel} não contém o campo obrigatório '${requiredKey}'.`;
    }
  }
  return null;
}

function validateClosedUsfAcMatrixTelemetry(snapshot) {
  const topErr = hasExactClosedKeys(snapshot, USF_TELEMETRY_TOP_KEYS, 'UsfAcMatrixTelemetryV1');
  if (topErr) return topErr;

  if (snapshot.schema_version !== USF_AC_MATRIX_SCHEMA_VERSION) {
    return `schema_version esperado '${USF_AC_MATRIX_SCHEMA_VERSION}', recebido '${String(snapshot.schema_version)}'.`;
  }
  if (parseStrictUtcTimestampNanos(snapshot.measured_at_utc) === null) {
    return `measured_at_utc inválido ('${String(snapshot.measured_at_utc)}').`;
  }
  if (
    !Number.isInteger(snapshot.max_age_seconds) ||
    snapshot.max_age_seconds < 1 ||
    snapshot.max_age_seconds > USF_AC_MATRIX_MAX_AGE_LIMIT_SECONDS
  ) {
    return `max_age_seconds deve ser inteiro entre 1 e ${USF_AC_MATRIX_MAX_AGE_LIMIT_SECONDS}.`;
  }
  if (!USF_VALID_FRESHNESS_STATUSES.has(snapshot.status)) {
    return `status inválido ('${String(snapshot.status)}').`;
  }

  const gatesErr = hasExactClosedKeys(
    snapshot.normative_gates,
    USF_NORMATIVE_GATES_KEYS,
    'normative_gates',
  );
  if (gatesErr) return gatesErr;
  const ng = snapshot.normative_gates;
  if (ng.freeze_gate !== USF_AC_MATRIX_FREEZE_GATE_LABEL) {
    return `portão normativo freeze_gate adulterado (esperado '${USF_AC_MATRIX_FREEZE_GATE_LABEL}').`;
  }
  if (
    typeof ng.authority_notice !== 'string' ||
    !ng.authority_notice.includes('Sem autoridade de segurança') ||
    !ng.authority_notice.includes(USF_AC_MATRIX_POLICY_AUTHORITY_REF)
  ) {
    return "aviso normativo authority_notice deve preservar 'Sem autoridade de segurança' e 'USF-FND-003'.";
  }
  if (ng.policy_authority_ref !== USF_AC_MATRIX_POLICY_AUTHORITY_REF) {
    return `policy_authority_ref esperado '${USF_AC_MATRIX_POLICY_AUTHORITY_REF}'.`;
  }
  if (ng.original_rc4_source_127ed848 !== USF_AC_MATRIX_ORIGINAL_RC4_LABEL) {
    return `portão normativo original_rc4_source_127ed848 adulterado (esperado '${USF_AC_MATRIX_ORIGINAL_RC4_LABEL}').`;
  }

  if (!Array.isArray(snapshot.ac_gates) || snapshot.ac_gates.length !== CANONICAL_USF_AC_MATRIX.length) {
    return `ac_gates exige exatamente ${CANONICAL_USF_AC_MATRIX.length} entradas (AC-01..AC-16).`;
  }
  for (let i = 0; i < CANONICAL_USF_AC_MATRIX.length; i += 1) {
    const entry = snapshot.ac_gates[i];
    const spec = CANONICAL_USF_AC_MATRIX[i];
    const entryErr = hasExactClosedKeys(entry, USF_AC_GATE_ENTRY_KEYS, `ac_gates[${i}]`);
    if (entryErr) return entryErr;
    if (entry.ac_id !== spec.id) return `ac_gates[${i}].ac_id esperado '${spec.id}'.`;
    if (entry.criterion !== spec.criterion) return `ac_gates[${i}].criterion divergente para '${spec.id}'.`;
    if (entry.expected_evidence !== spec.expected_evidence) {
      return `ac_gates[${i}].expected_evidence divergente para '${spec.id}'.`;
    }
    if (entry.test_symbol !== spec.test_symbol) {
      return `ac_gates[${i}].test_symbol divergente para '${spec.id}'.`;
    }
    if (!USF_VALID_EVIDENCE_VERDICTS.has(entry.verdict)) {
      return `ac_gates[${i}].verdict inválido para '${spec.id}'.`;
    }
    if (!isValidCanonicalSha256Digest(entry.evidence_digest)) {
      return isPlaceholderSha256Digest(entry.evidence_digest)
        ? `ac_gates[${i}].evidence_digest rejeitado: digest SHA-256 placeholder trivial proibido para '${spec.id}'.`
        : `ac_gates[${i}].evidence_digest inválido para '${spec.id}'.`;
    }
    if (typeof entry.summary_pt_br !== 'string' || !entry.summary_pt_br.trim()) {
      return `ac_gates[${i}].summary_pt_br não pode ser vazio para '${spec.id}'.`;
    }
  }

  if (!Array.isArray(snapshot.labs) || snapshot.labs.length !== CANONICAL_USF_LAB_CATALOG.length) {
    return `labs exige exatamente ${CANONICAL_USF_LAB_CATALOG.length} entradas (LAB-01..LAB-25).`;
  }
  for (let i = 0; i < CANONICAL_USF_LAB_CATALOG.length; i += 1) {
    const lab = snapshot.labs[i];
    const [expectedId, expectedDomain] = CANONICAL_USF_LAB_CATALOG[i];
    const labErr = hasExactClosedKeys(lab, USF_LAB_ENTRY_KEYS, `labs[${i}]`);
    if (labErr) return labErr;
    if (lab.lab_id !== expectedId) return `labs[${i}].lab_id esperado '${expectedId}'.`;
    if (lab.domain !== expectedDomain) return `labs[${i}].domain divergente para '${expectedId}'.`;
    if (typeof lab.implemented !== 'boolean') return `labs[${i}].implemented deve ser booleano.`;
    if (!USF_VALID_EPISTEMIC_CLAIMS.has(lab.epistemic_claim)) {
      return `labs[${i}].epistemic_claim inválido para '${expectedId}'.`;
    }
    if (!USF_VALID_EVIDENCE_VERDICTS.has(lab.verdict)) {
      return `labs[${i}].verdict inválido para '${expectedId}'.`;
    }
    if (!isValidCanonicalSha256Digest(lab.probe_digest)) {
      return isPlaceholderSha256Digest(lab.probe_digest)
        ? `labs[${i}].probe_digest rejeitado: digest SHA-256 placeholder trivial proibido para '${expectedId}'.`
        : `labs[${i}].probe_digest inválido para '${expectedId}'.`;
    }
    if (typeof lab.summary_pt_br !== 'string' || !lab.summary_pt_br.trim()) {
      return `labs[${i}].summary_pt_br não pode ser vazio para '${expectedId}'.`;
    }
    if (!lab.implemented && (lab.epistemic_claim === 'VERIFIED' || lab.verdict === 'PASS')) {
      return `laboratório não implementado '${expectedId}' declarou ${lab.epistemic_claim}/${lab.verdict} (violação USF-I02).`;
    }
    if (lab.epistemic_claim === 'VERIFIED' && lab.verdict !== 'PASS') {
      return `laboratório '${expectedId}' declarou VERIFIED com veredito '${lab.verdict}' (exigido PASS).`;
    }
  }

  const allAcPass = snapshot.ac_gates.every(gate => gate.verdict === 'PASS');
  if (snapshot.status === 'VERIFIED' && !allAcPass) {
    return 'snapshot declarou VERIFIED enquanto há critério AC-01..AC-16 fora de PASS.';
  }

  if (!isValidCanonicalSha256Digest(snapshot.jcs_sha256)) {
    return isPlaceholderSha256Digest(snapshot.jcs_sha256)
      ? 'jcs_sha256 rejeitado: digest SHA-256 placeholder trivial proibido.'
      : 'jcs_sha256 em formato inválido (esperado sha256:<64 hex lowercase>).';
  }
  const expectedDigest = computeUsfAcMatrixJcsSha256(snapshot);
  if (snapshot.jcs_sha256 !== expectedDigest) {
    return `digest JCS divergente: esperado '${expectedDigest}', recebido '${snapshot.jcs_sha256}'.`;
  }

  return null;
}

/**
 * Avalia um payload JSON bruto de `UsfAcMatrixTelemetryV1` em modo estritamente fail-closed
 * (schema fechado, RFC 8785 JCS, portões normativos, disciplina USF-I02 e TTL).
 */
export function evaluateUsfAcMatrixTelemetryJson(rawJson, nowUtc = now(), source = 'inline') {
  const evaluatedAtUtc = typeof nowUtc === 'string' ? nowUtc : now();
  if (rawJson === null || rawJson === undefined) {
    return failClosedTelemetryEvaluation(
      'FAIL_CLOSED_MISSING',
      evaluatedAtUtc,
      null,
      null,
      'Artefato de telemetria viva AC-01..AC-16 ausente (bloqueio fail-closed).',
      source,
    );
  }
  const textEmpty =
    typeof rawJson === 'string'
      ? rawJson.trim().length === 0
      : rawJson instanceof Uint8Array || Buffer.isBuffer(rawJson)
        ? rawJson.every(byte => byte === 0x20 || byte === 0x09 || byte === 0x0a || byte === 0x0d)
        : false;
  if (textEmpty) {
    return failClosedTelemetryEvaluation(
      'FAIL_CLOSED_MISSING',
      evaluatedAtUtc,
      null,
      null,
      'Payload de telemetria viva AC-01..AC-16 vazio (bloqueio fail-closed).',
      source,
    );
  }

  const nowNanos = parseStrictUtcTimestampNanos(evaluatedAtUtc);
  if (nowNanos === null) {
    return failClosedTelemetryEvaluation(
      'FAIL_CLOSED_INVALID',
      evaluatedAtUtc,
      null,
      null,
      `Timestamp de avaliação now_utc inválido ('${evaluatedAtUtc}').`,
      source,
    );
  }

  let parsed;
  try {
    parsed = parseStrictUsfAgiJson(rawJson);
  } catch (err) {
    return failClosedTelemetryEvaluation(
      'FAIL_CLOSED_INVALID',
      evaluatedAtUtc,
      null,
      null,
      `Falha ao validar JSON fechado de telemetria AC-01..AC-16: ${err?.message || 'erro de parsing'}.`,
      source,
    );
  }

  const validationError = validateClosedUsfAcMatrixTelemetry(parsed);
  if (validationError) {
    return failClosedTelemetryEvaluation(
      'FAIL_CLOSED_INVALID',
      evaluatedAtUtc,
      null,
      null,
      `Snapshot de telemetria AC-01..AC-16 inválido ou corrompido: ${validationError}`,
      source,
    );
  }

  if (parsed.status !== 'VERIFIED') {
    return failClosedTelemetryEvaluation(
      'FAIL_CLOSED_INVALID',
      evaluatedAtUtc,
      null,
      parsed.max_age_seconds,
      `Snapshot de telemetria AC-01..AC-16 não está em estado VERIFIED (recebido '${parsed.status}').`,
      source,
    );
  }

  const measuredNanos = parseStrictUtcTimestampNanos(parsed.measured_at_utc);
  if (measuredNanos === null || nowNanos < measuredNanos) {
    return failClosedTelemetryEvaluation(
      'FAIL_CLOSED_INVALID',
      evaluatedAtUtc,
      null,
      parsed.max_age_seconds,
      `Timestamp measured_at_utc ('${parsed.measured_at_utc}') está no futuro em relação a now_utc ('${evaluatedAtUtc}').`,
      source,
    );
  }

  const elapsedNanos = nowNanos - measuredNanos;
  const ageSeconds = Number(elapsedNanos / 1_000_000_000n);
  const maxAgeNanos = BigInt(parsed.max_age_seconds) * 1_000_000_000n;
  if (elapsedNanos > maxAgeNanos) {
    return failClosedTelemetryEvaluation(
      'FAIL_CLOSED_EXPIRED',
      evaluatedAtUtc,
      ageSeconds,
      parsed.max_age_seconds,
      `Evidência de telemetria AC-01..AC-16 expirada: idade ${ageSeconds}s excede max_age_seconds=${parsed.max_age_seconds}s.`,
      source,
    );
  }

  const passedAcGates = parsed.ac_gates.filter(gate => gate.verdict === 'PASS').length;
  const implementedLabs = parsed.labs.filter(lab => lab.implemented).length;
  const verifiedLabs = parsed.labs.filter(
    lab => lab.implemented && lab.epistemic_claim === 'VERIFIED' && lab.verdict === 'PASS',
  ).length;
  const declaredOrNotRunLabs = parsed.labs.length - implementedLabs;

  return {
    status: 'VERIFIED',
    status_label_pt_br: USF_FRESHNESS_LABELS_PT_BR.VERIFIED,
    evaluated_at_utc: evaluatedAtUtc,
    age_seconds: ageSeconds,
    max_age_seconds: parsed.max_age_seconds,
    reason_pt_br: `Telemetria viva AC-01..AC-16 verificada (${passedAcGates}/${parsed.ac_gates.length} critérios PASS, ${implementedLabs}/${parsed.labs.length} laboratórios implementados, ${declaredOrNotRunLabs} DECLARED/NOT_RUN, idade ${ageSeconds}s/${parsed.max_age_seconds}s).`,
    source,
    normative_gates: parsed.normative_gates,
    summary: {
      total_ac_gates: parsed.ac_gates.length,
      passed_ac_gates: passedAcGates,
      total_labs: parsed.labs.length,
      implemented_labs: implementedLabs,
      verified_labs: verifiedLabs,
      declared_or_not_run_labs: declaredOrNotRunLabs,
    },
    snapshot: parsed,
  };
}

/**
 * Lê um arquivo JSON de telemetria viva `UsfAcMatrixTelemetryV1` e executa avaliação fail-closed.
 */
export function evaluateUsfAcMatrixTelemetryFile(filePath, nowUtc = now(), source = 'env_file') {
  const evaluatedAtUtc = typeof nowUtc === 'string' ? nowUtc : now();
  if (!filePath || typeof filePath !== 'string') {
    return failClosedTelemetryEvaluation(
      'FAIL_CLOSED_MISSING',
      evaluatedAtUtc,
      null,
      null,
      'Caminho de telemetria viva AC-01..AC-16 não configurado (bloqueio fail-closed).',
      'none',
    );
  }
  try {
    const bytes = fs.readFileSync(filePath);
    return evaluateUsfAcMatrixTelemetryJson(bytes, evaluatedAtUtc, source);
  } catch (err) {
    if (err?.code === 'ENOENT') {
      return failClosedTelemetryEvaluation(
        'FAIL_CLOSED_MISSING',
        evaluatedAtUtc,
        null,
        null,
        'Arquivo de telemetria viva AC-01..AC-16 não encontrado (bloqueio fail-closed).',
        source,
      );
    }
    return failClosedTelemetryEvaluation(
      'FAIL_CLOSED_INVALID',
      evaluatedAtUtc,
      null,
      null,
      'Falha de leitura do arquivo de telemetria viva AC-01..AC-16 (bloqueio fail-closed).',
      source,
    );
  }
}

function resolveUsfAcMatrixTelemetry(effectiveRoot, options = {}) {
  const evalNow = typeof options?.nowUtc === 'string' ? options.nowUtc : now();
  if (options?.telemetryJson !== undefined) {
    return evaluateUsfAcMatrixTelemetryJson(options.telemetryJson, evalNow, 'inline');
  }
  const configuredPath =
    typeof options?.telemetryPath === 'string' && options.telemetryPath.trim()
      ? options.telemetryPath.trim()
      : typeof process.env.ARKHE_USF_AC_MATRIX_TELEMETRY_PATH === 'string' &&
          process.env.ARKHE_USF_AC_MATRIX_TELEMETRY_PATH.trim()
        ? process.env.ARKHE_USF_AC_MATRIX_TELEMETRY_PATH.trim()
        : null;
  if (configuredPath) {
    const resolvedPath = resolve(effectiveRoot, configuredPath);
    return evaluateUsfAcMatrixTelemetryFile(resolvedPath, evalNow, 'env_file');
  }
  const defaultArtifactPath = resolve(effectiveRoot, 'schemas/usf/ac_matrix_telemetry.v1.json');
  if (fs.existsSync(defaultArtifactPath)) {
    return evaluateUsfAcMatrixTelemetryFile(defaultArtifactPath, evalNow, 'repo_artifact');
  }
  return failClosedTelemetryEvaluation(
    'FAIL_CLOSED_MISSING',
    evalNow,
    null,
    null,
    'Artefato de telemetria viva AC-01..AC-16 ausente (configure ARKHE_USF_AC_MATRIX_TELEMETRY_PATH ou publique schemas/usf/ac_matrix_telemetry.v1.json).',
    'none',
  );
}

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

export function usfRepositorySnapshot(user, rootDir = undefined, options = {}) {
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
    rawRegistry = parseStrictUsfAgiJson(fs.readFileSync(registryPath));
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
    profile = parseStrictUsfAgiJson(fs.readFileSync(profilePath));
  } catch {
    throw usfFault(503, 'USF_SNAPSHOT_UNAVAILABLE', 'JSON inválido no perfil normativo RC4.');
  }
  if (!profile || typeof profile !== 'object' || Array.isArray(profile)) {
    throw usfFault(503, 'USF_SNAPSHOT_UNAVAILABLE', 'Formato inválido no perfil normativo RC4.');
  }
  const reconSha = sha(fs.readFileSync(reconProtoPath));
  const reconMatches = reconSha === EXPECTED_RC4_RECONSTRUCTED_PROTO_SHA256;
  if (!reconMatches) {
    throw usfFault(503, 'USF_SNAPSHOT_UNAVAILABLE', 'SHA-256 do proto RC4 reconstruído diverge do esperado.');
  }

  const acMatrixTelemetry = resolveUsfAcMatrixTelemetry(effectiveRoot, options);
  const agiTelemetry = (() => {
    const evalNow = typeof options?.nowUtc === 'string' ? options.nowUtc : now();
    if (options?.agiTelemetryJson !== undefined) {
      return evaluateUsfAgiTelemetryJson(options.agiTelemetryJson, evalNow, 'inline');
    }
    const configuredAgiPath =
      typeof options?.agiTelemetryPath === 'string' && options.agiTelemetryPath.trim()
        ? options.agiTelemetryPath.trim()
        : typeof process.env.ARKHE_USF_AGI_TELEMETRY_PATH === 'string' &&
            process.env.ARKHE_USF_AGI_TELEMETRY_PATH.trim()
          ? process.env.ARKHE_USF_AGI_TELEMETRY_PATH.trim()
          : null;
    const candidatePath = configuredAgiPath
      ? resolve(effectiveRoot, configuredAgiPath)
      : resolve(effectiveRoot, 'schemas/usf/agi_telemetry.v2.json');
    const source = configuredAgiPath ? 'env_file' : 'repo_artifact';
    if (!fs.existsSync(candidatePath)) {
      return evaluateUsfAgiTelemetryJson(null, evalNow, configuredAgiPath ? 'env_file' : 'none');
    }
    try {
      return evaluateUsfAgiTelemetryJson(fs.readFileSync(candidatePath), evalNow, source);
    } catch {
      return evaluateUsfAgiTelemetryJson('{invalid', evalNow, source);
    }
  })();

  const payload = {
    schema_version: 'usf.p7-repo-snapshot.v1',
    ui_authority: 'Sem autoridade de segurança',
    authority_engine: 'USF-FND-003',
    freeze_gate: 'NOT_AUTHORIZED',
    original_rc4_source_127ed848: 'NOT_RECOVERED',
    canonical_labs_count: acMatrixTelemetry.summary?.total_labs ?? null,
    ac_matrix_telemetry: acMatrixTelemetry,
    agi_telemetry: agiTelemetry,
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

export const P2_CANONICAL_ERROR_CODES = Object.freeze({
  BYPASS_ATTEMPT_DENIED: 'BYPASS_ATTEMPT_DENIED',
  TARGET_AUTH_REJECTED: 'TARGET_AUTH_REJECTED',
  REVOKED_AT_USE: 'REVOKED_AT_USE',
  ECON_ISOLATION_VIOLATION: 'ECON_ISOLATION_VIOLATION',
  LEDGER_PERSISTENCE_FAILURE: 'LEDGER_PERSISTENCE_FAILURE',
});

export function classifyUsfFailClosedP2Code(kind) {
  switch (kind) {
    case 'bypass_attempt':
      return P2_CANONICAL_ERROR_CODES.BYPASS_ATTEMPT_DENIED;
    case 'target_auth_rejected':
      return P2_CANONICAL_ERROR_CODES.TARGET_AUTH_REJECTED;
    case 'revoked_at_use':
      return P2_CANONICAL_ERROR_CODES.REVOKED_AT_USE;
    case 'econ_isolation_violation':
      return P2_CANONICAL_ERROR_CODES.ECON_ISOLATION_VIOLATION;
    case 'ledger_persistence_failure':
      return P2_CANONICAL_ERROR_CODES.LEDGER_PERSISTENCE_FAILURE;
    default:
      return P2_CANONICAL_ERROR_CODES.BYPASS_ATTEMPT_DENIED;
  }
}

const USF_SUBMISSION_SCHEMA_VERSION = 'usf.execution-submission.v1';
const USF_TAU_ATTESTATION_VERSION = 'usf.backend-tau.v1';
const USF_TAU_ATTESTATION_ALGORITHM = 'HMAC-SHA256';
const USF_TAU_DOMAIN_SEPARATOR = 'arkhe-intra/usf/backend-tau/v1';
const USF_TAU_TARGET_AUTH_REJECTED_CODE = P2_CANONICAL_ERROR_CODES.TARGET_AUTH_REJECTED;
const USF_TAU_DEFAULT_TTL_SECONDS = 300;
const USF_TAU_MAX_TTL_SECONDS = 900;
const USF_TAU_MAX_CLOCK_SKEW_MS = 30_000;
const USF_TAU_MIN_SECRET_BYTES = 32;
const USF_LAB_ID_PATTERN = /^USF-[A-Z]{3,4}-\d{3}$/;
const USF_HEX_SIG_PATTERN = /^[0-9a-f]{64}$/;
const USF_NONCE_PATTERN = /^[A-Za-z0-9._-]{16,128}$/;

const USF_SUBMISSION_NORMATIVE_FIELDS = Object.freeze({
  ui_authority: 'Sem autoridade de segurança',
  authority_engine: 'USF-FND-003',
  freeze_gate: 'NOT_AUTHORIZED',
  original_rc4_source_127ed848: 'NOT_RECOVERED',
});

let ephemeralUsfTauSigningKey = null;
const consumedUsfTauNonces = new Map();
const usfDispatchedExecutions = [];

function resolveUsfTauSigningKey() {
  const configured = process.env.ARKHE_USF_TAU_SIGNING_KEY;
  if (configured !== undefined) {
    const trimmed = configured.trim();
    if (Buffer.byteLength(trimmed, 'utf8') < USF_TAU_MIN_SECRET_BYTES) {
      return null;
    }
    return Buffer.from(trimmed, 'utf8');
  }
  if (process.env.NODE_ENV === 'production') {
    return null;
  }
  if (!ephemeralUsfTauSigningKey) {
    ephemeralUsfTauSigningKey = randomBytes(32);
  }
  return ephemeralUsfTauSigningKey;
}

function buildUsfTauSigningPayload(fields) {
  return JSON.stringify({
    domain: USF_TAU_DOMAIN_SEPARATOR,
    version: USF_TAU_ATTESTATION_VERSION,
    algorithm: USF_TAU_ATTESTATION_ALGORITHM,
    tau: 'VERIFIED',
    actorId: fields.actorId,
    labId: fields.labId,
    isolationProfile: fields.isolationProfile,
    projectScope: fields.projectScope,
    issuedAtUtc: fields.issuedAtUtc,
    expiresAtUtc: fields.expiresAtUtc,
    nonce: fields.nonce,
  });
}

function pruneConsumedUsfTauNonces(nowMs) {
  for (const [nonce, expiresAtMs] of consumedUsfTauNonces.entries()) {
    if (expiresAtMs <= nowMs) {
      consumedUsfTauNonces.delete(nonce);
    }
  }
}

export function getUsfDispatchCount() {
  return usfDispatchedExecutions.length;
}

export function listUsfDispatches() {
  return usfDispatchedExecutions.map(item => ({ ...item }));
}

export function resetUsfDispatchStateForTests() {
  usfDispatchedExecutions.length = 0;
  consumedUsfTauNonces.clear();
}

/**
 * Emite um atestado criptográfico de `τ = VERIFIED` assinado pelo backend (HMAC-SHA256).
 * Uso estritamente server-side (fluxos autorizados pelo backend e testes controlados).
 */
export function issueUsfBackendTauAttestation(input) {
  const key = resolveUsfTauSigningKey();
  if (!key) {
    throw usfFault(
      403,
      USF_TAU_TARGET_AUTH_REJECTED_CODE,
      'Chave criptográfica de assinatura backend de τ indisponível (fail-closed).',
      {
        tau: 'INVALID',
        dispatched: false,
        dispatchCountDelta: 0,
        reason: 'signing_key_unavailable',
      },
    );
  }
  const actorId = typeof input?.actorId === 'string' ? input.actorId.trim() : '';
  const labId = typeof input?.labId === 'string' ? input.labId.trim() : '';
  const isolationProfile = typeof input?.isolationProfile === 'string' ? input.isolationProfile.trim() : '';
  const projectScope = typeof input?.projectScope === 'string' ? input.projectScope.trim() : '';
  if (
    !actorId ||
    !USF_LAB_ID_PATTERN.test(labId) ||
    !isolationProfile ||
    isolationProfile.length > 160 ||
    !projectScope ||
    projectScope.length > 256
  ) {
    throw usfFault(
      422,
      USF_TAU_TARGET_AUTH_REJECTED_CODE,
      'Parâmetros inválidos para emissão de atestado backend de τ.',
      {
        tau: 'INVALID',
        dispatched: false,
        dispatchCountDelta: 0,
        reason: 'invalid_submission_payload',
      },
    );
  }
  const nowMs = Number.isFinite(input?.nowMs) ? Number(input.nowMs) : Date.now();
  const rawTtl = Number.isFinite(input?.ttlSeconds)
    ? Math.floor(Number(input.ttlSeconds))
    : USF_TAU_DEFAULT_TTL_SECONDS;
  const ttlSeconds = Math.max(1, Math.min(rawTtl, USF_TAU_MAX_TTL_SECONDS));
  const issuedAtUtc = new Date(nowMs).toISOString();
  const expiresAtUtc = new Date(nowMs + ttlSeconds * 1000).toISOString();
  const nonce =
    typeof input?.nonce === 'string' && USF_NONCE_PATTERN.test(input.nonce)
      ? input.nonce
      : randomBytes(16).toString('hex');

  const unsigned = {
    version: USF_TAU_ATTESTATION_VERSION,
    algorithm: USF_TAU_ATTESTATION_ALGORITHM,
    tau: 'VERIFIED',
    actorId,
    labId,
    isolationProfile,
    projectScope,
    issuedAtUtc,
    expiresAtUtc,
    nonce,
  };
  const signature = createHmac('sha256', key)
    .update(buildUsfTauSigningPayload(unsigned))
    .digest('hex');

  return Object.freeze({ ...unsigned, signature });
}

/**
 * Verifica criptograficamente em tempo constante (`timingSafeEqual`) um atestado
 * backend de `τ`, sem jamais confiar em `tau = VERIFIED` enviado pela UI web.
 */
export function verifyUsfBackendTauAttestation(attestation, expectedBinding, options = {}) {
  if (attestation === undefined || attestation === null) {
    return { ok: false, reason: 'missing_backend_tau_signature' };
  }
  if (typeof attestation !== 'object' || Array.isArray(attestation)) {
    return { ok: false, reason: 'malformed_backend_tau_signature' };
  }
  if (
    attestation.version !== USF_TAU_ATTESTATION_VERSION ||
    attestation.algorithm !== USF_TAU_ATTESTATION_ALGORITHM ||
    attestation.tau !== 'VERIFIED'
  ) {
    return { ok: false, reason: 'malformed_backend_tau_signature' };
  }
  if (typeof attestation.signature !== 'string' || !USF_HEX_SIG_PATTERN.test(attestation.signature)) {
    return { ok: false, reason: 'malformed_backend_tau_signature' };
  }
  if (typeof attestation.nonce !== 'string' || !USF_NONCE_PATTERN.test(attestation.nonce)) {
    return { ok: false, reason: 'malformed_backend_tau_signature' };
  }
  if (
    typeof attestation.issuedAtUtc !== 'string' ||
    typeof attestation.expiresAtUtc !== 'string'
  ) {
    return { ok: false, reason: 'malformed_backend_tau_signature' };
  }
  const issuedAtMs = Date.parse(attestation.issuedAtUtc);
  const expiresAtMs = Date.parse(attestation.expiresAtUtc);
  if (
    !Number.isFinite(issuedAtMs) ||
    !Number.isFinite(expiresAtMs) ||
    expiresAtMs <= issuedAtMs ||
    expiresAtMs - issuedAtMs > USF_TAU_MAX_TTL_SECONDS * 1000
  ) {
    return { ok: false, reason: 'malformed_backend_tau_signature' };
  }
  const nowMs = Number.isFinite(options?.nowMs) ? Number(options.nowMs) : Date.now();
  if (issuedAtMs > nowMs + USF_TAU_MAX_CLOCK_SKEW_MS) {
    return { ok: false, reason: 'future_backend_tau_signature' };
  }
  if (nowMs >= expiresAtMs) {
    return { ok: false, reason: 'expired_backend_tau_signature' };
  }
  if (attestation.actorId !== expectedBinding.actorId) {
    return { ok: false, reason: 'actor_mismatch' };
  }
  if (
    attestation.labId !== expectedBinding.labId ||
    attestation.isolationProfile !== expectedBinding.isolationProfile ||
    attestation.projectScope !== expectedBinding.projectScope
  ) {
    return { ok: false, reason: 'payload_mismatch' };
  }

  const key = resolveUsfTauSigningKey();
  if (!key) {
    return { ok: false, reason: 'signing_key_unavailable' };
  }

  const expectedHex = createHmac('sha256', key)
    .update(buildUsfTauSigningPayload(attestation))
    .digest('hex');
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  const actualBuf = Buffer.from(attestation.signature, 'hex');
  if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
    return { ok: false, reason: 'invalid_backend_tau_signature' };
  }

  pruneConsumedUsfTauNonces(nowMs);
  if (consumedUsfTauNonces.has(attestation.nonce)) {
    return { ok: false, reason: 'replayed_backend_tau_nonce' };
  }

  return { ok: true, expiresAtMs };
}

function rejectUsfSubmission(status, reason, message) {
  throw usfFault(status, USF_TAU_TARGET_AUTH_REJECTED_CODE, message, {
    tau: 'INVALID',
    dispatched: false,
    dispatchCountDelta: 0,
    reason,
  });
}

/**
 * Processa `POST /api/usf` em modo estritamente fail-closed (`ADV-SA-02` / `FC-10`).
 * Qualquer `tau = VERIFIED` forjado pelo cliente web é ignorado sem assinatura
 * criptográfica válida emitida pelo próprio backend, resultando em rejeição
 * `TARGET_AUTH_REJECTED` (`tau = INVALID`) com zero despacho.
 */
export function submitUsfExecution(user, payload, options = {}) {
  if (user?.role !== 'owner') {
    rejectUsfSubmission(
      403,
      'non_owner',
      'A submissão USF P7 exige governança (perfil owner) e assinatura backend de τ.',
    );
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    rejectUsfSubmission(422, 'invalid_submission_payload', 'Payload de submissão USF inválido.');
  }

  const labId = typeof payload.labId === 'string' ? payload.labId.trim() : '';
  const isolationProfile =
    typeof payload.isolationProfile === 'string' ? payload.isolationProfile.trim() : '';
  const projectScope =
    typeof payload.projectScope === 'string' ? payload.projectScope.trim() : '';

  if (
    !USF_LAB_ID_PATTERN.test(labId) ||
    !isolationProfile ||
    isolationProfile.length > 160 ||
    !projectScope ||
    projectScope.length > 256
  ) {
    rejectUsfSubmission(
      422,
      'invalid_submission_payload',
      'Campos obrigatórios da submissão USF (labId, isolationProfile, projectScope) inválidos.',
    );
  }

  // Regra FC-10: `payload.tau` vindo do cliente web nunca tem autoridade de segurança.
  const verification = verifyUsfBackendTauAttestation(
    payload.tauAttestation,
    {
      actorId: user.id,
      labId,
      isolationProfile,
      projectScope,
    },
    options,
  );

  if (!verification.ok) {
    const rejectionMessages = {
      missing_backend_tau_signature:
        'Assinatura criptográfica backend de τ ausente. A UI web não possui autoridade para certificar τ = VERIFIED (FC-10 / TARGET_AUTH_REJECTED).',
      malformed_backend_tau_signature:
        'Estrutura da assinatura criptográfica backend de τ inválida (FC-10 / TARGET_AUTH_REJECTED).',
      signing_key_unavailable:
        'Chave de verificação backend de τ indisponível no servidor (fail-closed / TARGET_AUTH_REJECTED).',
      expired_backend_tau_signature:
        'Assinatura criptográfica backend de τ expirada (FC-10 / TARGET_AUTH_REJECTED).',
      future_backend_tau_signature:
        'Assinatura criptográfica backend de τ com carimbo de tempo futuro inválido (FC-10 / TARGET_AUTH_REJECTED).',
      actor_mismatch:
        'Assinatura backend de τ não corresponde ao ator autenticado (FC-10 / TARGET_AUTH_REJECTED).',
      payload_mismatch:
        'Assinatura backend de τ não corresponde aos parâmetros submetidos (FC-10 / TARGET_AUTH_REJECTED).',
      invalid_backend_tau_signature:
        'Assinatura criptográfica backend de τ inválida ou adulterada (FC-10 / TARGET_AUTH_REJECTED).',
      replayed_backend_tau_nonce:
        'Assinatura backend de τ já consumida (replay bloqueado / TARGET_AUTH_REJECTED).',
    };
    rejectUsfSubmission(
      403,
      verification.reason,
      rejectionMessages[verification.reason] ||
        'Assinatura criptográfica backend de τ rejeitada em modo fail-closed (TARGET_AUTH_REJECTED).',
    );
  }

  consumedUsfTauNonces.set(payload.tauAttestation.nonce, verification.expiresAtMs);

  const receivedAtUtc = now();
  const dispatchRecord = {
    dispatchId: randomUUID(),
    actorId: user.id,
    labId,
    isolationProfile,
    projectScope,
    attestedAtUtc: payload.tauAttestation.issuedAtUtc,
    receivedAtUtc,
  };
  usfDispatchedExecutions.push(dispatchRecord);

  try {
    appendEvent(user.id, 'usf_submission_accepted', `usf:${dispatchRecord.dispatchId}`, {
      event: 'usf_submission_accepted',
      route: 'usf',
      method: 'POST',
      tau: 'VERIFIED',
      dispatched: true,
      dispatchId: dispatchRecord.dispatchId,
      labId,
      isolationProfile,
      projectScope,
      ...USF_SUBMISSION_NORMATIVE_FIELDS,
      timestamp: receivedAtUtc,
    });
  } catch {
    // Em ambientes sem banco inicializado, preserva a resposta estruturada sem vazar segredos.
  }

  return {
    schema_version: USF_SUBMISSION_SCHEMA_VERSION,
    status: 'QUEUED_FOR_POLICY_ENGINE',
    tau: 'VERIFIED',
    dispatched: true,
    dispatchCountDelta: 1,
    dispatchId: dispatchRecord.dispatchId,
    labId,
    isolationProfile,
    projectScope,
    actorId: user.id,
    attestedAtUtc: dispatchRecord.attestedAtUtc,
    receivedAtUtc,
    ...USF_SUBMISSION_NORMATIVE_FIELDS,
  };
}

