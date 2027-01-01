import { readFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { resolve } from 'node:path';
import { root } from './paths.mjs';
import { demand } from './documents.mjs';
import { randomUUID } from 'node:crypto';
let busy = false;
export function providerEnvironment(source = process.env) {
  const env = {};
  for (const key of ['SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'PATH']) if (source[key]) env[key] = source[key];
  env.ARKHE_OLLAMA_CONFIG = source.ARKHE_OLLAMA_CONFIG || resolve(root, 'config/ollama.json');
  return env;
}
export function runProvider(executable, prompt, env, signal) {
  return new Promise((accept, reject) => {
    if (signal?.aborted) {
      reject(new Error('provider_aborted'));
      return;
    }
    const child = spawn(executable, ['chat-stdin'], { cwd: root, env, windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] });
    const chunks = []; let size = 0; let failure;
    const fail = error => { failure = error; child.kill(); };
    const onAbort = () => fail(new Error('provider_aborted'));
    const cleanup = () => { clearTimeout(timer); signal?.removeEventListener('abort', onAbort); };
    signal?.addEventListener('abort', onAbort, { once: true });
    const timer = setTimeout(() => fail(new Error('provider_timeout')), 195000);
    child.stdout.on('data', data => { size += data.length; if (size > 1048576) fail(new Error('provider_output_limit')); else chunks.push(data); });
    child.stdin.on('error', () => {});
    child.on('error', error => { cleanup(); reject(error); });
    child.on('close', code => { cleanup(); if (failure || code !== 0) reject(failure || new Error('provider_failed')); else accept(Buffer.concat(chunks).toString('utf8')); });
    child.stdin.end(prompt);
  });
}
export function inferenceEvent(requestId, outcome, durationMs, modelDigest, provider = 'ollama') {
  return { event: 'ai.inference', requestId, provider, outcome,
    durationMs: Math.round(durationMs), modelDigest: /^[a-f0-9]{64}$/i.test(modelDigest || '') ? modelDigest : null };
}
function configuredDigest() {
  try { return JSON.parse(readFileSync(providerEnvironment().ARKHE_OLLAMA_CONFIG, 'utf8')).model_digest; }
  catch { return null; }
}
const DEFAULT_BITLLM_ENDPOINT = 'http://127.0.0.1:7778';
function resolveBitLlmEndpoint(source = process.env) {
  const raw = (source.ARKHE_BITLLM_URL || DEFAULT_BITLLM_ENDPOINT).trim();
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    demand(false, 500, 'Configuração inválida de ARKHE_BITLLM_URL.');
  }
  const isLoopback = parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost';
  demand(parsed.protocol === 'http:' && isLoopback, 500, 'ARKHE_BITLLM_URL deve apontar exclusivamente para loopback local (127.0.0.1:7778).');
  return parsed.origin;
}
export async function askBitLlm(prompt, options = {}) {
  demand(typeof prompt === 'string' && prompt.trim().length > 0 && Buffer.byteLength(prompt) <= 32768, 400, 'Pergunta vazia ou maior que 32 KiB.');
  demand(!busy, 429, 'O modelo está ocupado. Aguarde a resposta atual.');
  const endpoint = resolveBitLlmEndpoint();
  busy = true;
  const requestId = randomUUID(), start = performance.now(); let outcome = 'error';
  try {
    const response = await fetch(`${endpoint}/v1/assistant`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ prompt, schemaVersion: 'assistant.structured.v1' }),
      signal: options?.signal,
    });
    const raw = await response.text();
    let payload = null;
    try { payload = raw ? JSON.parse(raw) : null; } catch { payload = null; }
    demand(response.ok && payload && typeof payload === 'object', 503, `BitLLM (${endpoint}) indisponível ou retornou resposta inválida.`);
    const dpgStatus = typeof payload.dpgStatus === 'string' ? payload.dpgStatus : undefined;
    const rejected = dpgStatus === 'REJECTED_UNGROUNDED' || payload.status === 'REJECTED_UNGROUNDED';
    outcome = 'success';
    return {
      schemaVersion: 'assistant.structured.v1',
      runtime: 'bitllm',
      endpoint,
      answer: typeof payload.answer === 'string' ? payload.answer.trim() : '',
      reasoning: typeof payload.reasoning === 'string' && payload.reasoning.trim() ? payload.reasoning.trim() : null,
      citations: Array.isArray(payload.citations) ? payload.citations : [],
      dpgStatus: dpgStatus ?? (rejected ? 'REJECTED_UNGROUNDED' : 'ACCEPTED'),
      dpgStage: typeof payload.dpgStage === 'string' ? payload.dpgStage : 'S1',
      dpgReason: typeof payload.dpgReason === 'string' ? payload.dpgReason : null,
      status: rejected ? 'REJECTED_UNGROUNDED' : (typeof payload.status === 'string' ? payload.status : 'UNTRUSTED_PROPOSAL'),
      tauStatus: rejected ? 'NÃO ENCONTRADO' : (typeof payload.tauStatus === 'string' ? payload.tauStatus : 'HIPÓTESE'),
      metacognitionStatus: typeof payload.metacognitionStatus === 'string' ? payload.metacognitionStatus : 'unavailable',
      degraded: rejected ? true : Boolean(payload.degraded),
      requestId: typeof payload.requestId === 'string' && payload.requestId.trim() ? payload.requestId.trim() : requestId,
    };
  } catch (error) {
    if (error?.name === 'AbortError' || options?.signal?.aborted) {
      throw new Error('provider_aborted');
    }
    if (error?.status) throw error;
    demand(false, 503, `Não foi possível conectar ao BitLLM em ${endpoint}. Verifique se o serviço local está ativo.`);
  } finally {
    busy = false;
    process.stdout.write(`${JSON.stringify(inferenceEvent(requestId, outcome, performance.now() - start, null, 'bitllm'))}\n`);
  }
}
export async function askOllama(prompt, options = {}) {
  demand(typeof prompt === 'string' && prompt.trim().length > 0 && Buffer.byteLength(prompt) <= 32768, 400, 'Pergunta vazia ou maior que 32 KiB.');
  demand(!busy, 429, 'O modelo está ocupado. Aguarde a resposta atual.');
  busy = true;
  const requestId = randomUUID(), start = performance.now(); let outcome = 'error';
  try {
    const executable = process.env.ARKHE_OLLAMA_EXECUTABLE || resolve(root, 'target/debug/arkhe-ollama' + (process.platform === 'win32' ? '.exe' : ''));
    const stdout = await runProvider(executable, prompt, providerEnvironment(), options?.signal);
    outcome = 'success';
    return {
      schemaVersion: 'assistant.structured.v1',
      runtime: 'ollama',
      endpoint: 'local',
      answer: stdout.trim(),
      status: 'UNTRUSTED_PROPOSAL',
      tauStatus: 'HIPÓTESE',
      metacognitionStatus: 'unavailable',
      requestId,
    };
  } finally {
    busy = false;
    // Fixed schema: never include prompts, answers, user identifiers or exception messages.
    process.stdout.write(`${JSON.stringify(inferenceEvent(requestId, outcome, performance.now() - start, configuredDigest()))}\n`);
  }
}
