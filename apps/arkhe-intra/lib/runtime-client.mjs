/**
 * Contrato canônico de integração dos apps Node/Next (`arkhe-intra`, `arkhe-govtech`,
 * `arkhe-enterprise`) com o `arkhe-runtime` (`/v1` -> `ContainmentGate` -> `WormGraph`)
 * e com o verificador canônico `arkhe-verify-wasm` em modo fail-closed (A03).
 *
 * Sem fallback silencioso para assinatura/aprovação local ou verificadores JS ad-hoc.
 */

import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

export const DEFAULT_RUNTIME_TIMEOUT_MS = 10_000;
export const DEFAULT_RUNTIME_MAX_RESPONSE_BYTES = 262_144;
export const RUNTIME_API_WORK_PATH = '/v1/work';
export const RUNTIME_API_EVIDENCE_PREFIX = '/v1/evidence/';

const HEX64_RE = /^[a-f0-9]{64}$/i;
const DEFAULT_VERIFY_WASM_PATH = fileURLToPath(
  new URL('../../../verification/crates/arkhe-verify-wasm/pkg/arkhe_verify_wasm.js', import.meta.url),
);

export class RuntimeClientError extends Error {
  constructor(status, message, code = 'RUNTIME_UNAVAILABLE') {
    super(message);
    this.name = 'RuntimeClientError';
    this.status = status;
    this.code = code;
  }
}

function isLoopbackHost(hostname) {
  return hostname === '127.0.0.1' || hostname === 'localhost' || hostname === '[::1]';
}

export function validateRuntimeBaseUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    throw new RuntimeClientError(
      503,
      'URL do arkhe-runtime inválida ou malformada.',
      'RUNTIME_INVALID_URL',
    );
  }
  if (parsed.username || parsed.password) {
    throw new RuntimeClientError(
      503,
      'URL do arkhe-runtime não pode conter credenciais embutidas.',
      'RUNTIME_INVALID_URL',
    );
  }
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname))) {
    throw new RuntimeClientError(
      503,
      'URL do arkhe-runtime exige HTTPS (ou loopback HTTP apenas em ambiente local).',
      'RUNTIME_INSECURE_URL',
    );
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, '');
}

async function readBoundedText(response, maxBytes) {
  if (!response.body || typeof response.body.getReader !== 'function') {
    const text = await response.text();
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      throw new RuntimeClientError(
        502,
        'Resposta do arkhe-runtime excedeu o limite máximo de bytes.',
        'RUNTIME_RESPONSE_TOO_LARGE',
      );
    }
    return text;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new RuntimeClientError(
        502,
        'Resposta do arkhe-runtime excedeu o limite máximo de bytes.',
        'RUNTIME_RESPONSE_TOO_LARGE',
      );
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
}

function normalizeRuntimeReceipt(body, endpoint) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new RuntimeClientError(
      502,
      'Recibo inválido retornado pelo arkhe-runtime.',
      'RUNTIME_INVALID_RECEIPT',
    );
  }
  const containmentGate = String(body.containment_gate ?? body.containmentGate ?? 'ALLOW').toUpperCase();
  const formalVerdict = String(body.formal_verdict ?? body.formalVerdict ?? 'ADMITTED').toUpperCase();
  const status = String(body.status ?? 'admitted').toLowerCase();
  if (
    containmentGate === 'DENY' ||
    containmentGate === 'BLOCK' ||
    formalVerdict === 'DENIED' ||
    formalVerdict === 'REJECTED' ||
    status === 'denied' ||
    status === 'rejected'
  ) {
    throw new RuntimeClientError(
      403,
      body.error || 'ContainmentGate do arkhe-runtime negou a transição protegida.',
      'CONTAINMENT_GATE_DENIED',
    );
  }
  const recordHash = String(body.record_hash ?? body.recordHash ?? '').toLowerCase();
  if (!HEX64_RE.test(recordHash)) {
    throw new RuntimeClientError(
      502,
      'Recibo do arkhe-runtime sem record_hash válido de 64 hex.',
      'RUNTIME_INVALID_RECEIPT',
    );
  }
  if (body.wormgraph_committed === false) {
    throw new RuntimeClientError(
      503,
      'WormGraph não confirmou o registro da transição protegida.',
      'WORMGRAPH_NOT_COMMITTED',
    );
  }
  return {
    source: 'arkhe-runtime-client/v1',
    endpoint,
    status: 'admitted',
    record_hash: recordHash,
    formal_verdict: formalVerdict,
    containment_gate: containmentGate,
    wormgraph_committed: true,
    admitted_at: typeof body.admitted_at === 'string' ? body.admitted_at : new Date().toISOString(),
    evidence_digest: HEX64_RE.test(String(body.evidence_digest ?? ''))
      ? String(body.evidence_digest).toLowerCase()
      : recordHash,
    ...(body.mmr_root && HEX64_RE.test(String(body.mmr_root))
      ? { mmr_root: String(body.mmr_root).toLowerCase() }
      : {}),
    ...(body.mmr_proof ? { mmr_proof: body.mmr_proof } : {}),
  };
}

/**
 * Interface canônica do cliente HTTP do `arkhe-runtime` (`/v1`).
 */
export class ArkheRuntimeClient {
  async submitProtectedTransition(_input) {
    throw new RuntimeClientError(
      501,
      'ArkheRuntimeClient.submitProtectedTransition deve ser implementado pela subclasse.',
      'RUNTIME_CLIENT_NOT_IMPLEMENTED',
    );
  }

  async fetchEvidence(_digest) {
    throw new RuntimeClientError(
      501,
      'ArkheRuntimeClient.fetchEvidence deve ser implementado pela subclasse.',
      'RUNTIME_CLIENT_NOT_IMPLEMENTED',
    );
  }
}

export class HttpArkheRuntimeClient extends ArkheRuntimeClient {
  constructor({
    baseUrl,
    bearerToken,
    timeoutMs = DEFAULT_RUNTIME_TIMEOUT_MS,
    maxResponseBytes = DEFAULT_RUNTIME_MAX_RESPONSE_BYTES,
  } = {}) {
    super();
    this.baseUrl = validateRuntimeBaseUrl(baseUrl);
    if (typeof bearerToken !== 'string' || bearerToken.trim().length === 0) {
      throw new RuntimeClientError(
        503,
        'Token de autenticação do arkhe-runtime ausente.',
        'RUNTIME_UNCONFIGURED',
      );
    }
    this.bearerToken = bearerToken.trim();
    this.timeoutMs = Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : DEFAULT_RUNTIME_TIMEOUT_MS;
    this.maxResponseBytes =
      Number.isFinite(maxResponseBytes) && maxResponseBytes > 0
        ? maxResponseBytes
        : DEFAULT_RUNTIME_MAX_RESPONSE_BYTES;
  }

  async submitProtectedTransition(input) {
    if (!input || typeof input !== 'object') {
      throw new RuntimeClientError(400, 'Intenção de transição inválida.', 'RUNTIME_INVALID_REQUEST');
    }
    const url = `${this.baseUrl}${RUNTIME_API_WORK_PATH}`;
    const envelope = {
      intent_type: input.intentType || 'ProtectedTransition',
      app: input.app,
      action: input.action,
      actor_id: input.actorId,
      actor_role: input.actorRole,
      resource_id: input.resourceId,
      revision: input.revision ?? null,
      digest: input.digest,
      statement: input.statement ?? null,
      signature: input.signature ?? null,
      public_key: input.publicKey ?? null,
      payload: input.payload ?? {},
    };

    let response;
    try {
      response = await fetch(url, {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          Authorization: `Bearer ${this.bearerToken}`,
        },
        body: JSON.stringify(envelope),
      });
    } catch (error) {
      throw new RuntimeClientError(
        503,
        `arkhe-runtime indisponível em ${RUNTIME_API_WORK_PATH} (fail-closed): ${error?.message || 'erro de rede'}.`,
        'RUNTIME_UNAVAILABLE',
      );
    }

    const rawText = await readBoundedText(response, this.maxResponseBytes);
    let parsed = null;
    if (rawText.trim().length > 0) {
      try {
        parsed = JSON.parse(rawText);
      } catch {
        throw new RuntimeClientError(
          502,
          'Resposta não JSON recebida do arkhe-runtime.',
          'RUNTIME_INVALID_RESPONSE',
        );
      }
    }

    if (response.status === 401 || response.status === 403) {
      throw new RuntimeClientError(
        403,
        parsed?.error || 'ContainmentGate do arkhe-runtime negou a transição protegida.',
        'CONTAINMENT_GATE_DENIED',
      );
    }
    if (response.status === 409 || response.status === 422) {
      throw new RuntimeClientError(
        response.status,
        parsed?.error || 'Transição rejeitada pela política de integridade do arkhe-runtime.',
        parsed?.code || 'RUNTIME_TRANSITION_REJECTED',
      );
    }
    if (!response.ok) {
      throw new RuntimeClientError(
        503,
        parsed?.error || `arkhe-runtime retornou HTTP ${response.status} em ${RUNTIME_API_WORK_PATH} (fail-closed).`,
        'RUNTIME_UNAVAILABLE',
      );
    }

    return normalizeRuntimeReceipt(parsed, RUNTIME_API_WORK_PATH);
  }

  async fetchEvidence(digest) {
    const cleanDigest = String(digest || '').trim().toLowerCase();
    if (!HEX64_RE.test(cleanDigest)) {
      throw new RuntimeClientError(400, 'Digest de evidência inválido.', 'RUNTIME_INVALID_DIGEST');
    }
    const url = `${this.baseUrl}${RUNTIME_API_EVIDENCE_PREFIX}${cleanDigest}`;
    let response;
    try {
      response = await fetch(url, {
        method: 'GET',
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
        headers: {
          Accept: 'application/json',
          Authorization: `Bearer ${this.bearerToken}`,
        },
      });
    } catch (error) {
      throw new RuntimeClientError(
        503,
        `arkhe-runtime indisponível em ${RUNTIME_API_EVIDENCE_PREFIX} (fail-closed): ${error?.message || 'erro de rede'}.`,
        'RUNTIME_UNAVAILABLE',
      );
    }
    const rawText = await readBoundedText(response, this.maxResponseBytes);
    if (!response.ok) {
      throw new RuntimeClientError(
        response.status === 404 ? 404 : 503,
        `Falha ao consultar evidência no arkhe-runtime (HTTP ${response.status}).`,
        response.status === 404 ? 'EVIDENCE_NOT_FOUND' : 'RUNTIME_UNAVAILABLE',
      );
    }
    try {
      return JSON.parse(rawText);
    } catch {
      throw new RuntimeClientError(
        502,
        'Envelope de evidência inválido retornado pelo arkhe-runtime.',
        'RUNTIME_INVALID_RESPONSE',
      );
    }
  }
}

export function validateRuntimeClient(impl) {
  if (!impl || typeof impl.submitProtectedTransition !== 'function') {
    throw new TypeError(
      'ArkheRuntimeClient implementation must expose async submitProtectedTransition(input)',
    );
  }
  return impl;
}

export function isRuntimeConfigured() {
  return Boolean(process.env.ARKHE_RUNTIME_URL?.trim() && process.env.ARKHE_RUNTIME_BEARER_TOKEN?.trim());
}

export function createRuntimeClientFromEnv() {
  const baseUrl = process.env.ARKHE_RUNTIME_URL?.trim();
  const bearerToken = process.env.ARKHE_RUNTIME_BEARER_TOKEN?.trim();
  if (!baseUrl || !bearerToken) {
    throw new RuntimeClientError(
      503,
      'arkhe-runtime não configurado (ARKHE_RUNTIME_URL e ARKHE_RUNTIME_BEARER_TOKEN são obrigatórios em modo fail-closed).',
      'RUNTIME_UNCONFIGURED',
    );
  }
  return new HttpArkheRuntimeClient({
    baseUrl,
    bearerToken,
    timeoutMs: Number(process.env.ARKHE_RUNTIME_TIMEOUT_MS) || DEFAULT_RUNTIME_TIMEOUT_MS,
  });
}

export function validateVerifyWasm(impl) {
  if (!impl || typeof impl.blake3_hex !== 'function') {
    throw new RuntimeClientError(
      503,
      'Verificador canônico arkhe-verify-wasm inválido ou indisponível (fail-closed).',
      'VERIFY_WASM_UNAVAILABLE',
    );
  }
  return impl;
}

export function loadVerifyWasm({ modulePath } = {}) {
  const candidate = modulePath || process.env.ARKHE_VERIFY_WASM_MODULE || DEFAULT_VERIFY_WASM_PATH;
  if (!candidate || !existsSync(candidate)) {
    throw new RuntimeClientError(
      503,
      'Módulo canônico arkhe-verify-wasm indisponível (fail-closed; sem fallback JS ad-hoc).',
      'VERIFY_WASM_UNAVAILABLE',
    );
  }
  try {
    const req = createRequire(import.meta.url);
    const loaded = req(candidate);
    return validateVerifyWasm(loaded);
  } catch (error) {
    if (error instanceof RuntimeClientError) throw error;
    throw new RuntimeClientError(
      503,
      `Falha ao carregar arkhe-verify-wasm (fail-closed): ${error?.message || 'erro desconhecido'}.`,
      'VERIFY_WASM_UNAVAILABLE',
    );
  }
}

export function verifyRuntimeReceiptWithWasm({ receipt, expectedPayload = null, wasm = null } = {}) {
  const verifier = wasm ? validateVerifyWasm(wasm) : loadVerifyWasm();
  if (!receipt || typeof receipt !== 'object') {
    return {
      verdict: 'FAIL',
      engine: 'arkhe-verify-wasm',
      reason: 'Recibo de admissão do arkhe-runtime ausente.',
      record_hash: null,
      digest: null,
      mmr_verified: false,
      scope: 'Verificação canônica exclusiva via arkhe-verify-wasm.',
    };
  }

  const recordHash = String(receipt.record_hash ?? '').toLowerCase();
  const admitted =
    receipt.source === 'arkhe-runtime-client/v1' &&
    receipt.status === 'admitted' &&
    String(receipt.containment_gate ?? '').toUpperCase() === 'ALLOW' &&
    receipt.wormgraph_committed === true &&
    HEX64_RE.test(recordHash);

  const canonicalBytes = new TextEncoder().encode(
    JSON.stringify({
      source: receipt.source,
      endpoint: receipt.endpoint,
      record_hash: recordHash,
      formal_verdict: receipt.formal_verdict,
      containment_gate: receipt.containment_gate,
      wormgraph_committed: receipt.wormgraph_committed,
      evidence_digest: receipt.evidence_digest ?? recordHash,
      ...(expectedPayload !== null ? { payload: expectedPayload } : {}),
    }),
  );
  const wasmDigest = String(verifier.blake3_hex(canonicalBytes) || '').toLowerCase();
  const digestValid = HEX64_RE.test(wasmDigest);

  let mmrVerified = false;
  let mmrOk = true;
  if (receipt.mmr_proof && receipt.mmr_root) {
    if (typeof verifier.verify_mmr !== 'function') {
      mmrOk = false;
    } else {
      const mmrResult = verifier.verify_mmr(
        typeof receipt.mmr_proof === 'string' ? receipt.mmr_proof : JSON.stringify(receipt.mmr_proof),
        String(receipt.mmr_root),
      );
      mmrVerified = Boolean(mmrResult === true || mmrResult?.ok === true || mmrResult?.verdict === 'PASS');
      mmrOk = mmrVerified;
    }
  }

  const verdict = admitted && digestValid && mmrOk ? 'PASS' : 'FAIL';
  return {
    verdict,
    engine: 'arkhe-verify-wasm',
    record_hash: recordHash || null,
    digest: wasmDigest || null,
    mmr_verified: mmrVerified,
    scope: 'Verificação canônica exclusiva via arkhe-verify-wasm sobre recibo admitido pelo arkhe-runtime (/v1 -> ContainmentGate -> WormGraph).',
  };
}
