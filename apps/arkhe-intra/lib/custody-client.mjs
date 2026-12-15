import { Fault } from './documents.mjs';

export const DEFAULT_CUSTODY_TIMEOUT_MS = 10_000;
export const DEFAULT_CUSTODY_MAX_RESPONSE_BYTES = 131_072;

export class CustodyServiceError extends Fault {
  constructor(status, message, code = 'CUSTODY_UNAVAILABLE') {
    super(status, message);
    this.name = 'CustodyServiceError';
    this.code = code;
  }
}

export class TimestampSealer {
  /**
   * Seals a digest-only commitment via RFC 3161 TSA custody service.
   * @param {{ queryDigestHex: string, answerDigestHex: string, evidenceIds: string[], mmrRootHex: string, snapshotCheckpoint: object, tenantId?: string }} _input
   */
  async sealDigest(_input) {
    throw new Error('TimestampSealer.sealDigest must be implemented');
  }
}

export function validateTimestampSealer(impl) {
  if (!impl || typeof impl.sealDigest !== 'function') {
    throw new TypeError('TimestampSealer implementation must expose async sealDigest(input)');
  }
  return impl;
}

async function readBoundedJson(response, maxBytes = DEFAULT_CUSTODY_MAX_RESPONSE_BYTES) {
  if (!response.headers.get('content-type')?.includes('application/json')) {
    throw new CustodyServiceError(503, 'Resposta inválida do serviço de custódia RFC 3161.');
  }
  const reader = response.body?.getReader();
  if (!reader) {
    throw new CustodyServiceError(503, 'Resposta vazia do serviço de custódia RFC 3161.');
  }
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > maxBytes) {
      await reader.cancel();
      throw new CustodyServiceError(503, 'Resposta do serviço de custódia excedeu o limite permitido.');
    }
    chunks.push(value);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new CustodyServiceError(503, 'JSON inválido retornado pelo serviço de custódia RFC 3161.');
  }
}

export class HttpCustodyClient {
  constructor({
    baseUrl,
    bearerToken,
    timeoutMs = DEFAULT_CUSTODY_TIMEOUT_MS,
    maxResponseBytes = DEFAULT_CUSTODY_MAX_RESPONSE_BYTES,
  }) {
    if (typeof baseUrl !== 'string' || !/^https?:\/\/.+/.test(baseUrl)) {
      throw new CustodyServiceError(503, 'URL do serviço arkhe-custody inválida ou não configurada.');
    }
    if (typeof bearerToken !== 'string' || !bearerToken.trim()) {
      throw new CustodyServiceError(503, 'Token Bearer do serviço arkhe-custody não configurado.');
    }
    this.baseUrl = baseUrl.replace(/\/$/, '');
    this.bearerToken = bearerToken.trim();
    this.timeoutMs = timeoutMs;
    this.maxResponseBytes = maxResponseBytes;
  }

  async sealDigest({
    queryDigestHex,
    answerDigestHex,
    evidenceIds,
    mmrRootHex,
    snapshotCheckpoint,
    tenantId,
  }) {
    const hex64 = /^[a-f0-9]{64}$/;
    if (!hex64.test(queryDigestHex) || !hex64.test(answerDigestHex) || !hex64.test(mmrRootHex)) {
      throw new CustodyServiceError(400, 'Digests de custódia inválidos.', 'INVALID_DIGEST');
    }
    if (!Array.isArray(evidenceIds) || !snapshotCheckpoint || typeof snapshotCheckpoint !== 'object') {
      throw new CustodyServiceError(400, 'Checkpoint de custódia inválido.', 'INVALID_CHECKPOINT');
    }

    const payload = {
      query_digest_hex: queryDigestHex,
      answer_digest_hex: answerDigestHex,
      evidence_ids: evidenceIds,
      mmr_root_hex: mmrRootHex,
      snapshot_checkpoint: snapshotCheckpoint,
      ...(tenantId ? { tenant_id: tenantId } : {}),
    };

    let response;
    try {
      response = await fetch(`${this.baseUrl}/v1/custody/commit`, {
        method: 'POST',
        redirect: 'error',
        cache: 'no-store',
        signal: AbortSignal.timeout(this.timeoutMs),
        headers: {
          Authorization: `Bearer ${this.bearerToken}`,
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify(payload),
      });
    } catch {
      throw new CustodyServiceError(503, 'Serviço arkhe-custody indisponível ou tempo limite excedido.');
    }

    if (!response.ok) {
      await response.body?.cancel();
      throw new CustodyServiceError(503, 'Serviço arkhe-custody recusou ou não pôde selar o carimbo RFC 3161.');
    }

    const receipt = await readBoundedJson(response, this.maxResponseBytes);
    if (
      !receipt ||
      typeof receipt !== 'object' ||
      typeof receipt.receipt_id !== 'string' ||
      !receipt.receipt_id.trim() ||
      typeof receipt.commitment_digest_hex !== 'string' ||
      !hex64.test(receipt.commitment_digest_hex) ||
      typeof receipt.created_at_unix !== 'number' ||
      receipt.tsa_sealed !== true
    ) {
      throw new CustodyServiceError(503, 'Recibo de custódia RFC 3161 ausente ou sem selo TSA verificado.');
    }

    return {
      receipt_id: receipt.receipt_id,
      commitment_digest_hex: receipt.commitment_digest_hex,
      created_at_unix: receipt.created_at_unix,
      tsa_sealed: true,
      rekor_log_index: receipt.rekor_log_index ?? null,
      bitcoin_txid: receipt.bitcoin_txid ?? null,
      bitcoin_confirmations: receipt.bitcoin_confirmations ?? null,
    };
  }
}

export function isCustodyConfigured() {
  return Boolean(process.env.ARKHE_CUSTODY_URL && process.env.ARKHE_CUSTODY_BEARER_TOKEN);
}

export function createCustodyClientFromEnv() {
  if (!isCustodyConfigured()) {
    throw new CustodyServiceError(503, 'Serviço arkhe-custody não configurado no servidor.');
  }
  return new HttpCustodyClient({
    baseUrl: process.env.ARKHE_CUSTODY_URL,
    bearerToken: process.env.ARKHE_CUSTODY_BEARER_TOKEN,
  });
}
