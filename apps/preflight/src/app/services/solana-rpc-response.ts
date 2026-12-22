export interface SolanaRpcJsonError {
  code?: number;
  message?: string;
}

export interface SolanaRpcJsonEnvelope<T = unknown> {
  result?: T;
  error?: string | SolanaRpcJsonError;
}

export type SolanaProxyErrorCode = 'HTTP_ERROR' | 'NON_JSON_RESPONSE' | 'INVALID_JSON' | 'RPC_ERROR';

export interface SolanaProxyErrorDetails {
  code: SolanaProxyErrorCode;
  status: number;
  statusText: string;
  contentType: string | null;
  summary: string;
}

export class SolanaProxyError extends Error {
  readonly code: SolanaProxyErrorCode;
  readonly status: number;
  readonly statusText: string;
  readonly contentType: string | null;
  readonly summary: string;

  constructor(message: string, details: SolanaProxyErrorDetails) {
    super(message);
    this.name = 'SolanaProxyError';
    this.code = details.code;
    this.status = details.status;
    this.statusText = details.statusText;
    this.contentType = details.contentType;
    this.summary = details.summary;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

function buildSafeNonJsonSummary(
  trimmedBody: string,
  normalizedContentType: string,
  looksLikeHtml: boolean
): string {
  if (looksLikeHtml) {
    return 'resposta HTML inesperada do gateway';
  }
  if (!trimmedBody) {
    return 'corpo de resposta vazio';
  }
  if (normalizedContentType && normalizedContentType !== 'application/json') {
    return `conteúdo não-JSON (${normalizedContentType})`;
  }
  return 'resposta não-JSON do proxy';
}

export function sanitizeErrorSummary(raw: string): string {
  const cleaned = raw.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
  if (!cleaned) return 'erro interno do proxy';
  return cleaned.length > 160 ? `${cleaned.slice(0, 157)}...` : cleaned;
}

export async function parseSolanaRpcJsonResponse<T = unknown>(
  response: Response
): Promise<SolanaRpcJsonEnvelope<T>> {
  const rawText = await response.text();
  const contentType = response.headers?.get('content-type') ?? null;
  const normalizedContentType = contentType?.split(';')[0]?.trim().toLowerCase() ?? '';
  const isJsonContentType =
    normalizedContentType === 'application/json' ||
    normalizedContentType.endsWith('+json');
  const trimmed = rawText.trim();
  const looksLikeHtml =
    normalizedContentType === 'text/html' ||
    normalizedContentType === 'application/xhtml+xml' ||
    /^<!doctype\s+html/i.test(trimmed) ||
    /^<(?:html|head|body|title|h1|p|div|script|style)\b/i.test(trimmed);

  const statusLabel = response.statusText ? ` ${response.statusText}` : '';

  let parsed: unknown = null;
  let parseFailed = false;
  if (trimmed.length > 0 && !looksLikeHtml && (isJsonContentType || normalizedContentType === '')) {
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      parseFailed = true;
    }
  }

  const extractJsonErrorSummary = (value: unknown): string | null => {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
    const err = (value as SolanaRpcJsonEnvelope<T>).error;
    if (typeof err === 'string' && err.trim()) return sanitizeErrorSummary(err);
    if (err && typeof err === 'object' && typeof err.message === 'string' && err.message.trim()) {
      return sanitizeErrorSummary(err.message);
    }
    return null;
  };

  if (!response.ok) {
    const jsonError = extractJsonErrorSummary(parsed);
    const summary = jsonError ?? buildSafeNonJsonSummary(trimmed, normalizedContentType, looksLikeHtml);
    const formattedSummary = summary.endsWith('.') ? summary : `${summary}.`;
    throw new SolanaProxyError(
      `Proxy Solana retornou HTTP ${response.status}${statusLabel}: ${formattedSummary}`,
      {
        code: 'HTTP_ERROR',
        status: response.status,
        statusText: response.statusText,
        contentType,
        summary
      }
    );
  }

  if (looksLikeHtml || (normalizedContentType !== '' && !isJsonContentType)) {
    const summary = buildSafeNonJsonSummary(trimmed, normalizedContentType, looksLikeHtml);
    const formattedSummary = summary.endsWith('.') ? summary : `${summary}.`;
    throw new SolanaProxyError(
      `Proxy Solana retornou HTTP ${response.status}${statusLabel} com resposta não-JSON: ${formattedSummary}`,
      {
        code: 'NON_JSON_RESPONSE',
        status: response.status,
        statusText: response.statusText,
        contentType,
        summary
      }
    );
  }

  if (parseFailed || trimmed.length === 0 || !parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    const summary = trimmed.length === 0
      ? 'corpo de resposta vazio'
      : 'corpo JSON inválido ou malformado';
    throw new SolanaProxyError(
      `Proxy Solana retornou HTTP ${response.status}${statusLabel} com JSON inválido: ${summary}.`,
      {
        code: 'INVALID_JSON',
        status: response.status,
        statusText: response.statusText,
        contentType,
        summary
      }
    );
  }

  return parsed as SolanaRpcJsonEnvelope<T>;
}
