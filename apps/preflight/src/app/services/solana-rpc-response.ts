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

export function sanitizeErrorSummary(raw: string): string {
  void raw;
  throw new Error('sanitizeErrorSummary ainda não implementado.');
}

export async function parseSolanaRpcJsonResponse<T = unknown>(
  response: Response
): Promise<SolanaRpcJsonEnvelope<T>> {
  void response;
  throw new Error('parseSolanaRpcJsonResponse ainda não implementado.');
}
