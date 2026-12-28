import type { ArkheRecoveryShortcut } from '@arkhe/ui';
import type { CapabilityEvaluationReceipt, RoleplayChainVerificationResult } from './types';

export class ApiError extends Error {
  status: number;
  code?: string;
  totpRequired?: boolean;
  constructor(
    status: number,
    message: string,
    details?: { code?: string; totpRequired?: boolean },
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    if (details?.code) this.code = details.code;
    if (details?.totpRequired) this.totpRequired = true;
  }
}

export function isApiNotFoundError(error: unknown): boolean {
  return error instanceof ApiError && error.status === 404;
}

export type ParsedApiBody =
  | { kind: 'empty'; rawText: string }
  | { kind: 'json'; value: unknown; rawText: string }
  | { kind: 'non-json'; rawText: string };

export const API_INVALID_JSON_RESPONSE_MESSAGE =
  'O servidor retornou uma resposta inválida em formato diferente de JSON. Tente novamente.';

const API_STATUS_MESSAGES: Readonly<Record<number, string>> = {
  400: 'Requisição inválida. Verifique os dados informados e tente novamente.',
  401: 'Sessão expirada ou não autenticada. Faça login novamente.',
  403: 'Você não tem permissão para executar esta operação.',
  404: 'Recurso não encontrado.',
  408: 'A requisição expirou antes de receber resposta do servidor. Tente novamente.',
  409: 'Conflito ao processar a operação. Atualize os dados e tente novamente.',
  413: 'O conteúdo enviado excede o tamanho máximo permitido pelo servidor.',
  429: 'Muitas requisições em sequência. Aguarde alguns instantes e tente novamente.',
  502: 'Serviço temporariamente indisponível no gateway (HTTP 502). Tente novamente em instantes.',
  503: 'Serviço temporariamente indisponível (HTTP 503). Tente novamente em instantes.',
  504: 'Tempo limite esgotado ao aguardar o servidor (HTTP 504). Tente novamente em instantes.',
};

export const UI_ERROR_FALLBACK = 'Não foi possível concluir a operação.';

export function formatUiError(
  cause: unknown,
  fallback: string = UI_ERROR_FALLBACK,
): string {
  const safeFallback =
    typeof fallback === 'string' && fallback.trim()
      ? fallback.trim()
      : UI_ERROR_FALLBACK;
  if (cause instanceof Error && cause.message.trim()) {
    return cause.message.trim();
  }
  if (typeof cause === 'string' && cause.trim()) {
    return cause.trim();
  }
  return safeFallback;
}

export function formatApiStatusFallbackMessage(status: number): string {
  const mapped = API_STATUS_MESSAGES[status];
  if (mapped) return mapped;
  if (status >= 500 && status <= 599) {
    return `Erro interno do servidor (HTTP ${status}). Tente novamente em instantes.`;
  }
  if (status >= 400 && status <= 499) {
    return `Não foi possível concluir a operação (HTTP ${status}).`;
  }
  return UI_ERROR_FALLBACK;
}

export function parseApiResponsePayload(
  rawText: string,
  contentType?: string | null,
): ParsedApiBody {
  const trimmed = rawText.trim();
  if (!trimmed) {
    return { kind: 'empty', rawText };
  }

  const mediaType = typeof contentType === 'string'
    ? contentType.split(';')[0].trim().toLowerCase()
    : '';
  const isJsonContentType =
    mediaType === 'application/json' ||
    mediaType === 'text/json' ||
    mediaType.endsWith('+json');

  if (mediaType && !isJsonContentType) {
    return { kind: 'non-json', rawText };
  }

  if (!mediaType && trimmed.startsWith('<')) {
    return { kind: 'non-json', rawText };
  }

  try {
    return { kind: 'json', value: JSON.parse(trimmed), rawText };
  } catch {
    return { kind: 'non-json', rawText };
  }
}

export function resolveApiErrorMessage(status: number, parsed: ParsedApiBody): string {
  if (parsed.kind === 'json' && parsed.value !== null && typeof parsed.value === 'object') {
    const record = parsed.value as Record<string, unknown>;
    if (typeof record.error === 'string' && record.error.trim()) {
      return record.error.trim();
    }
    if (typeof record.message === 'string' && record.message.trim()) {
      return record.message.trim();
    }
  }
  return formatApiStatusFallbackMessage(status);
}

export type ApiResponseLike = {
  ok: boolean;
  status: number;
  headers?: { get(name: string): string | null } | null;
  text(): Promise<string>;
};

export type ApiRequestOptions = {
  signal?: AbortSignal;
  cache?: RequestCache;
};

export function isAbortError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  if (error instanceof ApiError) return false;
  return (error as { name?: unknown }).name === 'AbortError';
}

export async function readApiResponseBody<T>(response: ApiResponseLike): Promise<T> {
  const contentType = response.headers?.get('content-type') ?? null;
  let rawText = '';
  if (response.status !== 204 && response.status !== 205) {
    try {
      rawText = await response.text();
    } catch (error) {
      if (isAbortError(error)) throw error;
      throw new ApiError(response.status, formatApiStatusFallbackMessage(response.status));
    }
  }

  const parsed = parseApiResponsePayload(rawText, contentType);

  if (!response.ok) {
    const details =
      parsed.kind === 'json' && parsed.value !== null && typeof parsed.value === 'object'
        ? {
            code:
              typeof (parsed.value as Record<string, unknown>).code === 'string'
                ? ((parsed.value as Record<string, unknown>).code as string)
                : undefined,
            totpRequired:
              (parsed.value as Record<string, unknown>).totpRequired === true,
          }
        : undefined;
    throw new ApiError(response.status, resolveApiErrorMessage(response.status, parsed), details);
  }

  if (parsed.kind === 'empty') {
    return undefined as T;
  }

  if (parsed.kind === 'non-json') {
    throw new ApiError(response.status, API_INVALID_JSON_RESPONSE_MESSAGE);
  }

  return parsed.value as T;
}

export async function api<T = any>(
  path: string,
  data?: unknown,
  method = 'POST',
  headers: Record<string, string> = {},
  options: ApiRequestOptions = {},
): Promise<T> {
  const signal = options?.signal;
  const cacheMode: RequestCache = options?.cache ?? 'no-store';
  const baseInit: RequestInit = data === undefined
    ? (method === 'DELETE' ? { method: 'DELETE', cache: cacheMode, headers } : { cache: cacheMode, headers })
    : { method, headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(data) };
  const init: RequestInit = signal ? { ...baseInit, signal } : baseInit;
  const response = await fetch('/api/' + path, init);
  return readApiResponseBody<T>(response);
}
export function base64(bytes: ArrayBuffer) { return btoa(String.fromCharCode(...new Uint8Array(bytes))); }
export function unbase64(value: string) { return Uint8Array.from(atob(value), char => char.charCodeAt(0)); }
export async function signLocally(pem: string, payload: string) {
  const bytes = unbase64(pem.replace(/-----[^-]+-----|\s/g, ''));
  const key = await crypto.subtle.importKey('pkcs8', bytes, { name: 'Ed25519' }, false, ['sign']);
  return base64(await crypto.subtle.sign('Ed25519', key, new TextEncoder().encode(payload)));
}
export async function signHexLocally(pem: string, hex: string) {
  if (!/^(?:[a-f0-9]{2}){1,131072}$/.test(hex)) throw new Error('Desafio de assinatura inválido.');
  const bytes = unbase64(pem.replace(/-----[^-]+-----|\s/g, ''));
  const key = await crypto.subtle.importKey('pkcs8', bytes, {name:'Ed25519'}, false, ['sign']);
  const payload = Uint8Array.from(hex.match(/../g)!, value => parseInt(value,16));
  return base64(await crypto.subtle.sign('Ed25519', key, payload));
}

export type CredentialsTab = 'human' | 'api-keys' | 'tokens';

export function resolveCredentialsTab(param: string | null | undefined): CredentialsTab {
  if (typeof param !== 'string') return 'human';
  const normalized = param.trim().toLowerCase();
  if (normalized === 'api-keys') return 'api-keys';
  if (normalized === 'tokens') return 'tokens';
  return 'human';
}

export type TotpSectionState = 'loading' | 'error' | 'enabled' | 'disabled';

export interface TotpSectionStateInput {
  isPending: boolean;
  error?: unknown;
  enabled?: boolean | null;
}

export function resolveTotpSectionState({
  isPending,
  error,
  enabled,
}: TotpSectionStateInput): TotpSectionState {
  if (isPending) return 'loading';
  if (error) return 'error';
  if (enabled === true) return 'enabled';
  if (enabled === false) return 'disabled';
  return 'error';
}

export function buildInviteRegistrationLink(origin: string, token: string): string {
  const normalizedToken = token.trim();
  if (!normalizedToken) return '';
  const normalizedOrigin = origin.trim().replace(/\/+$/, '');
  return `${normalizedOrigin}/registro#token=${encodeURIComponent(normalizedToken)}`;
}

export function buildRecoveryLink(origin: string, token: string): string {
  const normalizedToken = token.trim();
  if (!normalizedToken) return '';
  const normalizedOrigin = origin.trim().replace(/\/+$/, '');
  return `${normalizedOrigin}/recuperar#token=${encodeURIComponent(normalizedToken)}`;
}

export function buildCertificateExportHref(id: string): string {
  const normalizedId = id.trim();
  if (!normalizedId) return '';
  return `/api/documents/${encodeURIComponent(normalizedId)}/export`;
}

export function buildLoginRedirectHref(
  pathname?: string | null,
  search?: string | null,
): string {
  if (typeof pathname !== 'string') return '/login';
  const trimmedPath = pathname.trim();
  if (
    !trimmedPath ||
    !trimmedPath.startsWith('/') ||
    trimmedPath.startsWith('//') ||
    trimmedPath.startsWith('/\\') ||
    /[\r\n]/.test(trimmedPath)
  ) {
    return '/login';
  }
  if (
    trimmedPath === '/' ||
    trimmedPath === '/login' ||
    trimmedPath.startsWith('/login/') ||
    trimmedPath.startsWith('/login?')
  ) {
    return '/login';
  }

  const trimmedSearch = typeof search === 'string' ? search.trim() : '';
  const normalizedSearch =
    trimmedSearch && trimmedSearch !== '?' && !/[\r\n]/.test(trimmedSearch)
      ? trimmedSearch.startsWith('?')
        ? trimmedSearch
        : `?${trimmedSearch}`
      : '';

  return `/login?next=${encodeURIComponent(`${trimmedPath}${normalizedSearch}`)}`;
}

export function extractInviteTokenFromHash(hash: string | null | undefined): string | null {
  if (!hash) return null;
  const trimmed = hash.startsWith('#') ? hash.slice(1) : hash;
  if (!trimmed) return null;
  for (const segment of trimmed.split('&')) {
    const eqIndex = segment.indexOf('=');
    if (eqIndex === -1) continue;
    if (segment.slice(0, eqIndex) !== 'token') continue;
    const rawValue = segment.slice(eqIndex + 1);
    try {
      const decoded = decodeURIComponent(rawValue).trim();
      return decoded || null;
    } catch {
      return null;
    }
  }
  return null;
}

export type BulkInviteRole = 'author' | 'reviewer';

export type BulkInviteRow = {
  email: string;
  role: BulkInviteRole;
};

export type BulkInviteParseResult = {
  rows: BulkInviteRow[];
  duplicates: number;
  invalid: string[];
  truncated: number;
};

function stripWrappingQuotes(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length >= 2 && ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'")))) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

function normalizeHeaderToken(value: string): string {
  return stripWrappingQuotes(value)
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z]/g, '');
}

function normalizeBulkInviteEmail(value: string): string | null {
  const email = stripWrappingQuotes(value).toLowerCase();
  if (!email || email.length > 254) return null;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return null;
  return email;
}

function parseBulkInviteRole(value: string): BulkInviteRole | null {
  const normalized = normalizeHeaderToken(value);
  if (normalized === 'author' || normalized === 'autoria' || normalized === 'autor' || normalized === 'autora') {
    return 'author';
  }
  if (normalized === 'reviewer' || normalized === 'revisao' || normalized === 'revisor' || normalized === 'revisora') {
    return 'reviewer';
  }
  return null;
}

function isCsvHeaderRow(cells: string[]): boolean {
  if (cells.length === 0) return false;
  const first = normalizeHeaderToken(cells[0]);
  if (first !== 'email') return false;
  if (cells.length === 1) return true;
  const validRoleHeaders = new Set(['', 'role', 'papel', 'funcao', 'perfil']);
  return cells.slice(1).every(cell => validRoleHeaders.has(normalizeHeaderToken(cell)));
}

export function parseBulkInviteInput(
  rawText: string,
  defaultRole: BulkInviteRole = 'author',
  maxItems = 50,
): BulkInviteParseResult {
  const safeDefaultRole: BulkInviteRole = defaultRole === 'reviewer' ? 'reviewer' : 'author';
  const limit = Number.isFinite(maxItems) ? Math.max(0, Math.floor(maxItems)) : 50;
  const rows: BulkInviteRow[] = [];
  const invalid: string[] = [];
  const seen = new Set<string>();
  let duplicates = 0;
  let truncated = 0;

  if (typeof rawText !== 'string' || !rawText.trim()) {
    return { rows, duplicates, invalid, truncated };
  }

  const pushCandidate = (rawEmail: string, role: BulkInviteRole, rawFallback: string) => {
    const email = normalizeBulkInviteEmail(rawEmail);
    if (!email) {
      if (rawFallback) invalid.push(rawFallback);
      return;
    }
    if (seen.has(email)) {
      duplicates += 1;
      return;
    }
    seen.add(email);
    if (rows.length >= limit) {
      truncated += 1;
      return;
    }
    rows.push({ email, role });
  };

  const lines = rawText.replace(/^\uFEFF/, '').split(/\r?\n/);
  let sawContentLine = false;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;

    const commaParts = line.split(',').map(stripWrappingQuotes);
    const nonEmptyCommaParts = commaParts.filter(Boolean);

    if (!sawContentLine) {
      sawContentLine = true;
      const headerCells = line.includes(';') && !line.includes(',')
        ? line.split(';').map(stripWrappingQuotes)
        : commaParts;
      if (isCsvHeaderRow(headerCells)) {
        continue;
      }
    }

    if (!line.includes(';') && nonEmptyCommaParts.length === 2 && !nonEmptyCommaParts[1].includes('@')) {
      const parsedRole = parseBulkInviteRole(nonEmptyCommaParts[1]);
      if (!parsedRole) {
        invalid.push(line);
        continue;
      }
      pushCandidate(nonEmptyCommaParts[0], parsedRole, line);
      continue;
    }

    for (const segment of nonEmptyCommaParts) {
      const semiParts = segment.split(';').map(stripWrappingQuotes).filter(Boolean);
      if (semiParts.length === 2 && !semiParts[1].includes('@')) {
        const parsedRole = parseBulkInviteRole(semiParts[1]);
        if (!parsedRole) {
          invalid.push(segment);
          continue;
        }
        pushCandidate(semiParts[0], parsedRole, segment);
        continue;
      }
      for (const token of semiParts) {
        pushCandidate(token, safeDefaultRole, token);
      }
    }
  }

  return { rows, duplicates, invalid, truncated };
}

export function formatIssuedInvitesBulkCopy(
  origin: string,
  issued: ReadonlyArray<{ email: string; token: string }>,
): string {
  const lines: string[] = [];
  for (const item of issued) {
    const email = typeof item?.email === 'string' ? item.email.replace(/[\r\n]+/g, ' ').trim() : '';
    const link = buildInviteRegistrationLink(origin, typeof item?.token === 'string' ? item.token : '');
    if (!email || !link) continue;
    lines.push(`${email} - ${link}`);
  }
  return lines.join('\n');
}

export function validateRecoveryPasswordPair(
  password: string,
  confirmPassword: string,
): { ok: true } | { ok: false; error: string } {
  if (password.length < 12) {
    return { ok: false, error: 'A nova senha deve ter pelo menos 12 caracteres.' };
  }
  if (password !== confirmPassword) {
    return { ok: false, error: 'A confirmação da senha deve ser igual à nova senha informada.' };
  }
  return { ok: true };
}

export const ROLEPLAY_CHAIN_ERROR_FALLBACK =
  'Não foi possível verificar a integridade da cadeia pré-fila N1.';

export const ROLEPLAY_QUEUE_CHAIN_ERROR_REASON =
  'Falha ao verificar a integridade da cadeia append-only; tente novamente antes de liberar para a fila N1.';

export type RoleplayChainStateStatus = 'loading' | 'error' | 'verified' | 'unverified';

export type RoleplayChainStateInput = {
  readonly isPending?: boolean;
  readonly isError?: boolean;
  readonly error?: unknown;
  readonly data?: RoleplayChainVerificationResult | null;
  readonly manualVerification?: RoleplayChainVerificationResult | null;
};

export type RoleplayChainState = {
  readonly status: RoleplayChainStateStatus;
  readonly activeChain: RoleplayChainVerificationResult | null;
  readonly errorMessage: string | null;
};

export type RoleplayQueueChainStatus = boolean | null | 'error' | RoleplayChainState;

export function resolveRoleplayChainState(
  input: RoleplayChainStateInput = {},
): RoleplayChainState {
  const { isPending, isError, error, data, manualVerification } = input ?? {};
  if (isError === true || Boolean(error)) {
    return {
      status: 'error',
      activeChain: null,
      errorMessage: formatUiError(error, ROLEPLAY_CHAIN_ERROR_FALLBACK),
    };
  }
  const activeChain = manualVerification ?? data ?? null;
  if (activeChain) {
    return {
      status: 'verified',
      activeChain,
      errorMessage: null,
    };
  }
  if (isPending === true) {
    return {
      status: 'loading',
      activeChain: null,
      errorMessage: null,
    };
  }
  return {
    status: 'unverified',
    activeChain: null,
    errorMessage: null,
  };
}

export function resolveQueueEligibilityReason(
  receipt: Pick<CapabilityEvaluationReceipt, 'safetyVetoTriggered' | 'verdict' | 'queueEligible'>,
  chainStatus: RoleplayQueueChainStatus,
): string {
  const normalizedStatus: boolean | null | 'error' =
    chainStatus !== null && typeof chainStatus === 'object'
      ? chainStatus.status === 'error'
        ? 'error'
        : chainStatus.status === 'verified' && chainStatus.activeChain
          ? chainStatus.activeChain.valid
          : null
      : chainStatus;
  if (normalizedStatus === 'error') {
    return ROLEPLAY_QUEUE_CHAIN_ERROR_REASON;
  }
  if (normalizedStatus === null) {
    return 'Aguardando verificação criptográfica completa da cadeia.';
  }
  if (!normalizedStatus) {
    return 'Cadeia de recibos corrompida (bloqueio fail-closed).';
  }
  if (receipt.safetyVetoTriggered || receipt.verdict === 'BLOCKED') {
    return 'Veto de segurança acionado durante a avaliação.';
  }
  if (receipt.verdict === 'INDETERMINATE') {
    return 'Veredito indeterminado por padrão adversarial ou baixa substância.';
  }
  if (!receipt.queueEligible) {
    return 'Pontuação abaixo do limiar mínimo exigido para a fila N1.';
  }
  return 'Recibo assinado, cadeia íntegra e pontuação aprovada sem veto.';
}

export type RoleplayVerificationFeedbackKind = 'receipt' | 'chain';

export type RoleplayVerificationFeedback = {
  channel: 'success' | 'error';
  message: string;
  liveMessage: string;
};

export function resolveRoleplayVerificationFeedback(
  kind: RoleplayVerificationFeedbackKind,
  result: { valid: boolean; reason: string },
): RoleplayVerificationFeedback {
  const reason = typeof result?.reason === 'string' && result.reason.trim()
    ? result.reason.trim()
    : 'Motivo não informado.';
  if (kind === 'receipt') {
    if (result?.valid === true) {
      const message = 'Recibo pré-fila N1 verificado com assinatura e encadeamento válidos.';
      return { channel: 'success', message, liveMessage: message };
    }
    const message = 'Verificação falhou: ' + reason;
    return { channel: 'error', message, liveMessage: 'Erro: ' + message };
  }
  if (result?.valid === true) {
    const message = 'Cadeia de recibos íntegra: ' + reason;
    return { channel: 'success', message, liveMessage: message };
  }
  const message = 'Falha na integridade da cadeia: ' + reason;
  return { channel: 'error', message, liveMessage: 'Erro: ' + message };
}

export const MAX_GOVERNANCE_PEM_BYTES = 2048;
export const PEM_KEY_MAX_BYTES_ERROR = 'Selecione uma chave PEM de até 2 KiB.';
export const PEM_KEY_EMPTY_ERROR = 'O arquivo de chave PEM está vazio. Selecione uma chave válida de até 2 KiB.';

export type GovernancePemFileLike = {
  size: number;
  text: () => Promise<string>;
};

export type FormWithFileInputLike = {
  querySelector?: (selector: string) => unknown;
};

export type GovernancePemReadResult =
  | { ok: true; pem: string }
  | { ok: false; error: string };

export async function readValidatedPemFile(
  file: GovernancePemFileLike | null | undefined,
  maxBytes = MAX_GOVERNANCE_PEM_BYTES,
): Promise<string> {
  if (!file || !Number.isFinite(file.size) || file.size < 0 || file.size > maxBytes) {
    throw new Error(PEM_KEY_MAX_BYTES_ERROR);
  }
  if (file.size === 0) {
    throw new Error(PEM_KEY_EMPTY_ERROR);
  }
  try {
    return await file.text();
  } catch {
    throw new Error(PEM_KEY_MAX_BYTES_ERROR);
  }
}

export function resetFormFileInput(
  form: FormWithFileInputLike | null | undefined,
  fieldName = 'privateKey',
): boolean {
  const input = form?.querySelector?.(`input[type="file"][name="${fieldName}"]`);
  if (!input || typeof input !== 'object' || !('value' in input)) {
    return false;
  }
  (input as { value: string }).value = '';
  return true;
}

export async function readGovernancePemFile(
  file: GovernancePemFileLike | null | undefined,
): Promise<GovernancePemReadResult> {
  if (!file || file.size > MAX_GOVERNANCE_PEM_BYTES) {
    return { ok: false, error: PEM_KEY_MAX_BYTES_ERROR };
  }
  try {
    const pem = await file.text();
    return { ok: true, pem };
  } catch {
    return { ok: false, error: 'Não foi possível ler a chave PEM selecionada.' };
  }
}

export function normalizeHexPublicKey(raw: string): string {
  return raw.trim().toLowerCase();
}

export type PixOutcomeInput = {
  verdict?: string;
  decision?: string;
  paymentConfirmed?: boolean;
  [key: string]: unknown;
};

export type PixOutcomeClassification = {
  isError: boolean;
  message: string;
};

export function classifyPixOutcome(
  result: PixOutcomeInput | null | undefined,
): PixOutcomeClassification {
  const decision = typeof result?.decision === 'string' ? result.decision.trim() : '';
  if (decision.startsWith('REJECT_')) {
    return {
      isError: true,
      message: `Recibo rejeitado pela política do operador (${decision}). Pagamento não confirmado.`,
    };
  }
  if (decision === 'SETTLEMENT_CONFIRMED' || result?.paymentConfirmed === true) {
    return {
      isError: false,
      message:
        'Liquidação Pix confirmada pela política do operador. Autorização KYA ainda requer verificação externa.',
    };
  }
  if (result?.verdict === 'signature_valid_synthetic') {
    return {
      isError: false,
      message: 'Assinatura válida · synthetic-poc. Pagamento e autorização KYA não confirmados.',
    };
  }
  return {
    isError: true,
    message: 'Não verificável.',
  };
}

export const PIX_RECEIPT_MAX_BYTES = 32768;

export type PixReceiptFileSizeValidation =
  | { ok: true }
  | { ok: false; error: string };

export function validatePixReceiptFileSize(byteLength: number): PixReceiptFileSizeValidation {
  if (!Number.isFinite(byteLength) || byteLength < 0) {
    return { ok: false, error: 'Tamanho de arquivo inválido.' };
  }
  if (byteLength === 0) {
    return { ok: false, error: 'O arquivo de recibo está vazio.' };
  }
  if (byteLength > PIX_RECEIPT_MAX_BYTES) {
    return { ok: false, error: 'Recibo excede 32 KiB.' };
  }
  return { ok: true };
}

export function buildPixVerificationExportFilename(
  result?: Readonly<Record<string, unknown>> | null,
): string {
  const rawToken =
    result && typeof result === 'object'
      ? typeof result.decision === 'string' && result.decision.trim()
        ? result.decision
        : typeof result.verdict === 'string' && result.verdict.trim()
          ? result.verdict
          : ''
      : '';
  const sanitized = rawToken
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);

  return sanitized ? `laudo-pix-${sanitized}.json` : 'laudo-pix.json';
}

export type AssistantShortcutEventLike = {
  key: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
  shiftKey?: boolean;
  isComposing?: boolean;
};

export function shouldSubmitAssistantShortcut(
  event: AssistantShortcutEventLike,
  state: { busy: boolean; prompt: string },
): boolean {
  if (event.isComposing) return false;
  if (event.key !== 'Enter') return false;
  if (!(event.ctrlKey || event.metaKey)) return false;
  if (event.altKey) return false;
  if (state.busy) return false;
  return state.prompt.trim().length > 0;
}

export type ClipboardLike = {
  writeText?: (text: string) => Promise<void>;
};

export type ClipboardCopyResult =
  | { ok: true }
  | { ok: false; error: string };

export const CLIPBOARD_UNAVAILABLE_ERROR =
  'A área de transferência não está disponível neste navegador.';

export const CLIPBOARD_WRITE_ERROR =
  'Não foi possível copiar para a área de transferência.';

export async function copyTextToClipboard(
  text: string,
  clipboard: ClipboardLike | null | undefined = typeof navigator !== 'undefined'
    ? navigator.clipboard
    : undefined,
): Promise<ClipboardCopyResult> {
  if (typeof clipboard?.writeText !== 'function') {
    return { ok: false, error: CLIPBOARD_UNAVAILABLE_ERROR };
  }
  try {
    await clipboard.writeText(text);
    return { ok: true };
  } catch {
    return { ok: false, error: CLIPBOARD_WRITE_ERROR };
  }
}

export type AggregatableQueryLike = {
  isPending: boolean;
  isFetching: boolean;
  isError?: boolean;
  error: unknown;
  refetch: () => unknown;
};

export type AggregatedQueryPanelState = {
  isPending: boolean;
  isError: boolean;
  error: unknown;
  retryDisabled: boolean;
  onRetry: () => void;
};

function isQueryInError(query: AggregatableQueryLike): boolean {
  return Boolean(query.error) || query.isError === true;
}

function extractQueryErrorMessage(cause: unknown): string | null {
  if (cause instanceof Error && cause.message.trim()) {
    return cause.message.trim();
  }
  if (typeof cause === 'string' && cause.trim()) {
    return cause.trim();
  }
  return null;
}

export function aggregateQueryPanelStates(
  queries: ReadonlyArray<AggregatableQueryLike>,
): AggregatedQueryPanelState {
  const failedQueries = queries.filter(isQueryInError);
  const isError = failedQueries.length > 0;
  const isPending = !isError && queries.some(query => query.isPending);

  let error: unknown = null;
  if (isError) {
    const distinctMessages: string[] = [];
    for (const query of failedQueries) {
      const message = extractQueryErrorMessage(query.error);
      if (message && !distinctMessages.includes(message)) {
        distinctMessages.push(message);
      }
    }
    if (distinctMessages.length > 1) {
      error = new Error(distinctMessages.join(' · '));
    } else {
      error = failedQueries.find(query => query.error != null)?.error ?? null;
    }
  }

  const retryDisabled = isError
    ? failedQueries.some(query => query.isFetching)
    : queries.some(query => query.isFetching);

  const onRetry = () => {
    for (const query of failedQueries) {
      void Promise.resolve(query.refetch()).catch(() => undefined);
    }
  };

  return {
    isPending,
    isError,
    error,
    retryDisabled,
    onRetry,
  };
}

export const INTRA_RECOVERY_SHORTCUTS: readonly ArkheRecoveryShortcut[] = [
  {
    href: '/',
    title: 'Início',
    description: 'Retornar ao painel principal do ambiente',
  },
  {
    href: '/documentos',
    title: 'Biblioteca',
    description: 'Abrir documentos, revisões e fluxos ativos',
  },
  {
    href: '/verificar',
    title: 'Verificador',
    description: 'Validar certificados e evidências criptográficas',
  },
];

export type ShellStatusBannerVerdict = 'PASS' | 'FAIL' | 'INCONCLUSIVE';

export type ShellRekorBannerState =
  | {
      readonly kind: 'loading';
      readonly label: 'Rekor: consultando…';
    }
  | {
      readonly kind: 'error';
      readonly label: 'Rekor indisponível';
    }
  | {
      readonly kind: 'configured';
      readonly label: 'Rekor configurado';
    }
  | {
      readonly kind: 'not_configured';
      readonly label: 'Rekor não configurado';
    };

export type ShellStatusBannerState =
  | {
      readonly kind: 'ready';
      readonly verdict: 'PASS' | 'FAIL';
      readonly summaryText: string;
      readonly liveMessage: string;
      readonly rekorStatus: Extract<
        ShellRekorBannerState,
        { readonly kind: 'configured' | 'not_configured' }
      >;
    }
  | {
      readonly kind: 'error';
      readonly verdict: 'INCONCLUSIVE';
      readonly summaryText: 'Falha ao consultar trilha local';
      readonly liveMessage: 'Integridade da trilha local: Falha ao consultar trilha local';
      readonly rekorStatus: Extract<ShellRekorBannerState, { readonly kind: 'error' }>;
    }
  | {
      readonly kind: 'loading';
      readonly verdict: 'INCONCLUSIVE';
      readonly summaryText: 'Consultando…';
      readonly liveMessage: 'Integridade da trilha local: Consultando…';
      readonly rekorStatus: Extract<ShellRekorBannerState, { readonly kind: 'loading' }>;
    };

export interface ShellStatusBannerInput {
  readonly data?: {
    readonly auditIntegrity: boolean;
    readonly counts: { readonly events: number };
    readonly rekorConfigured?: boolean | null;
  } | null;
  readonly isError: boolean;
}

export function resolveShellStatusBannerState({
  data,
  isError,
}: ShellStatusBannerInput): ShellStatusBannerState {
  if (data) {
    const verdict = data.auditIntegrity ? 'PASS' : 'FAIL';
    const statusLabel = data.auditIntegrity ? 'Aprovado' : 'Reprovado';
    const summaryText = `${data.counts.events} eventos registrados`;
    const rekorStatus =
      data.rekorConfigured === true
        ? ({ kind: 'configured', label: 'Rekor configurado' } as const)
        : ({ kind: 'not_configured', label: 'Rekor não configurado' } as const);
    return {
      kind: 'ready',
      verdict,
      summaryText,
      liveMessage: `Integridade da trilha local: ${statusLabel} · ${summaryText}`,
      rekorStatus,
    };
  }
  if (isError) {
    return {
      kind: 'error',
      verdict: 'INCONCLUSIVE',
      summaryText: 'Falha ao consultar trilha local',
      liveMessage: 'Integridade da trilha local: Falha ao consultar trilha local',
      rekorStatus: {
        kind: 'error',
        label: 'Rekor indisponível',
      },
    };
  }
  return {
    kind: 'loading',
    verdict: 'INCONCLUSIVE',
    summaryText: 'Consultando…',
    liveMessage: 'Integridade da trilha local: Consultando…',
    rekorStatus: {
      kind: 'loading',
      label: 'Rekor: consultando…',
    },
  };
}

export type GovernanceAccessState = 'loading' | 'session_error' | 'forbidden' | 'ready';

export interface GovernanceAccessStateInput {
  readonly isPending: boolean;
  readonly isError?: boolean;
  readonly error?: unknown;
  readonly data?: { readonly role?: string | null } | null;
}

export function resolveGovernanceAccessState({
  isPending,
  isError,
  error,
  data,
}: GovernanceAccessStateInput): GovernanceAccessState {
  if (isPending) return 'loading';
  if (Boolean(error) || isError === true) return 'session_error';
  if (!data) return 'session_error';
  return data.role === 'owner' ? 'ready' : 'forbidden';
}

export type SessionBootstrapState = 'loading' | 'unauthenticated' | 'session_error' | 'ready';

export interface SessionBootstrapStateInput {
  readonly isPending: boolean;
  readonly isError?: boolean;
  readonly error?: unknown;
  readonly data?: unknown;
}

function isUnauthorizedSessionError(error: unknown): boolean {
  if (error instanceof ApiError) {
    return error.status === 401;
  }
  if (error !== null && typeof error === 'object' && 'status' in error) {
    return (error as { status?: unknown }).status === 401;
  }
  return false;
}

export function resolveSessionBootstrapState(
  query: SessionBootstrapStateInput,
): SessionBootstrapState {
  if (query.isPending && !query.data) {
    return 'loading';
  }
  if (query.isError || Boolean(query.error)) {
    return isUnauthorizedSessionError(query.error) ? 'unauthenticated' : 'session_error';
  }
  if (query.data) {
    return 'ready';
  }
  return 'unauthenticated';
}

export type HomeDashboardState = 'loading' | 'error' | 'ready';

export interface HomeDashboardStateInput {
  readonly isPending: boolean;
  readonly isError: boolean;
  readonly error?: unknown;
  readonly data?: unknown;
}

export function resolveHomeDashboardState(query: HomeDashboardStateInput): HomeDashboardState {
  if (query.isError || Boolean(query.error)) {
    return 'error';
  }
  if (Boolean(query.data)) {
    return 'ready';
  }
  return 'loading';
}

export const SECURITY_ALERT_SEVERITIES = Object.freeze(['high', 'medium', 'low'] as const);

export type SecurityAlertSeverity = (typeof SECURITY_ALERT_SEVERITIES)[number];

export type SecurityAlertSeverityFilter = 'all' | SecurityAlertSeverity;

export interface SecurityAlertFilterable {
  readonly id?: string | null;
  readonly kind?: string | null;
  readonly severity?: string | null;
  readonly message?: string | null;
  readonly detectedAt?: string | null;
  readonly ip?: string | null;
  readonly origin?: string | null;
  readonly email?: string | null;
  readonly userAgent?: string | null;
}

export interface SecurityAlertFilterInput {
  readonly q?: string | null;
  readonly severity?: string | null;
}

export interface SecurityAlertSeveritySummary {
  readonly total: number;
  readonly high: number;
  readonly medium: number;
  readonly low: number;
}

export const SECURITY_ALERT_KIND_LABELS: Readonly<Record<string, string>> = Object.freeze({
  consecutive_auth_failures: 'Falhas consecutivas de autenticação',
  totp_replay_attempt: 'Tentativa de reutilização de código TOTP',
  new_ip_or_user_agent: 'Novo endereço IP ou dispositivo',
  anomalous_login_time: 'Login em horário anômalo',
  anomalous_origin: 'Origem de autenticação não reconhecida',
});

const SECURITY_ALERT_SEVERITY_LABELS: Readonly<Record<SecurityAlertSeverity, string>> =
  Object.freeze({
    high: 'Alta',
    medium: 'Média',
    low: 'Baixa',
  });

const SECURITY_ALERT_SEVERITY_SET: ReadonlySet<string> = new Set(SECURITY_ALERT_SEVERITIES);

function resolveClosedSecurityAlertSeverity(raw: unknown): SecurityAlertSeverityFilter {
  if (typeof raw === 'string' && SECURITY_ALERT_SEVERITY_SET.has(raw)) {
    return raw as SecurityAlertSeverity;
  }
  return 'all';
}

function matchesSecurityAlertQuery(alert: SecurityAlertFilterable, needle: string): boolean {
  const kind = typeof alert.kind === 'string' ? alert.kind : '';
  const kindLabel = kind ? SECURITY_ALERT_KIND_LABELS[kind] ?? '' : '';
  const severity = typeof alert.severity === 'string' ? alert.severity : '';
  const severityLabel = SECURITY_ALERT_SEVERITY_SET.has(severity)
    ? SECURITY_ALERT_SEVERITY_LABELS[severity as SecurityAlertSeverity]
    : '';
  const fields = [
    kind,
    kindLabel,
    severity,
    severityLabel,
    alert.message,
    alert.ip,
    alert.origin,
    alert.email,
    alert.userAgent,
    alert.detectedAt,
  ];
  for (const field of fields) {
    if (typeof field === 'string' && field.toLowerCase().includes(needle)) {
      return true;
    }
  }
  return false;
}

/**
 * Filtra alertas de segurança em passagem única O(N), aplicando busca textual
 * case-insensitive e filtro fechado por severidade com fallback fail-closed para `'all'`.
 */
export function filterSecurityAlerts<T extends SecurityAlertFilterable>(
  alerts: readonly T[] | null | undefined,
  filters: SecurityAlertFilterInput = {},
): T[] {
  if (!Array.isArray(alerts) || alerts.length === 0) {
    return [];
  }
  const severity = resolveClosedSecurityAlertSeverity(filters?.severity);
  const query = typeof filters?.q === 'string' ? filters.q.trim().toLowerCase() : '';
  const filtered: T[] = [];

  for (const alert of alerts) {
    if (!alert || typeof alert !== 'object') continue;
    if (severity !== 'all' && alert.severity !== severity) continue;
    if (query && !matchesSecurityAlertQuery(alert, query)) continue;
    filtered.push(alert);
  }

  return filtered;
}

/**
 * Resume a contagem de alertas por severidade em passagem única O(N).
 */
export function summarizeSecurityAlertsBySeverity(
  alerts: readonly SecurityAlertFilterable[] | null | undefined,
): SecurityAlertSeveritySummary {
  let total = 0;
  let high = 0;
  let medium = 0;
  let low = 0;

  if (Array.isArray(alerts)) {
    for (const alert of alerts) {
      if (!alert || typeof alert !== 'object') continue;
      total += 1;
      if (alert.severity === 'high') {
        high += 1;
      } else if (alert.severity === 'medium') {
        medium += 1;
      } else if (alert.severity === 'low') {
        low += 1;
      }
    }
  }

  return { total, high, medium, low };
}

const SECURITY_CSV_FORMULA_PREFIX_RE = /^(?:[\t\r]|[\s\t\r]*[=+\-@])/;

function sanitizeSecurityAlertCsvCell(value: unknown): string {
  const raw = value == null ? '' : String(value);
  const safe = SECURITY_CSV_FORMULA_PREFIX_RE.test(raw) ? `'${raw}` : raw;
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replaceAll('"', '""')}"`;
  }
  return safe;
}

const SECURITY_ALERTS_CSV_HEADER = [
  'id',
  'detectedAt',
  'kind',
  'severity',
  'message',
  'ip',
  'origin',
  'email',
  'userAgent',
].join(',');

/**
 * Serializa alertas de segurança em CSV RFC 4180 em tempo O(N) e espaço O(N),
 * neutralizando células iniciadas por `=`, `+`, `-`, `@`, `\t` ou `\r` contra formula injection.
 */
export function formatSecurityAlertsCsv(
  alerts: readonly SecurityAlertFilterable[] | null | undefined,
): string {
  const lines: string[] = [SECURITY_ALERTS_CSV_HEADER];
  if (Array.isArray(alerts)) {
    for (const alert of alerts) {
      if (!alert || typeof alert !== 'object') continue;
      lines.push(
        [
          alert.id ?? '',
          alert.detectedAt ?? '',
          alert.kind ?? '',
          alert.severity ?? '',
          alert.message ?? '',
          alert.ip ?? '',
          alert.origin ?? '',
          alert.email ?? '',
          alert.userAgent ?? '',
        ]
          .map(sanitizeSecurityAlertCsvCell)
          .join(','),
      );
    }
  }
  return lines.join('\n');
}



