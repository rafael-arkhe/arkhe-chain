export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

export async function api<T = any>(path: string, data?: unknown, method = 'POST', headers: Record<string, string> = {}): Promise<T> {
  const init = data === undefined
    ? (method === 'DELETE' ? { method: 'DELETE', cache: 'no-store' as const, headers } : { cache: 'no-store' as const })
    : { method, headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(data) };
  const response = await fetch('/api/' + path, init);
  const value = await response.json();
  if (!response.ok) throw new ApiError(response.status, value.error || 'Não foi possível concluir a operação.');
  return value;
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

export type CredentialsTab = 'human' | 'api-keys';

export function resolveCredentialsTab(param: string | null | undefined): CredentialsTab {
  if (typeof param !== 'string') return 'human';
  const normalized = param.trim().toLowerCase();
  return normalized === 'api-keys' ? 'api-keys' : 'human';
}

export function buildInviteRegistrationLink(origin: string, token: string): string {
  const normalizedToken = token.trim();
  if (!normalizedToken) return '';
  const normalizedOrigin = origin.trim().replace(/\/+$/, '');
  return `${normalizedOrigin}/registro#token=${encodeURIComponent(normalizedToken)}`;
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
    lines.push(`${email} — ${link}`);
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

export type GovernancePemFileLike = {
  size: number;
  text: () => Promise<string>;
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
  try {
    return await file.text();
  } catch {
    throw new Error(PEM_KEY_MAX_BYTES_ERROR);
  }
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
