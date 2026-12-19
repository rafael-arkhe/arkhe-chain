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
