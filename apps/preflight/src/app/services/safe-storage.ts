export interface SessionStorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

function resolveSessionStorage(
  storage?: SessionStorageLike | null
): SessionStorageLike | null {
  if (storage !== undefined) {
    return storage;
  }
  try {
    if (typeof globalThis === 'undefined' || !('sessionStorage' in globalThis)) {
      return null;
    }
    return globalThis.sessionStorage ?? null;
  } catch {
    return null;
  }
}

/**
 * Lê um item do `sessionStorage` com proteção contra `SecurityError` e ausência em SSR.
 */
export function readSessionItem(
  key: string,
  storage?: SessionStorageLike | null
): string | null {
  const target = resolveSessionStorage(storage);
  if (!target) {
    return null;
  }
  try {
    return target.getItem(key);
  } catch {
    return null;
  }
}

/**
 * Grava um item no `sessionStorage` com proteção contra `SecurityError` e `QuotaExceededError`.
 */
export function writeSessionItem(
  key: string,
  value: string,
  storage?: SessionStorageLike | null
): boolean {
  const target = resolveSessionStorage(storage);
  if (!target) {
    return false;
  }
  try {
    target.setItem(key, value);
    return true;
  } catch {
    return false;
  }
}

/**
 * Remove um item do `sessionStorage` com proteção contra `SecurityError`.
 */
export function removeSessionItem(
  key: string,
  storage?: SessionStorageLike | null
): boolean {
  const target = resolveSessionStorage(storage);
  if (!target) {
    return false;
  }
  try {
    target.removeItem(key);
    return true;
  } catch {
    return false;
  }
}
