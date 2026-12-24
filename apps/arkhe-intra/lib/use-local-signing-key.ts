'use client';

import type { GovernancePemFileLike } from '@/lib/client';
import type { LocalSigningKey } from '@/lib/credential-keys';

export const LOCAL_SIGNING_KEY_FALLBACK_ERROR =
  'Não foi possível preparar a chave. Use Ed25519 PKCS#8 PEM em localhost ou HTTPS.';

export type UseLocalSigningKeyResult = {
  key: CryptoKey | null;
  publicKey: string;
  privatePem: string;
  busy: boolean;
  error: string;
  generate: () => Promise<LocalSigningKey | null>;
  importFile: (file: GovernancePemFileLike | null | undefined) => Promise<LocalSigningKey | null>;
  reset: () => void;
};

export function normalizeLocalSigningKeyError(_cause: unknown): string {
  return LOCAL_SIGNING_KEY_FALLBACK_ERROR;
}

export function useLocalSigningKey(): UseLocalSigningKeyResult {
  throw new Error('useLocalSigningKey ainda não implementado.');
}
