'use client';

import { useCallback, useRef, useState } from 'react';
import {
  PEM_KEY_EMPTY_ERROR,
  PEM_KEY_MAX_BYTES_ERROR,
  readValidatedPemFile,
  type GovernancePemFileLike,
} from '@/lib/client';
import {
  generateRegistrationKey,
  importRegistrationKey,
  type LocalSigningKey,
} from '@/lib/credential-keys';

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

export function normalizeLocalSigningKeyError(cause: unknown): string {
  if (cause instanceof Error) {
    const message = cause.message.trim();
    if (
      message === PEM_KEY_MAX_BYTES_ERROR ||
      message === PEM_KEY_EMPTY_ERROR ||
      message === 'Selecione uma chave Ed25519 PKCS#8 PEM válida.'
    ) {
      return message;
    }
  }
  return LOCAL_SIGNING_KEY_FALLBACK_ERROR;
}

export function useLocalSigningKey(): UseLocalSigningKeyResult {
  const [key, setKey] = useState<CryptoKey | null>(null);
  const [publicKey, setPublicKey] = useState('');
  const [privatePem, setPrivatePem] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const requestIdRef = useRef(0);

  const reset = useCallback(() => {
    requestIdRef.current += 1;
    setKey(null);
    setPublicKey('');
    setPrivatePem('');
    setBusy(false);
    setError('');
  }, []);

  const runTask = useCallback(
    async (task: () => Promise<LocalSigningKey>): Promise<LocalSigningKey | null> => {
      const requestId = requestIdRef.current + 1;
      requestIdRef.current = requestId;
      setBusy(true);
      setError('');
      setKey(null);
      setPublicKey('');
      setPrivatePem('');
      try {
        const result = await task();
        if (requestIdRef.current !== requestId) return null;
        setKey(result.key);
        setPublicKey(result.publicKey);
        setPrivatePem(result.privatePem || '');
        return result;
      } catch (cause) {
        if (requestIdRef.current === requestId) {
          setError(normalizeLocalSigningKeyError(cause));
        }
        return null;
      } finally {
        if (requestIdRef.current === requestId) {
          setBusy(false);
        }
      }
    },
    [],
  );

  const generate = useCallback(
    () => runTask(() => generateRegistrationKey()),
    [runTask],
  );

  const importFile = useCallback(
    (file: GovernancePemFileLike | null | undefined) =>
      runTask(async () => {
        const pem = await readValidatedPemFile(file);
        return await importRegistrationKey(pem);
      }),
    [runTask],
  );

  return {
    key,
    publicKey,
    privatePem,
    busy,
    error,
    generate,
    importFile,
    reset,
  };
}
