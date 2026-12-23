'use client';

import {
  useCallback,
  useId,
  useImperativeHandle,
  useRef,
  useState,
  type ChangeEvent,
  type Ref,
} from 'react';
import {
  MAX_GOVERNANCE_PEM_BYTES,
  PEM_KEY_MAX_BYTES_ERROR,
  readValidatedPemFile,
} from '@/lib/client';
import { Notice } from './ui';

export const DEFAULT_MAX_PEM_BYTES = MAX_GOVERNANCE_PEM_BYTES;

export interface PemKeyFileInputHandle {
  readPem: () => Promise<string>;
  reset: () => void;
}

export interface PemKeyFileInputProps {
  readonly label: string;
  readonly name: string;
  readonly id?: string;
  readonly accept?: string;
  readonly required?: boolean;
  readonly disabled?: boolean;
  readonly maxBytes?: number;
  readonly hint?: string;
  readonly className?: string;
  readonly onPemChange?: (pem: string | null) => void;
  readonly onError?: (message: string) => void;
  readonly ref?: Ref<PemKeyFileInputHandle>;
}

/**
 * Lê e valida a chave PEM antes de disparar o desafio (/challenge) e garante
 * limpeza automática do `<input type="file">` caso validação, desafio, assinatura
 * ou submissão falhem.
 */
export async function withValidatedPemKey<T>(
  handle: PemKeyFileInputHandle | null | undefined,
  task: (pem: string) => Promise<T>,
): Promise<T> {
  if (!handle) {
    throw new Error(PEM_KEY_MAX_BYTES_ERROR);
  }
  try {
    const pem = await handle.readPem();
    return await task(pem);
  } catch (err) {
    handle.reset();
    throw err;
  }
}

/**
 * Campo reutilizável para seleção de chave privada Ed25519 (.pem) com validação
 * via `readValidatedPemFile`, reset automático do `<input type="file">` em erro
 * e bloqueio nativo via `disabled`.
 */
export function PemKeyFileInput({
  label,
  name,
  id,
  accept = '.pem',
  required = true,
  disabled = false,
  maxBytes = DEFAULT_MAX_PEM_BYTES,
  hint,
  className,
  onPemChange,
  onError,
  ref,
}: PemKeyFileInputProps) {
  const generatedId = useId();
  const inputId = id ?? generatedId;
  const helpId = `${inputId}-help`;
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [localError, setLocalError] = useState('');
  const [reading, setReading] = useState(false);

  const isBusy = disabled || reading;
  const maxKiB = Math.max(1, Math.round(maxBytes / 1024));
  const fieldClassName = className ? `pem-key-field ${className}` : 'pem-key-field';

  const resetInput = useCallback(() => {
    const input = inputRef.current;
    if (input) {
      input.value = '';
    }
  }, []);

  const readPem = useCallback(async (): Promise<string> => {
    const input = inputRef.current;
    const file = input?.files?.[0] ?? null;
    setReading(true);
    try {
      const pem = await readValidatedPemFile(file, maxBytes);
      setLocalError('');
      return pem;
    } catch (err) {
      resetInput();
      const message =
        err instanceof Error && err.message.trim()
          ? err.message
          : PEM_KEY_MAX_BYTES_ERROR;
      setLocalError(message);
      onError?.(message);
      throw err;
    } finally {
      setReading(false);
    }
  }, [maxBytes, onError, resetInput]);

  useImperativeHandle(
    ref,
    () => ({
      readPem,
      reset: resetInput,
    }),
    [readPem, resetInput],
  );

  async function handleChange(event: ChangeEvent<HTMLInputElement>) {
    const input = event.currentTarget;
    const file = input.files?.[0] ?? null;
    if (!file) {
      if (localError) setLocalError('');
      onPemChange?.(null);
      return;
    }

    setReading(true);
    try {
      const pem = await readValidatedPemFile(file, maxBytes);
      setLocalError('');
      onPemChange?.(pem);
    } catch (err) {
      input.value = '';
      const message =
        err instanceof Error && err.message.trim()
          ? err.message
          : PEM_KEY_MAX_BYTES_ERROR;
      setLocalError(message);
      onError?.(message);
      onPemChange?.(null);
    } finally {
      setReading(false);
    }
  }

  return (
    <div className={fieldClassName}>
      <label htmlFor={inputId}>
        {label}
        <input
          ref={inputRef}
          id={inputId}
          type="file"
          accept={accept}
          name={name}
          required={required}
          disabled={isBusy}
          aria-describedby={helpId}
          onChange={event => void handleChange(event)}
        />
        <small id={helpId}>{hint ?? `Arquivo .pem · até ${maxKiB} KiB`}</small>
      </label>
      {localError ? <Notice error>{localError}</Notice> : null}
    </div>
  );
}
