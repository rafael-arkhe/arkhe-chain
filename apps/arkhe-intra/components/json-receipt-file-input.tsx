'use client';

import { useId, useRef, useState, type FormEvent } from 'react';
import { Notice } from './ui';

export const DEFAULT_MAX_RECEIPT_BYTES = 256 * 1024;

export interface JsonReceiptFileInputProps {
  readonly title: string;
  readonly description: string;
  readonly label: string;
  readonly submitLabel: string;
  readonly busyLabel?: string;
  readonly busy: boolean;
  readonly onSubmitReceipt: (receipt: Record<string, unknown>) => Promise<void> | void;
  readonly onError?: (message: string) => void;
  readonly maxBytes?: number;
  readonly name?: string;
  readonly id?: string;
  readonly accept?: string;
  readonly className?: string;
}

export async function readJsonReceiptFile(
  file: Pick<File, 'size' | 'text'>,
  maxBytes: number = DEFAULT_MAX_RECEIPT_BYTES,
): Promise<Record<string, unknown>> {
  if (file.size > maxBytes) {
    const maxKiB = Math.max(1, Math.round(maxBytes / 1024));
    throw new Error(`O arquivo de recibo excede o limite máximo de ${maxKiB} KiB.`);
  }
  const rawText = await file.text();
  if (!rawText.trim()) {
    throw new Error('O arquivo de recibo está vazio. Selecione um arquivo JSON válido.');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new Error('Arquivo JSON inválido. Verifique o conteúdo do recibo e tente novamente.');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('O recibo JSON deve conter um objeto válido.');
  }
  return parsed as Record<string, unknown>;
}

/**
 * Formulário reutilizável para importação de recibo JSON com limite de tamanho antes da leitura,
 * bloqueio durante operação em andamento, limpeza do input após submissão e erro legível em pt-BR.
 */
export function JsonReceiptFileInput({
  title,
  description,
  label,
  submitLabel,
  busyLabel = 'Validando…',
  busy,
  onSubmitReceipt,
  onError,
  maxBytes = DEFAULT_MAX_RECEIPT_BYTES,
  name = 'receipt',
  id,
  accept = '.json,application/json',
  className,
}: JsonReceiptFileInputProps) {
  const generatedId = useId();
  const inputId = id ?? generatedId;
  const helpId = `${inputId}-help`;
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [localError, setLocalError] = useState('');
  const [reading, setReading] = useState(false);

  const isBusy = busy || reading;
  const maxKiB = Math.max(1, Math.round(maxBytes / 1024));
  const formClassName = className ? `panel ${className}` : 'panel';

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (isBusy) return;
    setLocalError('');
    const input = inputRef.current;
    const file = input?.files?.[0] ?? null;
    if (!file) {
      const message = 'Selecione um arquivo JSON de recibo.';
      setLocalError(message);
      onError?.(message);
      return;
    }

    setReading(true);
    try {
      const receipt = await readJsonReceiptFile(file, maxBytes);
      await onSubmitReceipt(receipt);
    } catch (err) {
      const message =
        err instanceof Error && err.message.trim()
          ? err.message
          : 'Não foi possível ler o arquivo JSON do recibo.';
      setLocalError(message);
      onError?.(message);
    } finally {
      if (input) input.value = '';
      setReading(false);
    }
  }

  return (
    <form className={formClassName} aria-busy={isBusy} onSubmit={event => void handleSubmit(event)}>
      <h2>{title}</h2>
      <p>{description}</p>
      <label htmlFor={inputId}>
        {label}
        <input
          ref={inputRef}
          id={inputId}
          type="file"
          accept={accept}
          name={name}
          required
          disabled={isBusy}
          aria-describedby={helpId}
          onChange={() => {
            if (localError) setLocalError('');
          }}
        />
        <small id={helpId}>Arquivo .json · até {maxKiB} KiB</small>
      </label>
      {localError ? <Notice error>{localError}</Notice> : null}
      <button className="button full" type="submit" disabled={isBusy}>
        {isBusy ? busyLabel : submitLabel}
      </button>
    </form>
  );
}

