'use client';

import { useRef, useState, type FormEvent } from 'react';
import { Notice } from './ui';

/**
 * Limite padrão de tamanho (256 KiB) para recibos JSON importados no navegador,
 * alinhado ao limite de corpo JSON do BFF (`apps/arkhe-intra/lib/http.mjs`).
 */
export const DEFAULT_MAX_JSON_RECEIPT_BYTES = 262_144;

export interface JsonReceiptFileInputProps {
  readonly title: string;
  readonly description: string;
  readonly label: string;
  readonly submitLabel: string;
  readonly busyLabel?: string;
  readonly busy: boolean;
  readonly name?: string;
  readonly accept?: string;
  readonly maxBytes?: number;
  readonly className?: string;
  readonly onSubmitReceipt: (receipt: unknown) => Promise<void> | void;
  readonly onError?: (message: string) => void;
}

export interface JsonReceiptFileLike {
  readonly size: number;
  text(): Promise<string>;
}

/**
 * Valida o limite de tamanho antes de ler o arquivo em memória e converte
 * erros de `JSON.parse` em mensagens acionáveis em português do Brasil (`pt-BR`).
 */
export async function parseJsonReceiptFile(
  file: JsonReceiptFileLike | null | undefined,
  maxBytes: number = DEFAULT_MAX_JSON_RECEIPT_BYTES,
): Promise<unknown> {
  if (!file) {
    throw new Error('Selecione um arquivo de recibo JSON antes de continuar.');
  }
  const safeMaxBytes = Number.isFinite(maxBytes) && maxBytes > 0 ? maxBytes : DEFAULT_MAX_JSON_RECEIPT_BYTES;
  if (file.size > safeMaxBytes) {
    const maxKiB = Math.max(1, Math.round(safeMaxBytes / 1024));
    throw new Error(`O arquivo de recibo excede o limite máximo de ${maxKiB} KiB.`);
  }
  const rawText = await file.text();
  if (!rawText.trim()) {
    throw new Error('O arquivo JSON selecionado está vazio.');
  }
  try {
    return JSON.parse(rawText) as unknown;
  } catch {
    throw new Error('Arquivo JSON inválido. Verifique o conteúdo do recibo e tente novamente.');
  }
}

/**
 * Formulário reutilizável para importação de recibos JSON com limite de tamanho
 * pré-leitura, bloqueio durante operação (`disabled={busy}`), limpeza do input
 * após submissão e mensagens de erro legíveis em `pt-BR`.
 */
export function JsonReceiptFileInput({
  title,
  description,
  label,
  submitLabel,
  busyLabel = 'Validando…',
  busy,
  name = 'receipt',
  accept = '.json,application/json',
  maxBytes = DEFAULT_MAX_JSON_RECEIPT_BYTES,
  className = 'panel',
  onSubmitReceipt,
  onError,
}: JsonReceiptFileInputProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [localError, setLocalError] = useState('');
  const [parsing, setParsing] = useState(false);

  const safeMaxBytes = Number.isFinite(maxBytes) && maxBytes > 0 ? maxBytes : DEFAULT_MAX_JSON_RECEIPT_BYTES;
  const maxKiB = Math.max(1, Math.round(safeMaxBytes / 1024));

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || parsing) return;

    const input = inputRef.current;
    const formFile = new FormData(event.currentTarget).get(name);
    const file = input?.files?.[0] ?? (formFile instanceof File ? formFile : null);

    setLocalError('');
    setParsing(true);

    let parsed: unknown;
    try {
      parsed = await parseJsonReceiptFile(file, safeMaxBytes);
    } catch (err) {
      const message =
        err instanceof Error && err.message.trim()
          ? err.message
          : 'Não foi possível ler o arquivo JSON selecionado.';
      setLocalError(message);
      onError?.(message);
      setParsing(false);
      return;
    } finally {
      if (input) input.value = '';
    }

    try {
      await onSubmitReceipt(parsed);
    } finally {
      if (input) input.value = '';
      setParsing(false);
    }
  }

  return (
    <form className={className} onSubmit={event => void handleSubmit(event)}>
      <h2>{title}</h2>
      <p>{description}</p>
      <label>
        {label}
        <input
          ref={inputRef}
          type="file"
          accept={accept}
          name={name}
          required
          disabled={busy || parsing}
          onChange={() => {
            if (localError) setLocalError('');
          }}
        />
        <small>Arquivo JSON · até {maxKiB} KiB</small>
      </label>
      {localError ? <Notice error>{localError}</Notice> : null}
      <button className="button full" type="submit" disabled={busy || parsing}>
        {busy || parsing ? busyLabel : submitLabel}
      </button>
    </form>
  );
}

