'use client';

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
