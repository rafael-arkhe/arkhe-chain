'use client';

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
