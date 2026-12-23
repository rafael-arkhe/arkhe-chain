'use client';

import type { Ref } from 'react';
import { MAX_GOVERNANCE_PEM_BYTES } from '@/lib/client';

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

export async function withValidatedPemKey<T>(
  _handle: PemKeyFileInputHandle | null | undefined,
  _task: (pem: string) => Promise<T>,
): Promise<T> {
  throw new Error('PemKeyFileInput contract not yet implemented.');
}

export function PemKeyFileInput(_props: PemKeyFileInputProps): null {
  return null;
}
