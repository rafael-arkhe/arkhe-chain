'use client';

import type { ClipboardLike } from './client';

export type ClipboardCopyStatus = 'idle' | 'copied' | 'error';

export interface ClipboardCopyLiveRegionProps {
  readonly role: 'status';
  readonly 'aria-live': 'polite';
  readonly 'aria-atomic': 'true';
}

export const CLIPBOARD_COPY_LIVE_REGION_PROPS: ClipboardCopyLiveRegionProps = {
  role: 'status',
  'aria-live': 'polite',
  'aria-atomic': 'true',
};

export const DEFAULT_CLIPBOARD_RESET_DELAY_MS = 2000;
export const DEFAULT_COPIED_ANNOUNCEMENT = 'Copiado para a área de transferência.';
export const DEFAULT_ERROR_ANNOUNCEMENT =
  'Não foi possível copiar para a área de transferência.';

export interface ClipboardCopyResetOptions {
  readonly clearAnnouncement?: boolean;
}

export interface UseClipboardCopyOptions {
  readonly resetDelayMs?: number;
  readonly copiedAnnouncement?: string;
  readonly errorAnnouncement?: string;
  readonly clipboard?: ClipboardLike | null;
  readonly onSuccess?: () => void;
  readonly onError?: (error: unknown) => void;
  readonly onAnnounce?: (message: string) => void;
}

export interface ClipboardCopyState {
  readonly status: ClipboardCopyStatus;
  readonly announcement: string;
}

export interface ClipboardCopyController {
  readonly getState: () => ClipboardCopyState;
  readonly copy: (text: string) => Promise<boolean>;
  readonly reset: (options?: ClipboardCopyResetOptions) => void;
  readonly dispose: () => void;
  readonly liveRegionProps: ClipboardCopyLiveRegionProps;
}

export interface ClipboardCopyControllerOptions {
  readonly getOptions?: () => UseClipboardCopyOptions;
  readonly onStateChange?: (state: ClipboardCopyState) => void;
}

export interface UseClipboardCopyResult {
  readonly status: ClipboardCopyStatus;
  readonly announcement: string;
  readonly copy: (text: string) => Promise<boolean>;
  readonly reset: (options?: ClipboardCopyResetOptions) => void;
  readonly liveRegionProps: ClipboardCopyLiveRegionProps;
}

/**
 * Contrato do controlador puro de cópia para a área de transferência.
 * Gerencia status (`idle | copied | error`), cleanup de timeout e guarda pós-desmontagem.
 */
export function createClipboardCopyController(
  _options: ClipboardCopyControllerOptions = {},
): ClipboardCopyController {
  throw new Error('createClipboardCopyController ainda não implementado.');
}

/**
 * Hook React sobre `copyTextToClipboard` que gerencia status (`idle | copied | error`),
 * cleanup automático de timeout na desmontagem e propriedades `aria-live="polite"`.
 */
export function useClipboardCopy(
  _options: UseClipboardCopyOptions = {},
): UseClipboardCopyResult {
  throw new Error('useClipboardCopy ainda não implementado.');
}
