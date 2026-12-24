'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { copyTextToClipboard, type ClipboardLike } from './client';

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
 * Controlador puro de cópia para a área de transferência sobre `copyTextToClipboard`.
 * Gerencia status (`idle | copied | error`), cleanup de timeout e guarda pós-desmontagem.
 */
export function createClipboardCopyController(
  controllerOptions: ClipboardCopyControllerOptions = {},
): ClipboardCopyController {
  let state: ClipboardCopyState = { status: 'idle', announcement: '' };
  let timer: ReturnType<typeof setTimeout> | null = null;
  let disposed = false;
  let activeOperationId = 0;

  function clearPendingTimer() {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
  }

  function updateState(next: ClipboardCopyState) {
    if (disposed) return;
    if (state.status === next.status && state.announcement === next.announcement) {
      return;
    }
    state = next;
    controllerOptions.onStateChange?.(next);
  }

  function scheduleReset(delayMs: number, operationId: number) {
    clearPendingTimer();
    if (!Number.isFinite(delayMs) || delayMs <= 0) {
      return;
    }
    timer = setTimeout(() => {
      timer = null;
      if (disposed || activeOperationId !== operationId) {
        return;
      }
      updateState({ status: 'idle', announcement: state.announcement });
    }, delayMs);
  }

  async function copy(text: string): Promise<boolean> {
    if (disposed) {
      return false;
    }

    const operationId = ++activeOperationId;
    clearPendingTimer();

    const opts = controllerOptions.getOptions?.() ?? {};
    const resetDelayMs = opts.resetDelayMs ?? DEFAULT_CLIPBOARD_RESET_DELAY_MS;
    const copiedAnnouncement = opts.copiedAnnouncement ?? DEFAULT_COPIED_ANNOUNCEMENT;
    const errorAnnouncement = opts.errorAnnouncement ?? DEFAULT_ERROR_ANNOUNCEMENT;

    try {
      const result =
        'clipboard' in opts
          ? await copyTextToClipboard(text, opts.clipboard)
          : await copyTextToClipboard(text);
      if (disposed || activeOperationId !== operationId) {
        return false;
      }
      if (result.ok) {
        updateState({ status: 'copied', announcement: copiedAnnouncement });
        opts.onAnnounce?.(copiedAnnouncement);
        opts.onSuccess?.();
        scheduleReset(resetDelayMs, operationId);
        return true;
      }
      const resolvedErrorAnnouncement =
        opts.errorAnnouncement ?? result.error ?? DEFAULT_ERROR_ANNOUNCEMENT;
      updateState({ status: 'error', announcement: resolvedErrorAnnouncement });
      opts.onAnnounce?.(resolvedErrorAnnouncement);
      opts.onError?.(new Error(result.error));
      scheduleReset(resetDelayMs, operationId);
      return false;
    } catch (error) {
      if (disposed || activeOperationId !== operationId) {
        return false;
      }
      updateState({ status: 'error', announcement: errorAnnouncement });
      opts.onAnnounce?.(errorAnnouncement);
      opts.onError?.(error);
      scheduleReset(resetDelayMs, operationId);
      return false;
    }
  }

  function reset(resetOptions?: ClipboardCopyResetOptions) {
    if (disposed) return;
    activeOperationId += 1;
    clearPendingTimer();
    const nextAnnouncement = resetOptions?.clearAnnouncement ? '' : state.announcement;
    updateState({ status: 'idle', announcement: nextAnnouncement });
  }

  function dispose() {
    if (disposed) return;
    disposed = true;
    activeOperationId += 1;
    clearPendingTimer();
  }

  return {
    getState: () => state,
    copy,
    reset,
    dispose,
    liveRegionProps: CLIPBOARD_COPY_LIVE_REGION_PROPS,
  };
}

/**
 * Hook React sobre `copyTextToClipboard` que gerencia status (`idle | copied | error`),
 * cleanup automático de timeout na desmontagem e propriedades `aria-live="polite"`.
 */
export function useClipboardCopy(
  options: UseClipboardCopyOptions = {},
): UseClipboardCopyResult {
  const optionsRef = useRef<UseClipboardCopyOptions>(options);
  optionsRef.current = options;

  const [state, setState] = useState<ClipboardCopyState>({
    status: 'idle',
    announcement: '',
  });

  const controllerRef = useRef<ClipboardCopyController | null>(null);

  useEffect(() => {
    const controller = createClipboardCopyController({
      getOptions: () => optionsRef.current,
      onStateChange: setState,
    });
    controllerRef.current = controller;
    return () => {
      controller.dispose();
      if (controllerRef.current === controller) {
        controllerRef.current = null;
      }
    };
  }, []);

  const copy = useCallback((text: string) => {
    return controllerRef.current?.copy(text) ?? Promise.resolve(false);
  }, []);

  const reset = useCallback((resetOptions?: ClipboardCopyResetOptions) => {
    controllerRef.current?.reset(resetOptions);
  }, []);

  return {
    status: state.status,
    announcement: state.announcement,
    copy,
    reset,
    liveRegionProps: CLIPBOARD_COPY_LIVE_REGION_PROPS,
  };
}
