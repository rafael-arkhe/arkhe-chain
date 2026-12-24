import { DestroyRef } from '@angular/core';

export const DEFAULT_CLIPBOARD_FEEDBACK_MS = 2000;

export interface ClipboardFeedbackController {
  readonly isDestroyed: () => boolean;
  isClipboardAvailable(): boolean;
  cancel(): void;
  schedule(onReset: () => void, durationMs?: number): void;
  writeText(text: string): Promise<void>;
}

export function isClipboardAvailable(): boolean {
  return typeof navigator !== 'undefined' && typeof navigator.clipboard?.writeText === 'function';
}

export function writeTextToClipboard(text: string): Promise<void> {
  if (!isClipboardAvailable()) {
    return Promise.reject(new Error('Clipboard API indisponível'));
  }
  return navigator.clipboard.writeText(text);
}

export function createClipboardFeedbackController(
  destroyRef: DestroyRef,
): ClipboardFeedbackController {
  let resetTimer: ReturnType<typeof setTimeout> | null = null;
  let destroyed = false;

  const cancel = (): void => {
    if (resetTimer !== null) {
      clearTimeout(resetTimer);
      resetTimer = null;
    }
  };

  destroyRef.onDestroy(() => {
    destroyed = true;
    cancel();
  });

  return {
    isDestroyed: () => destroyed,
    isClipboardAvailable,
    cancel,
    schedule(onReset: () => void, durationMs = DEFAULT_CLIPBOARD_FEEDBACK_MS): void {
      cancel();
      if (destroyed) {
        return;
      }
      resetTimer = setTimeout(() => {
        resetTimer = null;
        if (!destroyed) {
          onReset();
        }
      }, durationMs);
    },
    writeText: writeTextToClipboard,
  };
}
