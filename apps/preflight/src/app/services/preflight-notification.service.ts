import {DestroyRef, Injectable, Signal, inject, signal} from '@angular/core';
import {ArkheLiveAnnouncerService} from '@arkhe/preflight-a11y';

export type PreflightToastSeverity = 'success' | 'info' | 'warning' | 'error';

export interface PreflightToast {
  id: string;
  severity: PreflightToastSeverity;
  message: string;
  durationMs: number;
  createdAt: number;
}

interface ToastTimerState {
  timer: ReturnType<typeof setTimeout> | null;
  remainingMs: number;
  startedAt: number | null;
}

const DEFAULT_DURATIONS_MS: Record<PreflightToastSeverity, number> = {
  success: 3500,
  info: 3500,
  warning: 5000,
  error: 0,
};

@Injectable({
  providedIn: 'root',
})
export class PreflightNotificationService {
  private readonly liveAnnouncer = inject(ArkheLiveAnnouncerService);
  private readonly destroyRef = inject(DestroyRef);

  private readonly _toasts = signal<readonly PreflightToast[]>([]);
  readonly toasts: Signal<readonly PreflightToast[]> = this._toasts.asReadonly();

  private readonly timers = new Map<string, ToastTimerState>();
  private nextId = 0;

  constructor() {
    this.destroyRef.onDestroy(() => {
      this.clear();
    });
  }

  show(severity: PreflightToastSeverity, message: string, durationMs?: number): string {
    const trimmed = message.trim();
    if (!trimmed) {
      return '';
    }

    const id = `toast-${++this.nextId}`;
    const resolvedDuration = durationMs ?? DEFAULT_DURATIONS_MS[severity];
    const toast: PreflightToast = {
      id,
      severity,
      message: trimmed,
      durationMs: resolvedDuration,
      createdAt: Date.now(),
    };

    this._toasts.update(list => [...list, toast]);

    const politeness = severity === 'error' ? 'assertive' : 'polite';
    this.liveAnnouncer.announce(trimmed, politeness, 0);

    if (resolvedDuration > 0) {
      const state: ToastTimerState = {
        timer: null,
        remainingMs: resolvedDuration,
        startedAt: null,
      };
      this.timers.set(id, state);
      this.startTimer(id, state);
    }

    return id;
  }

  success(message: string, durationMs?: number): string {
    return this.show('success', message, durationMs);
  }

  info(message: string, durationMs?: number): string {
    return this.show('info', message, durationMs);
  }

  warning(message: string, durationMs?: number): string {
    return this.show('warning', message, durationMs);
  }

  error(message: string, durationMs?: number): string {
    return this.show('error', message, durationMs);
  }

  pause(id: string): void {
    const state = this.timers.get(id);
    if (!state || state.timer === null) {
      return;
    }

    clearTimeout(state.timer);
    state.timer = null;
    const elapsed = state.startedAt !== null ? Math.max(0, Date.now() - state.startedAt) : 0;
    state.remainingMs = Math.max(0, state.remainingMs - elapsed);
    state.startedAt = null;
  }

  resume(id: string): void {
    const state = this.timers.get(id);
    if (!state || state.timer !== null) {
      return;
    }

    if (state.remainingMs <= 0) {
      this.timers.delete(id);
      this.removeToast(id);
      return;
    }

    this.startTimer(id, state);
  }

  pauseAll(): void {
    for (const id of this.timers.keys()) {
      this.pause(id);
    }
  }

  resumeAll(): void {
    for (const id of Array.from(this.timers.keys())) {
      this.resume(id);
    }
  }

  dismiss(id: string): void {
    const state = this.timers.get(id);
    if (state?.timer !== null && state?.timer !== undefined) {
      clearTimeout(state.timer);
    }
    this.timers.delete(id);
    this.removeToast(id);
  }

  clear(): void {
    for (const state of this.timers.values()) {
      if (state.timer !== null) {
        clearTimeout(state.timer);
      }
    }
    this.timers.clear();
    this._toasts.set([]);
  }

  private startTimer(id: string, state: ToastTimerState): void {
    if (state.timer !== null || state.remainingMs <= 0) {
      return;
    }

    state.startedAt = Date.now();
    state.timer = setTimeout(() => {
      this.timers.delete(id);
      this.removeToast(id);
    }, state.remainingMs);
  }

  private removeToast(id: string): void {
    this._toasts.update(list => list.filter(toast => toast.id !== id));
  }
}
