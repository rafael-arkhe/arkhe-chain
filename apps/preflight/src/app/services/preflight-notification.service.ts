import {LiveAnnouncer} from '@angular/cdk/a11y';
import {DestroyRef, Injectable, Signal, inject, signal} from '@angular/core';

export type PreflightToastSeverity = 'success' | 'info' | 'warning' | 'error';

export interface PreflightToast {
  id: string;
  severity: PreflightToastSeverity;
  message: string;
  durationMs: number;
  createdAt: number;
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
  private readonly liveAnnouncer = inject(LiveAnnouncer);
  private readonly destroyRef = inject(DestroyRef);

  private readonly _toasts = signal<readonly PreflightToast[]>([]);
  readonly toasts: Signal<readonly PreflightToast[]> = this._toasts.asReadonly();

  private readonly timers = new Map<string, ReturnType<typeof setTimeout>>();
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
    void this.liveAnnouncer.announce(trimmed, politeness);

    if (resolvedDuration > 0) {
      const timer = setTimeout(() => {
        this.timers.delete(id);
        this.removeToast(id);
      }, resolvedDuration);
      this.timers.set(id, timer);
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
    void id;
  }

  resume(id: string): void {
    void id;
  }

  pauseAll(): void {
    for (const toast of this._toasts()) {
      this.pause(toast.id);
    }
  }

  resumeAll(): void {
    for (const toast of this._toasts()) {
      this.resume(toast.id);
    }
  }

  dismiss(id: string): void {
    const timer = this.timers.get(id);
    if (timer !== undefined) {
      clearTimeout(timer);
      this.timers.delete(id);
    }
    this.removeToast(id);
  }

  clear(): void {
    for (const timer of this.timers.values()) {
      clearTimeout(timer);
    }
    this.timers.clear();
    this._toasts.set([]);
  }

  private removeToast(id: string): void {
    this._toasts.update(list => list.filter(toast => toast.id !== id));
  }
}
