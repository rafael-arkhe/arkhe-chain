import {Injectable, Signal, signal} from '@angular/core';

export type PreflightToastSeverity = 'success' | 'info' | 'warning' | 'error';

export interface PreflightToast {
  id: string;
  severity: PreflightToastSeverity;
  message: string;
  durationMs: number;
  createdAt: number;
}

@Injectable({
  providedIn: 'root',
})
export class PreflightNotificationService {
  private readonly _toasts = signal<readonly PreflightToast[]>([]);
  readonly toasts: Signal<readonly PreflightToast[]> = this._toasts.asReadonly();

  show(_severity: PreflightToastSeverity, _message: string, _durationMs?: number): string {
    return '';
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

  dismiss(_id: string): void {
    // Implemented in Commit 2
  }

  clear(): void {
    this._toasts.set([]);
  }
}
