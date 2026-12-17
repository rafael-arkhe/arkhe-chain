import {ChangeDetectionStrategy, Component, computed, inject} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {PreflightIconName} from '../icons/preflight-icons';
import {
  PreflightNotificationService,
  PreflightToastSeverity,
} from '../services/preflight-notification.service';

const MAX_VISIBLE_TOASTS = 3;

@Component({
  selector: 'app-toast-host',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule],
  template: `
    @if (visibleToasts().length > 0) {
      <div
        role="region"
        data-testid="preflight-toast-host"
        aria-label="Notificações do sistema"
        class="fixed top-20 right-6 z-50 flex flex-col gap-2.5 w-80 max-w-[calc(100vw-2rem)] pointer-events-none">
        @for (toast of visibleToasts(); track toast.id) {
          <div
            [attr.data-testid]="'toast-item-' + toast.severity"
            [attr.data-toast-id]="toast.id"
            (mouseenter)="notifications.pause(toast.id)"
            (mouseleave)="onToastMouseLeave(toast.id, $event)"
            (focusin)="notifications.pause(toast.id)"
            (focusout)="onToastFocusOut(toast.id, $event)"
            class="pointer-events-auto flex items-start gap-3 p-3.5 rounded-xl border shadow-2xl backdrop-blur-md text-xs transition-all"
            [class.bg-rose-950/95]="toast.severity === 'error'"
            [class.border-rose-500/50]="toast.severity === 'error'"
            [class.text-rose-100]="toast.severity === 'error'"
            [class.bg-amber-950/95]="toast.severity === 'warning'"
            [class.border-amber-500/50]="toast.severity === 'warning'"
            [class.text-amber-100]="toast.severity === 'warning'"
            [class.bg-emerald-950/95]="toast.severity === 'success'"
            [class.border-emerald-500/50]="toast.severity === 'success'"
            [class.text-emerald-100]="toast.severity === 'success'"
            [class.bg-slate-900/95]="toast.severity === 'info'"
            [class.border-cyan-500/50]="toast.severity === 'info'"
            [class.text-cyan-100]="toast.severity === 'info'">
            <mat-icon
              class="text-[18px] leading-none !w-[18px] !h-[18px] shrink-0 mt-0.5"
              [class.text-rose-400]="toast.severity === 'error'"
              [class.text-amber-400]="toast.severity === 'warning'"
              [class.text-emerald-400]="toast.severity === 'success'"
              [class.text-cyan-400]="toast.severity === 'info'"
              aria-hidden="true"
              [svgIcon]="iconFor(toast.severity)"></mat-icon>
            <p class="flex-1 min-w-0 font-medium leading-relaxed break-words">
              {{ toast.message }}
            </p>
            <button
              type="button"
              data-testid="toast-dismiss-btn"
              aria-label="Dispensar notificação"
              (click)="notifications.dismiss(toast.id)"
              class="shrink-0 w-6 h-6 rounded-md flex items-center justify-center text-slate-300 hover:text-white hover:bg-white/10 transition-colors cursor-pointer">
              <mat-icon
                class="text-[16px] leading-none !w-[16px] !h-[16px]"
                aria-hidden="true"
                svgIcon="close"></mat-icon>
            </button>
          </div>
        }
      </div>
    }
  `,
})
export class ToastHostComponent {
  readonly notifications = inject(PreflightNotificationService);

  readonly visibleToasts = computed(() => {
    const all = this.notifications.toasts();
    if (all.length <= MAX_VISIBLE_TOASTS) {
      return all;
    }

    const persistentErrors = all.filter(
      toast => toast.severity === 'error' && toast.durationMs <= 0,
    );
    if (persistentErrors.length >= MAX_VISIBLE_TOASTS) {
      return persistentErrors.slice(-MAX_VISIBLE_TOASTS);
    }

    const remainingSlots = MAX_VISIBLE_TOASTS - persistentErrors.length;
    const nonPersistent = all.filter(
      toast => !(toast.severity === 'error' && toast.durationMs <= 0),
    );
    const selectedIds = new Set([
      ...persistentErrors.map(toast => toast.id),
      ...nonPersistent.slice(-remainingSlots).map(toast => toast.id),
    ]);
    return all.filter(toast => selectedIds.has(toast.id));
  });

  onToastMouseLeave(id: string, event: MouseEvent): void {
    const hostEl = event.currentTarget as HTMLElement | null;
    const activeEl = hostEl?.ownerDocument?.activeElement;
    if (hostEl && activeEl && hostEl.contains(activeEl)) {
      return;
    }
    this.notifications.resume(id);
  }

  onToastFocusOut(id: string, event: FocusEvent): void {
    const hostEl = event.currentTarget as HTMLElement | null;
    const nextFocus = event.relatedTarget as Node | null;
    if (hostEl && nextFocus && hostEl.contains(nextFocus)) {
      return;
    }
    this.notifications.resume(id);
  }

  iconFor(severity: PreflightToastSeverity): PreflightIconName {
    switch (severity) {
      case 'error':
        return 'error';
      case 'warning':
        return 'warning';
      case 'success':
        return 'check_circle';
      case 'info':
        return 'error_outline';
    }
  }
}
