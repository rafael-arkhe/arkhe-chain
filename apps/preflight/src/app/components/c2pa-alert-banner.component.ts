import {ChangeDetectionStrategy, Component, inject} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {C2paInspectionStore} from '../services/c2pa-inspection.store';

@Component({
  selector: 'app-c2pa-alert-banner',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule],
  template: `
    @if (store.dropzoneError(); as err) {
      <div
        role="alert"
        data-testid="c2pa-dropzone-error-banner"
        class="rounded-xl bg-rose-950/60 border border-rose-500/40 px-4 py-3 flex items-center justify-between gap-3">
        <div class="flex items-start sm:items-center gap-2.5 min-w-0">
          <mat-icon
            class="text-[18px] text-rose-400 shrink-0 mt-0.5 sm:mt-0"
            aria-hidden="true"
            svgIcon="error"></mat-icon>
          <p class="text-xs text-rose-100 break-words">{{ err }}</p>
        </div>
        <button
          type="button"
          data-testid="dismiss-dropzone-error-btn"
          aria-label="Fechar aviso de erro de upload"
          (click)="store.dismissDropzoneError()"
          class="inline-flex items-center justify-center min-w-6 min-h-6 preflight-target-min p-1 rounded-lg text-rose-200 hover:text-white hover:bg-rose-900/60 transition-colors cursor-pointer shrink-0">
          <mat-icon class="text-[16px]" aria-hidden="true" svgIcon="close"></mat-icon>
        </button>
      </div>
    }

    @if (store.c2paBackendMessage() || store.c2paBackendRemediation()) {
      <div
        role="alert"
        data-testid="c2pa-backend-remediation-banner"
        class="rounded-xl bg-amber-950/50 border border-amber-500/40 px-4 py-3 flex items-start justify-between gap-3">
        <div class="flex items-start gap-2.5 min-w-0">
          <mat-icon
            class="text-[18px] text-amber-400 shrink-0 mt-0.5"
            aria-hidden="true"
            svgIcon="warning"></mat-icon>
          <div class="space-y-1 min-w-0">
            @if (store.c2paBackendMessage(); as msg) {
              <p class="text-xs font-semibold text-amber-200 break-words">{{ msg }}</p>
            }
            @if (store.c2paBackendRemediation(); as rem) {
              <p class="text-xs text-slate-200 leading-relaxed break-words">{{ rem }}</p>
            }
          </div>
        </div>
        <div class="flex items-center gap-2 shrink-0">
          @if (!store.c2paBackendAvailable()) {
            <button
              type="button"
              data-testid="recheck-verifier-btn"
              [disabled]="store.isProbingStatus()"
              (click)="store.probeBackendStatus({forceRefresh: true})"
              class="px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border preflight-control-border text-slate-100 text-xs font-medium flex items-center gap-1.5 transition-colors shrink-0 cursor-pointer disabled:opacity-50">
              <mat-icon
                class="text-sm text-amber-300"
                [class.animate-spin]="store.isProbingStatus()"
                aria-hidden="true"
                svgIcon="refresh"></mat-icon>
              <span>Verificar novamente</span>
            </button>
          }
          <button
            type="button"
            data-testid="dismiss-remediation-btn"
            aria-label="Fechar instruções de remediação C2PA"
            (click)="store.dismissBackendRemediation()"
            class="inline-flex items-center justify-center min-w-6 min-h-6 preflight-target-min p-1 rounded-lg text-amber-200 hover:text-white hover:bg-amber-900/60 transition-colors cursor-pointer shrink-0">
            <mat-icon class="text-[16px]" aria-hidden="true" svgIcon="close"></mat-icon>
          </button>
        </div>
      </div>
    }
  `,
})
export class C2paAlertBannerComponent {
  readonly store = inject(C2paInspectionStore);
}
