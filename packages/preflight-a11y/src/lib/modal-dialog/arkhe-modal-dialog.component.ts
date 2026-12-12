import {CdkTrapFocus} from '@angular/cdk/a11y';
import {DOCUMENT, isPlatformBrowser} from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  PLATFORM_ID,
  computed,
  inject,
  input,
  output,
} from '@angular/core';

let nextDialogId = 0;

@Component({
  selector: 'arkhe-modal-dialog',
  standalone: true,
  imports: [CdkTrapFocus],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="arkhe-modal-backdrop" (click)="onBackdropClick($event)">
      <div
        role="dialog"
        aria-modal="true"
        [attr.aria-labelledby]="resolvedTitleId()"
        cdkTrapFocus
        [cdkTrapFocusAutoCapture]="true"
        tabindex="-1"
        (keydown.escape)="requestClose()"
        (click)="$event.stopPropagation()"
        class="arkhe-modal-panel">
        <button
          type="button"
          [attr.aria-label]="closeLabel()"
          (click)="requestClose()"
          class="arkhe-modal-close">
          <ng-content select="[arkheCloseIcon]" />
          @if (!hasCustomCloseIcon()) {
            <svg
              aria-hidden="true"
              viewBox="0 0 24 24"
              width="20"
              height="20"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              stroke-linecap="round"
              stroke-linejoin="round">
              <line x1="18" y1="6" x2="6" y2="18"></line>
              <line x1="6" y1="6" x2="18" y2="18"></line>
            </svg>
          }
        </button>

        <div class="arkhe-modal-header">
          @if (badge(); as badgeText) {
            <span class="arkhe-modal-badge">
              {{ badgeText }}
            </span>
          }
          <h3 [id]="resolvedTitleId()" class="arkhe-modal-title">
            {{ title() }}
          </h3>
        </div>

        <div class="arkhe-modal-body">
          <ng-content />
        </div>

        @if (showFooterClose()) {
          <div class="arkhe-modal-footer">
            <ng-content select="[arkheDialogFooter]" />
            <button
              type="button"
              (click)="requestClose()"
              class="arkhe-modal-footer-btn">
              {{ footerCloseLabel() }}
            </button>
          </div>
        }
      </div>
    </div>
  `,
  styles: `
    .arkhe-modal-backdrop {
      position: fixed;
      inset: 0;
      z-index: 50;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 1rem;
      background: rgba(0, 0, 0, 0.7);
      backdrop-filter: blur(4px);
    }

    .arkhe-modal-panel {
      position: relative;
      width: 100%;
      max-width: 32rem;
      background: #0f172a;
      border: 1px solid #334155;
      border-radius: 1rem;
      padding: 1.5rem;
      box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.6);
    }

    .arkhe-modal-panel:focus {
      outline: none;
    }

    .arkhe-modal-close {
      position: absolute;
      top: 1rem;
      right: 1rem;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      padding: 0.25rem;
      border-radius: 0.5rem;
      border: none;
      background: transparent;
      color: #94a3b8;
      cursor: pointer;
    }

    .arkhe-modal-close:hover {
      color: #ffffff;
    }

    .arkhe-modal-close:focus-visible {
      outline: var(--arkhe-a11y-focus-width, 2px) solid var(--arkhe-a11y-focus-color, #22d3ee);
      outline-offset: var(--arkhe-a11y-focus-offset, 2px);
    }

    .arkhe-modal-header {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      padding-right: 2.25rem;
    }

    .arkhe-modal-badge {
      font-size: 0.75rem;
      font-family: var(--font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
      font-weight: 700;
      background: #083344;
      border: 1px solid #155e75;
      color: #67e8f9;
      padding: 0.125rem 0.5rem;
      border-radius: 0.25rem;
    }

    .arkhe-modal-title {
      font-size: 1rem;
      font-weight: 700;
      color: #ffffff;
      margin: 0;
    }

    .arkhe-modal-body {
      margin-top: 1rem;
    }

    .arkhe-modal-footer {
      margin-top: 1.5rem;
      display: flex;
      justify-content: flex-end;
      gap: 0.5rem;
    }

    .arkhe-modal-footer-btn {
      padding: 0.5rem 1rem;
      border-radius: 0.75rem;
      border: none;
      background: #1e293b;
      color: #ffffff;
      font-size: 0.75rem;
      font-weight: 500;
      cursor: pointer;
    }

    .arkhe-modal-footer-btn:hover {
      background: #334155;
    }
  `,
})
export class ArkheModalDialogComponent {
  readonly title = input.required<string>();
  readonly badge = input<string | null>(null);
  readonly closeLabel = input<string>('Fechar detalhes da verificação');
  readonly footerCloseLabel = input<string>('Fechar');
  readonly showFooterClose = input<boolean>(true);
  readonly hasCustomCloseIcon = input<boolean>(false);
  readonly titleId = input<string | null>(null);
  readonly closeOnBackdrop = input<boolean>(true);

  readonly closed = output<void>();

  private readonly document = inject(DOCUMENT);
  private readonly platformId = inject(PLATFORM_ID);
  private readonly destroyRef = inject(DestroyRef);

  private readonly fallbackTitleId = `arkhe-modal-title-${++nextDialogId}`;
  private readonly openerElement: HTMLElement | null;
  private focusRestored = false;

  readonly resolvedTitleId = computed(() => this.titleId() || this.fallbackTitleId);

  constructor() {
    if (isPlatformBrowser(this.platformId)) {
      const active = this.document.activeElement;
      this.openerElement = active instanceof HTMLElement ? active : null;

      const onDocumentKeydown = (event: KeyboardEvent) => {
        if (event.key === 'Escape') {
          event.preventDefault();
          this.requestClose();
        }
      };

      this.document.addEventListener('keydown', onDocumentKeydown);
      this.destroyRef.onDestroy(() => {
        this.document.removeEventListener('keydown', onDocumentKeydown);
        this.restoreFocus();
      });
    } else {
      this.openerElement = null;
    }
  }

  onBackdropClick(event: MouseEvent): void {
    if (this.closeOnBackdrop() && event.target === event.currentTarget) {
      this.requestClose();
    }
  }

  requestClose(): void {
    this.restoreFocus();
    this.closed.emit();
  }

  private restoreFocus(): void {
    if (this.focusRestored || !isPlatformBrowser(this.platformId)) {
      return;
    }
    this.focusRestored = true;
    const opener = this.openerElement;
    if (opener && opener.isConnected && typeof opener.focus === 'function') {
      queueMicrotask(() => {
        if (opener.isConnected) {
          opener.focus();
        }
      });
    }
  }
}
