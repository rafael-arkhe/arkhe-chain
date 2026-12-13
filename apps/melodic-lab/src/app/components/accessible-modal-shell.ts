import { CdkTrapFocus } from '@angular/cdk/a11y';
import { DOCUMENT, isPlatformBrowser } from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  OnDestroy,
  PLATFORM_ID,
  computed,
  inject,
  input,
  output,
} from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { MelodicLabIconName } from '../icons/melodic-lab-icons';

let nextModalTitleId = 0;

@Component({
  selector: 'app-accessible-modal-shell',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [CdkTrapFocus, MatIconModule],
  host: {
    '(document:keydown.escape)': 'onEscape($event)',
  },
  template: `
    <div class="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-fadeIn">
      <div
        role="dialog"
        aria-modal="true"
        [attr.aria-labelledby]="resolvedTitleId()"
        cdkTrapFocus
        [cdkTrapFocusAutoCapture]="true"
        tabindex="-1"
        [class]="'bg-slate-900 border border-slate-800 rounded-2xl w-full ' + maxWidthClass() + ' max-h-[90vh] flex flex-col shadow-2xl overflow-hidden focus:outline-none'"
      >
        <div class="p-4 sm:p-5 border-b border-slate-800 flex items-center justify-between bg-slate-950/60">
          <div class="flex items-center space-x-3">
            @if (icon(); as iconName) {
              <div class="p-2 rounded-lg bg-amber-500/10 text-amber-400 border border-amber-500/20">
                <mat-icon class="text-xl" aria-hidden="true" [svgIcon]="iconName"></mat-icon>
              </div>
            }
            <div>
              <div class="flex items-center space-x-2">
                <h3 [id]="resolvedTitleId()" [class]="titleClass()">{{ title() }}</h3>
                <ng-content select="[modal-title-badge]" />
              </div>
              @if (subtitle()) {
                <p class="text-xs text-slate-400">{{ subtitle() }}</p>
              }
            </div>
          </div>

          <div class="flex items-center space-x-2">
            <ng-content select="[modal-header-actions]" />

            <button
              type="button"
              (click)="closeModal.emit()"
              [attr.aria-label]="closeLabel()"
              [title]="closeLabel()"
              class="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-amber-400"
            >
              <mat-icon class="text-lg" aria-hidden="true" svgIcon="close"></mat-icon>
            </button>
          </div>
        </div>

        <ng-content />
      </div>
    </div>
  `,
})
export class AccessibleModalShell implements OnDestroy {
  private readonly platformId = inject(PLATFORM_ID);
  private readonly document = inject(DOCUMENT);
  private readonly generatedTitleId = `accessible-modal-title-${++nextModalTitleId}`;
  private previouslyFocusedElement: HTMLElement | null = null;

  readonly title = input.required<string>();
  readonly titleId = input<string>('');
  readonly titleClass = input<string>('text-base font-bold text-white');
  readonly subtitle = input<string>('');
  readonly icon = input<MelodicLabIconName | ''>('');
  readonly maxWidthClass = input<string>('max-w-2xl');
  readonly closeLabel = input<string>('Fechar modal');

  readonly closeModal = output<void>();

  readonly resolvedTitleId = computed(() => this.titleId() || this.generatedTitleId);

  constructor() {
    if (isPlatformBrowser(this.platformId)) {
      const active = this.document.activeElement;
      if (active instanceof HTMLElement) {
        this.previouslyFocusedElement = active;
      }
    }
  }

  onEscape(event: Event): void {
    event.preventDefault();
    event.stopPropagation();
    this.closeModal.emit();
  }

  ngOnDestroy(): void {
    if (
      isPlatformBrowser(this.platformId) &&
      this.previouslyFocusedElement &&
      this.previouslyFocusedElement.isConnected
    ) {
      this.previouslyFocusedElement.focus();
    }
  }
}
